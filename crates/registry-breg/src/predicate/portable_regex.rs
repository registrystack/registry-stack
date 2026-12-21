// SPDX-License-Identifier: Apache-2.0
//! Portable regex subset check for served JSON Schema `pattern` (#3523 D9).
//!
//! Accepts literals, `.`, bracket sets of literals and ranges, anchors (`^`, `$`),
//! plain groups `(...)`, alternation `|`, and quantifiers (`*`, `+`, `?`, `{m}`,
//! `{m,}`, `{m,n}`). Refuses PostgreSQL-ARE extensions such as POSIX bracket
//! classes (`[:digit:]`), backreferences (`\1`), lookarounds (`(?=...)`),
//! non-greedy quantifiers (`*?`), flags (`(?i)`), and Unicode property escapes.

/// Whether a PostgreSQL ARE pattern can be evaluated faithfully by ECMAScript /
/// JSON Schema browsers without translation.
pub fn is_portable_regex_pattern(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_start = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_class {
            if b == b'\\' {
                // Only simple escaped punctuation/literals allowed inside classes;
                // reject shorthand escapes like \d/\w/\s or octal/backrefs that vary.
                i += 1;
                if i >= bytes.len() {
                    return false;
                }
                let next = bytes[i];
                if next.is_ascii_alphanumeric() {
                    return false;
                }
                i += 1;
                class_start = false;
                continue;
            }
            if b == b'[' && i + 1 < bytes.len() && matches!(bytes[i + 1], b':' | b'.' | b'=') {
                // POSIX character class, collating element, or equivalence class.
                return false;
            }
            if b == b']' && !class_start {
                in_class = false;
                i += 1;
                continue;
            }
            class_start = false;
            i += 1;
            continue;
        }

        match b {
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return false;
                }
                let next = bytes[i];
                // Allow escaping regex metacharacters only; refuse \d \w \s \b \1 \p \y \m \M \A \Z etc.
                if next.is_ascii_alphanumeric() {
                    return false;
                }
                i += 1;
            }
            b'[' => {
                in_class = true;
                class_start = true;
                i += 1;
                if i < bytes.len() && bytes[i] == b'^' {
                    i += 1;
                }
            }
            b'(' => {
                // Reject (?...) extensions: lookahead, lookbehind, non-capturing, flags, etc.
                if i + 1 < bytes.len() && bytes[i + 1] == b'?' {
                    return false;
                }
                i += 1;
            }
            b'*' | b'+' | b'?' => {
                // Reject lazy/possessive quantifiers (*?, +?, ??, *+, etc.).
                if i + 1 < bytes.len() && matches!(bytes[i + 1], b'?' | b'+') {
                    return false;
                }
                i += 1;
            }
            b'{' => {
                // Accept only {m}, {m,}, {m,n} with ASCII digits.
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i == start {
                    return false;
                }
                if i < bytes.len() && bytes[i] == b',' {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i >= bytes.len() || bytes[i] != b'}' {
                    return false;
                }
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'?' | b'+') {
                    return false;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    !in_class
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_portable_subset() {
        for p in [
            "^[A-Z]{2}-[0-9]{4}$",
            "^(foo|bar)+$",
            "^[a-z0-9._-]+$",
            "^abc\\.def$",
            "^.{1,10}$",
            "^[^0-9]+$",
        ] {
            assert!(is_portable_regex_pattern(p), "expected portable: {p}");
        }
    }

    #[test]
    fn rejects_postgresql_are_extensions() {
        for p in [
            "^[[:digit:]]{4}$",
            "^[[:alpha:]-]+$",
            "(?i)^abc$",
            "^(?:abc)+$",
            "^(a)(?=b)$",
            "^([a-z])\\1$",
            "^\\d{4}$",
            "^a*?$",
            "^\\Aabc\\Z$",
        ] {
            assert!(!is_portable_regex_pattern(p), "expected non-portable: {p}");
        }
    }
}
