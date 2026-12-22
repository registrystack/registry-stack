// SPDX-License-Identifier: Apache-2.0
//! Portable regex subset check for served JSON Schema `pattern` (#3523 D9).
//!
//! Accepts literals, bracket sets of literals and ranges, anchors (`^`, `$`),
//! plain groups `(...)`, alternation `|`, and quantifiers (`*`, `+`, `?`, `{m}`,
//! `{m,}`, `{m,n}`). Refuses PostgreSQL-ARE extensions such as POSIX bracket
//! classes (`[:digit:]`), backreferences (`\1`), lookarounds (`(?=...)`),
//! non-greedy quantifiers (`*?`), flags (`(?i)`), directors (`***=`), and
//! Unicode property escapes.
//!
//! Also refuses what both engines accept and read differently: `.`, which
//! matches a line terminator in PostgreSQL alone, and `]` first in a set. A
//! closing bracket without its opening one and an escaped ordinary character
//! are syntax errors with the `u` flag, which JSON Schema recommends. A
//! validator without that flag still counts a character outside the basic
//! plane as two.

/// Whether ECMAScript with the `u` flag accepts an escape of `escaped`, which
/// PostgreSQL reads as that literal.
fn is_portable_escape(escaped: u8, in_class: bool) -> bool {
    matches!(
        escaped,
        b'^' | b'$'
            | b'\\'
            | b'.'
            | b'*'
            | b'+'
            | b'?'
            | b'('
            | b')'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'|'
            | b'/'
    ) || (in_class && escaped == b'-')
}

/// Whether a PostgreSQL ARE pattern can be evaluated faithfully by ECMAScript /
/// JSON Schema browsers without translation.
pub fn is_portable_regex_pattern(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    if bytes.starts_with(b"***") {
        return false;
    }
    let mut i = 0usize;
    let mut in_class = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_class {
            if b == b'\\' {
                // Refuses shorthand escapes like \d/\w/\s and octal/backrefs too.
                i += 1;
                if i >= bytes.len() || !is_portable_escape(bytes[i], true) {
                    return false;
                }
                i += 1;
                continue;
            }
            if b == b'[' && i + 1 < bytes.len() && matches!(bytes[i + 1], b':' | b'.' | b'=') {
                // POSIX character class, collating element, or equivalence class.
                return false;
            }
            if b == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }

        match b {
            b'\\' => {
                i += 1;
                // Allow escaping regex metacharacters only; refuse \d \w \s \b \1 \p \y \m \M \A \Z etc.
                if i >= bytes.len() || !is_portable_escape(bytes[i], false) {
                    return false;
                }
                i += 1;
            }
            b'[' => {
                in_class = true;
                i += 1;
                if i < bytes.len() && bytes[i] == b'^' {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b']' {
                    return false;
                }
            }
            b'.' | b']' | b'}' => return false,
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
            "^[ -~]{1,10}$",
            "^[^0-9]+$",
            "^[A-Z\\-\\]\\\\]+$",
            "^\\(a\\/b\\)\\{1\\}$",
            "^[[a]$",
            "^é😀$",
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
            "***=a.b",
            "***:a",
        ] {
            assert!(!is_portable_regex_pattern(p), "expected non-portable: {p}");
        }
    }

    /// PostgreSQL accepts each of these. ECMAScript reads it as something else
    /// or, with the `u` flag JSON Schema recommends, as a syntax error.
    #[test]
    fn rejects_what_ecmascript_reads_differently() {
        for p in [
            // `.` matches a line terminator in PostgreSQL alone.
            "^.{1,10}$",
            "a.b",
            "^(a|.)$",
            // `]` first in a set is a literal in PostgreSQL and ends an empty
            // set in ECMAScript.
            "^[]a]$",
            "^[^]a]$",
            // A closing bracket without its opening one.
            "a]",
            "a}",
            // Only syntax characters may be escaped, and `-` inside a set.
            "^a\\-b$",
            "^a\\_b$",
            "^\\é$",
            "^[\\_]$",
        ] {
            assert!(!is_portable_regex_pattern(p), "expected non-portable: {p}");
        }
    }
}
