// SPDX-License-Identifier: Apache-2.0

//! The route value: a path with every segment that could name a record
//! replaced by `{id}`, so an audit record or an access log line says which
//! route a call took without naming what it reached.
//!
//! Both the audit journal and the gateway's access log use it. The access
//! log computes it inside the gateway, in the head filter's Lua, which
//! repeats this function; the gateway's tests run both over the same cases
//! and compare them.

/// The longest segment kept as a route word.
pub const MAXIMUM_ROUTE_WORD_BYTES: usize = 40;

/// What replaces a segment that is not a route word.
pub const ROUTE_PLACEHOLDER: &str = "{id}";

/// The route value of `path`, a path without its query: each segment between
/// `/` is kept when it is a route word and replaced by `{id}` otherwise. A
/// route word is empty, or made of lower-case ASCII letters and hyphens and
/// at most [`MAXIMUM_ROUTE_WORD_BYTES`] long, or `v` followed by ASCII
/// digits. So `proposals`, `review-context` and `v1` survive, and a short
/// record id such as `bn-20261` or `a1b2c3` does not.
#[must_use]
pub fn route_value(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if route_word(segment) {
                segment
            } else {
                ROUTE_PLACEHOLDER
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn route_word(segment: &str) -> bool {
    let word = segment.len() <= MAXIMUM_ROUTE_WORD_BYTES
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-');
    let version = segment
        .strip_prefix('v')
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    word || version
}

/// The cases both implementations are held to, path then route value.
#[cfg(test)]
pub(crate) const CASES: [(&str, &str); 22] = [
    ("/v1/records/bn-20261", "/v1/records/{id}"),
    ("/v1/records/a1b2c3", "/v1/records/{id}"),
    (
        "/v1/proposals/a1b2c3/review-context",
        "/v1/proposals/{id}/review-context",
    ),
    ("/proposals", "/proposals"),
    ("/review-context", "/review-context"),
    ("/v1", "/v1"),
    ("/v12/x", "/v12/x"),
    ("/v/x", "/v/x"),
    ("/v1a", "/{id}"),
    ("/V1", "/{id}"),
    ("/Records", "/{id}"),
    ("/2026", "/{id}"),
    ("/a_b", "/{id}"),
    ("/a.b", "/{id}"),
    ("/caf%C3%A9", "/{id}"),
    ("/caf\u{e9}", "/{id}"),
    (
        "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ),
    ("/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "/{id}"),
    ("/-", "/-"),
    ("//x/", "//x/"),
    ("/", "/"),
    ("", ""),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_ids_become_a_placeholder_and_route_words_survive() {
        for (path, want) in CASES {
            assert_eq!(route_value(path), want, "{path}");
        }
    }
}
