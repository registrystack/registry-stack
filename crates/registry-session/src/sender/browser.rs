// SPDX-License-Identifier: Apache-2.0

//! The rules a browser's request to the sender meets. Every rule here reads
//! the request line and headers only, except [`read_body`], which the sender
//! calls last, once the session and its caps are held.

use std::future::poll_fn;
use std::pin::Pin;

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue};
use http_body::Body as _;
use tokio::time::{timeout_at, Instant};

use super::shapes::Shape;
use super::Failure;
use crate::check::single_header;
use crate::wire::{
    CLIENT_HEADER, FETCH_SITE_HEADER, ORIGIN_HEADER, SOURCE_AUTHORIZATION_HEADER,
    SOURCE_PROFILE_HEADER,
};

/// The longest query the sender passes on.
const MAXIMUM_QUERY_BYTES: usize = 2048;
/// The longest query value the sender passes on.
const MAXIMUM_QUERY_VALUE_BYTES: usize = 512;
/// The longest value of a header the sender copies to the peer.
const MAXIMUM_COPIED_VALUE_BYTES: usize = 256;

/// Headers that carry a credential or the source selection. Only the service
/// sets them on a call it sends, so a browser that sends one is refused.
const CREDENTIAL_HEADERS: [&str; 3] = [
    "authorization",
    SOURCE_AUTHORIZATION_HEADER,
    SOURCE_PROFILE_HEADER,
];

/// Headers the sender reads or copies as one value. A repeated one is
/// refused rather than resolved, so the sender and the peer cannot read two
/// different values.
const SINGLE_VALUE_HEADERS: [&str; 10] = [
    "cookie",
    ORIGIN_HEADER,
    CLIENT_HEADER,
    FETCH_SITE_HEADER,
    "content-type",
    "accept",
    "idempotency-key",
    "if-match",
    "accept-language",
    "traceparent",
];

/// Headers copied to the peer whatever the shape, after their syntax check.
const COPIED_ALWAYS: [&str; 3] = ["accept", "accept-language", "traceparent"];
/// Headers copied to the peer only when the shape names them.
const COPIED_WHEN_NAMED: [&str; 2] = ["idempotency-key", "if-match"];

/// The browser sends no credential and no source selection of its own.
pub(super) fn no_credentials(headers: &HeaderMap) -> Result<(), Failure> {
    if CREDENTIAL_HEADERS
        .iter()
        .any(|name| headers.contains_key(*name))
    {
        return Err(Failure::Refused("credential-header"));
    }
    Ok(())
}

/// Each header the sender reads holds one value, and the request body is not
/// encoded: the sender asks the peer for an unencoded answer and passes no
/// encoding on.
pub(super) fn single_values(headers: &HeaderMap) -> Result<(), Failure> {
    if SINGLE_VALUE_HEADERS
        .iter()
        .any(|name| headers.get_all(*name).iter().nth(1).is_some())
    {
        return Err(Failure::Malformed("repeated-header"));
    }
    if headers.contains_key(header::CONTENT_ENCODING) {
        return Err(Failure::Malformed("content-encoding"));
    }
    Ok(())
}

/// The browser headers the peer receives, each checked: `Accept`,
/// `Accept-Language` and `traceparent` on every shape, `Idempotency-Key` and
/// `If-Match` on the shapes that define them. `Accept` defaults to JSON.
pub(super) fn copied_headers(
    shape: &Shape,
    headers: &HeaderMap,
) -> Result<Vec<(HeaderName, HeaderValue)>, Failure> {
    let mut copied = Vec::new();
    let named = COPIED_WHEN_NAMED
        .iter()
        .filter(|name| shape.headers.contains(name));
    for name in COPIED_ALWAYS.iter().chain(named) {
        let Some(value) = headers.get(*name) else {
            continue;
        };
        let valid = if *name == "traceparent" {
            traceparent(value.as_bytes())
        } else {
            plain_value(value.as_bytes())
        };
        if !valid {
            return Err(Failure::Malformed("header-syntax"));
        }
        copied.push((HeaderName::from_static(name), value.clone()));
    }
    if !headers.contains_key(header::ACCEPT) {
        copied.push((header::ACCEPT, HeaderValue::from_static("application/json")));
    }
    Ok(copied)
}

/// One to [`MAXIMUM_COPIED_VALUE_BYTES`] bytes of visible ASCII and spaces.
fn plain_value(value: &[u8]) -> bool {
    (1..=MAXIMUM_COPIED_VALUE_BYTES).contains(&value.len())
        && value.iter().all(|byte| (0x20..0x7f).contains(byte))
}

/// A W3C trace context: version, trace id, parent id and flags in lower-case
/// hex, `00-` + 32 + `-` + 16 + `-` + 2.
fn traceparent(value: &[u8]) -> bool {
    value.len() == 55
        && value.iter().enumerate().all(|(index, byte)| match index {
            2 | 35 | 52 => *byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// A version `00` W3C trace context as a peer answer may carry it: the shape
/// [`traceparent`] checks, with a trace id and a parent id that are not all
/// zero.
pub(super) fn answer_traceparent(value: &[u8]) -> bool {
    let not_zero = |field: &[u8]| field.iter().any(|byte| *byte != b'0');
    traceparent(value)
        && value.starts_with(b"00-")
        && not_zero(&value[3..35])
        && not_zero(&value[36..52])
}

/// The call comes from the service's own page: `Registry-Client: page`, a
/// `Sec-Fetch-Site` of `same-origin` when present, and on a write an `Origin`
/// equal to the public origin. These hold on reads too: a read through the
/// sender carries the reviewer's source token.
pub(super) fn page_rules(headers: &HeaderMap, method: &str, origin: &str) -> Result<(), Failure> {
    if single_header(headers, CLIENT_HEADER) != Ok(Some("page")) {
        return Err(Failure::Refused("client-header"));
    }
    if !matches!(
        single_header(headers, FETCH_SITE_HEADER),
        Ok(None | Some("same-origin"))
    ) {
        return Err(Failure::Refused("fetch-site"));
    }
    if method != "GET" && single_header(headers, ORIGIN_HEADER) != Ok(Some(origin)) {
        return Err(Failure::Refused("origin"));
    }
    Ok(())
}

/// The query to pass on, as written: only names the shape defines, each
/// once, spelled exactly (an encoded name matches none), each value and the
/// whole query bounded. An empty query is none.
pub(super) fn query<'a>(shape: &Shape, raw: Option<&'a str>) -> Result<Option<&'a str>, Failure> {
    let Some(raw) = raw.filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > MAXIMUM_QUERY_BYTES {
        return Err(Failure::Malformed("query"));
    }
    let mut seen: Vec<&str> = Vec::new();
    for pair in raw.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if !shape.query.contains(&name)
            || seen.contains(&name)
            || value.len() > MAXIMUM_QUERY_VALUE_BYTES
        {
            return Err(Failure::Malformed("query"));
        }
        seen.push(name);
    }
    Ok(Some(raw))
}

/// The body the headers announce fits the shape. A shape without a JSON body
/// takes no body at all. A shape with one needs `Content-Type:
/// application/json`, optionally with `charset=utf-8`, and a declared length
/// within `bound`. The body itself is not parsed: the peer parses it.
pub(super) fn body_headers(
    shape: &Shape,
    headers: &HeaderMap,
    body: &Body,
    bound: usize,
) -> Result<(), Failure> {
    let declared = declared_length(headers)?;
    if !shape.json_body {
        let announced = headers.contains_key(header::TRANSFER_ENCODING)
            || declared.is_some_and(|length| length > 0)
            || (declared.is_none() && !body.is_end_stream());
        return if announced {
            Err(Failure::Malformed("body"))
        } else {
            Ok(())
        };
    }
    let json = single_header(headers, header::CONTENT_TYPE.as_str())
        .ok()
        .flatten()
        .is_some_and(json_content_type);
    if !json {
        return Err(Failure::NotJson);
    }
    if declared.is_some_and(|length| length > bound as u64) {
        return Err(Failure::TooLarge);
    }
    Ok(())
}

/// The one `Content-Length` the request declares, if any.
fn declared_length(headers: &HeaderMap) -> Result<Option<u64>, Failure> {
    match single_header(headers, header::CONTENT_LENGTH.as_str()) {
        Ok(None) => Ok(None),
        Ok(Some(text)) if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) => {
            text.parse()
                .map(Some)
                .map_err(|_| Failure::Malformed("content-length"))
        }
        _ => Err(Failure::Malformed("content-length")),
    }
}

/// `application/json`, with no parameter or only `charset=utf-8`, in any case.
fn json_content_type(value: &str) -> bool {
    let mut parts = value.split(';').map(str::trim);
    let media = parts.next().unwrap_or_default();
    if !media.eq_ignore_ascii_case("application/json") {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, _) => true,
        (Some(parameter), None) => parameter.eq_ignore_ascii_case("charset=utf-8"),
        _ => false,
    }
}

/// Read the whole body, at most `bound` bytes, by `deadline`. A body that has
/// not arrived by then is the browser's: 408.
pub(super) async fn read_body(
    mut body: Body,
    bound: usize,
    deadline: Instant,
) -> Result<Bytes, Failure> {
    let read = async {
        let mut bytes = Vec::new();
        while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
            let frame = frame.map_err(|_| Failure::Malformed("body-read"))?;
            if let Ok(data) = frame.into_data() {
                if bytes.len() + data.len() > bound {
                    return Err(Failure::TooLarge);
                }
                bytes.extend_from_slice(&data);
            }
        }
        Ok(Bytes::from(bytes))
    };
    timeout_at(deadline, read)
        .await
        .unwrap_or(Err(Failure::RequestTimeout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trace_context_is_checked_by_shape() {
        assert!(traceparent(
            b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
        ));
        for refused in [
            &b"00-0AF7651916CD43DD8448EB211C80319C-B7AD6B7169203331-01"[..],
            b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-0",
            b"00_0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            b"",
        ] {
            assert!(!traceparent(refused));
        }
    }

    #[test]
    fn an_answer_trace_context_is_version_00_with_non_zero_ids() {
        assert!(answer_traceparent(
            b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
        ));
        for refused in [
            &b"01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"[..],
            b"00-00000000000000000000000000000000-b7ad6b7169203331-01",
            b"00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01",
            b"00-0AF7651916CD43DD8448EB211C80319C-B7AD6B7169203331-01",
        ] {
            assert!(!answer_traceparent(refused));
        }
    }

    #[test]
    fn only_json_with_an_optional_utf_8_charset_is_json() {
        for accepted in [
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            "application/json;charset=UTF-8",
        ] {
            assert!(json_content_type(accepted), "{accepted}");
        }
        for refused in [
            "application/json; charset=latin1",
            "application/json; charset=utf-8; x=1",
            "application/problem+json",
            "text/json",
            "",
        ] {
            assert!(!json_content_type(refused), "{refused}");
        }
    }
}
