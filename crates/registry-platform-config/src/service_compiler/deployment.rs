// SPDX-License-Identifier: Apache-2.0

use std::borrow::Cow;

use registry_platform_yaml::{Document, Node, NodeValue, Position, Report};

use super::problem;

pub(super) fn declaration<'a>(
    bytes: &'a [u8],
    document: &Document,
) -> Result<Cow<'a, [u8]>, Report> {
    let Some(ui) = document.root().pointer("/ui") else {
        return Ok(Cow::Borrowed(bytes));
    };
    let NodeValue::Mapping(entries) = &ui.value else {
        return Ok(Cow::Borrowed(bytes));
    };
    let Some(index) = entries.iter().position(|entry| entry.key == "dev") else {
        return Ok(Cow::Borrowed(bytes));
    };
    let source = std::str::from_utf8(bytes).expect("the reader checked UTF-8");
    let text = source.strip_prefix('\u{feff}').unwrap_or(source);
    let bom = &source[..source.len() - text.len()];
    let edit = || {
        let entry = &entries[index];
        let ui_start = offset(text, ui.span.start)?;
        let key = offset(text, entry.key_span.start)?;
        let end = content_end(text, &entry.value)?;
        let previous_end = match index.checked_sub(1) {
            Some(previous) => content_end(text, &entries[previous].value)?,
            None => ui_start,
        };
        // The key span starts at the scalar, after any explicit `?` indicator.
        let before_key = text.get(previous_end..key)?;
        let start = punctuation(before_key, '?').map_or(key, |mark| previous_end + mark);
        let (prefix, between, suffix) = if text.as_bytes().get(ui_start) == Some(&b'{') {
            if let Some(next) = entries.get(index + 1) {
                let next_key = offset(text, next.key_span.start)?;
                let comma = end + punctuation(text.get(end..next_key)?, ',')?;
                let before_comma = &text[end..comma];
                let after_comma = &text[comma + 1..next_key];
                // Keep comments between members. With just separator whitespace,
                // remove it together with the comma.
                let between = if before_comma.trim_ascii().is_empty() {
                    ""
                } else {
                    before_comma
                };
                let suffix = if after_comma.trim_ascii().is_empty() {
                    next_key
                } else {
                    comma + 1
                };
                (start, between, suffix)
            } else {
                let comma = previous_end + punctuation(before_key, ',')?;
                let before_member = text.get(comma + 1..start)?;
                let between = if before_member.trim_ascii().is_empty() {
                    ""
                } else {
                    before_member
                };
                (comma, between, end)
            }
        } else {
            let start = line_start(text, start);
            let end_line = line_start(text, end);
            // A block scalar can end at the indentation of the next line.
            let end = if text[end_line..end].trim_ascii().is_empty() && end_line > start {
                end_line
            } else {
                end + text[end..]
                    .find(['\n', '\r'])
                    .map_or(text.len() - end, |break_at| {
                        let line_break = &text[end + break_at..];
                        break_at + if line_break.starts_with("\r\n") { 2 } else { 1 }
                    })
            };
            (start, "", end)
        };
        Some(
            [bom, text.get(..prefix)?, between, text.get(suffix..)?]
                .concat()
                .into_bytes(),
        )
    };
    edit().map(Cow::Owned).ok_or_else(|| {
        problem(
            document,
            "rstack.service.deployment-declaration",
            "/ui/dev",
            "Cannot locate the development UI member in the service declaration.",
            "Write ui.dev as a mapping under ui.",
        )
    })
}

/// A block collection's end event may be at the next member. Find the end of
/// its last value instead. A flow collection also owns its closing delimiter.
fn content_end(text: &str, node: &Node) -> Option<usize> {
    let (last, open, close) = match &node.value {
        NodeValue::Mapping(entries) => (entries.last().map(|entry| &entry.value), b'{', '}'),
        NodeValue::Sequence(items) => (items.last(), b'[', ']'),
        _ => return offset(text, node.span.end),
    };
    let start = offset(text, node.span.start)?;
    if text.as_bytes().get(start) == Some(&open) {
        let after_last = last.map_or(Some(start + 1), |last| content_end(text, last))?;
        Some(after_last + punctuation(&text[after_last..], close)? + 1)
    } else {
        content_end(text, last?)
    }
}

/// Find punctuation between spans. A gap can contain line comments whose
/// punctuation has no syntactic role.
fn punctuation(mut text: &str, wanted: char) -> Option<usize> {
    let length = text.len();
    for line in text.split_inclusive(['\r', '\n']) {
        let syntax = line.split_once('#').map_or(line, |(syntax, _)| syntax);
        if let Some(index) = syntax.find(wanted) {
            return Some(length - text.len() + index);
        }
        text = &text[line.len()..];
    }
    None
}

fn line_start(text: &str, at: usize) -> usize {
    text[..at].rfind(['\r', '\n']).map_or(0, |index| index + 1)
}

fn offset(text: &str, position: Position) -> Option<usize> {
    let start = if position.line == 1 {
        0
    } else {
        let (index, line_break) = text
            .match_indices(['\r', '\n'])
            .filter(|&(index, line_break)| line_break != "\n" || !text[..index].ends_with('\r'))
            .nth(position.line - 2)?;
        index
            + if line_break == "\r" && text[index..].starts_with("\r\n") {
                2
            } else {
                1
            }
    };
    text[start..]
        .char_indices()
        .map(|(index, _)| start + index)
        .chain(std::iter::once(text.len()))
        .nth(position.column - 1)
}
