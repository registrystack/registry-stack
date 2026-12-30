// SPDX-License-Identifier: Apache-2.0
//! How a finding speaks to the person who draws the flow. A step goes by the
//! title on the canvas, a value by the step that gives it. The content of a
//! fixed value is never repeated.

/// One sentence lists this many names at most.
const SHOWN: usize = 8;

fn joined(items: Vec<String>, separator: &str) -> String {
    let more = items.len().saturating_sub(SHOWN);
    let shown = items[..items.len() - more].join(separator);
    if more == 0 {
        shown
    } else {
        format!("{shown} and {more} more")
    }
}

pub(crate) fn listed<S: AsRef<str>>(names: impl IntoIterator<Item = S>) -> String {
    let names = names.into_iter().map(|n| format!("\"{}\"", n.as_ref()));
    joined(names.collect(), ", ")
}
