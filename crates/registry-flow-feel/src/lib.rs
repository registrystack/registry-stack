// SPDX-License-Identifier: Apache-2.0
//! Conditions and table cells in FEEL, over the typed values of a process.
//!
//! The language is a small part of FEEL: comparisons joined with `and` and
//! `or`. Names and types are checked before a run, so a spelling mistake is a
//! finding and never an answer. A comparison with a missing value has no
//! answer: it is neither yes nor no.
//!
//! The parser is adapted from NanoBPM. See the head of each file.
mod ast;
mod error;
mod eval;
mod gateway;
mod lexer;
mod parser;
mod space;
mod value;

pub use error::{Error, Reason};
pub use eval::{Answer, Budget, Condition, World};
pub use gateway::{choose, review, Choice, Example, Exit, Finding, Overlap, Review};
pub use space::{cell_classes, Domain, Kind, TooLarge};
pub use value::{Instant, Type, Value};

/// The input column a table cell compares.
pub const INPUT: &str = "?";
/// The longest text of one condition or cell.
pub const MAX_TEXT_BYTES: usize = 16_384;
/// The deepest nesting of brackets.
pub const MAX_DEPTH: usize = 32;
/// The comparisons that all conditions of one step may need together.
pub const MAX_STEPS: usize = 10_000;
