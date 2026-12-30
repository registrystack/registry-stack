// SPDX-License-Identifier: Apache-2.0
// Adapted from NanoBPM, https://github.com/nanobpm/nano-bpm
// Original file: engine-core/src/feel/ast.rs
// Commit: a87d5d68d78ca2698523467403236c2429322144
// This file was changed: it keeps only comparisons joined with and and or.
//! The checked shape of a condition. `between`, `in` and intervals become
//! the comparisons they stand for, so one evaluator covers them all.
use crate::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    Null,
    Literal(Value),
    Var(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// `-` in a table cell.
    Any,
    Bin(BinOp, String, Operand),
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
}

impl Node {
    /// Join without nesting, so a long chain stays flat.
    pub fn join(self, and: bool, right: Self) -> Self {
        let mut items = match self {
            Self::And(items) if and => items,
            Self::Or(items) if !and => items,
            other => vec![other],
        };
        items.push(right);
        if and {
            Self::And(items)
        } else {
            Self::Or(items)
        }
    }
}
