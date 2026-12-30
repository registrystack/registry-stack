// SPDX-License-Identifier: Apache-2.0
//! Checking and evaluating one condition.
use crate::{
    ast::{BinOp, Node, Operand},
    parser, Error, Reason, Type, Value, MAX_STEPS,
};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

/// `Missing` means that the answer depends on a value that is not there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    Missing,
}

impl From<bool> for Answer {
    fn from(yes: bool) -> Self {
        if yes {
            Self::Yes
        } else {
            Self::No
        }
    }
}

/// The values a condition reads. `None` is a missing value.
pub trait World {
    fn value(&self, name: &str) -> Option<&Value>;

    /// `Ok(None)` if one of them is missing.
    fn compare(&self, left: &str, right: &str) -> Result<Option<Ordering>, Error> {
        let (Some(a), Some(b)) = (self.value(left), self.value(right)) else {
            return Ok(None);
        };
        a.compare(b)
            .map(Some)
            .ok_or_else(|| Error::of(Reason::Value, left))
    }
}

impl World for BTreeMap<String, Value> {
    fn value(&self, name: &str) -> Option<&Value> {
        self.get(name)
    }
}

/// One count for all conditions of a step. Running out is an error.
#[derive(Debug)]
pub struct Budget(usize);

impl Default for Budget {
    fn default() -> Self {
        Self(MAX_STEPS)
    }
}

impl Budget {
    pub fn charge(&mut self, condition: &Condition) -> Result<(), Error> {
        self.0 = self.0.checked_sub(condition.steps).ok_or(Error {
            reason: Reason::TooManySteps,
            value: None,
            at: None,
        })?;
        Ok(())
    }
}

/// A parsed condition or table cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub(crate) node: Node,
    pub(crate) steps: usize,
}

impl Condition {
    /// Read a condition such as `check.amount > 100 and check.region = "North"`.
    pub fn parse(text: &str) -> Result<Self, Error> {
        parser::condition(text).map(Self::new)
    }

    /// Read a table cell such as `[1..5]`, applied to [`crate::INPUT`].
    pub fn parse_cell(text: &str) -> Result<Self, Error> {
        parser::cell(text).map(Self::new)
    }

    /// The condition `value = "text"`, for a form that has both parts already.
    pub fn equals(value: &str, text: &str) -> Self {
        let text = Operand::Literal(Value::text(text));
        Self::new(Node::Bin(BinOp::Eq, value.to_owned(), text))
    }

    fn new(node: Node) -> Self {
        let mut steps = 1;
        each_comparison(&node, &mut |_, _, _| steps += 1);
        Self { node, steps }
    }

    /// The names of all values this condition reads.
    pub fn values(&self) -> BTreeSet<&str> {
        values(&self.node)
    }

    /// The value and the text, if the condition is only `value = "text"`.
    pub fn equals_text(&self) -> Option<(&str, &str)> {
        match &self.node {
            Node::Bin(BinOp::Eq, value, Operand::Literal(Value::Text(text))) => Some((value, text)),
            _ => None,
        }
    }

    /// What it costs to answer, one for itself and one for each comparison.
    pub fn steps(&self) -> usize {
        self.steps
    }

    /// Every written value.
    pub fn literals(&self) -> Vec<&Value> {
        let mut literals = Vec::new();
        each_comparison(&self.node, &mut |_, _, with| {
            if let Operand::Literal(literal) = with {
                literals.push(literal);
            }
        });
        literals
    }

    /// Whether it asks for `value = null`.
    pub fn asks_missing(&self, name: &str) -> bool {
        let mut asked = false;
        each_comparison(&self.node, &mut |op, value, with| {
            asked |= op == BinOp::Eq && value == name && *with == Operand::Null;
        });
        asked
    }

    /// Check every name and type. `codes` is asked for a choice only.
    pub fn check(
        &self,
        kind: impl Fn(&str) -> Option<Type>,
        has_code: impl Fn(&str, &str) -> bool,
    ) -> Result<(), Error> {
        let mut result = Ok(());
        each_comparison(&self.node, &mut |op, value, with| {
            if result.is_ok() {
                result = check_comparison(&kind, &has_code, op, value, with);
            }
        });
        result
    }

    /// Every comparison is evaluated, so the cost depends on the condition
    /// alone and a value of a wrong type is always found.
    pub fn answer(&self, world: &impl World, budget: &mut Budget) -> Result<Answer, Error> {
        budget.charge(self)?;
        answer(&self.node, world)
    }
}

pub(crate) fn values(node: &Node) -> BTreeSet<&str> {
    let mut names = BTreeSet::new();
    each_comparison(node, &mut |_, value, with| {
        names.insert(value);
        if let Operand::Var(other) = with {
            names.insert(other);
        }
    });
    names
}

// The parser bounds the depth of every walk over a condition.
pub(crate) fn each_comparison<'a>(
    node: &'a Node,
    visit: &mut impl FnMut(BinOp, &'a str, &'a Operand),
) {
    match node {
        Node::Any => {}
        Node::Bin(op, value, with) => visit(*op, value, with),
        Node::Not(inner) => each_comparison(inner, visit),
        Node::And(items) | Node::Or(items) => {
            for item in items {
                each_comparison(item, visit);
            }
        }
    }
}

fn check_comparison(
    kind: &impl Fn(&str) -> Option<Type>,
    has_code: &impl Fn(&str, &str) -> bool,
    op: BinOp,
    value: &str,
    with: &Operand,
) -> Result<(), Error> {
    let find = |name: &str| kind(name).ok_or_else(|| Error::of(Reason::UnknownValue, name));
    let own = find(value)?;
    let other = match with {
        Operand::Null => return Ok(()),
        Operand::Literal(literal) => literal.kind(),
        Operand::Var(name) => find(name)?,
    };
    if !own.comparable(other) {
        let reason = Reason::Types {
            value: own,
            with: other,
        };
        return Err(Error::of(reason, value));
    }
    if !own.ordered() && !matches!(op, BinOp::Eq | BinOp::Ne) {
        return Err(Error::of(Reason::Unordered(own), value));
    }
    match with {
        Operand::Literal(Value::Text(code)) if own == Type::Choice && !has_code(value, code) => {
            Err(Error::of(Reason::UnknownCode, value))
        }
        _ => Ok(()),
    }
}

pub(crate) fn answer(node: &Node, world: &impl World) -> Result<Answer, Error> {
    // The first answer in this list decides a chain. The other is its rest.
    let chain = |items: &[Node], decides: Answer, rest: Answer| {
        let mut result = rest;
        for item in items {
            let one = answer(item, world)?;
            if one == decides || one == Answer::Missing && result == rest {
                result = one;
            }
        }
        Ok(result)
    };
    match node {
        Node::Any => Ok(Answer::Yes),
        Node::And(items) => chain(items, Answer::No, Answer::Yes),
        Node::Or(items) => chain(items, Answer::Yes, Answer::No),
        Node::Not(inner) => Ok(match answer(inner, world)? {
            Answer::Yes => Answer::No,
            Answer::No => Answer::Yes,
            Answer::Missing => Answer::Missing,
        }),
        Node::Bin(op, value, with) => {
            let order = match with {
                Operand::Null => {
                    return Ok((world.value(value).is_none() == (*op == BinOp::Eq)).into())
                }
                Operand::Var(other) => world.compare(value, other)?,
                Operand::Literal(literal) => match world.value(value) {
                    None => None,
                    Some(own) => Some(
                        own.compare(literal)
                            .ok_or_else(|| Error::of(Reason::Value, value))?,
                    ),
                },
            };
            Ok(order.map_or(Answer::Missing, |order| {
                match op {
                    BinOp::Eq => order.is_eq(),
                    BinOp::Ne => order.is_ne(),
                    BinOp::Lt => order.is_lt(),
                    BinOp::Le => order.is_le(),
                    BinOp::Gt => order.is_gt(),
                    BinOp::Ge => order.is_ge(),
                }
                .into()
            }))
        }
    }
}
