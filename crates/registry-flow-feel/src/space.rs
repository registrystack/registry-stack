// SPDX-License-Identifier: Apache-2.0
//! The finitely many classes of values that a set of conditions can tell
//! apart. A condition compares with written values only, so all values
//! between two of them behave alike and one example speaks for its class.
//! Every legal value belongs to a class, so a walk over all classes is a
//! proof and not a sample.
use crate::{
    ast::{Node, Operand},
    eval::{answer, each_comparison, values},
    Answer, Condition, Error, Type, Value, World,
};
use registry_platform_predicate::DecimalValue;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};
use time::Date;

const MAX_CELLS: usize = 16_384;
const MAX_COMPARISONS: usize = 1_000_000;
/// Above every written number at every scale, and small enough to subtract.
const DECIMAL_BOUND: i128 = 50_000_000_000_000_000_000_000_000_000_000_000_000;

/// The legal values of one value of the process.
#[derive(Clone, Debug)]
pub struct Domain {
    pub kind: Kind,
    /// The value may be missing when the flow runs.
    pub optional: bool,
}

#[derive(Clone, Debug)]
pub enum Kind {
    Text {
        minimum_chars: u32,
    },
    Choice(Vec<String>),
    /// `first`, `first + step`, ... up to `last`, each divided by ten to the
    /// power of `scale`.
    Number {
        first: i128,
        last: i128,
        step: i128,
        scale: u32,
    },
    YesNo,
    Date,
    DateTime,
}

impl Kind {
    /// Every decimal with exactly this many digits after the point.
    pub fn decimal(scale: u32) -> Self {
        Self::Number {
            first: -DECIMAL_BOUND,
            last: DECIMAL_BOUND,
            step: 1,
            scale,
        }
    }

    pub fn value_type(&self) -> Type {
        match self {
            Self::Text { .. } => Type::Text,
            Self::Choice(_) => Type::Choice,
            Self::Number { .. } => Type::Number,
            Self::YesNo => Type::YesNo,
            Self::Date => Type::Date,
            Self::DateTime => Type::DateTime,
        }
    }
}

/// The classes of these values, multiplied, are more than a check walks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TooLarge {
    /// Each value with its number of classes, the largest first.
    pub values: Vec<(String, usize)>,
}

/// One example for each class of values that these table cells tell apart.
/// `None` is the missing value.
pub fn cell_classes(
    cells: &[&Condition],
    domain: &Domain,
) -> Result<Result<Vec<Option<Value>>, TooLarge>, Error> {
    let written: Vec<_> = cells.iter().flat_map(|cell| cell.literals()).collect();
    let classes = classes(domain, &written);
    let steps = cells.iter().map(|cell| cell.steps).sum::<usize>();
    if classes.len().saturating_mul(steps) > MAX_COMPARISONS {
        let values = vec![(crate::INPUT.to_owned(), classes.len())];
        return Ok(Err(TooLarge { values }));
    }
    let classes = merged(cells, crate::INPUT, classes)?;
    Ok(Ok(classes.into_iter().map(|class| class.example).collect()))
}

struct Class {
    /// `None` is the missing value.
    example: Option<Value>,
    /// All codes of a choice in this class.
    codes: Vec<String>,
}

/// The order of two values of the process. It is kept apart from the classes
/// of each of them, so some combinations may be impossible. A walk therefore
/// covers more than can happen and never less.
type Pair = (String, String);

pub(crate) struct Space {
    values: Vec<(String, Vec<Class>)>,
    pairs: Vec<(Pair, Vec<Ordering>)>,
    cells: usize,
}

impl Space {
    pub fn new(
        conditions: &[&Condition],
        domain: impl Fn(&str) -> Option<Domain>,
    ) -> Result<Result<Self, TooLarge>, Error> {
        let mut literals = BTreeMap::<&str, Vec<&Value>>::new();
        let mut pairs = BTreeSet::new();
        for condition in conditions {
            each_comparison(&condition.node, &mut |_, value, with| {
                let known = literals.entry(value).or_default();
                match with {
                    Operand::Null => {}
                    Operand::Literal(literal) => known.push(literal),
                    Operand::Var(other) => {
                        literals.entry(other).or_default();
                        if value != other {
                            pairs.insert(ordered(value, other));
                        }
                    }
                }
            });
        }
        let steps = conditions.iter().map(|c| c.steps).sum::<usize>();
        let mut space = Self {
            values: Vec::new(),
            pairs: Vec::new(),
            cells: 0,
        };
        for (name, written) in literals {
            let domain =
                domain(name).ok_or_else(|| Error::of(crate::Reason::UnknownValue, name))?;
            let ordered = domain.kind.value_type().ordered();
            let classes = classes(&domain, &written);
            if classes.len().saturating_mul(steps) > MAX_COMPARISONS {
                let values = vec![(name.to_owned(), classes.len())];
                return Ok(Err(TooLarge { values }));
            }
            let classes = merged(conditions, name, classes)?;
            for (left, right) in pairs.iter().filter(|(left, _)| *left == name) {
                let mut orders = vec![Ordering::Equal, Ordering::Less];
                if ordered {
                    orders.push(Ordering::Greater);
                }
                let pair = ((*left).to_owned(), (*right).to_owned());
                space.pairs.push((pair, orders));
            }
            space.values.push((name.to_owned(), classes));
        }
        let sizes = space
            .values
            .iter()
            .map(|(_, classes)| classes.len())
            .chain(space.pairs.iter().map(|(_, orders)| orders.len()));
        space.cells = sizes.fold(1, usize::saturating_mul);
        if space.cells > MAX_CELLS || space.cells.saturating_mul(steps) > MAX_COMPARISONS {
            let mut values: Vec<_> = space
                .values
                .iter()
                .map(|(name, classes)| (name.clone(), classes.len()))
                .collect();
            values.sort_by_key(|(_, size)| std::cmp::Reverse(*size));
            return Ok(Err(TooLarge { values }));
        }
        Ok(Ok(space))
    }

    /// Whether every combination can happen.
    pub fn exact(&self) -> bool {
        self.pairs.is_empty()
    }

    pub fn cells(&self) -> impl Iterator<Item = Cell<'_>> {
        (0..self.cells).map(|mut index| {
            let mut pick = |size: usize| {
                let picked = index % size;
                index /= size;
                picked
            };
            Cell {
                values: self
                    .values
                    .iter()
                    .map(|(name, classes)| (name.as_str(), &classes[pick(classes.len())]))
                    .collect(),
                pairs: self
                    .pairs
                    .iter()
                    .map(|((left, right), orders)| {
                        ((left.as_str(), right.as_str()), orders[pick(orders.len())])
                    })
                    .collect(),
            }
        })
    }
}

/// One example for every class at once.
pub(crate) struct Cell<'a> {
    values: BTreeMap<&'a str, &'a Class>,
    pairs: BTreeMap<(&'a str, &'a str), Ordering>,
}

impl Cell<'_> {
    pub fn example(&self) -> BTreeMap<String, Option<Value>> {
        self.values
            .iter()
            .map(|(name, class)| ((*name).to_owned(), class.example.clone()))
            .collect()
    }

    /// Each value that is there, with the codes it may have if it is a choice.
    pub fn present(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.values
            .iter()
            .filter(|(_, class)| class.example.is_some())
            .map(|(name, class)| (*name, class.codes.as_slice()))
    }
}

impl World for Cell<'_> {
    fn value(&self, name: &str) -> Option<&Value> {
        self.values.get(name)?.example.as_ref()
    }

    fn compare(&self, left: &str, right: &str) -> Result<Option<Ordering>, Error> {
        if self.value(left).is_none() || self.value(right).is_none() {
            return Ok(None);
        }
        if left == right {
            return Ok(Some(Ordering::Equal));
        }
        let order = self.pairs.get(&ordered(left, right)).copied();
        Ok(order.map(|order| if left < right { order } else { order.reverse() }))
    }
}

fn ordered<'a>(left: &'a str, right: &'a str) -> (&'a str, &'a str) {
    if left < right {
        (left, right)
    } else {
        (right, left)
    }
}

/// Every part of one value's classes reads that value only.
struct Alone<'a>(Option<&'a Value>);

impl World for Alone<'_> {
    fn value(&self, _name: &str) -> Option<&Value> {
        self.0
    }
}

/// Join the classes that no condition can tell apart. This keeps a long
/// `in (...)` at two classes instead of one for each written value.
fn merged(conditions: &[&Condition], name: &str, classes: Vec<Class>) -> Result<Vec<Class>, Error> {
    let mut parts = Vec::new();
    for condition in conditions {
        parts_about(&condition.node, name, &mut parts);
    }
    let mut kept: Vec<(Vec<Answer>, Class)> = Vec::new();
    for class in classes {
        let world = Alone(class.example.as_ref());
        let answers = parts
            .iter()
            .map(|part| answer(part, &world))
            .collect::<Result<Vec<_>, _>>()?;
        let alike = kept.iter_mut().find(|(known, other)| {
            *known == answers && other.example.is_some() == class.example.is_some()
        });
        match alike {
            Some((_, other)) => other.codes.extend(class.codes),
            None => kept.push((answers, class)),
        }
    }
    Ok(kept.into_iter().map(|(_, class)| class).collect())
}

/// The largest parts of a condition that read this value and no other.
fn parts_about<'a>(node: &'a Node, name: &str, parts: &mut Vec<&'a Node>) {
    let names = values(node);
    if !names.contains(name) {
        return;
    }
    match node {
        _ if names.len() == 1 => parts.push(node),
        Node::And(items) | Node::Or(items) => {
            for item in items {
                parts_about(item, name, parts);
            }
        }
        Node::Not(inner) => parts_about(inner, name, parts),
        Node::Any | Node::Bin(..) => {}
    }
}

fn classes(domain: &Domain, written: &[&Value]) -> Vec<Class> {
    let mut classes = Vec::new();
    if domain.optional {
        classes.push(Class {
            example: None,
            codes: Vec::new(),
        });
    }
    if let Kind::Choice(codes) = &domain.kind {
        classes.extend(codes.iter().map(|code| Class {
            example: Some(Value::text(code)),
            codes: vec![code.clone()],
        }));
        return classes;
    }
    let examples = match &domain.kind {
        Kind::Choice(_) => Vec::new(),
        Kind::Text { minimum_chars } => texts(*minimum_chars, written),
        Kind::Number {
            first,
            last,
            step,
            scale,
        } => numbers((*first, *last, *step), *scale, written),
        Kind::YesNo => vec![Value::YesNo(false), Value::YesNo(true)],
        Kind::Date => dates(written),
        Kind::DateTime => instants(written),
    };
    classes.extend(examples.into_iter().map(|value| Class {
        example: Some(value),
        codes: Vec::new(),
    }));
    classes
}

/// Each written text, and one that nobody wrote.
fn texts(minimum_chars: u32, written: &[&Value]) -> Vec<Value> {
    let known: BTreeSet<&str> = written
        .iter()
        .filter_map(|value| match value {
            Value::Text(text) => Some(text.as_str()),
            _ => None,
        })
        .collect();
    let length = minimum_chars.max(1) as usize;
    // There are more characters than a condition can write texts.
    let other = ('a'..=char::MAX)
        .map(|c| c.to_string().repeat(length))
        .find(|text| !known.contains(text.as_str()));
    known
        .iter()
        .map(|text| Value::text(text))
        .chain(other.map(Value::Text))
        .collect()
}

/// The members where an answer can change: the first one at each written
/// value and the first one after it, plus one before them all.
fn members((first, last, step): (i128, i128, i128), cuts: Vec<(i128, bool)>) -> Vec<i128> {
    let at_or_after = |n: i128| {
        let n = n.max(first);
        let next = n + (first - n).rem_euclid(step);
        (next <= last).then_some(next)
    };
    let mut starts = BTreeSet::from([first]);
    for (floor, exact) in cuts {
        let ceiling = if exact { floor } else { floor + 1 };
        starts.extend(at_or_after(ceiling));
        starts.extend(at_or_after(floor + 1));
    }
    // The lowest class starts far away. Its last member reads better, and
    // the one next to zero if there is no other class.
    let near = match starts.iter().nth(1) {
        Some(second) => Some(second - step),
        None => at_or_after(0),
    };
    if let Some(near) = near {
        starts.remove(&first);
        starts.insert(near);
    }
    starts.into_iter().collect()
}

fn numbers(domain: (i128, i128, i128), scale: u32, written: &[&Value]) -> Vec<Value> {
    let cuts = written
        .iter()
        .filter_map(|value| match value {
            Value::Number(number) => scaled(number, scale),
            _ => None,
        })
        .collect();
    members(domain, cuts)
        .into_iter()
        .filter_map(|n| unscaled(n, scale))
        .collect()
}

/// The number times ten to the power of `scale`, rounded down, and whether
/// that is exact.
fn scaled(number: &DecimalValue, scale: u32) -> Option<(i128, bool)> {
    let text = number.canonical_string();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text.as_str()),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    let scale = scale as usize;
    let kept = &fraction[..fraction.len().min(scale)];
    let n: i128 = format!("{whole}{kept:0<scale$}").parse().ok()?;
    let exact = fraction.len() <= scale;
    Some(match (negative, exact) {
        (false, _) => (n, exact),
        (true, true) => (-n, true),
        (true, false) => (-n - 1, false),
    })
}

fn unscaled(n: i128, scale: u32) -> Option<Value> {
    let sign = if n < 0 { "-" } else { "" };
    let width = scale as usize + 1;
    let digits = format!("{:0>width$}", n.unsigned_abs());
    let (whole, fraction) = digits.split_at(digits.len() - scale as usize);
    let point = if fraction.is_empty() { "" } else { "." };
    Value::number(&format!("{sign}{whole}{point}{fraction}"))
}

fn dates(written: &[&Value]) -> Vec<Value> {
    let day = |date: Date| i128::from(date.to_julian_day());
    let bound = |year, ordinal| Date::from_ordinal_date(year, ordinal).ok().map(day);
    let (Some(first), Some(last)) = (bound(0, 1), bound(9999, 365)) else {
        return Vec::new();
    };
    let cuts = written
        .iter()
        .filter_map(|value| match value {
            Value::Date(date) => Some((day(*date), true)),
            _ => None,
        })
        .collect();
    members((first, last, 1), cuts)
        .into_iter()
        .filter_map(|n| Date::from_julian_day(i32::try_from(n).ok()?).ok())
        .map(Value::Date)
        .collect()
}

/// Instants are dense: another one always lies between two of them.
fn instants(written: &[&Value]) -> Vec<Value> {
    let cuts: BTreeSet<&crate::Instant> = written
        .iter()
        .filter_map(|value| match value {
            Value::DateTime(instant) => Some(instant),
            _ => None,
        })
        .collect();
    let digits = cuts.iter().map(|cut| cut.fraction.len()).max();
    let mut examples = Vec::new();
    let whole = |seconds| crate::Instant {
        seconds,
        fraction: String::new(),
    };
    examples.push(match cuts.first() {
        Some(cut) => whole(cut.seconds - 1),
        None => whole(0),
    });
    let mut rest = cuts.iter().peekable();
    while let Some(cut) = rest.next() {
        examples.push((*cut).clone());
        let next_second = whole(cut.seconds + 1);
        let clear = rest.peek().is_none_or(|next| next_second < ***next);
        examples.push(if clear {
            next_second
        } else {
            let width = digits.unwrap_or_default();
            crate::Instant {
                seconds: cut.seconds,
                fraction: format!("{:0<width$}1", cut.fraction),
            }
        });
    }
    examples.into_iter().map(Value::DateTime).collect()
}
