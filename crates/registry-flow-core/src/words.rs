// SPDX-License-Identifier: Apache-2.0
//! How a finding speaks to the person who draws the flow. A step goes by the
//! title on the canvas, a value by the step that gives it. The content of a
//! fixed value is never repeated.
use crate::{
    check::available, recovery::called, Basis, Field, Fields, Kind, Mapping, Origin, Plan, Process,
    Settings, Type,
};

/// One sentence lists this many names at most.
const SHOWN: usize = 8;

pub(crate) struct Fault {
    pub(crate) message: String,
    pub(crate) fix: String,
}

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

pub(crate) fn step(p: &Process, id: &str) -> String {
    format!("\"{}\"", p.source_step(id).map_or(id, called))
}

/// A value written `step.field` in the file.
pub(crate) fn value(p: &Process, path: &str) -> String {
    match path.split_once('.') {
        Some((id, field)) => format!("\"{field}\" of {}", step(p, id)),
        None => format!("\"{path}\""),
    }
}

pub(crate) fn settings(settings: &Settings) -> String {
    let pairs: Vec<_> = settings.iter().map(|(k, v)| format!("{k}={v}")).collect();
    if pairs.is_empty() {
        "no settings".into()
    } else {
        pairs.join(" ")
    }
}

pub(crate) fn choices<'a>(all: impl IntoIterator<Item = &'a Settings>) -> String {
    joined(all.into_iter().map(settings).collect(), "; ")
}

fn kind(kind: Type) -> &'static str {
    match kind {
        Type::Integer => "a whole number",
        Type::Decimal => "a decimal number",
        Type::Boolean => "true or false",
        Type::String => "a text",
        Type::Code => "a code from a list",
        Type::Reference => "a reference",
        Type::Date => "a date",
        Type::Instant => "a date with a time",
        Type::Collection => "a list",
    }
}

/// The value that an owner asks for. Name the step that gives it if there is
/// exactly one, otherwise the operation that such a step has to call.
pub(crate) fn required(plan: &Plan, p: &Process, origin: &Origin) -> String {
    let producer = match (&origin.provider, &origin.operation, &origin.decision) {
        (Some(provider), Some(operation), _) => {
            let alias = plan
                .contracts
                .iter()
                .find(|(_, c)| &c.provider == provider)
                .map_or(provider, |(alias, _)| alias);
            let reference = format!("{alias}.{operation}");
            let mut steps = p
                .steps
                .values()
                .filter(|s| s.reference == reference && s.settings == origin.settings);
            match (steps.next(), steps.next()) {
                (Some(only), None) => step(p, &only.id),
                _ if origin.settings.is_empty() => format!("a step that calls {reference}"),
                _ => format!(
                    "a step that calls {reference} with {}",
                    settings(&origin.settings)
                ),
            }
        }
        (_, _, Some(decision)) => format!("the decision \"{decision}\""),
        _ => step(p, &p.start),
    };
    let code = origin
        .code
        .as_ref()
        .map(|code| format!(" with the code \"{code}\""))
        .unwrap_or_default();
    format!("\"{}\" of {producer}{code}", origin.field)
}

/// Why a value is not known at a step that wants to take it.
pub(crate) fn absent(p: &Process, state: &Fields, path: &str) -> String {
    let Some((id, field)) = path.split_once('.') else {
        return format!("{} is no value of a step", value(p, path));
    };
    if let Some(known) = state.get(path) {
        return format!(
            "{} is there only for the result {}",
            value(p, path),
            listed(known.on.iter().map(|code| code.as_str()))
        );
    }
    let prefix = format!("{id}.");
    let ran = state.keys().any(|key| key.starts_with(&prefix));
    match p.source_step(id) {
        None if !ran => format!("there is no step \"{id}\" in this process"),
        Some(producer)
            if !ran
                && !matches!(
                    producer.kind,
                    Kind::End
                        | Kind::Fork
                        | Kind::Join
                        | Kind::Merge
                        | Kind::Split
                        | Kind::Timer
                        | Kind::Wait
                ) =>
        {
            format!(
                "{} does not run before this step on every path",
                step(p, id)
            )
        }
        _ => format!("{} gives no value \"{field}\" here", step(p, id)),
    }
}

pub(crate) fn mismatch(to: &Field, from: &Field, source: &str) -> String {
    if to.kind != from.kind {
        return format!(
            "it needs {}, and {source} is {}",
            kind(to.kind),
            kind(from.kind)
        );
    }
    if from.optional && !to.optional {
        return format!("{source} is not always there");
    }
    if to.basis.weakest(from.basis) != to.basis {
        return match from.basis {
            Basis::Proposed => format!("{source} is an answer that nobody has confirmed"),
            _ => format!("it takes confirmed values only, and {source} is not confirmed"),
        };
    }
    if to.resource != from.resource {
        return format!("{source} refers to another kind of record");
    }
    match to.kind {
        Type::Code => {
            let other = from
                .codes
                .iter()
                .filter(|code| !to.codes.contains(code))
                .map(|code| code.as_str());
            format!(
                "{source} can also be {}, which it does not accept",
                listed(other)
            )
        }
        Type::String => match (to.maximum_length, from.maximum_length) {
            (Some(to), Some(from)) if from.get() > to.get() => format!(
                "{source} can be longer than the {} characters that it accepts",
                to.get()
            ),
            _ => format!("{source} can be a text that it does not accept"),
        },
        Type::Integer => match to.bounds() {
            Some((low, high)) => {
                format!("{source} can be a number outside {low} to {high}")
            }
            None => format!("{source} can be a number that it does not accept"),
        },
        Type::Decimal => format!("{source} has another number of decimal places"),
        Type::Collection => format!("{source} is a list with other fields or limits"),
        _ => format!("{source} does not fit"),
    }
}

/// The fault of one input, apart from the origin that its owner asks for.
/// `fixed` says that the input may hold a value written in the file.
pub(crate) fn input(
    p: &Process,
    state: &Fields,
    name: &str,
    field: &Field,
    given: Option<&Mapping>,
    fixed: bool,
) -> Option<Fault> {
    let earlier = "Take it from an earlier step.";
    let (why, fix) = match given {
        None if field.optional => return None,
        None => {
            return Some(Fault {
                message: format!("The input \"{name}\" needs a value."),
                fix: if fixed && field.constant {
                    "Take it from an earlier step, or write a fixed value.".into()
                } else {
                    earlier.into()
                },
            })
        }
        Some(Mapping::Value(v)) if fixed && field.literal(v).is_some() => return None,
        Some(Mapping::Value(_)) if fixed && field.constant => (
            format!("its fixed value is not {}", allowed(field)),
            "Write a fixed value that fits.",
        ),
        Some(Mapping::Value(_)) => ("it takes no fixed value".into(), earlier),
        Some(Mapping::From(path)) => match available(state, path) {
            None => (
                absent(p, state, path),
                "Choose a value that is known on every path to this step.",
            ),
            Some(from) if field.accepts_type(from) => return None,
            Some(from) => (
                mismatch(field, from, &value(p, path)),
                "Choose a value that fits.",
            ),
        },
    };
    Some(Fault {
        message: format!("The input \"{name}\" cannot be filled: {why}."),
        fix: fix.into(),
    })
}

/// The values that a field takes, without repeating the one it was given.
pub(crate) fn allowed(field: &Field) -> String {
    match (field.kind, field.bounds()) {
        (Type::Integer, Some((low, high))) => format!("a whole number from {low} to {high}"),
        (Type::Code, _) => format!(
            "one of {}",
            listed(field.codes.iter().map(|code| code.as_str()))
        ),
        (Type::String, _) => match field.maximum_length {
            Some(most) => format!("a text of at most {} characters", most.get()),
            None => kind(Type::String).into(),
        },
        (other, _) => kind(other).into(),
    }
}
