// SPDX-License-Identifier: Apache-2.0
//! The types and values a condition can compare. Numbers are exact decimals
//! from the text to the comparison.
use registry_platform_predicate::DecimalValue;
use std::{cmp::Ordering, fmt};
use time::{
    format_description::well_known::Rfc3339, macros::format_description, Date, OffsetDateTime,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    Text,
    /// A text from a closed list of codes.
    Choice,
    /// A whole number or a decimal.
    Number,
    YesNo,
    Date,
    DateTime,
}

impl Type {
    pub(crate) fn ordered(self) -> bool {
        matches!(self, Self::Number | Self::Date | Self::DateTime)
    }

    pub(crate) fn comparable(self, other: Self) -> bool {
        let text = |t| matches!(t, Self::Text | Self::Choice);
        self == other || text(self) && text(other)
    }

    pub(crate) fn example(self) -> &'static str {
        match self {
            Self::Text | Self::Choice => "Compare it with a text in double quotes.",
            Self::Number => "Compare it with a number without quotes, such as 100 or 1.5.",
            Self::YesNo => "Compare it with true or false.",
            Self::Date => "Compare it with a day, such as date(\"2026-02-28\").",
            Self::DateTime => {
                "Compare it with a date and time, such as date and time(\"2026-02-28T09:00:00Z\")."
            }
        }
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Text => "a text",
            Self::Choice => "a choice",
            Self::Number => "a number",
            Self::YesNo => "a yes or no",
            Self::Date => "a date",
            Self::DateTime => "a date and time",
        })
    }
}

/// An instant. The fraction keeps every digit, without trailing zeros.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant {
    pub(crate) seconds: i64,
    pub(crate) fraction: String,
}

impl fmt::Display for Instant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = OffsetDateTime::from_unix_timestamp(self.seconds)
            .ok()
            .and_then(|t| t.format(&Rfc3339).ok())
            .ok_or(fmt::Error)?;
        let whole = whole.trim_end_matches('Z');
        if self.fraction.is_empty() {
            write!(f, "{whole}Z")
        } else {
            write!(f, "{whole}.{}Z", self.fraction)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Number(DecimalValue),
    YesNo(bool),
    Date(Date),
    DateTime(Instant),
}

/// The value as a condition writes it. Only for examples of a check: a value
/// of a run belongs in no message.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => {
                write!(f, "\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
            }
            Self::Number(number) => number.fmt(f),
            Self::YesNo(yes) => yes.fmt(f),
            Self::Date(date) => write!(f, "date(\"{date}\")"),
            Self::DateTime(instant) => write!(f, "date and time(\"{instant}\")"),
        }
    }
}

impl Value {
    pub fn text(text: &str) -> Self {
        Self::Text(text.to_owned())
    }

    pub fn number(text: &str) -> Option<Self> {
        DecimalValue::parse(text).map(Self::Number)
    }

    pub fn date(text: &str) -> Option<Self> {
        if text.len() != 10 {
            return None;
        }
        Date::parse(text, format_description!("[year]-[month]-[day]"))
            .ok()
            .map(Self::Date)
    }

    /// An RFC 3339 date-time. It always carries its offset.
    pub fn date_time(text: &str) -> Option<Self> {
        let parsed = OffsetDateTime::parse(text, &Rfc3339).ok()?;
        // RFC 3339 fixes the width of everything before the fraction.
        let leap_second = text.get(17..19)? == "60";
        let rest = text.get(19..)?;
        let fraction = rest.strip_prefix('.').map_or("", |digits| {
            let end = digits
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(digits.len());
            digits[..end].trim_end_matches('0')
        });
        Some(Self::DateTime(Instant {
            seconds: parsed
                .unix_timestamp()
                .checked_add(i64::from(leap_second))?,
            fraction: fraction.to_owned(),
        }))
    }

    pub(crate) fn kind(&self) -> Type {
        match self {
            Self::Text(_) => Type::Text,
            Self::Number(_) => Type::Number,
            Self::YesNo(_) => Type::YesNo,
            Self::Date(_) => Type::Date,
            Self::DateTime(_) => Type::DateTime,
        }
    }

    /// `None` for two types that cannot be compared. Texts are compared
    /// character by character, including capitals and spaces. Their order is
    /// only good for equality.
    pub(crate) fn compare(&self, other: &Self) -> Option<Ordering> {
        Some(match (self, other) {
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Number(a), Self::Number(b)) => a.cmp(b),
            (Self::YesNo(a), Self::YesNo(b)) => a.cmp(b),
            (Self::Date(a), Self::Date(b)) => a.cmp(b),
            (Self::DateTime(a), Self::DateTime(b)) => a.cmp(b),
            _ => return None,
        })
    }
}
