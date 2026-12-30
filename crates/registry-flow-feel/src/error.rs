// SPDX-License-Identifier: Apache-2.0
//! Every refusal names a value of the process and what to do. It never carries
//! a value that a run observed or a literal the author wrote, so it can go
//! into a log.
use crate::Type;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The text is longer than [`crate::MAX_TEXT_BYTES`].
    TooLong,
    /// Brackets nest deeper than [`crate::MAX_DEPTH`].
    TooDeep,
    /// The conditions of one step need more than [`crate::MAX_STEPS`].
    TooManySteps,
    /// This is not a comparison, or not a complete one.
    Syntax,
    /// A string without an end, or with an escape FEEL does not know.
    Text,
    Number,
    Date,
    DateTime,
    /// A date-time that names no offset could mean several instants.
    Offset,
    Calculation,
    Function,
    /// `not( ... )` belongs to a table cell.
    Negation,
    /// A table cell compares its own input with written values only.
    OtherInput,
    /// `between` or an interval whose end lies before its start.
    EmptyRange,
    /// Only `=` and `!=` can ask for a missing value.
    MissingOrder,
    /// The process has no such value at this place.
    UnknownValue,
    /// The two sides can never be compared.
    Types {
        value: Type,
        with: Type,
    },
    /// This type has no greater and less.
    Unordered(Type),
    /// The choice has no such code, so the comparison is always the same.
    UnknownCode,
    /// The value the run handed in is not of its checked type.
    Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub reason: Reason,
    /// The name of the process value, never its content.
    pub value: Option<String>,
    /// Byte offset in the author's text.
    pub at: Option<usize>,
}

impl Error {
    pub(crate) fn at(reason: Reason, at: usize) -> Self {
        Self {
            reason,
            value: None,
            at: Some(at),
        }
    }

    pub(crate) fn of(reason: Reason, value: &str) -> Self {
        Self {
            reason,
            value: Some(value.to_owned()),
            at: None,
        }
    }

    pub fn message(&self) -> String {
        let value = match self.value.as_deref() {
            None | Some(crate::INPUT) => "The value",
            Some(name) => name,
        };
        match self.reason {
            Reason::TooLong => format!(
                "The condition is longer than {} bytes.",
                crate::MAX_TEXT_BYTES
            ),
            Reason::TooDeep => format!(
                "The condition nests brackets deeper than {} levels.",
                crate::MAX_DEPTH
            ),
            Reason::TooManySteps => format!(
                "The conditions of this step need more than {} comparisons together.",
                crate::MAX_STEPS
            ),
            Reason::Syntax => "This is not a complete comparison.".into(),
            Reason::Text => "A text has no closing quote or an unknown escape.".into(),
            Reason::Number => "This number is not an exact decimal of the supported size.".into(),
            Reason::Date => "This is not a date of the calendar.".into(),
            Reason::DateTime => "This is not a date and time.".into(),
            Reason::Offset => {
                "This date and time does not say which offset from UTC it has.".into()
            }
            Reason::Calculation => "A condition cannot calculate.".into(),
            Reason::Function => "A condition cannot call this function.".into(),
            Reason::Negation => "A condition cannot use not here.".into(),
            Reason::OtherInput => "A table cell refers to another value.".into(),
            Reason::EmptyRange => "The range ends before it starts.".into(),
            Reason::MissingOrder => {
                "A missing value is neither greater nor less than another.".into()
            }
            Reason::UnknownValue => format!("{value} is not available at this step."),
            Reason::Types { value: own, with } => {
                format!("{value} is {own}, but it is compared with {with}.")
            }
            Reason::Unordered(own) => {
                format!("{value} is {own}, which has no greater and less.")
            }
            Reason::UnknownCode => {
                format!("{value} is a choice that does not have this code.")
            }
            Reason::Value => format!("{value} does not have its declared type."),
        }
    }

    pub fn fix(&self) -> &'static str {
        match self.reason {
            Reason::TooLong | Reason::TooManySteps => {
                "Use fewer comparisons, or move the rules to a decision table."
            }
            Reason::TooDeep => "Remove brackets that are not needed.",
            Reason::Syntax => {
                "Compare a value of the process, such as check.amount > 100, and join comparisons with and or or."
            }
            Reason::Text => {
                "Put the text in double quotes. Write a quote inside it as \\\" and a backslash as \\\\."
            }
            Reason::Number => {
                "Write at most 19 digits, a point and 18 more, such as 1.005, without separators or an exponent."
            }
            Reason::Date => "Write an existing day, such as date(\"2026-02-28\").",
            Reason::DateTime => {
                "Write date and time(\"2026-02-28T09:00:00Z\") or an offset such as +01:00."
            }
            Reason::Offset => "End it with Z or an offset such as +01:00.",
            Reason::Calculation => {
                "Calculate the value in an earlier step, then compare the result."
            }
            Reason::Function => {
                "Compare the value itself. Only date and date and time can be written here."
            }
            Reason::Negation => "Use != for is not.",
            Reason::OtherInput => {
                "Compare with a written value. Add another input column for another value."
            }
            Reason::EmptyRange => "Write the lower end first.",
            Reason::MissingOrder => "Use = null or != null.",
            Reason::UnknownValue => {
                "Choose a value that an earlier step gives on every way to this step."
            }
            Reason::Types { value, .. } => value.example(),
            Reason::Unordered(_) => "Use =, != or in.",
            Reason::UnknownCode => "Use one of the codes that the choice declares.",
            Reason::Value => "Check the result of the step that gives this value.",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.message(), self.fix())
    }
}

impl std::error::Error for Error {}
