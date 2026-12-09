// SPDX-License-Identifier: Apache-2.0
//! The reason an operator gives for a recovery or lifecycle action.
//!
//! An [`OperatorReason`] pairs a reason code from a product's closed list
//! with an optional [`OperatorReference`], the identifier of the operator's
//! change or incident record in an external tracker. Both are recorded in
//! the audit journal in clear, so neither is a free-text field: the code is
//! from a closed list and the reference is a bounded token with no
//! whitespace. That refuses a sentence written with spaces, but not words
//! joined by separators or an identifier, so a reference can still name a
//! person. A product's operators
//! must name a ticket or change with it, never a person.
//!
//! Shared here: the reference grammar and its validator
//! ([`OPERATOR_REFERENCE_PATTERN`], [`OperatorReference`]), the wire and
//! journal member names (`reasonCode`, `operatorReference`), the spellings of
//! the meanings several products share ([`reason_code`]), and the rule that
//! [`reason_code::OTHER`] always requires a reference.
//!
//! Owned by each product: its closed code list (a type implementing
//! [`ReasonCode`]), which of its codes require a reference, which actions
//! always require one ([`OperatorReason::require_reference`]), and where and
//! when the reason is journaled.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

/// The most characters an operator reference may hold.
pub const MAXIMUM_OPERATOR_REFERENCE_CHARS: usize = 64;

/// The grammar of an operator reference, as a JSON Schema pattern.
pub const OPERATOR_REFERENCE_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}$";

/// The reason-code spellings several products share. A product that offers
/// one of these meanings uses this spelling.
pub mod reason_code {
    /// The action is taken under an incident. Whether it requires an
    /// operator reference is the product's decision.
    pub const INCIDENT: &str = "incident";
    /// None of the product's other codes. Every product requires an
    /// operator reference with it.
    pub const OTHER: &str = "other";
    /// A receiver that stopped answering answers again.
    pub const RECEIVER_RECOVERED: &str = "receiver-recovered";
}

/// The identifier of the operator's change or incident record in an
/// external tracker: 1 to 64 ASCII characters, the first a letter or a
/// digit, the rest letters, digits, and `.` `_` `:` `/` `#` `-`. It holds no
/// whitespace, so it refuses a sentence, but separator-joined words and any
/// identifier fit it, a person's included: what it names is the operator's obligation, not the grammar's.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct OperatorReference(String);

/// A value outside the operator reference grammar. It never repeats the
/// value.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error(
    "an operator reference must be 1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit; name the record by its identifier, such as OPS-1042, and keep any description in the record itself"
)]
pub struct InvalidOperatorReference;

impl OperatorReference {
    /// Admit `text` as an operator reference.
    ///
    /// # Errors
    ///
    /// [`InvalidOperatorReference`] when `text` is outside the grammar. The
    /// error does not carry the text.
    pub fn parse(text: impl Into<String>) -> Result<Self, InvalidOperatorReference> {
        let text = text.into();
        let mut bytes = text.bytes();
        let shaped = text.len() <= MAXIMUM_OPERATOR_REFERENCE_CHARS
            && bytes
                .next()
                .is_some_and(|first| first.is_ascii_alphanumeric())
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"._:/#-".contains(&byte));
        if shaped {
            Ok(Self(text))
        } else {
            Err(InvalidOperatorReference)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for OperatorReference {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for OperatorReference {
    type Err = InvalidOperatorReference;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl TryFrom<&str> for OperatorReference {
    type Error = InvalidOperatorReference;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}

impl TryFrom<String> for OperatorReference {
    type Error = InvalidOperatorReference;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}

impl fmt::Display for OperatorReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for OperatorReference {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(text).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for OperatorReference {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "OperatorReference".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": MAXIMUM_OPERATOR_REFERENCE_CHARS,
            "pattern": OPERATOR_REFERENCE_PATTERN,
            "description": "The identifier of the operator's change or incident record in an external tracker: 1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit. Recorded in the audit journal in clear.",
        })
    }
}

/// A product's closed list of operator reason codes.
pub trait ReasonCode {
    /// The spelling the wire and the journal use.
    fn as_str(&self) -> &'static str;

    /// Whether an action under this code must name an operator reference.
    /// [`OperatorReason::check`] requires one with [`reason_code::OTHER`]
    /// whatever this answers.
    fn requires_reference(&self) -> bool;
}

/// Why an operator acts: a code from the product's closed list and, when
/// given, an operator reference.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorReason<C> {
    pub reason_code: C,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_reference: Option<OperatorReference>,
}

/// A reason whose code requires an operator reference names none.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("reason code {code} requires an operator reference")]
pub struct MissingOperatorReference {
    /// The code that requires the reference.
    pub code: &'static str,
}

impl<C: ReasonCode> OperatorReason<C> {
    /// Refuse a reason whose code requires an operator reference without
    /// one. [`reason_code::OTHER`] always requires one.
    ///
    /// # Errors
    ///
    /// [`MissingOperatorReference`] naming the code.
    pub fn check(&self) -> Result<(), MissingOperatorReference> {
        let code = self.reason_code.as_str();
        let required = code == reason_code::OTHER || self.reason_code.requires_reference();
        if required && self.operator_reference.is_none() {
            return Err(MissingOperatorReference { code });
        }
        Ok(())
    }

    /// The operator reference, for an action that requires one whatever
    /// its code.
    ///
    /// # Errors
    ///
    /// [`MissingOperatorReference`] naming the code when none is given.
    pub fn require_reference(&self) -> Result<&OperatorReference, MissingOperatorReference> {
        self.operator_reference
            .as_ref()
            .ok_or(MissingOperatorReference {
                code: self.reason_code.as_str(),
            })
    }

    /// Add `reasonCode` and, when given, `operatorReference` to a journal
    /// entry's record, in clear.
    pub fn name_in(&self, record: &mut Value) {
        record["reasonCode"] = json!(self.reason_code.as_str());
        if let Some(reference) = &self.operator_reference {
            record["operatorReference"] = json!(reference.as_str());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "kebab-case")]
    enum Code {
        Incident,
        Other,
        ReceiverRecovered,
    }

    impl ReasonCode for Code {
        fn as_str(&self) -> &'static str {
            match self {
                Self::Incident => reason_code::INCIDENT,
                Self::Other => reason_code::OTHER,
                Self::ReceiverRecovered => reason_code::RECEIVER_RECOVERED,
            }
        }

        fn requires_reference(&self) -> bool {
            matches!(self, Self::Incident)
        }
    }

    /// A product that, wrongly, says `other` needs no reference.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct LaxOther;

    impl ReasonCode for LaxOther {
        fn as_str(&self) -> &'static str {
            reason_code::OTHER
        }

        fn requires_reference(&self) -> bool {
            false
        }
    }

    fn reference(text: &str) -> OperatorReference {
        OperatorReference::parse(text).expect("a valid reference")
    }

    #[test]
    fn an_operator_reference_is_one_to_sixty_four_characters() {
        let longest = format!("A{}", "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - 1));
        assert_eq!(longest.len(), 64);
        assert_eq!(
            OperatorReference::parse(longest.clone()).map(|value| value.as_str().to_owned()),
            Ok(longest.clone())
        );
        let too_long = format!("{longest}9");
        assert_eq!(too_long.len(), 65);
        assert_eq!(
            OperatorReference::parse(too_long),
            Err(InvalidOperatorReference)
        );
        assert_eq!(OperatorReference::parse(""), Err(InvalidOperatorReference));
        for single in ["7", "a", "Z"] {
            assert!(OperatorReference::parse(single).is_ok(), "{single:?}");
        }
    }

    #[test]
    fn an_operator_reference_starts_with_a_letter_or_a_digit() {
        for first in ['.', '_', ':', '/', '#', '-', ' '] {
            let text = format!("{first}OPS1");
            assert_eq!(
                OperatorReference::parse(text.clone()),
                Err(InvalidOperatorReference),
                "{text:?}"
            );
        }
    }

    #[test]
    fn every_allowed_punctuation_mark_is_accepted_after_the_first_character() {
        for mark in ['.', '_', ':', '/', '#', '-'] {
            let text = format!("OPS{mark}1");
            assert_eq!(
                OperatorReference::parse(text.clone()).map(|value| value.to_string()),
                Ok(text.clone()),
                "{text:?}"
            );
        }
        for accepted in [
            "OPS-1042",
            "CHG0012345",
            "jira:OPS-7",
            "https://tracker.example/7",
            "INC_2026.12#3",
        ] {
            assert!(OperatorReference::parse(accepted).is_ok(), "{accepted:?}");
        }
    }

    #[test]
    fn an_operator_reference_refuses_spaces_controls_other_punctuation_and_non_ascii() {
        for refused in [
            "OPS 1042",
            "the citizen called",
            "OPS-1\n",
            "OPS\t1",
            "OPS-1;drop",
            "OPS-1@x",
            "OPS-1,2",
            "OPS+1",
            "OPS-é",
            "Ö1",
            "OPS-1\u{200b}",
            "OPS\u{0}",
        ] {
            assert_eq!(
                OperatorReference::parse(refused),
                Err(InvalidOperatorReference),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_refused_reference_is_never_repeated() {
        let sentinel = "call Jane Doe at home";
        let message = OperatorReference::parse(sentinel).unwrap_err().to_string();
        assert!(!message.contains("Jane"), "{message}");
        let error = serde_json::from_value::<OperatorReference>(json!(sentinel))
            .unwrap_err()
            .to_string();
        assert!(!error.contains("Jane"), "{error}");
        let error = serde_json::from_value::<OperatorReason<Code>>(json!({
            "reasonCode": "other",
            "operatorReference": sentinel,
        }))
        .unwrap_err()
        .to_string();
        assert!(!error.contains("Jane"), "{error}");
    }

    #[test]
    fn an_operator_reference_round_trips_as_a_json_string() {
        let value = reference("OPS-1042");
        assert_eq!(serde_json::to_value(&value).unwrap(), json!("OPS-1042"));
        assert_eq!(
            serde_json::from_value::<OperatorReference>(json!("OPS-1042")).unwrap(),
            value
        );
        for refused in [json!(""), json!("a b"), json!(7), json!(null)] {
            assert!(
                serde_json::from_value::<OperatorReference>(refused.clone()).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn an_operator_reason_round_trips_in_camel_case() {
        let reason = OperatorReason {
            reason_code: Code::Incident,
            operator_reference: Some(reference("INC-7")),
        };
        let value = serde_json::to_value(&reason).unwrap();
        assert_eq!(
            value,
            json!({"reasonCode": "incident", "operatorReference": "INC-7"})
        );
        assert_eq!(
            serde_json::from_value::<OperatorReason<Code>>(value).unwrap(),
            reason
        );
        let bare = OperatorReason {
            reason_code: Code::ReceiverRecovered,
            operator_reference: None,
        };
        let value = serde_json::to_value(&bare).unwrap();
        assert_eq!(value, json!({"reasonCode": "receiver-recovered"}));
        assert_eq!(
            serde_json::from_value::<OperatorReason<Code>>(value).unwrap(),
            bare
        );
        for refused in [
            json!({"reasonCode": "other", "reference": "OPS-1"}),
            json!({"reasonCode": "other", "reason": "free text"}),
            json!({"operatorReference": "OPS-1"}),
        ] {
            assert!(
                serde_json::from_value::<OperatorReason<Code>>(refused.clone()).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_code_that_requires_a_reference_is_refused_without_one() {
        for code in [Code::Incident, Code::Other] {
            let bare = OperatorReason {
                reason_code: code,
                operator_reference: None,
            };
            assert_eq!(
                bare.check(),
                Err(MissingOperatorReference {
                    code: code.as_str()
                })
            );
            let referenced = OperatorReason {
                reason_code: code,
                operator_reference: Some(reference("OPS-1")),
            };
            assert_eq!(referenced.check(), Ok(()));
        }
        let bare = OperatorReason {
            reason_code: Code::ReceiverRecovered,
            operator_reference: None,
        };
        assert_eq!(bare.check(), Ok(()));
    }

    #[test]
    fn an_action_that_always_requires_a_reference_refuses_any_code_without_one() {
        let bare = OperatorReason {
            reason_code: Code::ReceiverRecovered,
            operator_reference: None,
        };
        assert_eq!(
            bare.require_reference(),
            Err(MissingOperatorReference {
                code: "receiver-recovered"
            })
        );
        let referenced = OperatorReason {
            reason_code: Code::ReceiverRecovered,
            operator_reference: Some(reference("OPS-1")),
        };
        assert_eq!(
            referenced
                .require_reference()
                .map(OperatorReference::as_str),
            Ok("OPS-1")
        );
    }

    #[test]
    fn every_conversion_applies_the_grammar_without_echoing() {
        assert_eq!("OPS-1".parse::<OperatorReference>(), Ok(reference("OPS-1")));
        assert_eq!(OperatorReference::try_from("OPS-1"), Ok(reference("OPS-1")));
        assert_eq!(
            OperatorReference::try_from("OPS-1".to_owned()),
            Ok(reference("OPS-1"))
        );
        assert_eq!(reference("OPS-1").as_ref(), "OPS-1");
        let sentinel = "Jane Doe";
        for error in [
            sentinel.parse::<OperatorReference>().unwrap_err(),
            OperatorReference::try_from(sentinel).unwrap_err(),
            OperatorReference::try_from(sentinel.to_owned()).unwrap_err(),
        ] {
            assert_eq!(error, InvalidOperatorReference);
            assert!(!error.to_string().contains("Jane"));
            assert!(!format!("{error:?}").contains("Jane"));
        }
    }

    #[test]
    fn the_validator_agrees_with_the_published_pattern() {
        let pattern = regex::Regex::new(OPERATOR_REFERENCE_PATTERN).unwrap();
        let mut samples: Vec<String> = (0u32..=0x2ff)
            .filter_map(char::from_u32)
            .map(String::from)
            .collect();
        for first in ['A', '0', '-', ' '] {
            for second in (0u8..=0x7f).map(char::from) {
                samples.push(format!("{first}{second}"));
            }
        }
        let longest = format!("A{}", "-".repeat(63));
        samples.push(longest.clone());
        samples.push(format!("{longest}-"));
        for sample in &samples {
            assert_eq!(
                pattern.is_match(sample),
                OperatorReference::parse(sample.as_str()).is_ok(),
                "{sample:?}"
            );
        }
    }

    #[test]
    fn other_requires_a_reference_whatever_the_product_says() {
        let lax = OperatorReason {
            reason_code: LaxOther,
            operator_reference: None,
        };
        assert_eq!(lax.check(), Err(MissingOperatorReference { code: "other" }));
    }

    #[test]
    fn a_reason_names_its_code_and_reference_in_a_journal_record() {
        let mut record = json!({"event": "example"});
        OperatorReason {
            reason_code: Code::Incident,
            operator_reference: Some(reference("INC-7")),
        }
        .name_in(&mut record);
        assert_eq!(
            record,
            json!({"event": "example", "reasonCode": "incident", "operatorReference": "INC-7"})
        );
        let mut record = json!({"event": "example"});
        OperatorReason {
            reason_code: Code::ReceiverRecovered,
            operator_reference: None,
        }
        .name_in(&mut record);
        assert_eq!(
            record,
            json!({"event": "example", "reasonCode": "receiver-recovered"})
        );
    }

    #[test]
    fn the_shared_spellings_are_lower_case_hyphenated() {
        for spelling in [
            reason_code::INCIDENT,
            reason_code::OTHER,
            reason_code::RECEIVER_RECOVERED,
        ] {
            assert!(spelling
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-'));
        }
    }

    #[cfg(feature = "schema")]
    #[test]
    fn the_schema_states_the_grammar_and_its_bounds() {
        let schema = schemars::schema_for!(OperatorReference);
        let value = serde_json::to_value(&schema).unwrap();
        assert_eq!(value["type"], "string");
        assert_eq!(value["minLength"], 1);
        assert_eq!(value["maxLength"], 64);
        assert_eq!(value["pattern"], OPERATOR_REFERENCE_PATTERN);
        let pattern = regex::Regex::new(OPERATOR_REFERENCE_PATTERN).unwrap();
        let longest = format!("A{}", "9".repeat(63));
        let too_long = format!("{longest}9");
        for sample in [
            "OPS-1042",
            "7",
            "a.b_c:d/e#f-g",
            longest.as_str(),
            too_long.as_str(),
            "",
            "-x",
            "a b",
            "é",
        ] {
            assert_eq!(
                pattern.is_match(sample),
                OperatorReference::parse(sample).is_ok(),
                "{sample:?}"
            );
        }
    }
}
