// SPDX-License-Identifier: Apache-2.0
//! Retained operational metadata. These views carry neither source content nor review outcomes.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum OperatorReviewState {
    Reviewing,
    Closed,
}

impl OperatorReviewState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reviewing => "reviewing",
            Self::Closed => "closed",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CompletionDeliveryState {
    Pending,
    Retrying,
    Leased,
    Unknown,
    DeadLettered,
    Expired,
    Delivered,
    Cancelled,
}

impl CompletionDeliveryState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Retrying => "retrying",
            Self::Leased => "leased",
            Self::Unknown => "unknown",
            Self::DeadLettered => "dead-lettered",
            Self::Expired => "expired",
            Self::Delivered => "delivered",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CompletionFailureClass {
    DeliveryFailed,
    DestinationUnconfigured,
    DeliveryUnreadable,
    AttemptsExhausted,
    PolicyRefused,
    RecoveryFailed,
    ExpiryFailed,
    #[serde(other)]
    Other,
}

impl CompletionFailureClass {
    /// Keep unrecognized diagnostics out of operator responses.
    pub fn from_stored(value: &str) -> Self {
        match value {
            "delivery_failed" => Self::DeliveryFailed,
            "destination_unconfigured" => Self::DestinationUnconfigured,
            "delivery_unreadable" => Self::DeliveryUnreadable,
            "attempts_exhausted" => Self::AttemptsExhausted,
            "policy_refused" => Self::PolicyRefused,
            "recovery_failed" => Self::RecoveryFailed,
            "expiry_failed" => Self::ExpiryFailed,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorReviewRequest {
    pub request_id: Uuid,
    pub state: OperatorReviewState,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompletionDelivery {
    pub event_id: Uuid,
    pub request_id: Uuid,
    pub state: CompletionDeliveryState,
    pub attempts: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_class: Option<CompletionFailureClass>,
    pub completed_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Only on an eligible detail read. Send this generation as the quoted If-Match value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "i64", range(min = 1)))]
    pub redelivery_generation: Option<i64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CompletionRedeliveryReason {
    ReceiverRecovered,
    ResponseLost,
    Incident,
}

impl CompletionRedeliveryReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReceiverRecovered => "receiver-recovered",
            Self::ResponseLost => "response-lost",
            Self::Incident => "incident",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompletionRedeliveryRequest {
    pub reason_code: CompletionRedeliveryReason,
}

// Derived struct and enum decoders also accept positional arrays and
// externally tagged objects. This command takes one named string only.
impl<'de> Deserialize<'de> for CompletionRedeliveryRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, IntoDeserializer};
        let fields = serde_json::Map::deserialize(deserializer)?;
        let Some(code) = fields.get("reasonCode").and_then(serde_json::Value::as_str) else {
            return Err(D::Error::custom("expected a string reasonCode"));
        };
        if fields.len() != 1 {
            return Err(D::Error::custom("expected only reasonCode"));
        }
        Ok(Self {
            reason_code: CompletionRedeliveryReason::deserialize(code.into_deserializer())?,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorReviewRequestPage {
    pub items: Vec<OperatorReviewRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Uuid>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompletionDeliveryPage {
    pub items: Vec<CompletionDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Uuid>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_completion_failure_class_decodes_to_other() {
        let parsed: CompletionFailureClass =
            serde_json::from_str("\"upstream_throttled\"").expect("unknown failure class");
        assert_eq!(parsed, CompletionFailureClass::Other);
    }
}
