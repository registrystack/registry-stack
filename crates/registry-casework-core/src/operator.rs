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
