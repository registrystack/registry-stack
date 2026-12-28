use std::fmt;

use registry_platform_httputil::client::BearerToken;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Authentication and optional profile selection for exactly one call.
///
/// The client borrows the token, attaches it to one request, and never retains
/// it in client state or a recovery object.
pub struct CaseworkAuth<'a> {
    pub token: &'a BearerToken,
    pub profile: Option<&'a str>,
    pub source_profile: Option<&'a str>,
    pub source_credential: Option<HumanSourceCredential<'a>>,
}

/// Explicit source authority borrowed for one call, never retained by the client.
#[derive(Clone, Copy)]
pub struct HumanSourceCredential<'a> {
    pub token: &'a BearerToken,
    pub source_profile: &'a str,
}

impl<'a> HumanSourceCredential<'a> {
    #[must_use]
    pub fn new(token: &'a BearerToken, source_profile: &'a str) -> Self {
        Self {
            token,
            source_profile,
        }
    }
}

impl fmt::Debug for HumanSourceCredential<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HumanSourceCredential(<redacted>)")
    }
}

impl<'a> CaseworkAuth<'a> {
    #[must_use]
    pub fn new(token: &'a BearerToken, profile: &'a str) -> Self {
        Self {
            token,
            profile: Some(profile),
            source_profile: None,
            source_credential: None,
        }
    }

    #[must_use]
    pub fn without_profile(token: &'a BearerToken) -> Self {
        Self {
            token,
            profile: None,
            source_profile: None,
            source_credential: None,
        }
    }

    #[must_use]
    pub fn with_optional_profile(token: &'a BearerToken, profile: Option<&'a str>) -> Self {
        Self {
            token,
            profile,
            source_profile: None,
            source_credential: None,
        }
    }

    #[must_use]
    pub fn with_source_profile(mut self, source_profile: &'a str) -> Self {
        self.source_profile = Some(source_profile);
        self
    }

    #[must_use]
    pub fn with_source_credential(mut self, source: HumanSourceCredential<'a>) -> Self {
        self.source_credential = Some(source);
        self
    }
}

impl fmt::Debug for CaseworkAuth<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CaseworkAuth")
            .field("token", &"<redacted>")
            .field("profile", &self.profile.map(|_| "<selected>"))
            .field("source_profile", &self.source_profile.map(|_| "<selected>"))
            .field("source_credential", &self.source_credential)
            .finish()
    }
}

/// Authentication for the dedicated delegated staff read surface.
///
/// This type is accepted only by the two delegated read methods. It cannot
/// be supplied to any Casework mutation or ordinary human-profile method.
///
/// ```compile_fail
/// use registry_casework_client::{BearerToken, CaseworkAuth, DelegatedStaffReadAuth};
///
/// let token = BearerToken::new("verified-token").unwrap();
/// let delegated = DelegatedStaffReadAuth::new(&token, "assistant-reader");
/// let _: CaseworkAuth<'_> = delegated;
/// ```
pub struct DelegatedStaffReadAuth<'a> {
    pub(crate) token: &'a BearerToken,
    pub(crate) reader_policy: &'a str,
    pub(crate) source_profile: Option<&'a str>,
}

impl<'a> DelegatedStaffReadAuth<'a> {
    #[must_use]
    pub fn new(token: &'a BearerToken, reader_policy: &'a str) -> Self {
        Self {
            token,
            reader_policy,
            source_profile: None,
        }
    }

    #[must_use]
    pub fn with_source_profile(mut self, source_profile: &'a str) -> Self {
        self.source_profile = Some(source_profile);
        self
    }
}

impl fmt::Debug for DelegatedStaffReadAuth<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DelegatedStaffReadAuth")
            .field("token", &"<redacted>")
            .field("reader_policy", &"<selected>")
            .field("source_profile", &self.source_profile.map(|_| "<selected>"))
            .finish()
    }
}

/// Metadata for a single authenticated result read; no automatic retry occurs.
pub struct ReviewResultObservation {
    pub outcome: Result<ReviewResultResponse, crate::CaseworkClientError>,
    pub retry_after: registry_platform_httputil::client::RetryAfter,
}
impl fmt::Debug for ReviewResultObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReviewResultObservation")
            .field("received", &self.outcome.is_ok())
            .field("retry_after", &self.retry_after)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseworkComplete<T> {
    pub value: T,
    pub trace_id: String,
}

impl<T> From<registry_review_client::ReviewComplete<T>> for CaseworkComplete<T> {
    fn from(value: registry_review_client::ReviewComplete<T>) -> Self {
        Self {
            value: value.value,
            trace_id: value.trace_id,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewPageQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Filters for a single page of Casework operator request metadata.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorReviewRequestQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<registry_casework_core::OperatorReviewState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_age_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Filters for a single page of completion delivery metadata.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompletionDeliveryQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<registry_casework_core::CompletionDeliveryState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_age_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Bounded discovery of the current principal's retained authored decisions.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnReviewDecisionQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Bounded supervisory discovery over the queues the selected profile serves.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupervisoryReviewTaskQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<String>,
    /// Exact canonical request selection, applied before pagination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
    /// Exact task state, applied before pagination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<registry_casework_core::SupervisoryReviewTaskState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ReviewResultResponse<R = registry_casework_core::ReviewResult> {
    Available(Box<CaseworkComplete<R>>),
    Pending { trace_id: String },
    ConcealedOrUnknown { trace_id: String },
    Expired { trace_id: String },
}

#[cfg(test)]
mod tests {
    use super::{OwnReviewDecisionQuery, SupervisoryReviewTaskQuery};
    use registry_casework_core::ReviewStaffingQuery;
    use registry_casework_core::ReviewTaskOwnership;
    use serde_json::json;

    #[test]
    fn reviewer_ownership_uses_the_closed_wire_names() {
        let query = ReviewStaffingQuery {
            ownership: Some(ReviewTaskOwnership::AssignedToMe),
            ..ReviewStaffingQuery::default()
        };
        assert_eq!(
            serde_json::to_value(query).expect("serialize query")["ownership"],
            json!("assigned-to-me")
        );
        for refused in ["someone-elses", "assigned_to_me"] {
            assert!(serde_json::from_value::<ReviewStaffingQuery>(json!({
                "ownership": refused
            }))
            .is_err());
        }
    }

    #[test]
    fn supervisory_query_has_no_ownership_selector() {
        assert!(serde_json::from_value::<SupervisoryReviewTaskQuery>(json!({
            "ownership": "unclaimed"
        }))
        .is_err());
    }

    #[test]
    fn own_decision_query_accepts_only_bounded_discovery_selectors() {
        let query = OwnReviewDecisionQuery {
            queue: Some("review".to_owned()),
            cursor: Some(uuid::Uuid::from_u128(9)),
            limit: Some(25),
        };
        let wire = serde_json::to_value(&query).unwrap();
        assert_eq!(
            serde_json::from_value::<OwnReviewDecisionQuery>(wire).unwrap(),
            query
        );
        for wire in [
            json!({"cursor": "not-a-uuid"}),
            json!({"ownership": "assigned-to-me"}),
            json!({"author": "colleague"}),
            json!({"limit": -1}),
        ] {
            assert!(serde_json::from_value::<OwnReviewDecisionQuery>(wire).is_err());
        }
    }

    #[test]
    fn supervisory_request_selection_uses_a_canonical_uuid() {
        let request_id = uuid::Uuid::from_u128(9);
        let query = SupervisoryReviewTaskQuery {
            request_id: Some(request_id),
            ..Default::default()
        };
        let wire = json!({"requestId": "00000000-0000-0000-0000-000000000009"});
        assert_eq!(serde_json::to_value(&query).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<SupervisoryReviewTaskQuery>(wire).unwrap(),
            query
        );
        for invalid in [
            json!(""),
            json!("not-a-uuid"),
            json!(42),
            json!({}),
            json!([]),
        ] {
            assert!(serde_json::from_value::<SupervisoryReviewTaskQuery>(json!({
                "requestId": invalid
            }))
            .is_err());
        }
    }
}
