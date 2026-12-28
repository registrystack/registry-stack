mod answer_roles;
pub use answer_roles::*;
mod formal_return;
pub use formal_return::*;
mod office;
pub use office::*;
mod required_answers;
#[cfg(feature = "schema")]
pub use required_answers::required_review_answers_schema;
pub use required_answers::{
    AnswerSource, RequiredReviewAnswer, ReviewAnswerReference, ReviewAnswerSubmission,
};
use std::{cmp::Ordering, collections::BTreeMap, fmt};

use chrono::{DateTime, Utc};
use jsonschema::{Draft, JSONSchema};
use registry_review_protocol::{
    check_public_reason, ContentDigest, PolicyBinding, ReviewProgressCode, ReviewResultStatus,
    SubjectBinding, MAXIMUM_PUBLIC_REASON_BYTES,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use uuid::Uuid;

use crate::finding::{ConfigFinding, Findings, IDENTIFIER_ACTION, IDENTIFIER_MESSAGE};
use crate::review_file::{
    declared_result_file, declared_result_files, first_file_marker, named_slots,
    read_file_references, result_file_rules, FileMarkerRefusal,
};
use crate::{ClockPolicy, IssuerPrincipal, ResultFileRule, RESULT_FILE_KEYWORD};

pub const MAXIMUM_REVIEW_POLICIES: usize = 64;
pub const MAXIMUM_REVIEW_RETENTION_DAYS: u32 = 3_650;
/// The longest a producer's submission receipt is kept for its recovery.
pub const MAXIMUM_RECEIPT_RETENTION_DAYS: u32 = 365;
pub const MAXIMUM_REVIEW_STAGES: usize = 32;
pub const MAXIMUM_REVIEW_PROFILES_PER_STAGE: usize = 32;
pub const MAXIMUM_REVIEW_APPROVALS_PER_STAGE: u16 = 32;
/// The canonical snapshot envelope stored with every accepted review request.
///
/// The closure includes bounded schemas, stage rules, and every behavioral
/// dependency. Its complete canonical encoding is limited to 256 KiB.
pub const MAXIMUM_REVIEW_POLICY_CLOSURE_BYTES: usize = 256 * 1024;

const MAXIMUM_REVIEW_OUTCOMES: usize = 16;
const MAXIMUM_REVIEW_POLICY_CLOCKS: usize = 32;
const MAXIMUM_REVIEW_SCHEMA_BYTES: usize = 64 * 1024;
/// The most bytes a review display holds, as canonical JSON.
pub const MAXIMUM_REVIEW_DISPLAY_BYTES: usize = 16 * 1024;
/// The deepest a review display or result nests.
pub const MAXIMUM_REVIEW_VALUE_DEPTH: usize = 16;
pub const MAXIMUM_REVIEW_REASON_BYTES: usize = 2_000;
pub const MAXIMUM_REVIEW_DRAFT_BYTES: usize = 16 * 1024;
const MAXIMUM_REVIEW_RESULT_BYTES: usize = 16 * 1024;
const MAXIMUM_REVIEW_RESULT_CONSTRAINTS_BYTES: usize = 16 * 1024;
const MAXIMUM_REVIEW_CONSTRAINT_CHOICES: usize = 64;
/// The most characters the title of a constrained result choice holds.
pub const MAXIMUM_REVIEW_CONSTRAINT_TITLE_CHARS: usize = 120;

const RESULT_PATH: &str = "$.result";
const PUBLIC_REASON_PATH: &str = "$.publicReason";
const RESULT_CONSTRAINTS_PATH: &str = "$.resultConstraints";

pub type ReviewPolicyDigest = ContentDigest;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewRetentionPolicy {
    #[serde(deserialize_with = "crate::typed::bounded_u32::<_, 1, MAXIMUM_REVIEW_RETENTION_DAYS>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, MAXIMUM_REVIEW_RETENTION_DAYS>")
    )]
    pub terminal_retention_days: u32,
    #[serde(deserialize_with = "crate::typed::bounded_u32::<_, 1, MAXIMUM_REVIEW_RETENTION_DAYS>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, MAXIMUM_REVIEW_RETENTION_DAYS>")
    )]
    pub accountability_retention_days: u32,
}

impl ReviewRetentionPolicy {
    /// The reader refuses a file whose days are out of range; these findings
    /// hold the same bounds for a policy built in code.
    fn findings(&self, findings: &mut Findings) {
        let message =
            format!("expected a whole number of days from 1 to {MAXIMUM_REVIEW_RETENTION_DAYS}");
        if self.terminal_retention_days == 0
            || self.terminal_retention_days > MAXIMUM_REVIEW_RETENTION_DAYS
        {
            findings.push(
                "casework.review-policy.retention-out-of-range",
                "/retention/terminalRetentionDays",
                message.as_str(),
                "Write a number of days within the bound.",
            );
        }
        if self.accountability_retention_days > MAXIMUM_REVIEW_RETENTION_DAYS {
            findings.push(
                "casework.review-policy.retention-out-of-range",
                "/retention/accountabilityRetentionDays",
                message.as_str(),
                "Write a number of days within the bound.",
            );
        } else if self.accountability_retention_days < self.terminal_retention_days {
            findings.add(
                ConfigFinding::new(
                    "casework.review-policy.accountability-before-terminal",
                    "/retention/accountabilityRetentionDays",
                    "accountabilityRetentionDays is shorter than terminalRetentionDays",
                    "Make accountabilityRetentionDays at least as long as terminalRetentionDays.",
                )
                .with_related(
                    "/retention/terminalRetentionDays",
                    "terminalRetentionDays is written here",
                ),
            );
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    tag = "scope",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ReviewClockCorrelation {
    /// A subject clock covers one request. The correlation names the subject
    /// the request reviews; the budget is the request's own, and a
    /// resubmission starts a new one.
    Subject {
        source: String,
        subject_type: String,
        id: String,
    },
    Activity {
        task_id: Uuid,
        stage_id: String,
    },
}

impl ReviewClockCorrelation {
    #[must_use]
    pub fn for_policy(
        policy: &ClockPolicy,
        subject: &SubjectBinding,
        task_id: Uuid,
        stage_id: &str,
    ) -> Self {
        match policy {
            ClockPolicy::Subject { .. } => Self::Subject {
                source: subject.source.clone(),
                subject_type: subject.subject_type.clone(),
                id: subject.id.clone(),
            },
            ClockPolicy::Stage { .. } => Self::Activity {
                task_id,
                stage_id: stage_id.to_owned(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewPurpose {
    Approval,
    Answer,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewOutcomeSettlement {
    Approved,
    Rejected,
    ChangesRequested,
    Answered,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewOutcomePolicy {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub label: String,
    pub settlement: ReviewOutcomeSettlement,
    pub reason_required: bool,
    /// Whether a decision with this outcome gives text for release to the
    /// subject's owner. There is no default: the policy author decides what
    /// an applicant is told.
    pub public_reason: ReviewPublicReasonRule,
    /// Optional cap on the number of Unicode scalar values in a
    /// public reason. The protocol byte limit also applies.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::typed::optional_bounded_u32::<_, 1, { MAXIMUM_PUBLIC_REASON_BYTES as u32 }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::BoundedU32<1, { MAXIMUM_PUBLIC_REASON_BYTES as u32 }>"
        )
    )]
    pub maximum_public_reason_length: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub result_required: bool,
}

/// Whether a decision gives a public reason with an outcome.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewPublicReasonRule {
    Required,
    Optional,
    None,
}

impl ReviewOutcomePolicy {
    fn label_is_valid(&self) -> bool {
        crate::typed::valid_display_label(&self.label, 120)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewStagePolicy {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// Optional presentation label. Stable references use `id`.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    /// Optional producer-visible progress code for this stage. Omission keeps
    /// the stage private and preserves the previous policy wire shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_progress_code: Option<ReviewProgressCode>,
    pub queue: String,
    pub deciding_profiles: Vec<String>,
    #[serde(
        deserialize_with = "crate::typed::bounded_u16::<_, 1, { MAXIMUM_REVIEW_APPROVALS_PER_STAGE as u32 }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::BoundedU32<1, { MAXIMUM_REVIEW_APPROVALS_PER_STAGE as u32 }>"
        )
    )]
    pub required_approvals: u16,
    /// Outcome identifiers offered by this stage. Omission offers the whole
    /// policy catalogue.
    #[serde(
        default,
        deserialize_with = "crate::typed::optional_unique_local_ids",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Option<registry_platform_yaml::UniqueList<registry_platform_yaml::LocalId>>",
            length(min = 1)
        )
    )]
    pub outcomes: Option<Vec<String>>,
    /// Controls whether a rejection or change request settles the whole review.
    /// `settle` is the default; `advise` records and counts the decision toward
    /// this non-final stage without settling the review.
    #[serde(default, skip_serializing_if = "ReviewNegativeDecisionMode::is_settle")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = "settle")))]
    pub negative_decisions: ReviewNegativeDecisionMode,
    /// Lets the reviewer who holds a task at this stage ask the subject's
    /// owner for more. Omission offers no ask and keeps the policy bytes
    /// unchanged. Only an approval policy may declare it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asks: Option<ReviewStageAsksPolicy>,
    #[serde(default)]
    pub exclude_initiator: bool,
    #[serde(default)]
    pub exclude_previous_stage_reviewers: bool,
}

/// `asks: {}` offers an ask without a deadline or clock pause.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(
    feature = "schema",
    schemars(extend("allOf" = [{
        "if": {"properties": {"pauseClocks": {"const": true}}, "required": ["pauseClocks"]},
        "then": {"required": ["answerWithin"]}
    }]))
)]
pub struct ReviewStageAsksPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_within: Option<crate::ElapsedDuration>,
    #[serde(default, skip_serializing_if = "ReviewAskOnDue::is_default")]
    pub on_due: ReviewAskOnDue,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pause_clocks: bool,
    /// Refuses an approval while this task's latest ask is waiting or expired.
    /// Rejection and changes-requested decisions remain available so an office
    /// can end or return work that cannot be completed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_answer_before_approval: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewAskOnDue {
    #[default]
    ReturnToReviewer,
}

impl ReviewAskOnDue {
    const fn is_default(&self) -> bool {
        matches!(self, Self::ReturnToReviewer)
    }
}

/// The most inputs one review policy may name as correctable: one per input
/// name a resubmission may report as changed.
pub const MAXIMUM_CORRECTABLE_INPUTS: usize = registry_review_protocol::MAXIMUM_CHANGED_INPUTS;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewResubmissionPolicy {
    #[default]
    FirstStage,
    ResumeAtReturningStage,
}

impl ReviewResubmissionPolicy {
    const fn is_default(&self) -> bool {
        matches!(self, Self::FirstStage)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewNegativeDecisionMode {
    /// A rejection or change request settles the whole review immediately.
    #[default]
    Settle,
    /// A negative decision counts toward this stage and the review continues.
    Advise,
}

impl ReviewNegativeDecisionMode {
    pub fn is_settle(&self) -> bool {
        *self == Self::Settle
    }
}

impl ReviewStagePolicy {
    /// Tests a policy outcome's membership in the stage's optional subset.
    #[must_use]
    pub fn offers_outcome(&self, id: &str) -> bool {
        self.outcomes
            .as_ref()
            .is_none_or(|outcomes| outcomes.iter().any(|outcome| outcome == id))
    }

    fn outcome_findings(
        &self,
        at: &str,
        purpose: ReviewPurpose,
        declared: &[ReviewOutcomePolicy],
    ) -> Findings {
        let mut findings = Findings::default();
        let Some(outcomes) = &self.outcomes else {
            return findings;
        };
        if outcomes.is_empty() {
            findings.push(
                "casework.review-policy.no-stage-outcomes",
                at.to_owned(),
                "a stage needs at least one outcome that can settle or advance the review",
                "List at least one outcome from the review policy, or omit outcomes to offer all of them.",
            );
        }
        findings.repeated(
            outcomes
                .iter()
                .enumerate()
                .map(|(index, outcome)| (format!("{at}/{index}"), outcome.as_str())),
            "casework.review-policy.duplicate-stage-outcome",
            "this stage already offers the outcome",
            "List each outcome only once.",
        );
        for (index, id) in outcomes.iter().enumerate() {
            if !declared.iter().any(|outcome| outcome.id == *id) {
                findings.push(
                    "casework.review-policy.unknown-stage-outcome",
                    format!("{at}/{index}"),
                    "this outcome is not declared by the review policy",
                    "Choose an identifier from the policy's outcomes.",
                );
            }
        }
        // Approval reviews move on by approving; answer reviews settle by
        // answering. Every stage needs that choice, or the review strands.
        let advancing = match purpose {
            ReviewPurpose::Approval => ReviewOutcomeSettlement::Approved,
            ReviewPurpose::Answer => ReviewOutcomeSettlement::Answered,
        };
        if !outcomes.is_empty()
            && !declared
                .iter()
                .any(|outcome| outcome.settlement == advancing && outcomes.contains(&outcome.id))
        {
            findings.push(
                "casework.review-policy.stage-without-advancing-outcome",
                at.to_owned(),
                "the stage offers no outcome that advances or settles the review",
                "List an outcome whose settlement lets the review move on: approved for an approval policy, answered for an answer policy.",
            );
        }
        findings
    }

    /// Identity findings and threshold findings, relative to `at`. The
    /// reader refuses a file whose threshold is out of range; the threshold
    /// findings hold the same bound for a policy built in code.
    fn findings(&self, at: &str) -> (Findings, Findings) {
        let mut identity = Findings::default();
        if !valid_identifier(&self.id) {
            identity.push(
                "casework.review-policy.invalid-stage-id",
                format!("{at}/id"),
                IDENTIFIER_MESSAGE,
                IDENTIFIER_ACTION,
            );
        }
        if self
            .label
            .as_deref()
            .is_some_and(|label| !crate::typed::valid_display_label(label, 160))
        {
            identity.push(
                "casework.review-policy.invalid-stage-label",
                format!("{at}/label"),
                "expected single-line display text of 1 to 160 bytes that is not only spaces",
                "Write a short single-line display label without control or unsafe display characters.",
            );
        }
        if !valid_identifier(&self.queue) {
            identity.push(
                "casework.review-policy.invalid-stage-queue",
                format!("{at}/queue"),
                IDENTIFIER_MESSAGE,
                IDENTIFIER_ACTION,
            );
        }
        if self.deciding_profiles.is_empty() {
            identity.push(
                "casework.review-policy.no-deciding-profiles",
                format!("{at}/decidingProfiles"),
                "a stage needs at least one deciding access profile",
                "List the staff or supervisor access profiles that decide this stage.",
            );
        }
        if self.deciding_profiles.len() > MAXIMUM_REVIEW_PROFILES_PER_STAGE {
            identity.push(
                "casework.review-policy.too-many-deciding-profiles",
                format!("{at}/decidingProfiles"),
                format!(
                    "at most {MAXIMUM_REVIEW_PROFILES_PER_STAGE} deciding profiles may be listed on one stage"
                ),
                "Remove deciding profiles until no more than the bound remain.",
            );
        }
        identity.repeated(
            self.deciding_profiles
                .iter()
                .enumerate()
                .map(|(index, profile)| {
                    (format!("{at}/decidingProfiles/{index}"), profile.as_str())
                }),
            "casework.review-policy.duplicate-deciding-profile",
            "this access profile is already listed",
            "List each deciding profile once.",
        );
        for (index, profile) in self.deciding_profiles.iter().enumerate() {
            if !valid_identifier(profile) {
                identity.push(
                    "casework.review-policy.invalid-deciding-profile",
                    format!("{at}/decidingProfiles/{index}"),
                    IDENTIFIER_MESSAGE,
                    IDENTIFIER_ACTION,
                );
            }
        }
        let mut threshold = Findings::default();
        if self.required_approvals == 0
            || self.required_approvals > MAXIMUM_REVIEW_APPROVALS_PER_STAGE
        {
            threshold.push(
                "casework.review-policy.required-approvals-out-of-range",
                format!("{at}/requiredApprovals"),
                format!(
                    "expected a whole number of approvals from 1 to {MAXIMUM_REVIEW_APPROVALS_PER_STAGE}"
                ),
                "Write a number of approvals within the bound.",
            );
        }
        (identity, threshold)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewPolicy {
    #[serde(default, skip_serializing_if = "ReviewResubmissionPolicy::is_default")]
    pub resubmission: ReviewResubmissionPolicy,
    /// Inputs whose correction alone lets a resumed review carry the earlier
    /// stages' approvals. Absent or empty means no input is correctable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Vec<registry_platform_yaml::LocalId>",
            length(max = MAXIMUM_CORRECTABLE_INPUTS),
            extend("uniqueItems" = true)
        )
    )]
    pub correctable: Vec<String>,
    /// Independent answer policy IDs and exact result constraints.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "required_answers::read_requirements"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "required_review_answers_schema")
    )]
    pub required_answers: BTreeMap<String, RequiredReviewAnswer>,
    /// Independently checked singleton or complete relationship findings.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "answer_roles::read_roles"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "review_answer_roles_schema")
    )]
    pub answer_roles: BTreeMap<String, ReviewAnswerRole>,
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// Optional presentation label. Stable references use `id`.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    pub version: String,
    pub purpose: ReviewPurpose,
    pub context: crate::ReviewContextPolicy,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::typed::unique_id_list"
    )]
    pub routing: Vec<crate::RoutingRule>,
    #[serde(deserialize_with = "crate::typed::unique_id_list")]
    pub stages: Vec<ReviewStagePolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clocks: Vec<String>,
    pub retention: ReviewRetentionPolicy,
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "office::office_display_schema")
    )]
    pub display_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("x-registry-foreign" = "json-schema-2020-12"))
    )]
    pub result_schema: Option<Value>,
    /// Written in configuration as a mapping from each outcome id; served
    /// as a list by id.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_or_list"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_or_list_schema::<ReviewOutcomePolicy>"
        )
    )]
    pub outcomes: Vec<ReviewOutcomePolicy>,
}

impl registry_platform_yaml::Identified for ReviewStagePolicy {
    fn id(&self) -> &str {
        &self.id
    }
}

impl registry_platform_yaml::Identified for crate::RoutingRule {
    fn id(&self) -> &str {
        &self.id
    }
}

impl registry_platform_yaml::Identified for ReviewOutcomePolicy {
    fn id(&self) -> &str {
        &self.id
    }
}

/// The pointer to an outcome, which configuration keys by its id.
fn outcome_pointer(outcome: &ReviewOutcomePolicy) -> String {
    format!(
        "/outcomes/{}",
        registry_platform_yaml::escape_pointer_segment(&outcome.id)
    )
}

impl ReviewPolicy {
    pub fn check(&self) -> Result<(), ReviewPolicyError> {
        match self.tagged_findings().into_iter().next() {
            Some((error, _)) => Err(error),
            None => Ok(()),
        }
    }

    /// Every problem in this review policy, located by pointers relative to
    /// the review policy (CFG-DIAG-5).
    #[must_use]
    pub fn findings(&self) -> Vec<ConfigFinding> {
        self.tagged_findings()
            .into_iter()
            .map(|(_, finding)| finding)
            .collect()
    }

    /// Every finding beside the policy error it was reported as before
    /// findings were collected, in the order `check` reports them.
    fn tagged_findings(&self) -> Vec<(ReviewPolicyError, ConfigFinding)> {
        let mut out = Vec::new();
        let mut tag = |error: ReviewPolicyError, findings: Findings| {
            out.extend(
                findings
                    .into_vec()
                    .into_iter()
                    .map(|finding| (error, finding)),
            );
        };

        let mut identity = Findings::default();
        if !valid_identifier(&self.id) {
            identity.push(
                "casework.review-policy.invalid-id",
                "/id",
                IDENTIFIER_MESSAGE,
                IDENTIFIER_ACTION,
            );
        }
        if self
            .label
            .as_deref()
            .is_some_and(|label| !crate::typed::valid_display_label(label, 160))
        {
            identity.push(
                "casework.review-policy.invalid-label",
                "/label",
                "expected single-line display text of 1 to 160 bytes that is not only spaces",
                "Write a short single-line display label without control or unsafe display characters.",
            );
        }
        if !valid_version(&self.version) {
            identity.push(
                "casework.review-policy.invalid-version",
                "/version",
                "expected 1 to 64 ASCII letters, digits, '.', '-', or '_'",
                "Write a version, such as 1 or 2026-09.",
            );
        }
        tag(ReviewPolicyError::Identity, identity);
        tag(ReviewPolicyError::Dependencies, self.requirement_findings());
        tag(ReviewPolicyError::Dependencies, self.answer_role_findings());
        tag(ReviewPolicyError::Dependencies, self.office_findings());

        let mut stages = Findings::default();
        if self.stages.is_empty() {
            stages.push(
                "casework.review-policy.no-stages",
                "/stages",
                "a review policy needs at least one stage",
                "Declare a stage under stages.",
            );
        }
        if self.stages.len() > MAXIMUM_REVIEW_STAGES {
            stages.push(
                "casework.review-policy.too-many-stages",
                "/stages",
                format!("at most {MAXIMUM_REVIEW_STAGES} stages may be declared"),
                "Remove stages until no more than the bound remain.",
            );
        }
        tag(ReviewPolicyError::Stages, stages);

        let mut stage_ids = Findings::default();
        stage_ids.repeated(
            self.stages
                .iter()
                .enumerate()
                .map(|(index, stage)| (format!("/stages/{index}/id"), stage.id.as_str())),
            "casework.review-policy.duplicate-stage-id",
            "this stage id is already declared",
            "Give every stage of the review policy a unique id.",
        );
        tag(ReviewPolicyError::StageIdentity, stage_ids);

        let mut clocks = Findings::default();
        if self.clocks.len() > MAXIMUM_REVIEW_POLICY_CLOCKS {
            clocks.push(
                "casework.review-policy.too-many-clocks",
                "/clocks",
                format!("at most {MAXIMUM_REVIEW_POLICY_CLOCKS} clocks may be named"),
                "Remove clocks until no more than the bound remain.",
            );
        }
        clocks.repeated(
            self.clocks
                .iter()
                .enumerate()
                .map(|(index, clock)| (format!("/clocks/{index}"), clock.as_str())),
            "casework.review-policy.duplicate-clock",
            "this clock is already named",
            "Name each clock once.",
        );
        for (index, clock) in self.clocks.iter().enumerate() {
            if !valid_identifier(clock) {
                clocks.push(
                    "casework.review-policy.invalid-clock",
                    format!("/clocks/{index}"),
                    IDENTIFIER_MESSAGE,
                    IDENTIFIER_ACTION,
                );
            }
        }
        tag(ReviewPolicyError::ClockIdentity, clocks);

        let mut correctable = Findings::default();
        if !self.correctable.is_empty()
            && self.resubmission != ReviewResubmissionPolicy::ResumeAtReturningStage
        {
            correctable.push(
                "casework.review-policy.correctable-without-resume",
                "/correctable",
                "correctable inputs apply only when a resubmission resumes at the returning stage",
                "Set resubmission: resume-at-returning-stage, or remove correctable.",
            );
        }
        if self.correctable.len() > MAXIMUM_CORRECTABLE_INPUTS {
            correctable.push(
                "casework.review-policy.too-many-correctable-inputs",
                "/correctable",
                format!("at most {MAXIMUM_CORRECTABLE_INPUTS} correctable inputs may be named"),
                "Remove correctable inputs until no more than the bound remain.",
            );
        }
        correctable.repeated(
            self.correctable
                .iter()
                .enumerate()
                .map(|(index, input)| (format!("/correctable/{index}"), input.as_str())),
            "casework.review-policy.duplicate-correctable-input",
            "this input is already named",
            "Name each correctable input once.",
        );
        for (index, input) in self.correctable.iter().enumerate() {
            if !valid_identifier(input) {
                correctable.push(
                    "casework.review-policy.invalid-correctable-input",
                    format!("/correctable/{index}"),
                    IDENTIFIER_MESSAGE,
                    "Name an input of the reviewed subject by its identifier.",
                );
            }
        }
        tag(ReviewPolicyError::Resubmission, correctable);

        for (index, stage) in self.stages.iter().enumerate() {
            let (identity, threshold) = stage.findings(&format!("/stages/{index}"));
            tag(ReviewPolicyError::StageIdentity, identity);
            tag(ReviewPolicyError::StageThreshold, threshold);
        }

        let mut advisory_stages = Findings::default();
        if let Some((index, stage)) = self.stages.iter().enumerate().next_back() {
            if stage.negative_decisions == ReviewNegativeDecisionMode::Advise {
                advisory_stages.push(
                    "casework.review-policy.advisory-final-stage",
                    format!("/stages/{index}/negativeDecisions"),
                    "the final review stage cannot treat negative decisions as advice",
                    "Write negativeDecisions: settle, or move the advisory check before a settling stage.",
                );
            }
        }
        tag(ReviewPolicyError::FinalStageAdvisory, advisory_stages);

        let mut asks = Findings::default();
        for (index, stage) in self.stages.iter().enumerate() {
            if stage
                .asks
                .as_ref()
                .is_some_and(|asks| asks.pause_clocks && asks.answer_within.is_none())
            {
                asks.push(
                    "casework.review-policy.ask-pause-requires-answer-within",
                    format!("/stages/{index}/asks/answerWithin"),
                    "pausing clocks requires an ask deadline",
                    "Set answerWithin on this stage's asks, or disable pauseClocks.",
                );
            }
        }
        if self.purpose == ReviewPurpose::Answer {
            for (index, stage) in self.stages.iter().enumerate() {
                if stage.asks.is_some() {
                    asks.push(
                        "casework.review-policy.asks-in-answer-policy",
                        format!("/stages/{index}/asks"),
                        "an answer review policy cannot let a stage ask the applicant",
                        "Remove asks, or make the review policy's purpose approval.",
                    );
                }
            }
        }
        tag(ReviewPolicyError::StageAsks, asks);

        match self.purpose {
            ReviewPurpose::Approval => {
                let mut payload = Findings::default();
                for outcome in &self.outcomes {
                    if outcome.settlement == ReviewOutcomeSettlement::Answered {
                        payload.push(
                            "casework.review-policy.answered-outcome-in-approval",
                            format!("{}/settlement", outcome_pointer(outcome)),
                            "an approval review policy cannot settle with answered",
                            "Write settlement: rejected or changes-requested, or make the review policy's purpose answer.",
                        );
                    }
                }
                if !self
                    .outcomes
                    .iter()
                    .any(|outcome| outcome.settlement == ReviewOutcomeSettlement::Approved)
                {
                    payload.push(
                        "casework.review-policy.approval-without-approved-outcome",
                        "/outcomes",
                        "an approval review policy declares at least one approved outcome",
                        "Declare an outcome with settlement: approved.",
                    );
                }
                tag(ReviewPolicyError::ApprovalOutcomes, payload);
            }
            ReviewPurpose::Answer => {
                let mut answer_stages = Findings::default();
                if self.stages.len() > 1 {
                    answer_stages.push(
                        "casework.review-policy.answer-stage-count",
                        "/stages",
                        "an answer review policy has exactly one stage",
                        "Keep one stage.",
                    );
                } else if self
                    .stages
                    .first()
                    .is_some_and(|stage| stage.required_approvals != 1)
                {
                    answer_stages.push(
                        "casework.review-policy.answer-stage-approvals",
                        "/stages/0/requiredApprovals",
                        "the stage of an answer review policy takes exactly one decision",
                        "Write requiredApprovals: 1.",
                    );
                }
                tag(ReviewPolicyError::AnswerStages, answer_stages);
                let mut answer_outcomes = Findings::default();
                if self.outcomes.is_empty() {
                    answer_outcomes.push(
                        "casework.review-policy.answer-without-outcomes",
                        "/outcomes",
                        "an answer review policy declares at least one answered outcome",
                        "Declare an outcome with settlement: answered.",
                    );
                }
                for outcome in &self.outcomes {
                    if outcome.settlement != ReviewOutcomeSettlement::Answered {
                        answer_outcomes.push(
                            "casework.review-policy.unanswered-outcome-in-answer",
                            format!("{}/settlement", outcome_pointer(outcome)),
                            "an answer review policy settles only with answered",
                            "Write settlement: answered.",
                        );
                    }
                }
                tag(ReviewPolicyError::AnswerOutcomes, answer_outcomes);
            }
        }

        let mut retention = Findings::default();
        self.retention.findings(&mut retention);
        tag(ReviewPolicyError::Retention, retention);

        let mut schemas = Findings::default();
        if check_closed_object_schema(&self.display_schema).is_err() {
            schemas.push(
                "casework.review-policy.invalid-display-schema",
                "/displaySchema",
                closed_schema_message(),
                CLOSED_SCHEMA_ACTION,
            );
        }
        if self
            .result_schema
            .as_ref()
            .is_some_and(|schema| check_closed_object_schema(schema).is_err())
        {
            schemas.push(
                "casework.review-policy.invalid-result-schema",
                "/resultSchema",
                closed_schema_message(),
                CLOSED_SCHEMA_ACTION,
            );
        }
        self.file_findings(&mut schemas);
        tag(ReviewPolicyError::Schema, schemas);

        let mut outcomes = Findings::default();
        if self.outcomes.len() > MAXIMUM_REVIEW_OUTCOMES {
            outcomes.push(
                "casework.review-policy.too-many-outcomes",
                "/outcomes",
                format!("at most {MAXIMUM_REVIEW_OUTCOMES} outcomes may be declared"),
                "Remove outcomes until no more than the bound remain.",
            );
        }
        outcomes.repeated(
            self.outcomes
                .iter()
                .map(|outcome| (outcome_pointer(outcome), outcome.id.as_str())),
            "casework.review-policy.duplicate-outcome-id",
            "this outcome id is already declared",
            "Give every outcome of the review policy a unique id.",
        );
        for outcome in &self.outcomes {
            let at = outcome_pointer(outcome);
            if outcome.settlement == ReviewOutcomeSettlement::Approved && outcome.reason_required {
                outcomes.push(
                    "casework.review-policy.approval-payload",
                    at.clone(),
                    "approval outcomes cannot require a private reason",
                    "Remove reasonRequired from the approval outcome.",
                );
            }
            if !valid_identifier(&outcome.id) {
                outcomes.push(
                    "casework.review-policy.invalid-outcome-id",
                    at.clone(),
                    IDENTIFIER_MESSAGE,
                    IDENTIFIER_ACTION,
                );
            }
            if !outcome.label_is_valid() {
                outcomes.push(
                    "casework.review-policy.invalid-outcome-label",
                    format!("{at}/label"),
                    "expected display text of 1 to 120 bytes that is not only spaces and has no control characters",
                    "Write a short display label without hidden reordering controls, line separators, byte-order marks, or Unicode noncharacters.",
                );
            }
            if outcome.maximum_public_reason_length.is_some_and(|bound| {
                outcome.public_reason == ReviewPublicReasonRule::None
                    || !(1..=MAXIMUM_PUBLIC_REASON_BYTES as u32).contains(&bound)
            }) {
                outcomes.push(
                    "casework.review-policy.invalid-public-reason-length",
                    format!("{at}/maximumPublicReasonLength"),
                    format!("expected a public reason with a maximum length from 1 to {MAXIMUM_PUBLIC_REASON_BYTES}"),
                    "Set publicReason to required or optional and choose a valid maximum length, or remove maximumPublicReasonLength.",
                );
            }
            if self.result_schema.is_none() && outcome.result_required {
                outcomes.push(
                    "casework.review-policy.result-required-without-result-schema",
                    format!("{at}/resultRequired"),
                    "resultRequired needs a resultSchema on the review policy",
                    "Declare resultSchema on the review policy, or remove resultRequired.",
                );
            }
        }
        tag(ReviewPolicyError::Outcomes, outcomes);
        for (index, stage) in self.stages.iter().enumerate() {
            tag(
                ReviewPolicyError::Outcomes,
                stage.outcome_findings(
                    &format!("/stages/{index}/outcomes"),
                    self.purpose,
                    &self.outcomes,
                ),
            );
        }
        out
    }

    /// The file this policy's result may name, or none for a policy without
    /// one.
    #[must_use]
    pub fn result_file(&self) -> Option<ResultFileRule> {
        declared_result_file(self.result_schema.as_ref())
    }

    /// The file a case under this policy may show the person who holds it, or
    /// none for a policy without one.
    #[must_use]
    pub fn shown_file(&self) -> Option<ResultFileRule> {
        declared_result_file(Some(&self.display_schema))
    }

    /// Every file slot accepted on this policy.
    pub fn result_files(&self) -> Vec<ResultFileRule> {
        declared_result_files(self.result_schema.as_ref())
    }

    /// Every display file slot permitted for an authorized task holder.
    pub fn shown_files(&self) -> Vec<ResultFileRule> {
        declared_result_files(Some(&self.display_schema))
    }

    /// Whether cases under this policy hold or show a file.
    #[must_use]
    pub fn uses_files(&self) -> bool {
        !self.result_files().is_empty()
            || !self.shown_files().is_empty()
            || office::uses_files(&self.display_schema)
    }

    /// A file marker Casework would not read is refused, so an author never
    /// believes a file is asked for or checked when it is not.
    fn file_findings(&self, findings: &mut Findings) {
        const CODE: &str = "casework.review-policy.invalid-file-property";
        if let Some(schema) = &self.result_schema {
            match result_file_rules(schema) {
                Err(refusal) => findings.push(
                    CODE,
                    format!("/resultSchema{}", refusal.pointer),
                    refusal.message,
                    refusal.action,
                ),
                Ok(rules)
                    if !rules.is_empty()
                        && self.purpose != ReviewPurpose::Answer
                        && !self.outcomes.iter().any(|o| {
                            o.settlement == ReviewOutcomeSettlement::Approved && o.result_required
                        }) =>
                {
                    findings.push(
                        CODE,
                        format!("/resultSchema{}", rules[0].pointer()),
                        "only answers and explicit approval forms return a file",
                        "Use an answer policy or an approved outcome with resultRequired.",
                    )
                }
                Ok(_) => {}
            }
        }
        let shown = match first_file_marker(&self.display_schema) {
            None => return,
            Some(pointer) if self.context != crate::ReviewContextPolicy::Submitted => {
                FileMarkerRefusal {
                    pointer,
                    message: format!(
                        "{RESULT_FILE_KEYWORD} shows a file only in a context the producer submits"
                    ),
                    action: "Make context.mode submitted, or remove the marker from displaySchema.",
                }
            }
            Some(_) => match result_file_rules(&self.display_schema) {
                Err(refusal) => refusal,
                Ok(_) => return,
            },
        };
        findings.push(
            CODE,
            format!("/displaySchema{}", shown.pointer),
            shown.message,
            shown.action,
        );
    }

    pub fn compile(
        &self,
        project: &crate::CaseworkProject,
    ) -> Result<ReviewPolicyClosure, ReviewPolicyError> {
        project
            .check()
            .map_err(|_| ReviewPolicyError::Dependencies)?;
        if !project.review_policies.iter().any(|policy| policy == self) {
            return Err(ReviewPolicyError::Dependencies);
        }
        self.closure_with(project.policy_dependencies(self))
    }

    pub fn routing_fields(&self) -> Vec<String> {
        self.routing
            .iter()
            .flat_map(|rule| rule.when.fields.keys().cloned())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Check `display` against this kind's `displaySchema` and the display
    /// bounds, exactly as the runtime checks a display a producer submits.
    pub fn validate_display(&self, display: &Value) -> Result<(), ReviewValidationError> {
        validate_display(&self.display_schema, display)
    }

    fn requires_form_contract(&self) -> bool {
        named_slots(&self.result_files())
            || named_slots(&self.shown_files())
            || self.required_answers.values().any(|r| r.from.is_some())
            || self.outcomes.iter().any(|outcome| {
                outcome.settlement == ReviewOutcomeSettlement::Approved && outcome.result_required
            })
    }

    fn closure_with(
        &self,
        dependencies: crate::ReviewPolicyDependencies,
    ) -> Result<ReviewPolicyClosure, ReviewPolicyError> {
        // Preserve the digest of every policy expressible before forms.
        let format = if !self.answer_roles.is_empty() {
            ReviewPolicyClosureFormat::CURRENT
        } else if self.office_controls().is_some() {
            ReviewPolicyClosureFormat::V5
        } else if self.requires_form_contract() {
            ReviewPolicyClosureFormat::V4
        } else if self.required_answers.is_empty() {
            ReviewPolicyClosureFormat::V2
        } else {
            ReviewPolicyClosureFormat::V3
        };
        self.closure_in(format, dependencies)
    }

    fn closure_in(
        &self,
        format: ReviewPolicyClosureFormat,
        dependencies: crate::ReviewPolicyDependencies,
    ) -> Result<ReviewPolicyClosure, ReviewPolicyError> {
        self.check()?;
        let mut snapshot = ReviewPolicyClosure {
            format,
            resubmission: self.resubmission,
            correctable: self.correctable.clone(),
            required_answers: self.required_answers.clone(),
            answer_roles: self.answer_roles.clone(),
            identity: ReviewPolicyIdentity {
                id: self.id.clone(),
                version: self.version.clone(),
                // Replaced below. The digest never covers itself.
                digest: ContentDigest::for_bytes(&[]),
            },
            dependencies,
            label: self.label.clone(),
            purpose: self.purpose,
            context: self.context.clone(),
            routing: self.routing.clone(),
            stages: self.stages.clone(),
            clocks: self.clocks.clone(),
            retention: self.retention.clone(),
            display_schema: self.display_schema.clone(),
            result_schema: self.result_schema.clone(),
            outcomes: self.outcomes.clone(),
        };
        let document = serde_json::to_value(&snapshot).map_err(|_| ReviewPolicyError::Canonical)?;
        check_encoding_bound(&document)?;
        snapshot.identity.digest = closure_digest(format, &document)?;
        Ok(snapshot)
    }
}

/// The form a review policy closure is stored in, named inside the closure.
///
/// This is the one list of forms this release reads. A change that adds a
/// member, or changes what one means, adds a variant here and moves
/// [`Self::CURRENT`] to it. Earlier variants stay, because an open review keeps
/// the closure it was accepted under. A review whose closure names a form
/// outside this list is blocked, never read as one of these.
///
/// Casework lists, shows and cancels even a review it cannot run by reading
/// `identity`, `stages`, `outcomes`, `context` and `retention` from the stored
/// document, and finds the file a settled result names through its
/// `displaySchema` and `resultSchema`, so a new form keeps those members where
/// they are.
///
/// The name also heads the digest preimage, so a closure cannot be relabelled
/// as another form without changing its digest.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReviewPolicyClosureFormat {
    /// Closures that carry no `format` member.
    #[default]
    #[serde(rename = "registry-casework-review-policy/v1")]
    V1,
    /// Holds only the queues, teams and access profiles the policy uses, and
    /// no work list settings.
    #[serde(rename = "registry-casework-review-policy/v2")]
    V2,
    /// Binds the approval to independently authenticated answer policies.
    #[serde(rename = "registry-casework-review-policy/v3")]
    V3,
    /// Every approval form is bound to the exact approved fields and files.
    #[serde(rename = "registry-casework-review-policy/v4")]
    V4,
    /// Opt-in follow-ups and exact material correction succession.
    #[serde(rename = "registry-casework-review-policy/v5")]
    V5,
    /// Group decisions over owner-verified answer sets.
    #[serde(rename = "registry-casework-review-policy/v6")]
    V6,
}

impl ReviewPolicyClosureFormat {
    /// Latest supported closure form. Existing policies keep their original form.
    pub const CURRENT: Self = Self::V6;
    pub fn supports_forms(self) -> bool {
        matches!(self, Self::V4 | Self::V5 | Self::V6)
    }

    fn is_unnamed(&self) -> bool {
        *self == Self::V1
    }
}

/// Why a stored review policy closure cannot be used. The review that holds it
/// is blocked. No other review is affected.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum StoredClosureError {
    #[error("its stored policy uses the format {0}, which this release does not read")]
    UnknownFormat(String),
    #[error("its stored policy holds something this release does not read: {0}")]
    Unreadable(String),
    #[error("its stored policy does not match the digest it was accepted under")]
    DigestMismatch,
}

/// The digest of a closure, taken over the JSON document itself.
///
/// No member passes through this release's types, so a document stored by
/// another release keeps the digest it was accepted under. PostgreSQL `jsonb`
/// keeps neither key order nor number spelling. The canonical encoding fixes
/// both, so the stored document and the one that was frozen encode alike.
///
/// Presentation text stays in the closure but does not change the identity a
/// request is accepted under, so it is cleared here.
fn closure_digest(
    format: ReviewPolicyClosureFormat,
    document: &Value,
) -> Result<ReviewPolicyDigest, ReviewPolicyError> {
    let mut policy = document
        .as_object()
        .cloned()
        .ok_or(ReviewPolicyError::Canonical)?;
    policy.remove("format");
    let mut dependencies = policy
        .remove("dependencies")
        .ok_or(ReviewPolicyError::Canonical)?;
    let mut identity = policy
        .remove("identity")
        .ok_or(ReviewPolicyError::Canonical)?;
    for member in ["id", "version"] {
        policy.insert(member.to_owned(), identity[member].take());
    }
    policy.remove("label");
    let mut policy = Value::Object(policy);
    for stage in objects(&mut policy, "stages") {
        stage.remove("label");
    }
    for outcome in objects(&mut policy, "outcomes") {
        clear_text(outcome, "label");
    }
    for rule in objects(&mut policy, "routing") {
        rule.remove("label");
        clear_text(rule, "because");
    }
    for named in ["queues", "teams", "taskTemplates"] {
        for item in objects(&mut dependencies, named) {
            clear_text(item, "label");
        }
    }
    for clock in objects(&mut dependencies, "clocks") {
        if let Some(steps) = clock.get_mut("steps").and_then(Value::as_array_mut) {
            for step in steps.iter_mut().filter_map(Value::as_object_mut) {
                clear_text(step, "because");
            }
        }
    }
    for profile in objects(&mut dependencies, "accessProfiles") {
        profile.remove("label");
        profile.remove("description");
    }
    if let Some(provider) = dependencies
        .get_mut("contextProvider")
        .and_then(Value::as_object_mut)
    {
        provider.remove("description");
    }
    let value = json!({"schema":format,"policy":policy,"dependencies":dependencies});
    let bytes = registry_platform_canonical_json::canonicalize_json(&value)
        .map_err(|_| ReviewPolicyError::Canonical)?;
    Ok(ContentDigest::for_bytes(&bytes))
}

fn objects<'a>(
    parent: &'a mut Value,
    member: &str,
) -> impl Iterator<Item = &'a mut serde_json::Map<String, Value>> {
    parent
        .get_mut(member)
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object_mut)
}

/// Empty a text member that is always written, keeping it present.
fn clear_text(object: &mut serde_json::Map<String, Value>, member: &str) {
    if let Some(text) = object.get_mut(member) {
        *text = Value::String(String::new());
    }
}

fn check_encoding_bound(document: &Value) -> Result<(), ReviewPolicyError> {
    let bytes = registry_platform_canonical_json::canonicalize_json(document)
        .map_err(|_| ReviewPolicyError::Canonical)?;
    if bytes.len() > MAXIMUM_REVIEW_POLICY_CLOSURE_BYTES {
        return Err(ReviewPolicyError::ClosureSize);
    }
    Ok(())
}

/// What a reader error says about the closure, without quoting any value the
/// closure holds.
fn unreadable_detail(error: &serde_json::Error) -> String {
    let text = error.to_string();
    let detail = text.split(", expected").next().unwrap_or_default();
    if detail.starts_with("unknown field `") || detail.starts_with("missing field `") {
        detail.chars().take(160).collect()
    } else {
        "a value it cannot interpret".to_owned()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewPolicyIdentity {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    pub version: String,
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Digest"))]
    pub digest: ReviewPolicyDigest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewPolicyClosure {
    /// The form this closure is stored in. Absent names the first form.
    #[serde(default, skip_serializing_if = "ReviewPolicyClosureFormat::is_unnamed")]
    pub format: ReviewPolicyClosureFormat,
    #[serde(default, skip_serializing_if = "ReviewResubmissionPolicy::is_default")]
    pub resubmission: ReviewResubmissionPolicy,
    /// Inputs whose correction alone lets a resumed review carry the earlier
    /// stages' approvals. Absent or empty means no input is correctable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Vec<registry_platform_yaml::LocalId>",
            length(max = MAXIMUM_CORRECTABLE_INPUTS),
            extend("uniqueItems" = true)
        )
    )]
    pub correctable: Vec<String>,
    /// Independent answer policy IDs and exact result constraints.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "required_answers::read_requirements"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "required_review_answers_schema")
    )]
    pub required_answers: BTreeMap<String, RequiredReviewAnswer>,
    /// Independently checked singleton or complete relationship findings.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "answer_roles::read_roles"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "review_answer_roles_schema")
    )]
    pub answer_roles: BTreeMap<String, ReviewAnswerRole>,
    pub dependencies: crate::ReviewPolicyDependencies,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub identity: ReviewPolicyIdentity,
    pub purpose: ReviewPurpose,
    pub context: crate::ReviewContextPolicy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routing: Vec<crate::RoutingRule>,
    pub stages: Vec<ReviewStagePolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clocks: Vec<String>,
    pub retention: ReviewRetentionPolicy,
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "office::office_display_schema")
    )]
    pub display_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outcomes: Vec<ReviewOutcomePolicy>,
}

impl ReviewPolicyClosure {
    fn has_compatible_requirements(&self) -> bool {
        if !self.answer_roles.is_empty() {
            self.format == ReviewPolicyClosureFormat::V6 && self.as_policy().check().is_ok()
        } else if self.display_schema.get(OFFICE_CONTROLS).is_some() {
            self.format == ReviewPolicyClosureFormat::V5 && self.as_policy().check().is_ok()
        } else if self.as_policy().requires_form_contract() {
            self.format == ReviewPolicyClosureFormat::V4
        } else if self.required_answers.is_empty() {
            matches!(
                self.format,
                ReviewPolicyClosureFormat::V1 | ReviewPolicyClosureFormat::V2
            )
        } else {
            self.format == ReviewPolicyClosureFormat::V3
        }
    }

    pub fn binding(&self) -> PolicyBinding {
        PolicyBinding {
            id: self.identity.id.clone(),
            version: self.identity.version.clone(),
            digest: self.identity.digest.clone(),
        }
    }

    /// Read a closure exactly as it is stored.
    ///
    /// The digest is taken over the document, and the document is read
    /// strictly. A member this release does not know could be a control such
    /// as `excludeInitiator`, so it is refused and never ignored.
    pub fn from_stored(document: &Value) -> Result<Self, StoredClosureError> {
        if let Some(format) = document.get("format") {
            if serde_json::from_value::<ReviewPolicyClosureFormat>(format.clone()).is_err() {
                let name: String = format
                    .as_str()
                    .unwrap_or("without a name")
                    .chars()
                    .filter(|character| !character.is_control())
                    .take(128)
                    .collect();
                return Err(StoredClosureError::UnknownFormat(name));
            }
        }
        let closure: Self = serde_json::from_value(document.clone())
            .map_err(|error| StoredClosureError::Unreadable(unreadable_detail(&error)))?;
        check_encoding_bound(document)
            .map_err(|error| StoredClosureError::Unreadable(error.to_string()))?;
        if !closure.has_compatible_requirements() {
            return Err(StoredClosureError::Unreadable(
                "inconsistent form or answer requirements".into(),
            ));
        }
        match closure_digest(closure.format, document) {
            Ok(digest) if digest == closure.identity.digest => Ok(closure),
            _ => Err(StoredClosureError::DigestMismatch),
        }
    }

    /// Verify a closure this process holds as a value, such as one a service
    /// answered. A stored closure is read with [`Self::from_stored`] instead.
    pub fn verify(&self) -> Result<(), ReviewPolicyError> {
        let document = serde_json::to_value(self).map_err(|_| ReviewPolicyError::Canonical)?;
        check_encoding_bound(&document)?;
        self.as_policy().check()?;
        if !self.has_compatible_requirements() {
            return Err(ReviewPolicyError::Dependencies);
        }
        if closure_digest(self.format, &document)? != self.identity.digest {
            return Err(ReviewPolicyError::DigestMismatch);
        }
        Ok(())
    }

    pub fn validate_display(&self, display: &Value) -> Result<(), ReviewDecisionValidationError> {
        validate_display(&self.display_schema, display)?;
        Ok(())
    }

    /// The file this policy's result may name, or none for a policy without
    /// one.
    #[must_use]
    pub fn result_file(&self) -> Option<ResultFileRule> {
        declared_result_file(self.result_schema.as_ref())
    }

    /// The file a case under this policy may show the person who holds it, or
    /// none for a policy without one.
    #[must_use]
    pub fn shown_file(&self) -> Option<ResultFileRule> {
        declared_result_file(Some(&self.display_schema))
    }

    /// Every file slot accepted on this policy.
    pub fn result_files(&self) -> Vec<ResultFileRule> {
        declared_result_files(self.result_schema.as_ref())
    }

    /// Every display file slot permitted for an authorized task holder.
    pub fn shown_files(&self) -> Vec<ResultFileRule> {
        declared_result_files(Some(&self.display_schema))
    }

    /// Whether cases under this policy hold or show a file.
    #[must_use]
    pub fn uses_files(&self) -> bool {
        !self.result_files().is_empty()
            || !self.shown_files().is_empty()
            || office::uses_files(&self.display_schema)
    }

    /// Check the constraints of a review that a producer submits. A choice the
    /// declared `format` refuses is refused here, because nobody could answer
    /// with it.
    pub fn validate_result_constraints(
        &self,
        constraints: &Value,
    ) -> Result<(), ReviewDecisionValidationError> {
        validate_result_constraints(self.result_schema.as_ref(), constraints, true)?;
        Ok(())
    }

    /// Check the exact release against the frozen approval outcome. The
    /// producer does not choose whether this outcome carries a result.
    pub fn validate_approval(
        &self,
        outcome: &str,
        public_reason: Option<&str>,
        result: Option<&Value>,
        constraints: Option<&Value>,
    ) -> Result<(), ReviewDecisionValidationError> {
        if self.purpose != ReviewPurpose::Approval
            || !self.outcomes.iter().any(|choice| {
                choice.id == outcome
                    && choice.settlement == ReviewOutcomeSettlement::Approved
                    && (!choice.result_required || self.format.supports_forms())
            })
        {
            return Err(ReviewValidationError::new(
                "$.outcome",
                ReviewValidationReason::OutcomeNotDeclared,
            )
            .into());
        }
        self.validate_outcome(outcome, None, public_reason, result, constraints)
    }

    fn validate_outcome(
        &self,
        outcome: &str,
        reason: Option<&str>,
        public_reason: Option<&str>,
        result: Option<&Value>,
        constraints: Option<&Value>,
    ) -> Result<(), ReviewDecisionValidationError> {
        let outcome_policy = self
            .outcomes
            .iter()
            .find(|candidate| candidate.id == outcome)
            .ok_or_else(|| {
                ReviewValidationError::new("$.outcome", ReviewValidationReason::OutcomeNotDeclared)
            })?;
        // Length comes first so an oversized reason names the bound.
        if reason.is_some_and(|reason| reason.len() > MAXIMUM_REVIEW_REASON_BYTES) {
            return Err(ReviewValidationError::new(
                "$.reason",
                ReviewValidationReason::MaximumBytesExceeded,
            )
            .into());
        }
        if reason.is_some_and(|reason| !bounded_text(reason, MAXIMUM_REVIEW_REASON_BYTES)) {
            return Err(ReviewValidationError::new(
                "$.reason",
                ReviewValidationReason::TextInvalid,
            )
            .into());
        }
        if outcome_policy.reason_required && reason.is_none_or(|reason| reason.trim().is_empty()) {
            return Err(ReviewValidationError::new(
                "$.reason",
                ReviewValidationReason::ReasonRequired,
            )
            .into());
        }
        Self::validate_public_reason(outcome_policy, public_reason)?;
        if outcome_policy.settlement == ReviewOutcomeSettlement::ChangesRequested {
            if let Some(policy) = self.formal_return() {
                let value = result.ok_or_else(|| {
                    ReviewValidationError::new(RESULT_PATH, ReviewValidationReason::ResultRequired)
                })?;
                policy.read_corrections(value)?;
                return Ok(());
            }
        }
        if result.is_some()
            && outcome_policy.settlement == ReviewOutcomeSettlement::Approved
            && (!outcome_policy.result_required || !self.format.supports_forms())
        {
            return Err(ReviewValidationError::new(
                RESULT_PATH,
                ReviewValidationReason::ResultNotDeclared,
            )
            .into());
        }
        match (result, self.result_schema.as_ref()) {
            (Some(result), Some(schema)) => {
                validate_result(schema, result)?;
                if let Some(constraints) = constraints {
                    validate_result_narrowing(constraints, result)?;
                }
            }
            (Some(_), None) => {
                return Err(ReviewValidationError::new(
                    RESULT_PATH,
                    ReviewValidationReason::ResultNotDeclared,
                )
                .into());
            }
            (None, Some(_)) if outcome_policy.result_required => {
                return Err(ReviewValidationError::new(
                    RESULT_PATH,
                    ReviewValidationReason::ResultRequired,
                )
                .into());
            }
            (None, _) => {}
        }
        Ok(())
    }

    fn validate_public_reason(
        outcome_policy: &ReviewOutcomePolicy,
        public_reason: Option<&str>,
    ) -> Result<(), ReviewDecisionValidationError> {
        if public_reason.is_some_and(|text| text.len() > MAXIMUM_PUBLIC_REASON_BYTES) {
            return Err(ReviewValidationError::new(
                PUBLIC_REASON_PATH,
                ReviewValidationReason::MaximumBytesExceeded,
            )
            .into());
        }
        if public_reason.is_some_and(|text| check_public_reason(text).is_err()) {
            return Err(ReviewValidationError::new(
                PUBLIC_REASON_PATH,
                ReviewValidationReason::TextInvalid,
            )
            .into());
        }
        if let (Some(text), Some(maximum)) =
            (public_reason, outcome_policy.maximum_public_reason_length)
        {
            if text.chars().count() > maximum as usize {
                return Err(ReviewValidationError::new(
                    PUBLIC_REASON_PATH,
                    ReviewValidationReason::ConstraintViolated,
                )
                .into());
            }
        }
        match (outcome_policy.public_reason, public_reason) {
            (ReviewPublicReasonRule::Required, None) => {
                return Err(ReviewValidationError::new(
                    PUBLIC_REASON_PATH,
                    ReviewValidationReason::PublicReasonRequired,
                )
                .into());
            }
            (ReviewPublicReasonRule::None, Some(_)) => {
                return Err(ReviewValidationError::new(
                    PUBLIC_REASON_PATH,
                    ReviewValidationReason::PublicReasonNotDeclared,
                )
                .into());
            }
            _ => {}
        }
        Ok(())
    }

    fn as_policy(&self) -> ReviewPolicy {
        ReviewPolicy {
            resubmission: self.resubmission,
            correctable: self.correctable.clone(),
            required_answers: self.required_answers.clone(),
            answer_roles: self.answer_roles.clone(),
            id: self.identity.id.clone(),
            label: self.label.clone(),
            version: self.identity.version.clone(),
            purpose: self.purpose,
            context: self.context.clone(),
            routing: self.routing.clone(),
            stages: self.stages.clone(),
            clocks: self.clocks.clone(),
            retention: self.retention.clone(),
            display_schema: self.display_schema.clone(),
            result_schema: self.result_schema.clone(),
            outcomes: self.outcomes.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewTaskState {
    Open,
    Held { holder: IssuerPrincipal },
    Decided,
}

/// Select active review tasks by their current holder. Selection never grants
/// reviewer eligibility or source authority.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewTaskOwnership {
    AssignedToMe,
    Unclaimed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewDecisionType {
    Approve,
    Reject,
    ChangesRequested,
    Answer,
}

/// A retained decision, interpreted under the task's pinned policy and released
/// through an own receipt or the explicit audited accountability read.
/// Private reasons and structured producer result data are never included.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewDecisionReceipt {
    pub policy: crate::PolicyBinding,
    pub decision: ReviewDecisionType,
    /// The policy outcome the decision selected; every decision names one.
    pub outcome: String,
    /// The configured label from the decision's immutable pinned policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_label: Option<String>,
    pub decided_at: DateTime<Utc>,
}

/// A current caller's retained decision reference, without context or reason.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnReviewDecision {
    pub task_id: Uuid,
    pub request_id: Uuid,
    pub queue: String,
    pub requester_reference: String,
    /// Optional static title supplied by the producer at submission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub title: Option<String>,
    pub decision_receipt: ReviewDecisionReceipt,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnReviewDecisionPage {
    pub items: Vec<OwnReviewDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Uuid>,
    pub status: crate::PageStatus,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewTask {
    pub subject: SubjectBinding,
    pub requester_reference: String,
    /// Optional static title supplied by the producer at submission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub title: Option<String>,
    /// When Casework received the review request.
    pub received_at: DateTime<Utc>,
    /// When the producer says the application was first submitted. A revision
    /// keeps it, so it can be earlier than `receivedAt`. Lists of work put the
    /// earliest of these first, or of `receivedAt` when it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "DateTime<Utc>"))]
    pub first_submitted_at: Option<DateTime<Utc>>,
    pub deadline_at: Option<DateTime<Utc>>,
    /// When this task was opened.
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_reference: Option<String>,
    pub task_id: Uuid,
    pub request_id: Uuid,
    pub stage_index: u16,
    pub stage_id: String,
    pub queue: String,
    pub revision: i64,
    pub eligible_profiles: Vec<String>,
    pub state: ReviewTaskState,
    /// True when the effective caller's issuer and subject match the current holder.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(!default))]
    pub held_by_caller: bool,
    /// Bounded notice about unavailable cover or too few distinct approvers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "crate::StaffingDiagnostic"))]
    pub staffing_diagnostic: Option<crate::StaffingDiagnostic>,
    /// Whether the current caller recorded this task's decision. Present only
    /// on a single decided-task read, so a reviewer whose decide response was
    /// lost can confirm the outcome without learning who else decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by_caller: Option<bool>,
    /// Present only on a single decided-task read when `decidedByCaller` is
    /// true. Current task eligibility, membership, and result retention still
    /// apply. The receipt contains only Casework-owned decision state; source
    /// context remains subject to the source's current disclosure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_receipt: Option<ReviewDecisionReceipt>,
    /// An ask is waiting for the applicant, answered, or expired. The marker stays with the task
    /// through release and reassignment and clears when the task is decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<ReviewTaskMarker>,
    /// Party messages on the source's thread that no office reader has read
    /// yet, as the caller's own source read returned it for this list. Present
    /// only when positive. Computed for each read and never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread_messages: Option<u32>,
}

impl ReviewTask {
    /// What orders a list of work: the first submission, or the receipt when
    /// the producer gave none.
    #[must_use]
    pub fn waiting_since(&self) -> DateTime<Utc> {
        self.first_submitted_at.unwrap_or(self.received_at)
    }
}

/// What an ask of the applicant means for the task that made it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewTaskMarker {
    Waiting,
    Answered,
    Expired,
}

impl ReviewTaskMarker {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Answered => "answered",
            Self::Expired => "expired",
        }
    }
}

/// A reviewer's ask of the applicant, sent by the task holder.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewTaskAskRequest {
    #[cfg_attr(
        feature = "schema",
        schemars(
            length(min = 1, max = MAXIMUM_PUBLIC_REASON_BYTES),
            extend("x-maximum-utf8-bytes" = MAXIMUM_PUBLIC_REASON_BYTES)
        )
    )]
    pub text: String,
    #[cfg_attr(
        feature = "schema",
        schemars(length(max = registry_review_protocol::MAXIMUM_ASK_WANTS))
    )]
    pub wants: Vec<registry_review_protocol::ReviewAskWant>,
}

impl ReviewTaskAskRequest {
    /// The text is plain and bounded like a public reason. The wants are
    /// distinct and at most the protocol's bound.
    pub fn check(&self) -> Result<(), registry_review_protocol::ProtocolError> {
        check_public_reason(&self.text)?;
        let distinct = self
            .wants
            .iter()
            .enumerate()
            .all(|(index, want)| !self.wants[..index].contains(want));
        if self.wants.len() > registry_review_protocol::MAXIMUM_ASK_WANTS || !distinct {
            return Err(registry_review_protocol::ProtocolError::AskWants);
        }
        Ok(())
    }
}

/// The ask a holder opened and the task as it now stands.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewTaskAsked {
    pub task: ReviewTask,
    pub ask: registry_review_protocol::ReviewAsk,
}

/// An ask as a reviewer reads it in the task context.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewContextAsk {
    pub ask_id: Uuid,
    /// The task that asked.
    pub task_id: Uuid,
    pub text: String,
    pub wants: Vec<registry_review_protocol::ReviewAskWant>,
    pub asked_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<DateTime<Utc>>,
    pub state: registry_review_protocol::ReviewAskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_at: Option<DateTime<Utc>>,
    /// Live source content. Casework retains only its own answer notification time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<crate::ReviewContextAnswer>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewTaskPage {
    pub items: Vec<ReviewTask>,
    /// Pass unchanged with the same caller, profiles and filters. A cursor
    /// after an undisclosed candidate is an opaque expiring scan checkpoint,
    /// not a task identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Uuid>,
    /// Whether the page stopped early: `budget-exhausted` when the source-read
    /// budget, candidate scan, or page deadline ran out before the page
    /// filled, and `source-unavailable` when a bound source did not answer in
    /// time. Either comes with a `nextCursor` to continue from. The work list
    /// uses `budget-exhausted` for both and leaves no gap: its cases run from
    /// the start of the page to the point where `nextCursor` goes on.
    pub status: crate::PageStatus,
}

/// Operational discovery for a current supervisor of the task's serving team.
/// This reference grants neither review eligibility nor access to task content.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum SupervisoryReviewTaskState {
    Open,
    Held,
    Decided,
}

/// A task reference without reviewer identity, content, or decision data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupervisoryReviewTask {
    pub task_id: Uuid,
    pub request_id: Uuid,
    pub queue: String,
    pub revision: i64,
    pub state: SupervisoryReviewTaskState,
    /// Bounded staffing status without holder or absence identities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "crate::StaffingDiagnostic"))]
    pub staffing_diagnostic: Option<crate::StaffingDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accountability_event_id: Option<Uuid>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupervisoryReviewTaskPage {
    pub items: Vec<SupervisoryReviewTask>,
    /// Pass unchanged with the same caller, profiles and filters (queue,
    /// requestId and state). A cursor after an undisclosed candidate is an
    /// opaque expiring scan checkpoint, not a task identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Uuid>,
    pub status: crate::PageStatus,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewSourceBindingStatus {
    Current,
    BindingChanged,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewSourceProjection {
    pub binding: SubjectBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_reference: Option<String>,
    #[serde(default)]
    /// Exact source values from the current human caller's read, limited by
    /// the authored source context projection and the pinned kind schema.
    pub display: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ReviewTaskContextData {
    Submitted {
        snapshot: Value,
    },
    CurrentSource {
        reference: String,
        binding_status: ReviewSourceBindingStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        projection: Option<ReviewSourceProjection>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedReviewForm {
    pub outcome: String,
    #[cfg_attr(feature="schema",schemars(with="serde_json::Map<String,Value>",extend("x-maximum-canonical-bytes"=MAXIMUM_REVIEW_RESULT_BYTES)))]
    pub result: Value,
}

impl SignedReviewForm {
    /// Verify a pending countersignature against the exact frozen form.
    pub fn check(&self, policy: &ReviewPolicyClosure, constraints: Option<&Value>) -> bool {
        policy.format.supports_forms()
            && policy.purpose == ReviewPurpose::Approval
            && policy.outcomes.iter().any(|o| {
                o.id == self.outcome
                    && o.settlement == ReviewOutcomeSettlement::Approved
                    && o.result_required
            })
            && policy
                .result_schema
                .as_ref()
                .is_some_and(|schema| validate_result(schema, &self.result).is_ok())
            && constraints.is_none_or(|n| validate_result_narrowing(n, &self.result).is_ok())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewTaskContext {
    /// Owner-checked findings by role, only for the current decision holder.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub findings: BTreeMap<String, Vec<ReviewFinding>>,
    /// Only the active task holder in this stage receives the exact form
    /// already signed. Neither the prior reviewer's identity nor private
    /// notes are part of this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_form: Option<SignedReviewForm>,
    pub task_id: Uuid,
    pub request_id: Uuid,
    pub subject: SubjectBinding,
    pub requester_reference: String,
    /// Optional static title supplied by the producer at submission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub title: Option<String>,
    pub policy: PolicyBinding,
    /// The frozen policy. Absent only for a settled review whose policy this
    /// release cannot read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "ReviewPolicyClosure"))]
    pub policy_closure: Option<ReviewPolicyClosure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_constraints: Option<Value>,
    pub context: ReviewTaskContextData,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub additional_forms: BTreeMap<String, String>,
    /// The asks of the applicant on this request, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asks: Vec<ReviewContextAsk>,
    /// The source's live message thread with the applicant, as the source
    /// served it to this reviewer. Casework stores none of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<SourceMessageThread>"))]
    pub messages: Option<Value>,
}

/// The published shape of a source's message thread. Casework passes the
/// thread through as the source served it; this type only describes it.
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(dead_code)]
struct SourceMessageThread {
    count: u16,
    unread: u16,
    #[schemars(with = "Option<chrono::DateTime<chrono::Utc>>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_sent_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    items: Option<Vec<SourceMessage>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    links: Option<BTreeMap<String, SourceMessageLink>>,
}

/// One message as the source serves it: plain text, never markup.
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(dead_code)]
struct SourceMessage {
    id: Uuid,
    from: SourceMessageSide,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    party_role: Option<SourceMessagePartyRole>,
    mine: bool,
    #[schemars(with = "chrono::DateTime<chrono::Utc>")]
    sent_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[allow(dead_code)]
enum SourceMessageSide {
    Party,
    Official,
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[allow(dead_code)]
enum SourceMessagePartyRole {
    Owner,
    Subject,
}

/// A thread command the reviewer follows with their own source token.
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(dead_code)]
struct SourceMessageLink {
    method: String,
    path: String,
    access_profile: String,
    operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    if_match: Option<String>,
    availability: Option<SourceMessageAvailability>,
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(dead_code)]
struct SourceMessageAvailability {
    available: bool,
    observed_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewHistoryPage {
    pub items: Vec<ReviewHistoryEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Uuid>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewTaskDraftInput {
    pub body: Value,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewTaskDraft {
    pub task_id: Uuid,
    pub author: IssuerPrincipal,
    pub body: Value,
    pub revision: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewHistoryAudience {
    Reviewers,
    Requester,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewNoteRequest {
    pub audience: ReviewHistoryAudience,
    pub note: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewHistoryEntry {
    pub event_id: Uuid,
    pub request_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<Uuid>,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_ref: Option<String>,
    #[serde(default)]
    pub detail: Value,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAccountabilityRecord {
    pub event_id: Uuid,
    pub request_id: Uuid,
    pub task_id: Uuid,
    pub actor_ref: String,
    pub actor: IssuerPrincipal,
    pub profile_id: String,
    pub decision: String,
    /// Unavailable for legacy selections no longer retained when upgraded.
    /// New selections are retained through the accountability window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_receipt: Option<ReviewDecisionReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_digest: Option<String>,
    pub occurred_at: DateTime<Utc>,
    pub retained_until: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewClockState {
    Running,
    Paused,
    Completed,
    Cancelled,
    SourceFactsMissing,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewClockOccurrence {
    pub clock_occurrence_id: Uuid,
    pub clock_id: String,
    pub request_id: Uuid,
    pub correlation: ReviewClockCorrelation,
    pub state: ReviewClockState,
    pub policy_digest: ContentDigest,
    pub anchor_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_risk_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
}

/// A reviewer's decision. Every decision names a declared outcome. A missing
/// `outcome` reads as empty so the policy check refuses it with the outcomes
/// the policy declares for that decision, rather than as an unreadable body;
/// the published schema still requires the field.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = require_decision_outcome))]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum DecisionKind {
    /// A payload-free approval of a declared outcome.
    Approve {
        #[serde(default)]
        outcome: String,
        #[serde(
            default,
            rename = "publicReason",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(feature="schema",schemars(length(min=1,max=MAXIMUM_PUBLIC_REASON_BYTES),extend("x-maximum-utf8-bytes"=MAXIMUM_PUBLIC_REASON_BYTES)))]
        public_reason: Option<String>,
    },
    /// An opt-in outcome requiring every approver to sign the same form.
    ApproveForm {
        #[serde(default)]
        outcome: String,
        #[serde(
            default,
            rename = "publicReason",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(feature="schema",schemars(length(min=1,max=MAXIMUM_PUBLIC_REASON_BYTES),extend("x-maximum-utf8-bytes"=MAXIMUM_PUBLIC_REASON_BYTES)))]
        public_reason: Option<String>,
        #[cfg_attr(feature="schema",schemars(with="serde_json::Map<String,Value>",extend("x-maximum-canonical-bytes"=MAXIMUM_REVIEW_RESULT_BYTES)))]
        result: Value,
    },
    Reject {
        #[serde(default)]
        outcome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(
            default,
            rename = "publicReason",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(feature="schema",schemars(length(min=1,max=MAXIMUM_PUBLIC_REASON_BYTES),extend("x-maximum-utf8-bytes"=MAXIMUM_PUBLIC_REASON_BYTES)))]
        public_reason: Option<String>,
        #[serde(
            default,
            deserialize_with = "deserialize_present_value",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(feature="schema",schemars(with="serde_json::Map<String,Value>",extend("x-maximum-canonical-bytes"=MAXIMUM_REVIEW_RESULT_BYTES)))]
        result: Option<Value>,
    },
    ChangesRequested {
        #[serde(default)]
        outcome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(
            default,
            rename = "publicReason",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(feature="schema",schemars(length(min=1,max=MAXIMUM_PUBLIC_REASON_BYTES),extend("x-maximum-utf8-bytes"=MAXIMUM_PUBLIC_REASON_BYTES)))]
        public_reason: Option<String>,
        #[serde(
            default,
            deserialize_with = "deserialize_present_value",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(feature="schema",schemars(with="serde_json::Map<String,Value>",extend("x-maximum-canonical-bytes"=MAXIMUM_REVIEW_RESULT_BYTES)))]
        result: Option<Value>,
    },
    Answer {
        #[serde(default)]
        outcome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(
            default,
            rename = "publicReason",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(feature="schema",schemars(length(min=1,max=MAXIMUM_PUBLIC_REASON_BYTES),extend("x-maximum-utf8-bytes"=MAXIMUM_PUBLIC_REASON_BYTES)))]
        public_reason: Option<String>,
        #[serde(
            default,
            deserialize_with = "deserialize_present_value",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(feature="schema",schemars(with="serde_json::Map<String,Value>",extend("x-maximum-canonical-bytes"=MAXIMUM_REVIEW_RESULT_BYTES)))]
        result: Option<Value>,
    },
}

/// Lists `outcome` as required in every decision variant of the published
/// schema, which `#[serde(default)]` would otherwise mark optional, and drops
/// the empty default that attribute would otherwise publish.
#[cfg(feature = "schema")]
fn require_decision_outcome(schema: &mut schemars::Schema) {
    let Some(variants) = schema
        .get_mut("oneOf")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for variant in variants {
        let Some(variant) = variant.as_object_mut() else {
            continue;
        };
        if let Some(outcome) = variant
            .get_mut("properties")
            .and_then(|properties| properties.get_mut("outcome"))
            .and_then(serde_json::Value::as_object_mut)
        {
            outcome.remove("default");
        }
        let required = variant
            .entry("required")
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if let Some(required) = required.as_array_mut() {
            if !required.iter().any(|name| name == "outcome") {
                required.push(serde_json::Value::from("outcome"));
            }
        }
    }
}

/// Preserve an explicitly present JSON `null` so semantic validation can
/// reject it as a non-object instead of treating it like an omitted field.
fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Decision {
    pub task_id: Uuid,
    pub request_id: Uuid,
    pub stage_id: String,
    pub reviewer: IssuerPrincipal,
    pub profile_id: String,
    pub decision: DecisionKind,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ReviewSettlement {
    Approved {
        outcome: String,
        #[serde(
            default,
            rename = "publicReason",
            skip_serializing_if = "Option::is_none"
        )]
        public_reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
    },
    Rejected {
        outcome: String,
        #[serde(
            default,
            rename = "publicReason",
            skip_serializing_if = "Option::is_none"
        )]
        public_reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
    },
    ChangesRequested {
        outcome: String,
        #[serde(
            default,
            rename = "publicReason",
            skip_serializing_if = "Option::is_none"
        )]
        public_reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
    },
    Answered {
        outcome: String,
        #[serde(
            default,
            rename = "publicReason",
            skip_serializing_if = "Option::is_none"
        )]
        public_reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
    },
}

impl ReviewSettlement {
    #[must_use]
    pub fn result_status(&self) -> ReviewResultStatus {
        match self {
            Self::Approved { .. } => ReviewResultStatus::Approved,
            Self::Rejected { .. } => ReviewResultStatus::Rejected,
            Self::ChangesRequested { .. } => ReviewResultStatus::ChangesRequested,
            Self::Answered { .. } => ReviewResultStatus::Answered,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewProgress {
    pub request_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator: Option<IssuerPrincipal>,
    pub active_stage: u16,
    #[serde(default)]
    pub decisions: Vec<Decision>,
    /// Reviewers who decided a stage, up to and including the returning stage,
    /// of the earlier rounds a resumed request continues. Each counts as a
    /// previous-stage reviewer of every stage of this request above the stage
    /// they decided.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_stage_reviewers: Vec<PriorStageReviewer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_constraints: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement: Option<ReviewSettlement>,
}

/// A reviewer of an earlier round and the lowest stage index they decided in
/// it. Earlier rounds' indices are compared with the resumed request's stages.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PriorStageReviewer {
    pub reviewer: IssuerPrincipal,
    pub stage_index: u16,
}

impl ReviewProgress {
    pub fn new(
        request_id: Uuid,
        initiator: Option<IssuerPrincipal>,
        result_constraints: Option<Value>,
        policy: &ReviewPolicyClosure,
    ) -> Result<Self, ReviewDecisionValidationError> {
        if let Some(constraints) = &result_constraints {
            // These constraints were accepted when the review was submitted,
            // perhaps by a release that did not check formats. The other
            // choices stay usable, and the answer itself is still checked
            // against its format.
            validate_result_constraints(policy.result_schema.as_ref(), constraints, false)?;
        }
        Ok(Self {
            request_id,
            initiator,
            active_stage: 0,
            decisions: Vec::new(),
            prior_stage_reviewers: Vec::new(),
            result_constraints,
            settlement: None,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ReviewTransition {
    Recorded {
        remaining_approvals: u16,
    },
    StageAdvanced {
        completed_stage: String,
        next_stage: String,
    },
    Settled {
        settlement: ReviewSettlement,
    },
}

/// Checks that `reviewer` currently holds a task, independent of policy
/// verification, stage matching, or any other decision validation. Both
/// [`record_review_decision`] and the store's task-fetch path call this first
/// so a non-holder is refused before any expensive policy re-verification.
pub fn check_task_holder(
    task_state: &ReviewTaskState,
    reviewer: &IssuerPrincipal,
) -> Result<(), ReviewDecisionError> {
    match task_state {
        ReviewTaskState::Open => Err(ReviewDecisionError::TaskNotHeld),
        ReviewTaskState::Held { holder } if holder == reviewer => Ok(()),
        ReviewTaskState::Held { .. } => Err(ReviewDecisionError::HolderMismatch),
        ReviewTaskState::Decided => Err(ReviewDecisionError::TaskAlreadyDecided),
    }
}

pub fn record_review_decision(
    policy: &ReviewPolicyClosure,
    progress: &mut ReviewProgress,
    task: &ReviewTask,
    decision: Decision,
) -> Result<ReviewTransition, ReviewDecisionError> {
    check_task_holder(&task.state, &decision.reviewer)?;
    if progress.settlement.is_some() {
        return Err(ReviewDecisionError::AlreadySettled);
    }
    let stage = policy
        .stages
        .get(usize::from(progress.active_stage))
        .ok_or(ReviewDecisionError::StageMismatch)?;
    if progress.request_id != task.request_id || progress.request_id != decision.request_id {
        return Err(ReviewDecisionError::RequestMismatch);
    }
    if task.stage_index != progress.active_stage
        || task.stage_id != stage.id
        || decision.stage_id != stage.id
        || decision.task_id != task.task_id
    {
        return Err(ReviewDecisionError::StageMismatch);
    }
    if !stage
        .deciding_profiles
        .iter()
        .any(|profile| profile == &decision.profile_id)
        || !task
            .eligible_profiles
            .iter()
            .any(|profile| profile == &decision.profile_id)
    {
        return Err(ReviewDecisionError::ProfileNotEligible);
    }
    if progress
        .decisions
        .iter()
        .any(|recorded| recorded.task_id == decision.task_id)
    {
        return Err(ReviewDecisionError::TaskAlreadyDecided);
    }
    if progress
        .decisions
        .iter()
        .any(|recorded| recorded.stage_id == stage.id && recorded.reviewer == decision.reviewer)
    {
        return Err(ReviewDecisionError::DuplicateReviewer);
    }
    if stage.exclude_initiator
        && progress
            .initiator
            .as_ref()
            .is_some_and(|initiator| *initiator == decision.reviewer)
    {
        return Err(ReviewDecisionError::InitiatorExcluded);
    }
    if stage.exclude_previous_stage_reviewers
        && (progress.decisions.iter().any(|recorded| {
            recorded.stage_id != stage.id && recorded.reviewer == decision.reviewer
        }) || progress.prior_stage_reviewers.iter().any(|prior| {
            prior.reviewer == decision.reviewer && prior.stage_index < progress.active_stage
        }))
    {
        return Err(ReviewDecisionError::PreviousStageReviewerExcluded);
    }

    let (expected, outcome, reason, public_reason, result) =
        match (&policy.purpose, &decision.decision) {
            (
                ReviewPurpose::Approval,
                DecisionKind::Approve {
                    outcome,
                    public_reason,
                },
            ) => (
                ReviewOutcomeSettlement::Approved,
                outcome,
                None,
                public_reason,
                None,
            ),
            (
                ReviewPurpose::Approval,
                DecisionKind::ApproveForm {
                    outcome,
                    public_reason,
                    result,
                },
            ) => (
                ReviewOutcomeSettlement::Approved,
                outcome,
                None,
                public_reason,
                Some(result),
            ),
            (
                ReviewPurpose::Approval,
                DecisionKind::Reject {
                    outcome,
                    reason,
                    public_reason,
                    result,
                },
            ) => (
                ReviewOutcomeSettlement::Rejected,
                outcome,
                reason.as_deref(),
                public_reason,
                result.as_ref(),
            ),
            (
                ReviewPurpose::Approval,
                DecisionKind::ChangesRequested {
                    outcome,
                    reason,
                    public_reason,
                    result,
                },
            ) => (
                ReviewOutcomeSettlement::ChangesRequested,
                outcome,
                reason.as_deref(),
                public_reason,
                result.as_ref(),
            ),
            (
                ReviewPurpose::Answer,
                DecisionKind::Answer {
                    outcome,
                    reason,
                    public_reason,
                    result,
                },
            ) => (
                ReviewOutcomeSettlement::Answered,
                outcome,
                reason.as_deref(),
                public_reason,
                result.as_ref(),
            ),
            _ => return Err(ReviewDecisionError::DecisionNotAllowed),
        };
    validate_outcome_choice(policy, stage, expected, outcome)?;
    policy.validate_outcome(
        outcome,
        reason,
        public_reason.as_deref(),
        result,
        progress.result_constraints.as_ref(),
    )?;
    // Agreement covers every field and the ordered, exact versioned file
    // references. An unsuccessful signature cannot change the prior votes.
    if expected == ReviewOutcomeSettlement::Approved {
        for earlier in progress
            .decisions
            .iter()
            .filter(|earlier| earlier.stage_id == stage.id)
        {
            let (chosen, signed) = match &earlier.decision {
                DecisionKind::Approve { outcome, .. } => (outcome, None),
                DecisionKind::ApproveForm {
                    outcome, result, ..
                } => (outcome, Some(result)),
                _ => continue,
            };
            if chosen != outcome {
                return Err(ReviewDecisionError::ApprovalOutcomeDiffers {
                    chosen: chosen.clone(),
                });
            }
            if signed != result {
                return Err(ReviewDecisionError::Validation(
                    ReviewValidationError::new(
                        RESULT_PATH,
                        ReviewValidationReason::ConstraintViolated,
                    )
                    .into(),
                ));
            }
        }
    }

    let (settlement, settles_on_record) = match &decision.decision {
        DecisionKind::Reject {
            outcome,
            public_reason,
            result,
            ..
        } => (
            ReviewSettlement::Rejected {
                outcome: outcome.clone(),
                public_reason: public_reason.clone(),
                result: result.clone(),
            },
            stage.negative_decisions == ReviewNegativeDecisionMode::Settle,
        ),
        DecisionKind::ChangesRequested {
            outcome,
            public_reason,
            result,
            ..
        } => (
            ReviewSettlement::ChangesRequested {
                outcome: outcome.clone(),
                public_reason: public_reason.clone(),
                result: result.clone(),
            },
            stage.negative_decisions == ReviewNegativeDecisionMode::Settle,
        ),
        DecisionKind::Answer {
            outcome,
            public_reason,
            result,
            ..
        } => (
            ReviewSettlement::Answered {
                outcome: outcome.clone(),
                public_reason: public_reason.clone(),
                result: result.clone(),
            },
            true,
        ),
        // The approval that meets the final stage's threshold settles the
        // request. Its stage's approvals agree on the outcome; its public
        // reason is the one released.
        DecisionKind::Approve { .. } | DecisionKind::ApproveForm { .. } => (
            ReviewSettlement::Approved {
                outcome: outcome.clone(),
                public_reason: public_reason.clone(),
                result: result.cloned(),
            },
            false,
        ),
    };

    progress.decisions.push(decision);
    if settles_on_record {
        progress.settlement = Some(settlement.clone());
        return Ok(ReviewTransition::Settled { settlement });
    }

    let completed_decisions = progress
        .decisions
        .iter()
        .filter(|decision| {
            decision.stage_id == stage.id
                && (stage.negative_decisions == ReviewNegativeDecisionMode::Advise
                    || matches!(
                        &decision.decision,
                        DecisionKind::Approve { .. } | DecisionKind::ApproveForm { .. }
                    ))
        })
        .count();
    let completed_decisions =
        u16::try_from(completed_decisions).expect("review decision count is policy bounded");
    if completed_decisions < stage.required_approvals {
        return Ok(ReviewTransition::Recorded {
            remaining_approvals: stage.required_approvals - completed_decisions,
        });
    }

    if usize::from(progress.active_stage) + 1 == policy.stages.len() {
        progress.settlement = Some(settlement.clone());
        Ok(ReviewTransition::Settled { settlement })
    } else {
        let completed_stage = stage.id.clone();
        progress.active_stage += 1;
        Ok(ReviewTransition::StageAdvanced {
            completed_stage,
            next_stage: policy.stages[usize::from(progress.active_stage)].id.clone(),
        })
    }
}

fn validate_outcome_choice(
    policy: &ReviewPolicyClosure,
    stage: &ReviewStagePolicy,
    expected: ReviewOutcomeSettlement,
    outcome: &str,
) -> Result<(), ReviewDecisionError> {
    let offered = policy
        .outcomes
        .iter()
        .filter(|candidate| stage.offers_outcome(&candidate.id));
    if policy
        .outcomes
        .iter()
        .find(|candidate| candidate.id == outcome)
        .is_none_or(|candidate| candidate.settlement != expected)
    {
        return Err(ReviewDecisionError::OutcomeNotAllowed {
            settlement: expected,
            declared: offered
                .filter(|candidate| candidate.settlement == expected)
                .map(|candidate| candidate.id.clone())
                .collect(),
        });
    }
    if !stage.offers_outcome(outcome) {
        let allowed = offered.map(|candidate| candidate.id.clone()).collect();
        let problem =
            ReviewValidationError::new("$.outcome", ReviewValidationReason::OutcomeNotDeclared)
                .allowing(allowed);
        return Err(ReviewDecisionValidationError::Structured(problem).into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ReviewPolicyError {
    #[error("the review policy dependencies are invalid")]
    Dependencies,
    #[error("the review policy identity is invalid")]
    Identity,
    #[error("a review policy must declare one to thirty-two ordered stages")]
    Stages,
    #[error("the final review stage cannot be advisory")]
    FinalStageAdvisory,
    #[error("stage asks require an approval policy and a due date when pausing clocks")]
    StageAsks,
    #[error("review stage identifiers, queues, or deciding profiles are invalid")]
    StageIdentity,
    #[error("review clock identifiers must be unique and bounded")]
    ClockIdentity,
    #[error(
        "correctable inputs must be unique, bounded identifiers under a resuming resubmission"
    )]
    Resubmission,
    #[error("review stage approval counts must be positive and bounded")]
    StageThreshold,
    #[error("approval policies declare an approved outcome and cannot settle with answered")]
    ApprovalOutcomes,
    #[error("answer policies require exactly one single-decision stage")]
    AnswerStages,
    #[error("answer policies can declare only answered outcomes")]
    AnswerOutcomes,
    #[error("the review retention policy is invalid")]
    Retention,
    #[error("a review display or result schema is invalid or unbounded")]
    Schema,
    #[error("the review outcomes are invalid")]
    Outcomes,
    #[error("the review policy could not be canonically encoded")]
    Canonical,
    #[error("the review policy closure exceeds the bounded canonical encoding")]
    ClosureSize,
    #[error("the review policy closure digest does not match its contents")]
    DigestMismatch,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ReviewDecisionValidationError {
    #[error(transparent)]
    Policy(#[from] ReviewPolicyError),
    #[error(transparent)]
    Structured(#[from] ReviewValidationError),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewValidationReason {
    PolicyNotAllowed,
    ReferenceInvalid,
    ObjectRequired,
    MaximumBytesExceeded,
    MaximumDepthExceeded,
    SchemaMismatch,
    OutcomeNotDeclared,
    ReasonRequired,
    TextInvalid,
    ResultNotDeclared,
    ResultRequired,
    FieldNotDeclared,
    ConstraintInvalid,
    ConstraintViolated,
    PublicReasonRequired,
    PublicReasonNotDeclared,
    ApprovalOutcomeDiffers,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewValidationError {
    pub path: String,
    pub reason: ReviewValidationReason,
    /// The declared identifiers the value at `path` may take, when the
    /// refusal can name them; empty otherwise. A boxed slice keeps client
    /// error types within the large-error size budget.
    pub allowed: Box<[String]>,
}

impl ReviewValidationError {
    pub fn new(path: impl Into<String>, reason: ReviewValidationReason) -> Self {
        Self::with_fallback(path, reason, "$.display")
    }

    fn result_error(path: impl Into<String>, reason: ReviewValidationReason) -> Self {
        Self::with_fallback(path, reason, RESULT_PATH)
    }

    fn with_fallback(
        path: impl Into<String>,
        reason: ReviewValidationReason,
        fallback: &str,
    ) -> Self {
        let path = path.into();
        Self {
            path: if path.len() <= 256 && path.bytes().all(valid_path_byte) {
                path
            } else {
                fallback.to_owned()
            },
            reason,
            allowed: Box::default(),
        }
    }

    /// Names the declared identifiers the value at `path` may take.
    pub fn allowing(mut self, allowed: Vec<String>) -> Self {
        self.allowed = allowed.into_boxed_slice();
        self
    }
}

impl fmt::Display for ReviewValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "review request validation failed at {}",
            self.path
        )?;
        if !self.allowed.is_empty() {
            write!(formatter, "; use one of: {}", self.allowed.join(", "))?;
        }
        Ok(())
    }
}

impl std::error::Error for ReviewValidationError {}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ReviewDecisionError {
    #[error(transparent)]
    Policy(#[from] ReviewPolicyError),
    #[error(transparent)]
    Validation(#[from] ReviewDecisionValidationError),
    #[error("the review request is already settled")]
    AlreadySettled,
    #[error("the task and decision do not belong to this request")]
    RequestMismatch,
    #[error("the task and decision do not belong to the active stage")]
    StageMismatch,
    #[error("the task was already decided")]
    TaskAlreadyDecided,
    #[error("the task must be held before it can be decided")]
    TaskNotHeld,
    #[error("only the task holder may decide a held task")]
    HolderMismatch,
    #[error("the selected profile is not eligible for this task and stage")]
    ProfileNotEligible,
    #[error("one person cannot decide twice in the same stage")]
    DuplicateReviewer,
    #[error("the request initiator is excluded from this stage")]
    InitiatorExcluded,
    #[error("a reviewer from an earlier stage is excluded from this stage")]
    PreviousStageReviewerExcluded,
    #[error("the decision is not valid for this review policy")]
    DecisionNotAllowed,
    #[error(
        "outcome must name a declared {} outcome of this review policy; use one of: {}",
        settlement_name(*settlement),
        declared.join(", ")
    )]
    OutcomeNotAllowed {
        settlement: ReviewOutcomeSettlement,
        declared: Vec<String>,
    },
    #[error("an earlier approval in this stage chose {chosen}, and every approval in a stage names the same outcome; approve with {chosen}, or request changes or reject")]
    ApprovalOutcomeDiffers { chosen: String },
    #[error("rejection and changes-requested reasons must be bounded non-empty text")]
    ReasonInvalid,
}

const CLOSED_SCHEMA_ACTION: &str = "Write a JSON Schema with type: object and additionalProperties: false on every object, using only local $ref.";

fn closed_schema_message() -> String {
    format!(
        "expected a closed JSON Schema 2020-12 object: type object, additionalProperties false on every object, only local $ref, at most {MAXIMUM_REVIEW_SCHEMA_BYTES} canonical bytes and {MAXIMUM_REVIEW_VALUE_DEPTH} levels deep"
    )
}

fn check_closed_object_schema(schema: &Value) -> Result<(), ReviewPolicyError> {
    let root = schema.as_object().ok_or(ReviewPolicyError::Schema)?;
    if root.get("type") != Some(&Value::String("object".to_owned()))
        || root.get("additionalProperties") != Some(&Value::Bool(false))
        || !bounded_json(schema, MAXIMUM_REVIEW_VALUE_DEPTH)
        || !schema_refs_are_local(schema)
        || !object_schemas_are_closed(schema)
        || !registry_platform_canonical_json::canonicalize_json(schema)
            .is_ok_and(|bytes| bytes.len() <= MAXIMUM_REVIEW_SCHEMA_BYTES)
        || JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .compile(schema)
            .is_err()
    {
        return Err(ReviewPolicyError::Schema);
    }
    Ok(())
}

fn check_review_json(
    value: &Value,
    path: &str,
    maximum_bytes: usize,
    object_required: bool,
) -> Result<(), ReviewValidationError> {
    if object_required && !value.is_object() {
        return Err(ReviewValidationError::new(
            path,
            ReviewValidationReason::ObjectRequired,
        ));
    }
    if !bounded_json(value, MAXIMUM_REVIEW_VALUE_DEPTH) {
        return Err(ReviewValidationError::new(
            path,
            ReviewValidationReason::MaximumDepthExceeded,
        ));
    }
    let bytes = registry_review_protocol::canonical_bytes(value).map_err(|error| {
        ReviewValidationError::new(
            path,
            match error {
                registry_review_protocol::ProtocolError::JsonComplexity => {
                    ReviewValidationReason::MaximumDepthExceeded
                }
                _ => ReviewValidationReason::SchemaMismatch,
            },
        )
    })?;
    if bytes.len() > maximum_bytes {
        return Err(ReviewValidationError::new(
            path,
            ReviewValidationReason::MaximumBytesExceeded,
        ));
    }
    Ok(())
}

impl DecisionKind {
    /// Policy-independent input bounds, safe to check before token acquisition or I/O.
    pub fn check_input(&self) -> Result<(), ReviewValidationError> {
        let (outcome, reason, public_reason, result) = match self {
            Self::Approve {
                outcome,
                public_reason,
            } => (outcome, &None, public_reason, None),
            Self::ApproveForm {
                outcome,
                public_reason,
                result,
            } => (outcome, &None, public_reason, Some(result)),
            Self::Reject {
                outcome,
                reason,
                public_reason,
                result,
            }
            | Self::ChangesRequested {
                outcome,
                reason,
                public_reason,
                result,
            }
            | Self::Answer {
                outcome,
                reason,
                public_reason,
                result,
            } => (outcome, reason, public_reason, result.as_ref()),
        };
        // A missing outcome reads as empty and is refused by the policy
        // check, which names the outcomes the policy declares.
        if !outcome.is_empty() && !bounded_text(outcome, crate::MAXIMUM_IDENTIFIER_BYTES) {
            return Err(ReviewValidationError::new(
                "$.outcome",
                ReviewValidationReason::TextInvalid,
            ));
        }
        // Length comes first so an oversized reason names the bound.
        if reason
            .as_ref()
            .is_some_and(|reason| reason.len() > MAXIMUM_REVIEW_REASON_BYTES)
        {
            return Err(ReviewValidationError::new(
                "$.reason",
                ReviewValidationReason::MaximumBytesExceeded,
            ));
        }
        if reason
            .as_ref()
            .is_some_and(|reason| !bounded_text(reason, MAXIMUM_REVIEW_REASON_BYTES))
        {
            return Err(ReviewValidationError::new(
                "$.reason",
                ReviewValidationReason::TextInvalid,
            ));
        }
        if public_reason
            .as_ref()
            .is_some_and(|text| text.len() > MAXIMUM_PUBLIC_REASON_BYTES)
        {
            return Err(ReviewValidationError::new(
                PUBLIC_REASON_PATH,
                ReviewValidationReason::MaximumBytesExceeded,
            ));
        }
        if public_reason
            .as_ref()
            .is_some_and(|text| check_public_reason(text).is_err())
        {
            return Err(ReviewValidationError::new(
                PUBLIC_REASON_PATH,
                ReviewValidationReason::TextInvalid,
            ));
        }
        if let Some(result) = result {
            check_review_json(result, RESULT_PATH, MAXIMUM_REVIEW_RESULT_BYTES, true)?;
        }
        Ok(())
    }
}

impl ReviewTaskDraftInput {
    pub fn check(&self) -> Result<(), ReviewValidationError> {
        check_review_json(&self.body, "$.body", MAXIMUM_REVIEW_DRAFT_BYTES, false)
    }
}

fn validate_display(schema: &Value, display: &Value) -> Result<(), ReviewValidationError> {
    check_review_json(display, "$.display", MAXIMUM_REVIEW_DISPLAY_BYTES, true)?;
    let compiled = JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .compile(schema)
        .map_err(|_| {
            ReviewValidationError::new("$.display", ReviewValidationReason::SchemaMismatch)
        })?;
    if let Err(errors) = compiled.validate(display) {
        let path = errors
            .into_iter()
            .next()
            .map(|error| {
                let path = error.instance_path.to_string();
                if path.is_empty() {
                    "$.display".to_owned()
                } else {
                    format!("$.display{path}")
                }
            })
            .unwrap_or_else(|| "$.display".to_owned());
        return Err(ReviewValidationError::new(
            path,
            ReviewValidationReason::SchemaMismatch,
        ));
    }
    if let Ok(rules) = result_file_rules(schema) {
        read_file_references(&rules, display).map_err(|field| {
            ReviewValidationError::new(
                result_field_path("$.display", &field),
                ReviewValidationReason::SchemaMismatch,
            )
        })?;
    }
    Ok(())
}

fn validate_result(schema: &Value, result: &Value) -> Result<(), ReviewValidationError> {
    check_review_json(result, RESULT_PATH, MAXIMUM_REVIEW_RESULT_BYTES, true)?;
    // Draft 2020-12 ignores `format` unless asked, and the producer relies on
    // a declared date being one.
    let compiled = JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .should_validate_formats(true)
        .compile(schema)
        .map_err(|_| {
            ReviewValidationError::result_error(RESULT_PATH, ReviewValidationReason::SchemaMismatch)
        })?;
    if let Err(errors) = compiled.validate(result) {
        let path = errors
            .into_iter()
            .next()
            .map(|error| {
                let path = error.instance_path.to_string();
                if path.is_empty() {
                    RESULT_PATH.to_owned()
                } else {
                    format!("{RESULT_PATH}{path}")
                }
            })
            .unwrap_or_else(|| RESULT_PATH.to_owned());
        return Err(ReviewValidationError::result_error(
            path,
            ReviewValidationReason::SchemaMismatch,
        ));
    }
    if let Ok(rules) = result_file_rules(schema) {
        read_file_references(&rules, result).map_err(|field| {
            ReviewValidationError::result_error(
                result_field_path(RESULT_PATH, &field),
                ReviewValidationReason::SchemaMismatch,
            )
        })?;
    }
    Ok(())
}

/// A requester may only narrow a kind's declared result fields. Choice values
/// must satisfy the kind schema, and bounds must remain inside its bounds.
fn validate_result_constraints(
    schema: Option<&Value>,
    constraints: &Value,
    check_formats: bool,
) -> Result<(), ReviewValidationError> {
    let schema = schema.ok_or_else(|| {
        ReviewValidationError::new(
            RESULT_CONSTRAINTS_PATH,
            ReviewValidationReason::ResultNotDeclared,
        )
    })?;
    if !constraints.is_object() {
        return Err(ReviewValidationError::new(
            RESULT_CONSTRAINTS_PATH,
            ReviewValidationReason::ObjectRequired,
        ));
    }
    if !bounded_json(constraints, MAXIMUM_REVIEW_VALUE_DEPTH) {
        return Err(ReviewValidationError::new(
            RESULT_CONSTRAINTS_PATH,
            ReviewValidationReason::MaximumDepthExceeded,
        ));
    }
    if !registry_platform_canonical_json::canonicalize_json(constraints)
        .is_ok_and(|bytes| bytes.len() <= MAXIMUM_REVIEW_RESULT_CONSTRAINTS_BYTES)
    {
        return Err(ReviewValidationError::new(
            RESULT_CONSTRAINTS_PATH,
            ReviewValidationReason::MaximumBytesExceeded,
        ));
    }
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| constraint_invalid(RESULT_CONSTRAINTS_PATH))?;
    let mut relaxed = schema.clone();
    if let Some(object) = relaxed.as_object_mut() {
        object.remove("required");
    }
    let compiled = JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .should_validate_formats(check_formats)
        .compile(&relaxed)
        .map_err(|_| constraint_invalid(RESULT_CONSTRAINTS_PATH))?;
    for (field, constraint) in constraints.as_object().expect("checked as an object above") {
        let field_path = result_field_path(RESULT_CONSTRAINTS_PATH, field);
        let subschema = properties.get(field).ok_or_else(|| {
            ReviewValidationError::new(field_path.clone(), ReviewValidationReason::FieldNotDeclared)
        })?;
        if subschema.get(RESULT_FILE_KEYWORD).is_some() {
            return Err(constraint_invalid(&field_path));
        }
        let constraint = constraint
            .as_object()
            .ok_or_else(|| constraint_invalid(&field_path))?;
        for keyword in constraint.keys() {
            if !matches!(
                keyword.as_str(),
                "enum" | "oneOf" | "minimum" | "maximum" | "minLength" | "maxLength"
            ) {
                return Err(constraint_invalid(&field_path));
            }
        }
        let has_enum = constraint.contains_key("enum");
        let has_one_of = constraint.contains_key("oneOf");
        if has_enum && has_one_of {
            return Err(constraint_invalid(&field_path));
        }
        if has_enum {
            let values = constraint["enum"]
                .as_array()
                .ok_or_else(|| constraint_invalid(&field_path))?;
            if values.is_empty() || values.len() > MAXIMUM_REVIEW_CONSTRAINT_CHOICES {
                return Err(constraint_invalid(&field_path));
            }
            for value in values {
                if !is_scalar(value) {
                    return Err(constraint_invalid(&field_path));
                }
                validate_constraint_value(&compiled, field, value)
                    .map_err(|()| constraint_invalid(&field_path))?;
            }
        }
        if has_one_of {
            let entries = constraint["oneOf"]
                .as_array()
                .ok_or_else(|| constraint_invalid(&field_path))?;
            if entries.is_empty() || entries.len() > MAXIMUM_REVIEW_CONSTRAINT_CHOICES {
                return Err(constraint_invalid(&field_path));
            }
            for entry in entries {
                let entry = entry
                    .as_object()
                    .ok_or_else(|| constraint_invalid(&field_path))?;
                let has_const = entry.contains_key("const");
                let has_title = entry.contains_key("title");
                if !has_const || entry.len() > 2 || (entry.len() == 2 && !has_title) {
                    return Err(constraint_invalid(&field_path));
                }
                let value = entry
                    .get("const")
                    .filter(|value| is_scalar(value))
                    .ok_or_else(|| constraint_invalid(&field_path))?;
                if let Some(title) = entry.get("title") {
                    let title = title
                        .as_str()
                        .ok_or_else(|| constraint_invalid(&field_path))?;
                    if title.chars().count() > MAXIMUM_REVIEW_CONSTRAINT_TITLE_CHARS
                        || title.chars().any(char::is_control)
                    {
                        return Err(ReviewValidationError::new(
                            field_path.clone(),
                            ReviewValidationReason::TextInvalid,
                        ));
                    }
                }
                validate_constraint_value(&compiled, field, value)
                    .map_err(|()| constraint_invalid(&field_path))?;
            }
        }
        check_constraint_bounds(&field_path, subschema, constraint)?;
    }
    Ok(())
}

fn check_constraint_bounds(
    field_path: &str,
    subschema: &Value,
    constraint: &serde_json::Map<String, Value>,
) -> Result<(), ReviewValidationError> {
    let declares_type = |wanted: &[&str]| {
        subschema.get("type").is_some_and(|value| match value {
            Value::String(name) => wanted.contains(&name.as_str()),
            Value::Array(names) => names
                .iter()
                .any(|name| name.as_str().is_some_and(|item| wanted.contains(&item))),
            _ => false,
        })
    };
    let minimum = constraint.get("minimum");
    let maximum = constraint.get("maximum");
    if minimum.is_some() || maximum.is_some() {
        if !declares_type(&["number", "integer"]) || !plain_inline_bounds(subschema) {
            return Err(constraint_invalid(field_path));
        }
        let minimum = minimum.filter(|value| value.is_number());
        let maximum = maximum.filter(|value| value.is_number());
        if constraint.contains_key("minimum") && minimum.is_none()
            || constraint.contains_key("maximum") && maximum.is_none()
            || minimum.zip(maximum).is_some_and(|(minimum, maximum)| {
                compare_json_numbers(minimum, maximum) == Some(Ordering::Greater)
            })
            || minimum
                .zip(subschema.get("minimum"))
                .is_some_and(|(minimum, schema_minimum)| {
                    compare_json_numbers(schema_minimum, minimum) == Some(Ordering::Greater)
                })
            || maximum
                .zip(subschema.get("maximum"))
                .is_some_and(|(maximum, schema_maximum)| {
                    compare_json_numbers(maximum, schema_maximum) == Some(Ordering::Greater)
                })
        {
            return Err(constraint_invalid(field_path));
        }
    }
    let min_length = constraint.get("minLength");
    let max_length = constraint.get("maxLength");
    if min_length.is_some() || max_length.is_some() {
        if !declares_type(&["string"]) || !plain_inline_bounds(subschema) {
            return Err(constraint_invalid(field_path));
        }
        let min_length = min_length
            .filter(|value| value.is_number())
            .and_then(Value::as_u64);
        let max_length = max_length
            .filter(|value| value.is_number())
            .and_then(Value::as_u64);
        if constraint.contains_key("minLength") && min_length.is_none()
            || constraint.contains_key("maxLength") && max_length.is_none()
            || min_length
                .zip(max_length)
                .is_some_and(|(minimum, maximum)| minimum > maximum)
            || min_length
                .zip(subschema.get("minLength").and_then(Value::as_u64))
                .is_some_and(|(minimum, schema_minimum)| schema_minimum > minimum)
            || max_length
                .zip(subschema.get("maxLength").and_then(Value::as_u64))
                .is_some_and(|(maximum, schema_maximum)| maximum > schema_maximum)
        {
            return Err(constraint_invalid(field_path));
        }
    }
    Ok(())
}

fn validate_constraint_value(compiled: &JSONSchema, field: &str, value: &Value) -> Result<(), ()> {
    let mut instance = serde_json::Map::new();
    instance.insert(field.to_owned(), value.clone());
    compiled.validate(&Value::Object(instance)).map_err(|_| ())
}

fn plain_inline_bounds(subschema: &Value) -> bool {
    subschema.as_object().is_some_and(|object| {
        !object.contains_key("$ref")
            && !object.contains_key("allOf")
            && !object.contains_key("anyOf")
            && !object.contains_key("oneOf")
    })
}

fn validate_result_narrowing(
    constraints: &Value,
    result: &Value,
) -> Result<(), ReviewValidationError> {
    let Some(fields) = constraints.as_object() else {
        return Ok(());
    };
    let result_fields = result.as_object().expect("result validated as an object");
    for (field, constraint) in fields {
        let Some(value) = result_fields.get(field) else {
            continue;
        };
        let field_path = result_field_path(RESULT_PATH, field);
        let violated = || {
            ReviewValidationError::result_error(
                field_path.clone(),
                ReviewValidationReason::ConstraintViolated,
            )
        };
        if constraint
            .get("enum")
            .and_then(Value::as_array)
            .is_some_and(|choices| {
                !choices
                    .iter()
                    .any(|allowed| constraint_value_equals(allowed, value))
            })
            || constraint
                .get("oneOf")
                .and_then(Value::as_array)
                .is_some_and(|entries| {
                    !entries
                        .iter()
                        .filter_map(|entry| entry.get("const"))
                        .any(|allowed| constraint_value_equals(allowed, value))
                })
            || constraint
                .get("minimum")
                .is_some_and(|minimum| compare_json_numbers(value, minimum) == Some(Ordering::Less))
            || constraint.get("maximum").is_some_and(|maximum| {
                compare_json_numbers(value, maximum) == Some(Ordering::Greater)
            })
            || constraint
                .get("minLength")
                .and_then(Value::as_u64)
                .is_some_and(|minimum| {
                    value
                        .as_str()
                        .is_some_and(|text| character_count(text) < minimum)
                })
            || constraint
                .get("maxLength")
                .and_then(Value::as_u64)
                .is_some_and(|maximum| {
                    value
                        .as_str()
                        .is_some_and(|text| character_count(text) > maximum)
                })
        {
            return Err(violated());
        }
    }
    Ok(())
}

fn constraint_value_equals(allowed: &Value, actual: &Value) -> bool {
    if allowed.is_number() && actual.is_number() {
        compare_json_numbers(allowed, actual) == Some(Ordering::Equal)
    } else {
        allowed == actual
    }
}

fn compare_json_numbers(left: &Value, right: &Value) -> Option<Ordering> {
    let left = decimal_parts(left.as_number()?.to_string().as_str())?;
    let right = decimal_parts(right.as_number()?.to_string().as_str())?;
    if left.negative != right.negative {
        return Some(if left.negative {
            Ordering::Less
        } else {
            Ordering::Greater
        });
    }
    let magnitude = compare_decimal_magnitude(&left, &right);
    Some(if left.negative {
        magnitude.reverse()
    } else {
        magnitude
    })
}

struct DecimalParts {
    negative: bool,
    digits: Vec<u8>,
    scale: i64,
}

fn decimal_parts(value: &str) -> Option<DecimalParts> {
    let (negative, unsigned) = value
        .strip_prefix('-')
        .map_or((false, value), |value| (true, value));
    let (coefficient, exponent) = unsigned
        .split_once(['e', 'E'])
        .map_or(Some((unsigned, 0_i64)), |(coefficient, exponent)| {
            Some((coefficient, exponent.parse().ok()?))
        })?;
    let (integer, fraction) = coefficient
        .split_once('.')
        .map_or((coefficient, ""), |(integer, fraction)| (integer, fraction));
    let combined = format!("{integer}{fraction}");
    let trimmed = combined.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some(DecimalParts {
            negative: false,
            digits: vec![b'0'],
            scale: 0,
        });
    }
    if !trimmed.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    Some(DecimalParts {
        negative,
        digits: trimmed.as_bytes().to_vec(),
        scale: exponent.checked_sub(i64::try_from(fraction.len()).ok()?)?,
    })
}

fn compare_decimal_magnitude(left: &DecimalParts, right: &DecimalParts) -> Ordering {
    let left_zero = left.digits == [b'0'];
    let right_zero = right.digits == [b'0'];
    match (left_zero, right_zero) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        (false, false) => {}
    }
    let left_extent = i64::try_from(left.digits.len())
        .unwrap_or(i64::MAX)
        .saturating_add(left.scale);
    let right_extent = i64::try_from(right.digits.len())
        .unwrap_or(i64::MAX)
        .saturating_add(right.scale);
    left_extent.cmp(&right_extent).then_with(|| {
        let width = left.digits.len().max(right.digits.len());
        (0..width)
            .map(|index| {
                left.digits
                    .get(index)
                    .copied()
                    .unwrap_or(b'0')
                    .cmp(&right.digits.get(index).copied().unwrap_or(b'0'))
            })
            .find(|ordering| *ordering != Ordering::Equal)
            .unwrap_or(Ordering::Equal)
    })
}

fn character_count(text: &str) -> u64 {
    u64::try_from(text.chars().count()).unwrap_or(u64::MAX)
}

fn is_scalar(value: &Value) -> bool {
    matches!(value, Value::Bool(_) | Value::Number(_) | Value::String(_))
}

fn result_field_path(prefix: &str, field: &str) -> String {
    if !field.bytes().all(valid_path_byte) {
        return prefix.to_owned();
    }
    let escaped_len = field.bytes().try_fold(0usize, |length, byte| {
        length.checked_add(if matches!(byte, b'/' | b'~') { 2 } else { 1 })
    });
    if escaped_len
        .and_then(|length| prefix.len().checked_add(length + 1))
        .is_none_or(|length| length > 256)
    {
        return prefix.to_owned();
    }
    let mut path = String::with_capacity(prefix.len() + escaped_len.unwrap_or_default() + 1);
    path.push_str(prefix);
    path.push('/');
    for byte in field.bytes() {
        match byte {
            b'~' => path.push_str("~0"),
            b'/' => path.push_str("~1"),
            _ => path.push(char::from(byte)),
        }
    }
    path
}

fn constraint_invalid(path: impl Into<String>) -> ReviewValidationError {
    ReviewValidationError::with_fallback(
        path,
        ReviewValidationReason::ConstraintInvalid,
        RESULT_CONSTRAINTS_PATH,
    )
}

fn bounded_json(value: &Value, maximum_depth: usize) -> bool {
    let mut pending = vec![(value, 1_usize)];
    while let Some((value, depth)) = pending.pop() {
        if depth > maximum_depth {
            return false;
        }
        match value {
            Value::Array(values) => {
                pending.extend(values.iter().map(|value| (value, depth + 1)));
            }
            Value::Object(values) => {
                pending.extend(values.values().map(|value| (value, depth + 1)));
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    true
}

fn schema_refs_are_local(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.iter().all(|(key, value)| {
            if key == "$ref" {
                value
                    .as_str()
                    .is_some_and(|reference| reference == "#" || reference.starts_with("#/"))
            } else {
                schema_refs_are_local(value)
            }
        }),
        Value::Array(values) => values.iter().all(schema_refs_are_local),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
    }
}

fn object_schemas_are_closed(value: &Value) -> bool {
    match value {
        Value::Object(object) => {
            let declares_object = object.get("type").is_some_and(|value| match value {
                Value::String(value) => value == "object",
                Value::Array(values) => values.iter().any(|value| value == "object"),
                _ => false,
            });
            let uses_object_keywords = [
                "properties",
                "patternProperties",
                "required",
                "minProperties",
                "maxProperties",
                "dependentRequired",
                "dependentSchemas",
                "propertyNames",
            ]
            .iter()
            .any(|keyword| object.contains_key(*keyword));
            let closed = if declares_object || uses_object_keywords {
                object.get("additionalProperties") == Some(&Value::Bool(false))
            } else {
                true
            };
            closed
                && object
                    .iter()
                    .all(|(keyword, value)| match keyword.as_str() {
                        "properties" | "patternProperties" | "dependentSchemas" | "$defs"
                        | "definitions" => value
                            .as_object()
                            .is_none_or(|schemas| schemas.values().all(object_schemas_are_closed)),
                        "allOf" | "anyOf" | "oneOf" | "prefixItems" => value
                            .as_array()
                            .is_none_or(|schemas| schemas.iter().all(object_schemas_are_closed)),
                        "additionalProperties"
                        | "unevaluatedProperties"
                        | "propertyNames"
                        | "contains"
                        | "items"
                        | "additionalItems"
                        | "unevaluatedItems"
                        | "not"
                        | "if"
                        | "then"
                        | "else"
                        | "contentSchema" => object_schemas_are_closed(value),
                        _ => true,
                    })
        }
        Value::Array(values) => values.iter().all(object_schemas_are_closed),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
    }
}

fn valid_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(*byte, b'-' | b'_')
        })
}

fn valid_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn bounded_text(value: &str, maximum_bytes: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= maximum_bytes
        && value.chars().all(|character| !character.is_control())
}

fn valid_path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'$' | b'.' | b'/' | b'_' | b'-' | b'~')
}

fn settlement_name(settlement: ReviewOutcomeSettlement) -> &'static str {
    match settlement {
        ReviewOutcomeSettlement::Approved => "approved",
        ReviewOutcomeSettlement::Rejected => "rejected",
        ReviewOutcomeSettlement::ChangesRequested => "changes-requested",
        ReviewOutcomeSettlement::Answered => "answered",
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "schema")]
    #[test]
    fn every_decision_variant_requires_an_outcome_with_no_default() {
        let schema = serde_json::to_value(schemars::schema_for!(DecisionKind)).unwrap();
        let variants = schema["oneOf"].as_array().unwrap();
        let mut kinds = variants
            .iter()
            .map(|variant| variant["properties"]["type"]["const"].as_str().unwrap())
            .collect::<Vec<_>>();
        kinds.sort_unstable();
        assert_eq!(
            kinds,
            [
                "answer",
                "approve",
                "approve-form",
                "changes-requested",
                "reject"
            ]
        );
        for variant in variants {
            assert!(
                variant["required"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|name| name == "outcome"),
                "{variant}"
            );
            let outcome = &variant["properties"]["outcome"];
            assert!(outcome.is_object(), "{variant}");
            assert!(outcome.get("default").is_none(), "{variant}");
        }
    }

    #[test]
    fn a_decision_receipt_names_the_outcome_its_decision_selected() {
        let policy = serde_json::json!({"id":"review","version":"1","digest":crate::ContentDigest::for_bytes(b"review")});
        let receipt = serde_json::json!({"policy":policy,"decision":"approve","outcome":"approved","outcomeLabel":"Approve","decidedAt":"2026-09-20T01:00:00Z"});
        let read: ReviewDecisionReceipt = serde_json::from_value(receipt.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), receipt);
        let mut without = receipt;
        without.as_object_mut().unwrap().remove("outcome");
        let refused = serde_json::from_value::<ReviewDecisionReceipt>(without).unwrap_err();
        assert!(
            refused.to_string().contains("missing field `outcome`"),
            "{refused}"
        );
    }

    #[test]
    fn cfg_id_1_an_identifier_follows_the_local_identifier_grammar() {
        assert!(valid_identifier("first_review-2"));
        assert!(valid_identifier(&format!("a{}", "b".repeat(63))));
        for refused in ["", "First", "1st", "_first", "first.review", "first review"] {
            assert!(!valid_identifier(refused));
        }
        assert!(!valid_identifier(&format!("a{}", "b".repeat(64))));
    }

    fn person(subject: &str) -> IssuerPrincipal {
        IssuerPrincipal {
            issuer: "https://issuer.example".to_owned(),
            subject: subject.to_owned(),
        }
    }

    fn stage(id: &str, required_approvals: u16) -> ReviewStagePolicy {
        ReviewStagePolicy {
            id: id.to_owned(),
            label: None,
            public_progress_code: None,
            queue: "review".to_owned(),
            deciding_profiles: vec!["reviewer".to_owned()],
            required_approvals,
            outcomes: None,
            negative_decisions: ReviewNegativeDecisionMode::Settle,
            asks: None,
            exclude_initiator: true,
            exclude_previous_stage_reviewers: true,
        }
    }

    fn approval_policy(stages: Vec<ReviewStagePolicy>) -> ReviewPolicy {
        ReviewPolicy {
            resubmission: ReviewResubmissionPolicy::default(),
            correctable: Vec::new(),
            required_answers: Default::default(),
            answer_roles: Default::default(),
            id: "registry-correction".to_owned(),
            label: None,
            version: "1".to_owned(),
            purpose: ReviewPurpose::Approval,
            context: crate::ReviewContextPolicy::Submitted,
            routing: vec![],
            stages,
            clocks: Vec::new(),
            retention: ReviewRetentionPolicy {
                terminal_retention_days: 90,
                accountability_retention_days: 365,
            },
            display_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["summary"],
                "properties": {"summary": {"type": "string", "maxLength": 160}}
            }),
            result_schema: None,
            outcomes: vec![
                ReviewOutcomePolicy {
                    id: "approved".to_owned(),
                    label: "Approve".to_owned(),
                    settlement: ReviewOutcomeSettlement::Approved,
                    reason_required: false,
                    public_reason: ReviewPublicReasonRule::Optional,
                    maximum_public_reason_length: None,
                    result_required: false,
                },
                ReviewOutcomePolicy {
                    id: "rejected".to_owned(),
                    label: "Reject".to_owned(),
                    settlement: ReviewOutcomeSettlement::Rejected,
                    reason_required: true,
                    public_reason: ReviewPublicReasonRule::Optional,
                    maximum_public_reason_length: None,
                    result_required: false,
                },
                ReviewOutcomePolicy {
                    id: "changes-requested".to_owned(),
                    label: "Request changes".to_owned(),
                    settlement: ReviewOutcomeSettlement::ChangesRequested,
                    reason_required: true,
                    public_reason: ReviewPublicReasonRule::Optional,
                    maximum_public_reason_length: None,
                    result_required: false,
                },
            ],
        }
    }

    fn answer_policy() -> ReviewPolicy {
        ReviewPolicy {
            resubmission: ReviewResubmissionPolicy::default(),
            correctable: Vec::new(),
            required_answers: Default::default(),
            answer_roles: Default::default(),
            id: "standalone-question".to_owned(),
            label: None,
            version: "1".to_owned(),
            purpose: ReviewPurpose::Answer,
            context: crate::ReviewContextPolicy::Submitted,
            routing: vec![],
            stages: vec![stage("answer", 1)],
            clocks: Vec::new(),
            retention: ReviewRetentionPolicy {
                terminal_retention_days: 90,
                accountability_retention_days: 365,
            },
            display_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["question"],
                "properties": {"question": {"type": "string", "maxLength": 160}}
            }),
            result_schema: Some(json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["code"],
                "properties": {"code": {"type": "integer", "minimum": 1, "maximum": 9}}
            })),
            outcomes: vec![ReviewOutcomePolicy {
                id: "approved".to_owned(),
                label: "Record answer".to_owned(),
                settlement: ReviewOutcomeSettlement::Answered,
                reason_required: false,
                public_reason: ReviewPublicReasonRule::Optional,
                maximum_public_reason_length: None,
                result_required: true,
            }],
        }
    }

    fn task(
        request_id: Uuid,
        stage_index: u16,
        stage_id: &str,
        task_number: u128,
        holder: &str,
    ) -> ReviewTask {
        ReviewTask {
            subject: SubjectBinding {
                source: "source".into(),
                subject_type: "subject".into(),
                id: "1".into(),
                version: "1".into(),
                digest: ContentDigest::for_bytes(b"subject"),
            },
            requester_reference: "reference".into(),
            title: None,
            held_by_caller: false,
            received_at: Utc::now(),
            first_submitted_at: None,
            deadline_at: None,
            created_at: Utc::now(),
            display_reference: None,
            task_id: Uuid::from_u128(task_number),
            request_id,
            stage_index,
            stage_id: stage_id.to_owned(),
            queue: "review".to_owned(),
            revision: 1,
            eligible_profiles: vec!["reviewer".to_owned()],
            state: ReviewTaskState::Held {
                holder: person(holder),
            },
            staffing_diagnostic: None,
            decided_by_caller: None,
            decision_receipt: None,
            marker: None,
            unread_messages: None,
        }
    }

    fn approve(task: &ReviewTask, reviewer: IssuerPrincipal) -> Decision {
        Decision {
            task_id: task.task_id,
            request_id: task.request_id,
            stage_id: task.stage_id.clone(),
            reviewer,
            profile_id: "reviewer".to_owned(),
            decision: DecisionKind::Approve {
                outcome: "approved".to_owned(),
                public_reason: None,
            },
        }
    }

    fn policy_with_final_outcomes(outcomes: &[&str]) -> ReviewPolicy {
        let mut policy = approval_policy(vec![stage("local", 1), stage("final", 1)]);
        policy.stages[1].outcomes = Some(outcomes.iter().map(|id| (*id).to_owned()).collect());
        policy
    }

    #[test]
    fn stage_outcomes_reject_empty_unknown_and_duplicate_choices() {
        for (outcomes, code) in [
            (&[][..], "casework.review-policy.no-stage-outcomes"),
            (
                &["approved", "unknown"],
                "casework.review-policy.unknown-stage-outcome",
            ),
            (
                &["approved", "approved"],
                "casework.review-policy.duplicate-stage-outcome",
            ),
        ] {
            let policy = policy_with_final_outcomes(outcomes);
            let findings = policy.findings();
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].code, code);
            assert!(findings[0].pointer.starts_with("/stages/1/outcomes"));
        }
    }

    #[test]
    fn formal_return_file_codes_and_public_reason_are_explicit_policy_choices() {
        let mut policy = approval_policy(vec![stage("review", 1)]);
        policy.display_schema["properties"]["report"] = file_property();
        policy.display_schema["x-registry-office"] = json!({
            "procedure":"filing","step":"review",
            "formalReturn":{"recipient":"initiator","replacementField":"replacesRevision","codes":{
                "report":{"input":"report","kind":"file","instruction":"Provide a legible report."}
            }}
        });
        policy.outcomes.last_mut().unwrap().public_reason = ReviewPublicReasonRule::Required;
        let closure = policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let body = json!({"version":1,"corrections":[{"code":"report","instruction":"Provide a legible report."}]});
        let read = |reason| {
            closure
                .validate_return(Some("changes-requested"), reason, Some(&body))
                .is_ok()
        };
        assert!(!read(None));
        assert!(read(Some("Please replace the report.")));
        assert!(closure
            .validate_return(Some("approved"), None, Some(&body))
            .is_err());
        let mut wrong = policy.clone();
        wrong.purpose = ReviewPurpose::Answer;
        assert!(wrong.check().is_err());
        for (name, value) in [
            (
                "limit",
                json!({"maximumReturns":0,"escalationQueue":"staff"}),
            ),
            (
                "limit",
                json!({"maximumReturns":65,"escalationQueue":"staff"}),
            ),
            ("limit", json!({"maximumReturns":1})),
            ("replacementField", json!("report")),
            ("replacementField", Value::Null),
        ] {
            let mut wrong = policy.clone();
            wrong.display_schema["x-registry-office"]["formalReturn"][name] = value;
            assert!(wrong.check().is_err(), "{name}");
        }
        let mut wrong = policy.clone();
        wrong.display_schema["x-registry-office"]["formalReturn"]["codes"]["report"]["kind"] =
            json!("field");
        assert!(wrong.check().is_err());
        policy.display_schema["x-registry-office"]["corrections"] = json!(true);
        assert!(policy.check().is_err());
    }

    #[test]
    fn formal_return_is_a_closed_public_list_only_on_the_selected_outcome() {
        let mut policy = approval_policy(vec![stage("review", 1)]);
        policy.display_schema["x-registry-office"] = json!({
            "procedure":"filing","step":"review",
            "formalReturn":{"recipient":"initiator","replacementField":"replacesRevision","codes":{
                "summary":{"input":"summary","kind":"field","instruction":"Correct the summary.","example":"A short summary."}
            }}
        });
        let closure = policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .expect("pinned office may return a declared correction");
        let body = json!({"version":1,"corrections":[{"code":"summary","instruction":"Correct the summary.","example":"A short summary."}]});
        let accepted = |result: Option<&Value>| {
            closure
                .validate_outcome("changes-requested", Some("private"), None, result, None)
                .is_ok()
        };
        assert!(accepted(Some(&body)));
        assert!(!accepted(None));
        assert!(closure
            .validate_outcome("rejected", Some("private"), None, Some(&body), None)
            .is_err());
        assert!(closure
            .validate_approval("approved", None, Some(&body), None)
            .is_err());
        for (name, value) in [
            ("code", json!("unknown")),
            ("instruction", json!("private")),
            ("example", json!("unapproved")),
            ("reason", json!("private")),
            ("evidence", json!("private")),
            ("approval", json!({})),
        ] {
            let mut invalid = body.clone();
            invalid["corrections"][0][name] = value;
            assert!(!accepted(Some(&invalid)), "{name}");
        }
        let mut duplicate = body.clone();
        duplicate["corrections"]
            .as_array_mut()
            .unwrap()
            .push(body["corrections"][0].clone());
        assert!(!accepted(Some(&duplicate)));
        for replacement in [
            json!({"version":1,"corrections":[]}),
            json!({"version":2,"corrections":body["corrections"]}),
            json!({"version":1,"corrections":[["summary","Correct the summary."]]}),
        ] {
            assert!(!accepted(Some(&replacement)));
        }
        for (pointer, value) in [
            ("/recipient", json!("reviewer")),
            ("/codes/summary/input", json!("private")),
            ("/codes/summary/instruction", json!("a".repeat(513))),
            ("/codes/summary/kind", json!("evidence")),
            ("/codes/summary/example", Value::Null),
        ] {
            let mut wrong = policy.clone();
            *wrong.display_schema["x-registry-office"]["formalReturn"]
                .pointer_mut(pointer)
                .unwrap() = value;
            assert!(wrong.check().is_err(), "{pointer}");
        }
    }

    #[test]
    fn stage_outcomes_limit_decisions_on_the_frozen_policy() {
        let snapshot = policy_with_final_outcomes(&["approved", "rejected"])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let local = task(request_id, 0, "local", 1, "a");
        let final_review = task(request_id, 1, "final", 2, "b");
        let request_changes = |task: &ReviewTask, reviewer: &str| Decision {
            decision: DecisionKind::ChangesRequested {
                outcome: "changes-requested".to_owned(),
                reason: Some("Supply a corrected form".to_owned()),
                public_reason: None,
                result: None,
            },
            ..approve(task, person(reviewer))
        };

        let mut returned = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        assert!(matches!(
            record_review_decision(
                &snapshot,
                &mut returned,
                &local,
                request_changes(&local, "a")
            )
            .unwrap(),
            ReviewTransition::Settled {
                settlement: ReviewSettlement::ChangesRequested { .. }
            }
        ));

        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        record_review_decision(
            &snapshot,
            &mut progress,
            &local,
            approve(&local, person("a")),
        )
        .unwrap();
        let before = progress.clone();
        let error = record_review_decision(
            &snapshot,
            &mut progress,
            &final_review,
            request_changes(&final_review, "b"),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ReviewDecisionError::Validation(ReviewDecisionValidationError::Structured(problem))
                if problem.path == "$.outcome"
                    && problem.reason == ReviewValidationReason::OutcomeNotDeclared
                    && problem.allowed.as_ref() == ["approved", "rejected"]
        ));
        assert_eq!(progress, before);
        assert!(matches!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &final_review,
                approve(&final_review, person("b"))
            )
            .unwrap(),
            ReviewTransition::Settled {
                settlement: ReviewSettlement::Approved { .. }
            }
        ));
    }

    #[test]
    fn stage_thresholds_are_independent_and_ordered() {
        let snapshot = approval_policy(vec![stage("technical", 2), stage("authority", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let first = task(request_id, 0, "technical", 1, "a");
        assert_eq!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &first,
                approve(&first, person("a"))
            )
            .unwrap(),
            ReviewTransition::Recorded {
                remaining_approvals: 1
            }
        );
        let second = task(request_id, 0, "technical", 2, "b");
        assert_eq!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &second,
                approve(&second, person("b"))
            )
            .unwrap(),
            ReviewTransition::StageAdvanced {
                completed_stage: "technical".to_owned(),
                next_stage: "authority".to_owned(),
            }
        );
        assert!(progress.settlement.is_none());
        let third = task(request_id, 1, "authority", 3, "c");
        assert_eq!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &third,
                approve(&third, person("c"))
            )
            .unwrap(),
            ReviewTransition::Settled {
                settlement: ReviewSettlement::Approved {
                    result: None,
                    outcome: "approved".to_owned(),
                    public_reason: None,
                }
            }
        );
    }

    #[test]
    fn duplicate_initiator_and_previous_stage_reviewers_are_refused() {
        let snapshot = approval_policy(vec![stage("first", 2), stage("second", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let initiator = person("initiator");
        let mut progress =
            ReviewProgress::new(request_id, Some(initiator.clone()), None, &snapshot).unwrap();
        let initiator_task = task(request_id, 0, "first", 1, "initiator");
        assert_eq!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &initiator_task,
                approve(&initiator_task, initiator)
            ),
            Err(ReviewDecisionError::InitiatorExcluded)
        );
        let first = task(request_id, 0, "first", 2, "a");
        record_review_decision(
            &snapshot,
            &mut progress,
            &first,
            approve(&first, person("a")),
        )
        .unwrap();
        let duplicate = task(request_id, 0, "first", 3, "a");
        assert_eq!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &duplicate,
                approve(&duplicate, person("a"))
            ),
            Err(ReviewDecisionError::DuplicateReviewer)
        );
        let completing = task(request_id, 0, "first", 4, "b");
        record_review_decision(
            &snapshot,
            &mut progress,
            &completing,
            approve(&completing, person("b")),
        )
        .unwrap();
        let prior = task(request_id, 1, "second", 5, "a");
        assert_eq!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &prior,
                approve(&prior, person("a"))
            ),
            Err(ReviewDecisionError::PreviousStageReviewerExcluded)
        );
    }

    #[test]
    fn a_resumed_request_excludes_reviewers_of_the_earlier_rounds_prior_stages() {
        // (earlier round's stage, active stage, stage flag, excluded)
        for (decided_stage, active_stage, exclude, excluded) in [
            (0, 1, true, true),
            (0, 1, false, false),
            // A reviewer of the returning stage may review it again.
            (1, 1, true, false),
            (1, 2, true, true),
            (1, 2, false, false),
        ] {
            let stages = ["first", "second", "third"]
                .into_iter()
                .map(|id| {
                    let mut policy = stage(id, 1);
                    policy.exclude_previous_stage_reviewers = exclude;
                    policy
                })
                .collect();
            let snapshot = approval_policy(stages)
                .closure_with(crate::ReviewPolicyDependencies::default())
                .unwrap();
            let request_id = Uuid::from_u128(101);
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            progress.active_stage = active_stage;
            progress.prior_stage_reviewers = vec![PriorStageReviewer {
                reviewer: person("a"),
                stage_index: decided_stage,
            }];
            let stage_id = snapshot.stages[usize::from(active_stage)].id.clone();
            let returning = task(request_id, active_stage, &stage_id, 1, "a");
            let decided = record_review_decision(
                &snapshot,
                &mut progress,
                &returning,
                approve(&returning, person("a")),
            );
            if excluded {
                assert_eq!(
                    decided,
                    Err(ReviewDecisionError::PreviousStageReviewerExcluded)
                );
            } else {
                assert!(decided.is_ok(), "{decided:?}");
            }
        }
    }

    #[test]
    fn empty_or_zero_count_stages_are_refused_and_insufficient_staffing_stays_open() {
        assert_eq!(
            approval_policy(vec![]).check(),
            Err(ReviewPolicyError::Stages)
        );
        assert_eq!(
            approval_policy(vec![stage("invalid", 0)]).check(),
            Err(ReviewPolicyError::StageThreshold)
        );

        let snapshot = approval_policy(vec![stage("only", 2)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let only_staffed_task = task(request_id, 0, "only", 1, "sole-reviewer");
        assert!(matches!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &only_staffed_task,
                approve(&only_staffed_task, person("sole-reviewer"))
            ),
            Ok(ReviewTransition::Recorded {
                remaining_approvals: 1
            })
        ));
        assert!(progress.settlement.is_none());
    }

    #[test]
    fn policy_closure_digest_pins_every_stage_rule() {
        let stage_without_progress = stage("first", 1);
        assert!(serde_json::to_value(&stage_without_progress)
            .unwrap()
            .get("publicProgressCode")
            .is_none());
        let without_progress = approval_policy(vec![stage_without_progress.clone()])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let mut stage_with_progress = stage_without_progress;
        stage_with_progress.public_progress_code =
            Some(ReviewProgressCode::parse("initial-review").unwrap());
        let with_progress = approval_policy(vec![stage_with_progress])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        assert_ne!(
            without_progress.identity.digest,
            with_progress.identity.digest
        );

        let mut snapshot = approval_policy(vec![stage("first", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        assert_eq!(
            serde_json::to_value(&snapshot.identity).unwrap(),
            json!({
                "id": "registry-correction",
                "version": "1",
                "digest": snapshot.identity.digest.clone(),
            })
        );
        snapshot.stages[0].exclude_initiator = false;
        assert_eq!(snapshot.verify(), Err(ReviewPolicyError::DigestMismatch));
        snapshot.stages[0].exclude_initiator = true;
        snapshot.stages[0].outcomes = Some(vec!["approved".to_owned()]);
        assert_eq!(snapshot.verify(), Err(ReviewPolicyError::DigestMismatch));

        let mut progress_snapshot = approval_policy(vec![stage("first", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        progress_snapshot.stages[0].public_progress_code =
            Some(ReviewProgressCode::parse("initial-review").unwrap());
        assert_eq!(
            progress_snapshot.verify(),
            Err(ReviewPolicyError::DigestMismatch)
        );

        let mut advisory_snapshot = approval_policy(vec![stage("first", 1), stage("final", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        advisory_snapshot.stages[0].negative_decisions = ReviewNegativeDecisionMode::Advise;
        assert_eq!(
            advisory_snapshot.verify(),
            Err(ReviewPolicyError::DigestMismatch)
        );

        let mut context_snapshot = approval_policy(vec![stage("first", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        context_snapshot.context = crate::ReviewContextPolicy::CurrentSource {
            provider: "provider".into(),
            contract: crate::ReviewContextContract {
                id: "contract".into(),
                revision: ContentDigest::for_bytes(b"contract"),
                schema_digest: ContentDigest::for_bytes(b"schema"),
            },
        };
        assert_eq!(
            context_snapshot.verify(),
            Err(ReviewPolicyError::DigestMismatch)
        );

        let mut clock_snapshot = approval_policy(vec![stage("first", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        clock_snapshot.clocks.push("response-deadline".to_owned());
        assert_eq!(
            clock_snapshot.verify(),
            Err(ReviewPolicyError::DigestMismatch)
        );

        let mut oversized = approval_policy(vec![stage("first", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        oversized.display_schema = Value::String("x".repeat(MAXIMUM_REVIEW_POLICY_CLOSURE_BYTES));
        assert_eq!(oversized.verify(), Err(ReviewPolicyError::ClosureSize));
    }

    #[test]
    fn accepted_policy_fields_fit_the_closure_envelope() {
        fn identifier(prefix: char, index: usize) -> String {
            let suffix = format!("{index:02}");
            format!("{prefix}{}{suffix}", "a".repeat(63 - suffix.len()))
        }

        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        });
        let mut policy = approval_policy(
            (0..MAXIMUM_REVIEW_STAGES)
                .map(|stage_index| ReviewStagePolicy {
                    id: identifier('s', stage_index),
                    label: None,
                    public_progress_code: None,
                    queue: identifier('q', stage_index),
                    deciding_profiles: (0..MAXIMUM_REVIEW_PROFILES_PER_STAGE)
                        .map(|profile_index| identifier('p', profile_index))
                        .collect(),
                    required_approvals: MAXIMUM_REVIEW_APPROVALS_PER_STAGE,
                    outcomes: None,
                    negative_decisions: ReviewNegativeDecisionMode::Settle,
                    asks: None,
                    exclude_initiator: true,
                    exclude_previous_stage_reviewers: true,
                })
                .collect(),
        );
        policy.id = "a".repeat(64);
        policy.version = "v".repeat(64);
        policy.context = crate::ReviewContextPolicy::Submitted;
        policy.clocks = (0..32).map(|index| identifier('c', index)).collect();
        policy.retention = ReviewRetentionPolicy {
            terminal_retention_days: MAXIMUM_REVIEW_RETENTION_DAYS,
            accountability_retention_days: MAXIMUM_REVIEW_RETENTION_DAYS,
        };
        policy.display_schema = schema.clone();
        policy.result_schema = Some(schema.clone());
        // An approval policy declares one approved outcome, which can
        // require neither a reason nor a result; every other outcome carries
        // the largest metadata.
        policy.outcomes = (0..MAXIMUM_REVIEW_OUTCOMES)
            .map(|index| ReviewOutcomePolicy {
                id: identifier('o', index),
                label: "\"".repeat(120),
                settlement: if index == 0 {
                    ReviewOutcomeSettlement::Approved
                } else {
                    ReviewOutcomeSettlement::ChangesRequested
                },
                reason_required: index != 0,
                public_reason: ReviewPublicReasonRule::Optional,
                maximum_public_reason_length: None,
                result_required: index != 0,
            })
            .collect();

        let snapshot = policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .expect("maximum bounded policy metadata");
        let snapshot_bytes = registry_platform_canonical_json::canonicalize_json(
            &serde_json::to_value(snapshot).expect("snapshot value"),
        )
        .expect("canonical snapshot");
        let schema_bytes = registry_platform_canonical_json::canonicalize_json(&schema)
            .expect("canonical schema")
            .len();
        let maximum_accepted_bytes =
            snapshot_bytes.len() - 2 * schema_bytes + 2 * MAXIMUM_REVIEW_SCHEMA_BYTES;
        assert!(maximum_accepted_bytes <= MAXIMUM_REVIEW_POLICY_CLOSURE_BYTES);
    }

    #[test]
    fn subject_clock_correlation_names_the_subject_of_each_request_and_activity_names_the_task() {
        let clock = ClockPolicy::Subject {
            id: "response-budget".to_owned(),
            anchor: crate::SubjectClockAnchor {
                kind: crate::SubjectClockAnchorType::RequestAccepted,
            },
            after: crate::ElapsedDuration::Hours(1),
        };
        let first = SubjectBinding {
            source: "registry".to_owned(),
            subject_type: "record".to_owned(),
            id: "record-1".to_owned(),
            version: "1".to_owned(),
            digest: ContentDigest::for_bytes(b"one"),
        };
        let mut next = first.clone();
        next.version = "2".to_owned();
        next.digest = ContentDigest::for_bytes(b"two");
        let first_request = Uuid::from_u128(1);
        let next_request = Uuid::from_u128(2);

        assert_eq!(
            ReviewClockCorrelation::for_policy(&clock, &first, first_request, "review"),
            ReviewClockCorrelation::for_policy(&clock, &next, next_request, "review")
        );
        assert_ne!(
            ReviewClockCorrelation::Activity {
                task_id: first_request,
                stage_id: "review".to_owned(),
            },
            ReviewClockCorrelation::Activity {
                task_id: next_request,
                stage_id: "review".to_owned(),
            }
        );
    }

    #[test]
    fn review_clock_correlation_uses_camel_case_wire_fields() {
        assert_eq!(
            serde_json::to_value(ReviewClockCorrelation::Subject {
                source: "registry".to_owned(),
                subject_type: "record".to_owned(),
                id: "record-1".to_owned(),
            })
            .unwrap(),
            json!({
                "scope": "subject",
                "source": "registry",
                "subjectType": "record",
                "id": "record-1",
            })
        );
        assert_eq!(
            serde_json::to_value(ReviewClockCorrelation::Activity {
                task_id: Uuid::from_u128(1),
                stage_id: "review".to_owned(),
            })
            .unwrap(),
            json!({
                "scope": "activity",
                "taskId": "00000000-0000-0000-0000-000000000001",
                "stageId": "review",
            })
        );
    }

    #[test]
    fn review_outcome_omits_result_required_when_false() {
        let mut outcome = approval_policy(vec![stage("review", 1)]).outcomes.remove(0);
        let omitted = serde_json::to_value(&outcome).unwrap();
        assert!(!omitted.as_object().unwrap().contains_key("resultRequired"));

        outcome.result_required = true;
        assert_eq!(
            serde_json::to_value(outcome).unwrap()["resultRequired"],
            true
        );
    }

    #[test]
    fn an_open_task_cannot_be_decided_without_current_ownership() {
        let snapshot = approval_policy(vec![stage("review", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let mut open_task = task(request_id, 0, "review", 1, "reviewer");
        open_task.state = ReviewTaskState::Open;
        let decision = approve(&open_task, person("reviewer"));

        assert_eq!(
            record_review_decision(&snapshot, &mut progress, &open_task, decision),
            Err(ReviewDecisionError::TaskNotHeld)
        );
        assert!(progress.decisions.is_empty());
        assert!(progress.settlement.is_none());
    }

    /// Corrupts a snapshot's stored digest so `ReviewPolicyClosure::verify`
    /// fails, without touching the valid snapshot the caller already used to
    /// build `ReviewProgress`. Used to prove the cheap task-state/holder check
    /// runs before the expensive policy re-verification in
    /// `record_review_decision`.
    fn corrupted(mut snapshot: ReviewPolicyClosure) -> ReviewPolicyClosure {
        snapshot.identity.digest = ContentDigest::for_bytes(b"tampered-policy-snapshot");
        snapshot
    }

    #[test]
    fn holder_mismatch_is_refused_before_policy_verification() {
        let snapshot = approval_policy(vec![stage("review", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let held_task = task(request_id, 0, "review", 1, "holder-a");
        let decision = approve(&held_task, person("holder-b"));

        assert_eq!(
            record_review_decision(&corrupted(snapshot), &mut progress, &held_task, decision),
            Err(ReviewDecisionError::HolderMismatch)
        );
        assert!(progress.decisions.is_empty());
        assert!(progress.settlement.is_none());
    }

    #[test]
    fn open_task_is_refused_before_policy_verification() {
        let snapshot = approval_policy(vec![stage("review", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let mut open_task = task(request_id, 0, "review", 1, "reviewer");
        open_task.state = ReviewTaskState::Open;
        let decision = approve(&open_task, person("reviewer"));

        assert_eq!(
            record_review_decision(&corrupted(snapshot), &mut progress, &open_task, decision),
            Err(ReviewDecisionError::TaskNotHeld)
        );
        assert!(progress.decisions.is_empty());
        assert!(progress.settlement.is_none());
    }

    #[test]
    fn decided_task_is_refused_before_policy_verification() {
        let snapshot = approval_policy(vec![stage("review", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let mut decided_task = task(request_id, 0, "review", 1, "reviewer");
        decided_task.state = ReviewTaskState::Decided;
        let decision = approve(&decided_task, person("reviewer"));

        assert_eq!(
            record_review_decision(&corrupted(snapshot), &mut progress, &decided_task, decision),
            Err(ReviewDecisionError::TaskAlreadyDecided)
        );
        assert!(progress.decisions.is_empty());
        assert!(progress.settlement.is_none());
    }

    #[test]
    fn custom_outcome_named_approved_settles_as_answered() {
        let snapshot = answer_policy()
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let task = task(request_id, 0, "answer", 1, "answerer");
        let decision = Decision {
            task_id: task.task_id,
            request_id,
            stage_id: "answer".to_owned(),
            reviewer: person("answerer"),
            profile_id: "reviewer".to_owned(),
            decision: DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(json!({"code": 4})),
            },
        };
        let transition = record_review_decision(&snapshot, &mut progress, &task, decision).unwrap();
        assert_eq!(
            transition,
            ReviewTransition::Settled {
                settlement: ReviewSettlement::Answered {
                    outcome: "approved".to_owned(),
                    public_reason: None,
                    result: Some(json!({"code": 4})),
                }
            }
        );
        assert_eq!(
            progress.settlement.unwrap().result_status(),
            ReviewResultStatus::Answered
        );
    }

    #[test]
    fn structured_answers_reuse_required_result_and_schema_rules() {
        let snapshot = answer_policy()
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);

        let invalid_result = |result: Option<Value>| Decision {
            task_id: Uuid::from_u128(1),
            request_id,
            stage_id: "answer".to_owned(),
            reviewer: person("answerer"),
            profile_id: "reviewer".to_owned(),
            decision: DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result,
            },
        };
        let task = task(request_id, 0, "answer", 1, "answerer");

        for result in [None, Some(json!({"code": "four"}))] {
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            assert!(matches!(
                record_review_decision(&snapshot, &mut progress, &task, invalid_result(result)),
                Err(ReviewDecisionError::Validation(
                    ReviewDecisionValidationError::Structured(_)
                ))
            ));
            assert!(progress.decisions.is_empty());
            assert!(progress.settlement.is_none());
        }

        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        assert!(record_review_decision(
            &snapshot,
            &mut progress,
            &task,
            invalid_result(Some(json!({"code": 4})))
        )
        .is_ok());
    }

    fn dated_answer_policy() -> ReviewPolicy {
        let mut policy = answer_policy();
        policy.result_schema = Some(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["testedOn"],
            "properties": {"testedOn": {"type": "string", "format": "date"}}
        }));
        policy
    }

    #[test]
    fn a_result_field_declared_as_a_date_refuses_anything_else() {
        let snapshot = dated_answer_policy()
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let task = task(request_id, 0, "answer", 1, "answerer");
        let answer = |tested_on: &str| Decision {
            task_id: task.task_id,
            request_id,
            stage_id: "answer".to_owned(),
            reviewer: person("answerer"),
            profile_id: "reviewer".to_owned(),
            decision: DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(json!({"testedOn": tested_on})),
            },
        };

        for invalid in ["21/12/2026", "2026-02-30", "soon"] {
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            let error = record_review_decision(&snapshot, &mut progress, &task, answer(invalid))
                .expect_err("a declared date refuses text that is not a calendar date");
            let ReviewDecisionError::Validation(ReviewDecisionValidationError::Structured(error)) =
                error
            else {
                panic!("expected a structured result validation failure for {invalid}");
            };
            assert_eq!(error.path, "$.result/testedOn");
            assert_eq!(error.reason, ReviewValidationReason::SchemaMismatch);
            assert!(!error.to_string().contains(invalid));
            assert!(progress.decisions.is_empty());
            assert!(progress.settlement.is_none());
        }

        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        record_review_decision(&snapshot, &mut progress, &task, answer("2026-12-21"))
            .expect("a calendar date is accepted");
        assert!(progress.settlement.is_some());
    }

    #[test]
    fn a_result_constraint_cannot_offer_a_choice_the_declared_date_refuses() {
        let snapshot = dated_answer_policy()
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        assert_eq!(
            snapshot.validate_result_constraints(&json!({
                "testedOn": {"enum": ["2026-12-21", "2026-12-22"]}
            })),
            Ok(())
        );
        for constraints in [
            json!({"testedOn": {"enum": ["2026-12-21", "22/12/2026"]}}),
            json!({"testedOn": {"oneOf": [{"const": "22/12/2026", "title": "Tuesday"}]}}),
        ] {
            let error = snapshot
                .validate_result_constraints(&constraints)
                .expect_err("a reviewer could never submit the offered choice");
            let ReviewDecisionValidationError::Structured(error) = error else {
                panic!("expected a structured constraint validation failure");
            };
            assert_eq!(error.path, "$.resultConstraints/testedOn");
            assert_eq!(error.reason, ReviewValidationReason::ConstraintInvalid);
        }
    }

    #[test]
    fn a_stored_choice_that_the_date_refuses_does_not_stop_the_decision() {
        let mut policy = dated_answer_policy();
        let mut without_result = policy.outcomes[0].clone();
        without_result.id = "could-not-test".to_owned();
        without_result.result_required = false;
        policy.outcomes.push(without_result);
        let snapshot = policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        let task = task(request_id, 0, "answer", 1, "answerer");
        let decide = |outcome: &str, tested_on: Option<&str>| {
            let mut progress = ReviewProgress::new(
                request_id,
                None,
                Some(json!({"testedOn": {"enum": ["2026-12-21", "22/12/2026"]}})),
                &snapshot,
            )
            .expect("constraints an earlier release accepted are read again");
            let decision = Decision {
                task_id: task.task_id,
                request_id,
                stage_id: "answer".to_owned(),
                reviewer: person("answerer"),
                profile_id: "reviewer".to_owned(),
                decision: DecisionKind::Answer {
                    outcome: outcome.to_owned(),
                    reason: None,
                    public_reason: None,
                    result: tested_on.map(|date| json!({"testedOn": date})),
                },
            };
            record_review_decision(&snapshot, &mut progress, &task, decision)
                .map(|_| progress.settlement.is_some())
        };

        assert_eq!(decide("approved", Some("2026-12-21")), Ok(true));
        assert_eq!(decide("could-not-test", None), Ok(true));
        for (refused, expected) in [
            ("22/12/2026", ReviewValidationReason::SchemaMismatch),
            ("2026-12-22", ReviewValidationReason::ConstraintViolated),
        ] {
            let Err(ReviewDecisionError::Validation(ReviewDecisionValidationError::Structured(
                error,
            ))) = decide("approved", Some(refused))
            else {
                panic!("expected a structured result validation failure for {refused}");
            };
            assert_eq!(error.path, "$.result/testedOn");
            assert_eq!(error.reason, expected);
        }
        // Without the format, every other rule still holds for stored
        // constraints.
        assert!(ReviewProgress::new(
            request_id,
            None,
            Some(json!({"testedOn": {"enum": [7]}})),
            &snapshot,
        )
        .is_err());
    }

    #[test]
    fn the_laboratory_example_returns_complete_results_and_names_the_field_at_fault() {
        let project = crate::CaseworkProject::load(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/casework/examples/laboratory-results/casework.yaml"),
        )
        .unwrap();
        let snapshot = project.compile_policy("seed-tests").unwrap();
        let request_id = Uuid::from_u128(100);
        let mut task = task(request_id, 0, "test", 1, "technician");
        task.queue = "laboratory".to_owned();
        task.eligible_profiles = vec!["laboratory-staff".to_owned()];
        let decide = |outcome: &str, public_reason: Option<&str>, result: Option<Value>| {
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            record_review_decision(
                &snapshot,
                &mut progress,
                &task,
                Decision {
                    task_id: task.task_id,
                    request_id,
                    stage_id: "test".to_owned(),
                    reviewer: person("technician"),
                    profile_id: "laboratory-staff".to_owned(),
                    decision: DecisionKind::Answer {
                        outcome: outcome.to_owned(),
                        reason: None,
                        public_reason: public_reason.map(str::to_owned),
                        result,
                    },
                },
            )
        };
        let complete = json!({
            "cleaning": "passed",
            "germination": "failed",
            "moisturePercent": 11.4,
            "testedOn": "2026-12-21",
            "reportNumber": "L-2041"
        });

        decide("tested", None, Some(complete.clone())).expect("a complete result settles");
        decide("could-not-test", Some("The sample arrived wet."), None)
            .expect("a laboratory that could not test gives a reason instead of values");

        for (field, value, path) in [
            ("testedOn", json!("21/12/2026"), "$.result/testedOn"),
            ("moisturePercent", json!(101), "$.result/moisturePercent"),
            ("germination", json!("maybe"), "$.result/germination"),
            ("reportNumber", Value::Null, "$.result/reportNumber"),
        ] {
            let mut result = complete.clone();
            result[field] = value;
            let error =
                decide("tested", None, Some(result)).expect_err("the declared field is refused");
            let ReviewDecisionError::Validation(ReviewDecisionValidationError::Structured(error)) =
                error
            else {
                panic!("expected a structured refusal for {field}");
            };
            assert_eq!(error.path, path);
            assert_eq!(error.reason, ReviewValidationReason::SchemaMismatch);
        }

        let mut incomplete = complete;
        incomplete
            .as_object_mut()
            .expect("the result is an object")
            .remove("reportNumber");
        for (result, reason) in [
            (Some(incomplete), ReviewValidationReason::SchemaMismatch),
            (None, ReviewValidationReason::ResultRequired),
        ] {
            let error = decide("tested", None, result).expect_err("every value is required");
            let ReviewDecisionError::Validation(ReviewDecisionValidationError::Structured(error)) =
                error
            else {
                panic!("expected a structured refusal of an incomplete result");
            };
            assert_eq!(error.path, "$.result");
            assert_eq!(error.reason, reason);
        }
    }

    fn file_property() -> Value {
        json!({"title": "Report", "x-registry-file": {
            "mediaTypes": ["application/pdf"], "maximumBytes": 1000
        }})
    }

    fn file_answer_policy() -> ReviewPolicy {
        let mut policy = answer_policy();
        policy.result_schema = Some(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["report"],
            "properties": {"code": {"type": "integer"}, "report": file_property()}
        }));
        policy
    }

    #[test]
    fn a_result_with_a_file_names_one_exact_version_and_nothing_else() {
        let snapshot = file_answer_policy()
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        assert_eq!(snapshot.result_file().unwrap().field, "report");
        let request_id = Uuid::from_u128(100);
        let task = task(request_id, 0, "answer", 1, "answerer");
        let decide = |result: Value| {
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            record_review_decision(
                &snapshot,
                &mut progress,
                &task,
                Decision {
                    task_id: task.task_id,
                    request_id,
                    stage_id: "answer".to_owned(),
                    reviewer: person("answerer"),
                    profile_id: "reviewer".to_owned(),
                    decision: DecisionKind::Answer {
                        outcome: "approved".to_owned(),
                        reason: None,
                        public_reason: None,
                        result: Some(result),
                    },
                },
            )
        };
        let reference = json!({
            "documentId": Uuid::from_u128(1),
            "versionId": Uuid::from_u128(2),
            "digest": ContentDigest::for_bytes(b"report"),
            "mediaType": "application/pdf",
            "byteSize": 6
        });
        decide(json!({"report": reference})).expect("a complete reference settles");

        let mut named = reference.clone();
        named["fileName"] = json!("smith-results.pdf");
        for (value, path) in [
            (json!({"report": "smith-results.pdf"}), "$.result/report"),
            (json!({"report": named}), "$.result/report"),
            (json!({"code": 1}), "$.result"),
        ] {
            let ReviewDecisionError::Validation(ReviewDecisionValidationError::Structured(error)) =
                decide(value).expect_err("anything but the reference is refused")
            else {
                panic!("expected a structured result validation failure");
            };
            assert_eq!(error.path, path);
            assert_eq!(error.reason, ReviewValidationReason::SchemaMismatch);
            assert!(!error.to_string().contains("smith"));
        }
    }

    #[test]
    fn a_case_shows_a_file_only_as_an_exact_reference_in_the_marked_property() {
        let mut policy = answer_policy();
        policy.display_schema["properties"]["report"] = file_property();
        assert!(policy.uses_files() && policy.result_file().is_none());
        assert!(!answer_policy().uses_files());
        let snapshot = policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        assert_eq!(snapshot.shown_file().unwrap().field, "report");
        let mut display = json!({"question": "Certify?", "report": {
            "documentId": Uuid::from_u128(1),
            "versionId": Uuid::from_u128(2),
            "digest": ContentDigest::for_bytes(b"report"),
            "mediaType": "application/pdf",
            "byteSize": 6
        }});
        snapshot.validate_display(&display).unwrap();
        snapshot
            .validate_display(&json!({"question": "Certify?"}))
            .unwrap();
        display["report"]["fileName"] = json!("smith-results.pdf");
        let ReviewDecisionValidationError::Structured(error) = snapshot
            .validate_display(&display)
            .expect_err("anything but the reference is refused")
        else {
            panic!("expected a structured display validation failure");
        };
        assert_eq!(error.path, "$.display/report");
        assert_eq!(error.reason, ReviewValidationReason::SchemaMismatch);
        assert!(!error.to_string().contains("smith"));
    }

    #[test]
    fn a_requester_cannot_choose_the_file_a_reviewer_attaches() {
        let snapshot = file_answer_policy()
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let ReviewDecisionValidationError::Structured(error) = snapshot
            .validate_result_constraints(&json!({"report": {"enum": ["chosen"]}}))
            .expect_err("a file cannot be narrowed")
        else {
            panic!("expected a structured constraint validation failure");
        };
        assert_eq!(error.path, "$.resultConstraints/report");
        assert_eq!(error.reason, ReviewValidationReason::ConstraintInvalid);
    }

    #[test]
    fn a_file_marker_is_refused_wherever_casework_would_not_read_it() {
        let codes = |policy: &ReviewPolicy| {
            policy
                .findings()
                .into_iter()
                .map(|finding| (finding.code, finding.pointer))
                .collect::<Vec<_>>()
        };
        assert_eq!(codes(&file_answer_policy()), vec![]);

        // A current source decides itself what it shows and to whom.
        let mut shown = answer_policy();
        shown.display_schema["properties"]["report"] = file_property();
        assert_eq!(codes(&shown), vec![]);
        shown.context = crate::ReviewContextPolicy::CurrentSource {
            provider: "provider".into(),
            contract: crate::ReviewContextContract {
                id: "contract".into(),
                revision: ContentDigest::for_bytes(b"contract"),
                schema_digest: ContentDigest::for_bytes(b"schema"),
            },
        };
        assert!(codes(&shown).contains(&(
            "casework.review-policy.invalid-file-property",
            "/displaySchema/properties/report".to_owned()
        )));

        let mut twice = answer_policy();
        twice.display_schema["properties"]["report"] = file_property();
        twice.display_schema["properties"]["second"] = file_property();
        assert_eq!(codes(&twice), vec![]);
        assert!(twice.result_file().is_none());
        assert_eq!(twice.shown_files().len(), 2);
        assert!(twice.shown_file().is_none());
        assert!(twice.requires_form_contract());

        let mut approval = file_answer_policy();
        approval.purpose = ReviewPurpose::Approval;
        assert!(codes(&approval).contains(&(
            "casework.review-policy.invalid-file-property",
            "/resultSchema/properties/report".to_owned()
        )));

        let mut nested = file_answer_policy();
        nested.result_schema.as_mut().unwrap()["properties"]["report"]["type"] = json!("object");
        nested.result_schema.as_mut().unwrap()["properties"]["report"]["additionalProperties"] =
            json!(false);
        assert_eq!(codes(&nested).len(), 1);
    }

    #[test]
    fn a_policy_without_a_file_keeps_its_stored_identity() {
        let first_form = answer_policy()
            .closure_in(
                ReviewPolicyClosureFormat::V1,
                crate::ReviewPolicyDependencies {
                    inbox: Some(crate::InboxPolicy::default()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            first_form.identity.digest.as_str(),
            "sha256:5debac59908d0be15c96c6d3ca4a4d228044c47ba294530bb7678ad5c5c4b931"
        );
    }

    #[test]
    fn review_schemas_are_closed_and_display_errors_are_bounded() {
        let mut policy = answer_policy();
        policy.display_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"details": {"properties": {"secret": {"type": "string"}}}}
        });
        assert_eq!(policy.check(), Err(ReviewPolicyError::Schema));

        policy.display_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"details": {"$ref": "https://example.test/details.json"}}
        });
        assert_eq!(policy.check(), Err(ReviewPolicyError::Schema));

        let snapshot = answer_policy()
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let secret = "sensitive-display-value".repeat(20);
        let error = snapshot
            .validate_display(&json!({"question": secret}))
            .expect_err("the display schema bounds question text");
        let ReviewDecisionValidationError::Structured(error) = error else {
            panic!("expected structured display validation failure");
        };
        assert_eq!(error.path, "$.display/question");
        assert_eq!(error.reason, ReviewValidationReason::SchemaMismatch);
        assert!(!error.to_string().contains("sensitive-display-value"));
        assert!(!error.to_string().contains("hosted"));
    }

    #[test]
    fn result_constraints_refuse_widening_and_apply_after_schema_validation() {
        assert_eq!(
            compare_json_numbers(
                &json!(9_007_199_254_740_992_u64),
                &json!(9_007_199_254_740_993_u64)
            ),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_json_numbers(
                &json!(-9_007_199_254_740_993_i64),
                &json!(-9_007_199_254_740_992_i64)
            ),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_json_numbers(&json!(0), &json!(0.5)),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_json_numbers(&json!(0.5), &json!(0)),
            Some(Ordering::Greater)
        );
        let snapshot = answer_policy()
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        assert_eq!(
            snapshot.validate_result_constraints(&json!({
                "code": {"minimum": 4, "maximum": 6}
            })),
            Ok(())
        );
        for (constraints, expected) in [
            (
                json!({"code": {"minimum": 0}}),
                ReviewValidationReason::ConstraintInvalid,
            ),
            (
                json!({"undeclared": {"enum": [4]}}),
                ReviewValidationReason::FieldNotDeclared,
            ),
        ] {
            let error = snapshot
                .validate_result_constraints(&constraints)
                .expect_err("constraints cannot widen the pinned result schema");
            let ReviewDecisionValidationError::Structured(error) = error else {
                panic!("expected structured constraint validation failure");
            };
            assert_eq!(error.reason, expected);
        }

        let request_id = Uuid::from_u128(100);
        let task = task(request_id, 0, "answer", 1, "answerer");
        let decide = |result: Value| Decision {
            task_id: task.task_id,
            request_id,
            stage_id: "answer".to_owned(),
            reviewer: person("answerer"),
            profile_id: "reviewer".to_owned(),
            decision: DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(result),
            },
        };
        for (result, expected) in [
            (
                json!({"code": "not-an-integer"}),
                ReviewValidationReason::SchemaMismatch,
            ),
            (
                json!({"code": 7}),
                ReviewValidationReason::ConstraintViolated,
            ),
        ] {
            let mut progress = ReviewProgress::new(
                request_id,
                None,
                Some(json!({"code": {"minimum": 4, "maximum": 6}})),
                &snapshot,
            )
            .unwrap();
            let error = record_review_decision(&snapshot, &mut progress, &task, decide(result))
                .expect_err("the result must satisfy the schema and its narrowing");
            let ReviewDecisionError::Validation(ReviewDecisionValidationError::Structured(error)) =
                error
            else {
                panic!("expected structured decision validation failure");
            };
            assert_eq!(error.reason, expected);
            assert!(progress.decisions.is_empty());
            assert!(progress.settlement.is_none());
        }
    }

    /// A procedure can rely on these rules when an office copies the example policy.
    #[test]
    fn the_office_question_example_answers_as_a_procedure_expects() {
        let schema = include_bytes!(
            "../../../products/casework/examples/office-question/schemas/office-question.schema.json"
        );
        let project = crate::CaseworkProject::read_with_schemas(
            "casework.yaml",
            include_bytes!("../../../products/casework/examples/office-question/casework.yaml"),
            &BTreeMap::from([(
                "schemas/office-question.schema.json".to_owned(),
                schema.to_vec(),
            )]),
        )
        .unwrap()
        .value;
        let policy = project.review_policies[0].compile(&project).unwrap();
        let answers = json!({"result": {"oneOf": [
            {"const": "free", "title": "The place is free"},
            {"const": "taken", "title": "Another event takes the whole place"}
        ]}});
        policy.validate_result_constraints(&answers).unwrap();
        policy.validate_display(&json!({})).unwrap();
        let decide = |outcome, reason, public_reason, result: Option<Value>| {
            policy
                .validate_outcome(
                    outcome,
                    reason,
                    public_reason,
                    result.as_ref(),
                    Some(&answers),
                )
                .map_err(|error| match error {
                    ReviewDecisionValidationError::Structured(error) => error.reason,
                    other => panic!("an unstructured refusal: {other:?}"),
                })
        };
        let free = || Some(json!({"result": "free"}));
        for reason in [None, Some("Seen in the calendar")] {
            assert_eq!(decide("done", reason, None, free()), Ok(()));
            assert_eq!(decide("done", reason, Some("It is free"), free()), Ok(()));
            assert_eq!(
                decide("could-not-do", reason, Some("The calendar is closed"), None),
                Ok(())
            );
        }
        for (outcome, public_reason, result, refusal) in [
            (
                "done",
                Some("It is free"),
                None,
                ReviewValidationReason::ResultRequired,
            ),
            (
                "done",
                None,
                Some(json!({"result": "perhaps"})),
                ReviewValidationReason::ConstraintViolated,
            ),
            (
                "could-not-do",
                None,
                None,
                ReviewValidationReason::PublicReasonRequired,
            ),
        ] {
            assert_eq!(decide(outcome, None, public_reason, result), Err(refusal));
        }
    }

    #[test]
    fn numeric_choices_use_json_schema_value_equality() {
        let mut policy = answer_policy();
        policy.result_schema = Some(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["score"],
            "properties": {"score": {"type": "number"}}
        }));
        let snapshot = policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .expect("numeric-choice policy closures");
        let request_id = Uuid::from_u128(100);
        let task = task(request_id, 0, "answer", 1, "answerer");

        for constraints in [
            json!({"score": {"enum": [1]}}),
            json!({"score": {"oneOf": [{"const": 1, "title": "One"}]}}),
        ] {
            snapshot
                .validate_result_constraints(&constraints)
                .expect("integer notation is a valid numeric narrowing");
            let mut progress =
                ReviewProgress::new(request_id, None, Some(constraints), &snapshot).unwrap();
            let decision = Decision {
                task_id: task.task_id,
                request_id,
                stage_id: "answer".to_owned(),
                reviewer: person("answerer"),
                profile_id: "reviewer".to_owned(),
                decision: DecisionKind::Answer {
                    outcome: "approved".to_owned(),
                    reason: None,
                    public_reason: None,
                    result: Some(json!({"score": 1.0})),
                },
            };
            record_review_decision(&snapshot, &mut progress, &task, decision)
                .expect("1 and 1.0 are equal JSON Schema numbers");
        }
    }

    #[test]
    fn decision_deserialization_preserves_explicit_null_result() {
        let explicit_null: DecisionKind = serde_json::from_value(json!({
            "type": "answer",
            "outcome": "approved",
            "result": null
        }))
        .expect("explicit null remains a semantic validation input");
        assert!(matches!(
            explicit_null,
            DecisionKind::Answer {
                result: Some(Value::Null),
                ..
            }
        ));

        let omitted: DecisionKind = serde_json::from_value(json!({
            "type": "answer",
            "outcome": "approved"
        }))
        .expect("an omitted optional result remains absent");
        assert!(matches!(omitted, DecisionKind::Answer { result: None, .. }));
    }

    #[test]
    fn result_paths_escape_json_pointer_segments() {
        assert_eq!(
            result_field_path(RESULT_PATH, "path/segment"),
            "$.result/path~1segment"
        );
        assert_eq!(
            result_field_path(RESULT_CONSTRAINTS_PATH, "tilde~segment"),
            "$.resultConstraints/tilde~0segment"
        );
    }

    #[test]
    fn review_retention_and_outcome_vocabulary_are_bounded() {
        let mut policy = answer_policy();
        policy.retention.accountability_retention_days =
            policy.retention.terminal_retention_days - 1;
        assert_eq!(policy.check(), Err(ReviewPolicyError::Retention));

        let mut policy = answer_policy();
        policy.outcomes.push(policy.outcomes[0].clone());
        assert_eq!(policy.check(), Err(ReviewPolicyError::Outcomes));
    }

    /// A validation reason is a word a caller reads in the validation
    /// problem, so it is spelled as every other value is: kebab-case.
    #[test]
    fn every_review_validation_reason_is_kebab_case() {
        let expected = [
            (
                ReviewValidationReason::PolicyNotAllowed,
                "policy-not-allowed",
            ),
            (
                ReviewValidationReason::ReferenceInvalid,
                "reference-invalid",
            ),
            (ReviewValidationReason::ObjectRequired, "object-required"),
            (
                ReviewValidationReason::MaximumBytesExceeded,
                "maximum-bytes-exceeded",
            ),
            (
                ReviewValidationReason::MaximumDepthExceeded,
                "maximum-depth-exceeded",
            ),
            (ReviewValidationReason::SchemaMismatch, "schema-mismatch"),
            (
                ReviewValidationReason::OutcomeNotDeclared,
                "outcome-not-declared",
            ),
            (ReviewValidationReason::ReasonRequired, "reason-required"),
            (ReviewValidationReason::TextInvalid, "text-invalid"),
            (
                ReviewValidationReason::ResultNotDeclared,
                "result-not-declared",
            ),
            (ReviewValidationReason::ResultRequired, "result-required"),
            (
                ReviewValidationReason::FieldNotDeclared,
                "field-not-declared",
            ),
            (
                ReviewValidationReason::ConstraintInvalid,
                "constraint-invalid",
            ),
            (
                ReviewValidationReason::ConstraintViolated,
                "constraint-violated",
            ),
        ];
        for (reason, word) in expected {
            assert_eq!(serde_json::to_value(reason).unwrap(), word);
            assert_eq!(
                serde_json::from_value::<ReviewValidationReason>(serde_json::json!(word)).unwrap(),
                reason
            );
            assert!(
                serde_json::from_value::<ReviewValidationReason>(serde_json::json!(
                    word.replace('-', "_")
                ))
                .is_err(),
                "the previous spelling of {word} is refused"
            );
        }
    }

    #[test]
    fn review_task_ownership_and_decision_receipt_words_are_kebab_case() {
        for (value, word) in [
            (
                serde_json::to_value(ReviewTaskOwnership::AssignedToMe).unwrap(),
                "assigned-to-me",
            ),
            (
                serde_json::to_value(ReviewTaskOwnership::Unclaimed).unwrap(),
                "unclaimed",
            ),
            (
                serde_json::to_value(ReviewDecisionType::ChangesRequested).unwrap(),
                "changes-requested",
            ),
            (
                serde_json::to_value(SupervisoryReviewTaskState::Held).unwrap(),
                "held",
            ),
        ] {
            assert_eq!(value, word);
        }
        assert!(
            serde_json::from_value::<ReviewTaskOwnership>(serde_json::json!("assigned_to_me"))
                .is_err(),
            "the ownership selector has one spelling"
        );
        assert!(
            serde_json::from_value::<ReviewDecisionType>(serde_json::json!("changes_requested"))
                .is_err(),
            "the receipt decision has one spelling"
        );
    }

    #[test]
    fn multi_word_review_values_are_kebab_case() {
        let decision: DecisionKind = serde_json::from_value(serde_json::json!({
            "type": "changes-requested",
            "outcome": "needs-change",
        }))
        .expect("the decision type is read in kebab-case");
        assert!(matches!(decision, DecisionKind::ChangesRequested { .. }));
        assert_eq!(
            serde_json::to_value(&decision).unwrap()["type"],
            "changes-requested"
        );
        assert!(
            serde_json::from_value::<DecisionKind>(serde_json::json!({
                "type": "changes_requested",
                "outcome": "needs-change",
            }))
            .is_err(),
            "the previous spelling of the decision type is refused"
        );

        let settlement = ReviewSettlement::ChangesRequested {
            outcome: "needs-change".to_owned(),
            public_reason: None,
            result: None,
        };
        let settled = serde_json::to_value(ReviewTransition::Settled {
            settlement: settlement.clone(),
        })
        .unwrap();
        assert_eq!(settled["settlement"]["status"], "changes-requested");
        assert_eq!(
            serde_json::from_value::<ReviewTransition>(settled.clone()).unwrap(),
            ReviewTransition::Settled { settlement }
        );
        let mut previous = settled;
        previous["settlement"]["status"] = serde_json::json!("changes_requested");
        assert!(serde_json::from_value::<ReviewTransition>(previous).is_err());

        let advanced = serde_json::to_value(ReviewTransition::StageAdvanced {
            completed_stage: "technical".to_owned(),
            next_stage: "authority".to_owned(),
        })
        .unwrap();
        assert_eq!(advanced["type"], "stage-advanced");
        let mut previous = advanced;
        previous["type"] = serde_json::json!("stage_advanced");
        assert!(serde_json::from_value::<ReviewTransition>(previous).is_err());

        assert_eq!(
            serde_json::to_value(ReviewSourceBindingStatus::BindingChanged).unwrap(),
            "binding-changed"
        );
        assert!(
            serde_json::from_value::<ReviewSourceBindingStatus>(serde_json::json!(
                "binding_changed"
            ))
            .is_err()
        );
    }

    #[test]
    fn rejection_and_changes_requested_veto_without_waiting_for_threshold() {
        let snapshot = approval_policy(vec![stage("review", 3)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        for (decision_kind, expected) in [
            (
                DecisionKind::Reject {
                    outcome: "rejected".to_owned(),
                    reason: Some("unsafe".to_owned()),
                    public_reason: None,
                    result: None,
                },
                ReviewSettlement::Rejected {
                    outcome: "rejected".to_owned(),
                    public_reason: None,
                    result: None,
                },
            ),
            (
                DecisionKind::ChangesRequested {
                    outcome: "changes-requested".to_owned(),
                    reason: Some("correct target".to_owned()),
                    public_reason: None,
                    result: None,
                },
                ReviewSettlement::ChangesRequested {
                    outcome: "changes-requested".to_owned(),
                    public_reason: None,
                    result: None,
                },
            ),
        ] {
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            let task = task(request_id, 0, "review", 1, "reviewer");
            let decision = Decision {
                task_id: task.task_id,
                request_id,
                stage_id: "review".to_owned(),
                reviewer: person("reviewer"),
                profile_id: "reviewer".to_owned(),
                decision: decision_kind,
            };
            assert_eq!(
                record_review_decision(&snapshot, &mut progress, &task, decision),
                Ok(ReviewTransition::Settled {
                    settlement: expected
                })
            );
        }
    }

    #[test]
    fn advisory_negative_decisions_are_recorded_without_settling() {
        for decision_kind in [
            DecisionKind::Reject {
                outcome: "rejected".to_owned(),
                reason: Some("unsafe".to_owned()),
                public_reason: None,
                result: None,
            },
            DecisionKind::ChangesRequested {
                outcome: "changes-requested".to_owned(),
                reason: Some("correct target".to_owned()),
                public_reason: None,
                result: None,
            },
        ] {
            let mut advisory = stage("technical", 2);
            advisory.negative_decisions = ReviewNegativeDecisionMode::Advise;
            let snapshot = approval_policy(vec![advisory, stage("authority", 1)])
                .closure_with(crate::ReviewPolicyDependencies::default())
                .unwrap();
            let request_id = Uuid::from_u128(101);
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            let task = task(request_id, 0, "technical", 1, "reviewer");
            let decision = Decision {
                task_id: task.task_id,
                request_id,
                stage_id: "technical".to_owned(),
                reviewer: person("reviewer"),
                profile_id: "reviewer".to_owned(),
                decision: decision_kind,
            };

            assert_eq!(
                record_review_decision(&snapshot, &mut progress, &task, decision),
                Ok(ReviewTransition::Recorded {
                    remaining_approvals: 1
                })
            );
            assert!(progress.settlement.is_none());
        }
    }

    #[test]
    fn an_all_negative_advisory_stage_advances() {
        let mut advisory = stage("technical", 2);
        advisory.negative_decisions = ReviewNegativeDecisionMode::Advise;
        let snapshot = approval_policy(vec![advisory, stage("authority", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(102);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let first = task(request_id, 0, "technical", 1, "first");
        let first_decision = Decision {
            task_id: first.task_id,
            request_id,
            stage_id: "technical".to_owned(),
            reviewer: person("first"),
            profile_id: "reviewer".to_owned(),
            decision: DecisionKind::Reject {
                outcome: "rejected".to_owned(),
                reason: Some("unsafe".to_owned()),
                public_reason: None,
                result: None,
            },
        };
        assert_eq!(
            record_review_decision(&snapshot, &mut progress, &first, first_decision),
            Ok(ReviewTransition::Recorded {
                remaining_approvals: 1
            })
        );

        let second = task(request_id, 0, "technical", 2, "second");
        let second_decision = Decision {
            task_id: second.task_id,
            request_id,
            stage_id: "technical".to_owned(),
            reviewer: person("second"),
            profile_id: "reviewer".to_owned(),
            decision: DecisionKind::ChangesRequested {
                outcome: "changes-requested".to_owned(),
                reason: Some("correct target".to_owned()),
                public_reason: None,
                result: None,
            },
        };
        assert_eq!(
            record_review_decision(&snapshot, &mut progress, &second, second_decision),
            Ok(ReviewTransition::StageAdvanced {
                completed_stage: "technical".to_owned(),
                next_stage: "authority".to_owned(),
            })
        );
        assert!(progress.settlement.is_none());
    }

    #[test]
    fn advisory_thresholds_count_mixed_decisions_and_still_require_distinct_reviewers() {
        let mut advisory = stage("technical", 2);
        advisory.negative_decisions = ReviewNegativeDecisionMode::Advise;
        let snapshot = approval_policy(vec![advisory, stage("authority", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(103);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let first = task(request_id, 0, "technical", 1, "first");
        let first_decision = Decision {
            task_id: first.task_id,
            request_id,
            stage_id: "technical".to_owned(),
            reviewer: person("first"),
            profile_id: "reviewer".to_owned(),
            decision: DecisionKind::Reject {
                outcome: "rejected".to_owned(),
                reason: Some("unsafe".to_owned()),
                public_reason: None,
                result: None,
            },
        };
        assert_eq!(
            record_review_decision(&snapshot, &mut progress, &first, first_decision),
            Ok(ReviewTransition::Recorded {
                remaining_approvals: 1
            })
        );

        let second = task(request_id, 0, "technical", 2, "first");
        assert_eq!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &second,
                approve(&second, person("first"))
            ),
            Err(ReviewDecisionError::DuplicateReviewer)
        );

        let second = task(request_id, 0, "technical", 2, "second");
        assert_eq!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &second,
                approve(&second, person("second"))
            ),
            Ok(ReviewTransition::StageAdvanced {
                completed_stage: "technical".to_owned(),
                next_stage: "authority".to_owned(),
            })
        );
    }

    #[test]
    fn stage_outcomes_require_an_advancing_choice() {
        let finding_at = |policy: &ReviewPolicy| {
            policy
                .findings()
                .into_iter()
                .find(|finding| {
                    finding.code == "casework.review-policy.stage-without-advancing-outcome"
                })
                .map(|finding| finding.pointer)
        };

        let mut middle = stage("technical", 1);
        middle.outcomes = Some(vec!["rejected".to_owned()]);
        middle.negative_decisions = ReviewNegativeDecisionMode::Advise;
        let policy = approval_policy(vec![middle, stage("authority", 1)]);
        assert_eq!(policy.check(), Err(ReviewPolicyError::Outcomes));
        assert_eq!(finding_at(&policy).as_deref(), Some("/stages/0/outcomes"));

        let mut last = stage("authority", 1);
        last.outcomes = Some(vec!["rejected".to_owned(), "changes-requested".to_owned()]);
        let policy = approval_policy(vec![stage("technical", 1), last]);
        assert_eq!(policy.check(), Err(ReviewPolicyError::Outcomes));
        assert_eq!(finding_at(&policy).as_deref(), Some("/stages/1/outcomes"));

        let mut answer = answer_policy();
        answer.outcomes.push(ReviewOutcomePolicy {
            id: "not-answered".to_owned(),
            label: "Not answered".to_owned(),
            settlement: ReviewOutcomeSettlement::Answered,
            reason_required: false,
            public_reason: ReviewPublicReasonRule::Optional,
            maximum_public_reason_length: None,
            result_required: true,
        });
        answer.stages[0].outcomes = Some(vec!["approved".to_owned()]);
        assert_eq!(finding_at(&answer), None);

        let mut advancing = stage("technical", 1);
        advancing.outcomes = Some(vec!["approved".to_owned(), "rejected".to_owned()]);
        let policy = approval_policy(vec![advancing, stage("authority", 1)]);
        assert_eq!(policy.check(), Ok(()));
        assert_eq!(finding_at(&policy), None);
    }

    #[test]
    fn the_final_stage_cannot_be_advisory() {
        let mut final_stage = stage("authority", 1);
        final_stage.negative_decisions = ReviewNegativeDecisionMode::Advise;
        let policy = approval_policy(vec![stage("technical", 1), final_stage]);

        assert_eq!(policy.check(), Err(ReviewPolicyError::FinalStageAdvisory));
        let finding = policy
            .findings()
            .into_iter()
            .find(|finding| finding.code == "casework.review-policy.advisory-final-stage")
            .expect("the advisory final stage is reported");
        assert_eq!(finding.pointer, "/stages/1/negativeDecisions");

        let mut answer = answer_policy();
        answer.stages[0].negative_decisions = ReviewNegativeDecisionMode::Advise;
        assert_eq!(answer.check(), Err(ReviewPolicyError::FinalStageAdvisory));
        assert_eq!(
            answer
                .findings()
                .into_iter()
                .find(|finding| finding.code == "casework.review-policy.advisory-final-stage")
                .expect("an advisory answer stage is reported")
                .pointer,
            "/stages/0/negativeDecisions"
        );
    }

    #[test]
    fn the_default_negative_decision_mode_is_omitted_from_policy_bytes() {
        let stage = stage("review", 1);
        let encoded = serde_json::to_value(&stage).unwrap();
        assert!(encoded.get("negativeDecisions").is_none());

        let decoded: ReviewStagePolicy = serde_json::from_value(encoded).unwrap();
        assert_eq!(
            decoded.negative_decisions,
            ReviewNegativeDecisionMode::Settle
        );
    }

    #[test]
    fn a_stage_without_asks_keeps_its_policy_bytes_and_digest() {
        let plain = approval_policy(vec![stage("review", 1)]);
        let encoded = serde_json::to_value(&plain.stages[0]).unwrap();
        assert!(encoded.get("asks").is_none());

        let mut asking = plain.clone();
        asking.stages[0].asks = Some(ReviewStageAsksPolicy::default());
        let encoded = serde_json::to_value(&asking.stages[0]).unwrap();
        assert_eq!(encoded["asks"], json!({}));
        let decoded: ReviewStagePolicy = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.asks, Some(ReviewStageAsksPolicy::default()));

        let plain_digest = digest_of(&plain);
        assert_ne!(plain_digest, digest_of(&asking));
        // The same policy without the member decodes and digests as before.
        let without: ReviewPolicy =
            serde_json::from_value(serde_json::to_value(&plain).unwrap()).unwrap();
        assert_eq!(plain_digest, digest_of(&without));
    }

    #[test]
    fn asks_reject_unknown_options() {
        let refused = serde_json::from_value::<ReviewStagePolicy>(json!({
            "id": "review", "queue": "review", "decidingProfiles": ["reviewer"],
            "requiredApprovals": 1, "asks": {"dueDays": 3}
        }));
        assert!(refused.is_err());
    }

    fn digest_of(policy: &ReviewPolicy) -> ReviewPolicyDigest {
        policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap()
            .identity
            .digest
    }

    #[test]
    fn a_stored_closure_is_verified_over_its_document_and_not_over_these_types() {
        // Another release may write a member this one leaves out when it holds
        // the default. Reading it through these types would lose the member
        // and with it the digest the review was accepted under.
        let closure = approval_policy(vec![stage("review", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let mut document = serde_json::to_value(&closure).unwrap();
        assert!(document.get("correctable").is_none());
        document["correctable"] = json!([]);
        assert_eq!(
            ReviewPolicyClosure::from_stored(&document),
            Err(StoredClosureError::DigestMismatch),
            "the document was changed after it was frozen"
        );
        document["identity"]["digest"] = json!(closure_digest(closure.format, &document).unwrap());
        let read = ReviewPolicyClosure::from_stored(&document).unwrap();
        assert_eq!(read.stages, closure.stages);
        assert_eq!(read.verify(), Err(ReviewPolicyError::DigestMismatch));
    }

    #[test]
    fn a_policy_without_optional_keys_keeps_its_digest() {
        // Pinned before `correctable` existed: an absent optional key must
        // leave every existing policy digest unchanged.
        let policy = approval_policy(vec![stage("review", 1)]);
        let first_form = policy
            .closure_in(
                ReviewPolicyClosureFormat::V1,
                crate::ReviewPolicyDependencies {
                    inbox: Some(crate::InboxPolicy::default()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            first_form.identity.digest.as_str(),
            "sha256:bfe441357262bb1bc769a1cfbe2048b2410042e721e2d41cfc4332a8aa1cad78"
        );
    }

    #[test]
    fn correctable_inputs_bind_the_policy_and_reach_the_closure() {
        let original = approval_policy(vec![stage("technical", 1), stage("authority", 1)]);
        let dependencies = crate::ReviewPolicyDependencies::default();
        let original_digest = digest_of(&original);
        let mut configured = serde_json::to_value(&original).unwrap();
        assert!(configured.get("correctable").is_none());
        configured["resubmission"] = json!("resume-at-returning-stage");
        configured["correctable"] = json!(["place-of-birth", "child-name"]);
        let policy: ReviewPolicy = serde_json::from_value(configured.clone()).unwrap();
        policy.check().unwrap();
        assert_eq!(serde_json::to_value(&policy).unwrap(), configured);
        let mut resume_only = policy.clone();
        resume_only.correctable.clear();
        assert_ne!(
            digest_of(&policy),
            digest_of(&resume_only),
            "the correctable list is part of the reviewed policy"
        );
        assert_ne!(digest_of(&policy), original_digest);
        let closure = policy.closure_with(dependencies.clone()).unwrap();
        assert_eq!(closure.correctable, ["place-of-birth", "child-name"]);
        assert_eq!(closure.as_policy(), policy);
        let mut empty = configured.clone();
        empty["correctable"] = json!([]);
        let empty: ReviewPolicy = serde_json::from_value(empty).unwrap();
        assert_eq!(
            digest_of(&empty),
            digest_of(&resume_only),
            "an empty list is the same policy as an absent one"
        );
    }

    #[test]
    fn correctable_inputs_are_bounded_distinct_identifiers_under_resume() {
        let resume = |correctable: Vec<String>| {
            let mut policy = approval_policy(vec![stage("technical", 1), stage("authority", 1)]);
            policy.resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
            policy.correctable = correctable;
            policy
        };
        let finding = |policy: &ReviewPolicy, code: &str| {
            policy
                .findings()
                .into_iter()
                .find(|finding| finding.code == code)
                .map(|finding| finding.pointer)
        };
        assert_eq!(
            finding(
                &resume(vec!["Child Name".into()]),
                "casework.review-policy.invalid-correctable-input"
            )
            .as_deref(),
            Some("/correctable/0")
        );
        assert_eq!(
            finding(
                &resume(vec!["child-name".into(), "child-name".into()]),
                "casework.review-policy.duplicate-correctable-input"
            )
            .as_deref(),
            Some("/correctable/1")
        );
        let too_many = (0..=MAXIMUM_CORRECTABLE_INPUTS)
            .map(|index| format!("input-{index}"))
            .collect();
        assert_eq!(
            finding(
                &resume(too_many),
                "casework.review-policy.too-many-correctable-inputs"
            )
            .as_deref(),
            Some("/correctable")
        );
        assert_eq!(
            resume(vec!["child-name".into()]).check(),
            Ok(()),
            "a resume policy may name correctable inputs"
        );
        let mut first_stage = resume(vec!["child-name".into()]);
        first_stage.resubmission = ReviewResubmissionPolicy::FirstStage;
        assert_eq!(first_stage.check(), Err(ReviewPolicyError::Resubmission));
        assert_eq!(
            finding(
                &first_stage,
                "casework.review-policy.correctable-without-resume"
            )
            .as_deref(),
            Some("/correctable")
        );
    }

    #[test]
    fn ask_timing_options_and_resubmission_round_trip_without_changing_defaults() {
        let original = approval_policy(vec![stage("review", 1)]);
        let original_bytes = serde_json::to_value(&original).unwrap();
        let original_digest = digest_of(&original);
        let mut configured = original_bytes.clone();
        configured["stages"][0]["asks"] = json!({
            "answerWithin": {"hours": 48},
            "onDue": "return-to-reviewer",
            "pauseClocks": true,
            "requireAnswerBeforeApproval": true
        });
        configured["resubmission"] = json!("resume-at-returning-stage");
        let policy: ReviewPolicy = serde_json::from_value(configured).expect("timing options");
        let encoded = serde_json::to_value(&policy).unwrap();
        assert_eq!(
            encoded["stages"][0]["asks"]["answerWithin"],
            json!({"hours": 48})
        );
        assert_eq!(encoded["stages"][0]["asks"]["pauseClocks"], true);
        assert_eq!(
            encoded["stages"][0]["asks"]["requireAnswerBeforeApproval"],
            true
        );
        assert_eq!(encoded["resubmission"], "resume-at-returning-stage");
        assert_ne!(digest_of(&policy), original_digest);
        let mut defaults = original_bytes.clone();
        defaults["resubmission"] = json!("first-stage");
        let defaults: ReviewPolicy = serde_json::from_value(defaults).unwrap();
        assert_eq!(serde_json::to_value(&defaults).unwrap(), original_bytes);
        assert_eq!(digest_of(&defaults), original_digest);
        let asks: ReviewStageAsksPolicy = serde_json::from_value(json!({
            "pauseClocks": false,
            "onDue": "return-to-reviewer",
            "requireAnswerBeforeApproval": false
        }))
        .unwrap();
        assert_eq!(asks, ReviewStageAsksPolicy::default());
        assert_eq!(serde_json::to_value(asks).unwrap(), json!({}));

        let mut omitted_asks = original_bytes.clone();
        omitted_asks["stages"][0]["asks"] = json!({});
        let omitted_asks: ReviewPolicy = serde_json::from_value(omitted_asks).unwrap();
        let mut explicit_false_asks = original_bytes;
        explicit_false_asks["stages"][0]["asks"] = json!({
            "requireAnswerBeforeApproval": false
        });
        let explicit_false_asks: ReviewPolicy =
            serde_json::from_value(explicit_false_asks).unwrap();
        assert_eq!(
            serde_json::to_value(&explicit_false_asks).unwrap(),
            serde_json::to_value(&omitted_asks).unwrap()
        );
        assert_eq!(digest_of(&explicit_false_asks), digest_of(&omitted_asks));
    }

    #[test]
    fn only_an_approval_policy_may_declare_asks() {
        let mut approval = approval_policy(vec![stage("review", 1)]);
        approval.stages[0].asks = Some(ReviewStageAsksPolicy::default());
        assert_eq!(approval.check(), Ok(()));

        let mut answer = answer_policy();
        answer.stages[0].asks = Some(ReviewStageAsksPolicy::default());
        assert_eq!(answer.check(), Err(ReviewPolicyError::StageAsks));
        let finding = answer
            .findings()
            .into_iter()
            .find(|finding| finding.code == "casework.review-policy.asks-in-answer-policy")
            .expect("an answer policy that asks is reported");
        assert_eq!(finding.pointer, "/stages/0/asks");
    }

    #[test]
    fn pausing_asks_require_a_due_date() {
        let mut policy = approval_policy(vec![stage("review", 1)]);
        policy.stages[0].asks = Some(ReviewStageAsksPolicy {
            pause_clocks: true,
            ..Default::default()
        });
        let finding = policy
            .findings()
            .into_iter()
            .find(|finding| {
                finding.code == "casework.review-policy.ask-pause-requires-answer-within"
            })
            .expect("unbounded clock pause must be reported");
        assert_eq!(finding.pointer, "/stages/0/asks/answerWithin");
        assert_eq!(policy.check(), Err(ReviewPolicyError::StageAsks));
        policy.stages[0].asks.as_mut().unwrap().answer_within =
            Some(crate::ElapsedDuration::Hours(1));
        assert_eq!(policy.check(), Ok(()));
    }

    #[test]
    fn an_ask_request_bounds_its_text_and_wants() {
        use registry_review_protocol::ReviewAskWant;
        let ask = |text: &str, wants: Vec<ReviewAskWant>| ReviewTaskAskRequest {
            text: text.to_owned(),
            wants,
        };
        assert_eq!(
            ask("Send the form.", vec![ReviewAskWant::Answer {}]).check(),
            Ok(())
        );
        assert_eq!(ask("Send the form.", vec![]).check(), Ok(()));
        assert!(ask("", vec![]).check().is_err());
        assert!(ask("  ", vec![]).check().is_err());
        assert!(ask("bell\u{7}", vec![]).check().is_err());
        assert!(ask(&"x".repeat(MAXIMUM_PUBLIC_REASON_BYTES + 1), vec![])
            .check()
            .is_err());
        assert!(ask(
            "ok",
            vec![ReviewAskWant::Answer {}, ReviewAskWant::Answer {}]
        )
        .check()
        .is_err());
        let refused = serde_json::from_value::<ReviewTaskAskRequest>(
            json!({"text": "ok", "wants": [], "dueAt": "2026-12-01T00:00:00Z"}),
        );
        assert!(refused.is_err());
    }

    #[test]
    fn approval_policies_declare_an_approved_outcome() {
        let mut policy = approval_policy(vec![stage("review", 1)]);
        policy
            .outcomes
            .retain(|outcome| outcome.settlement != ReviewOutcomeSettlement::Approved);
        assert_eq!(policy.check(), Err(ReviewPolicyError::ApprovalOutcomes));
        let finding = policy
            .findings()
            .into_iter()
            .find(|finding| {
                finding.code == "casework.review-policy.approval-without-approved-outcome"
            })
            .expect("the missing approved outcome is reported");
        assert_eq!(finding.pointer, "/outcomes");
        assert_eq!(
            finding.suggested_action,
            "Declare an outcome with settlement: approved."
        );
    }

    #[test]
    fn approval_must_name_a_declared_approved_outcome() {
        let snapshot = approval_policy(vec![stage("review", 1)])
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::from_u128(100);
        // An empty outcome is what a decision without `outcome` reads as.
        for outcome in ["", "rejected", "undeclared"] {
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            let task = task(request_id, 0, "review", 1, "reviewer");
            let mut decision = approve(&task, person("reviewer"));
            decision.decision = DecisionKind::Approve {
                outcome: outcome.to_owned(),
                public_reason: None,
            };
            let error =
                record_review_decision(&snapshot, &mut progress, &task, decision).unwrap_err();
            assert_eq!(
                error,
                ReviewDecisionError::OutcomeNotAllowed {
                    settlement: ReviewOutcomeSettlement::Approved,
                    declared: vec!["approved".to_owned()],
                }
            );
            assert_eq!(
                error.to_string(),
                "outcome must name a declared approved outcome of this review policy; use one of: approved"
            );
            assert!(progress.decisions.is_empty());
        }
    }

    #[test]
    fn a_public_reason_can_have_a_tighter_pinned_character_bound() {
        let mut policy = approval_policy(vec![stage("review", 1)]);
        policy.outcomes[1].public_reason = ReviewPublicReasonRule::Required;
        let before = policy.closure_with(Default::default()).unwrap();
        policy.outcomes[1].maximum_public_reason_length = Some(128);
        let encoded = serde_json::to_value(&policy.outcomes[1]).unwrap();
        for bad in [json!(0), json!(2001), json!("128"), Value::Null] {
            let mut invalid = encoded.clone();
            invalid["maximumPublicReasonLength"] = bad;
            assert!(serde_json::from_value::<ReviewOutcomePolicy>(invalid).is_err());
        }
        let pinned = policy.closure_with(Default::default()).unwrap();
        assert_ne!(before.identity.digest, pinned.identity.digest);
        let check = |value: &str| {
            pinned.validate_outcome("rejected", Some("private"), Some(value), None, None)
        };
        assert!(check(&"é".repeat(128)).is_ok());
        assert_eq!(
            check(&"é".repeat(129)),
            Err(ReviewValidationError::new(
                "$.publicReason",
                ReviewValidationReason::ConstraintViolated
            )
            .into())
        );
        policy.outcomes[1].public_reason = ReviewPublicReasonRule::None;
        assert_eq!(policy.check(), Err(ReviewPolicyError::Outcomes));
    }

    #[test]
    fn public_reasons_follow_the_outcome_rule() {
        let request_id = Uuid::from_u128(100);
        let decide = |rule: ReviewPublicReasonRule, public_reason: Option<&str>| {
            let mut policy = approval_policy(vec![stage("review", 1)]);
            policy.outcomes[1].public_reason = rule;
            let snapshot = policy
                .closure_with(crate::ReviewPolicyDependencies::default())
                .unwrap();
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            let task = task(request_id, 0, "review", 1, "reviewer");
            let mut decision = approve(&task, person("reviewer"));
            decision.decision = DecisionKind::Reject {
                outcome: "rejected".to_owned(),
                reason: Some("private reviewer note".to_owned()),
                public_reason: public_reason.map(str::to_owned),
                result: None,
            };
            record_review_decision(&snapshot, &mut progress, &task, decision)
        };
        let refused = |reason: ReviewValidationReason| {
            Err(ReviewDecisionError::Validation(
                ReviewValidationError::new("$.publicReason", reason).into(),
            ))
        };
        assert_eq!(
            decide(ReviewPublicReasonRule::Required, None),
            refused(ReviewValidationReason::PublicReasonRequired)
        );
        assert_eq!(
            decide(ReviewPublicReasonRule::None, Some("Not eligible.")),
            refused(ReviewValidationReason::PublicReasonNotDeclared)
        );
        assert_eq!(
            decide(
                ReviewPublicReasonRule::Optional,
                Some(&"x".repeat(registry_review_protocol::MAXIMUM_PUBLIC_REASON_BYTES + 1))
            ),
            refused(ReviewValidationReason::MaximumBytesExceeded)
        );
        for (rule, public_reason) in [
            (ReviewPublicReasonRule::Required, Some("Not eligible.")),
            (ReviewPublicReasonRule::Optional, Some("Not eligible.")),
            (ReviewPublicReasonRule::Optional, None),
            (ReviewPublicReasonRule::None, None),
        ] {
            assert_eq!(
                decide(rule, public_reason),
                Ok(ReviewTransition::Settled {
                    settlement: ReviewSettlement::Rejected {
                        outcome: "rejected".to_owned(),
                        public_reason: public_reason.map(str::to_owned),
                        result: None,
                    }
                })
            );
        }
    }

    /// An oversized reason names the byte bound, so the fix is in the
    /// refusal; blank text and control characters stay invalid text.
    #[test]
    fn reasons_over_the_byte_bound_name_the_bound() {
        let request_id = Uuid::from_u128(100);
        let decide = |reason: Option<String>, public_reason: Option<String>| {
            let mut policy = approval_policy(vec![stage("review", 1)]);
            policy.outcomes[1].public_reason = ReviewPublicReasonRule::Optional;
            let snapshot = policy
                .closure_with(crate::ReviewPolicyDependencies::default())
                .unwrap();
            let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
            let task = task(request_id, 0, "review", 1, "reviewer");
            let mut decision = approve(&task, person("reviewer"));
            decision.decision = DecisionKind::Reject {
                outcome: "rejected".to_owned(),
                reason,
                public_reason,
                result: None,
            };
            record_review_decision(&snapshot, &mut progress, &task, decision)
        };
        let refused = |path: &str, reason: ReviewValidationReason| {
            Err(ReviewDecisionError::Validation(
                ReviewValidationError::new(path, reason).into(),
            ))
        };
        let public_maximum = MAXIMUM_PUBLIC_REASON_BYTES;
        for (path, maximum) in [
            ("$.reason", MAXIMUM_REVIEW_REASON_BYTES),
            ("$.publicReason", public_maximum),
        ] {
            let at = |text: String| {
                if path == "$.reason" {
                    decide(Some(text), None)
                } else {
                    decide(Some("private reviewer note".to_owned()), Some(text))
                }
            };
            assert_eq!(
                at("x".repeat(maximum + 1)),
                refused(path, ReviewValidationReason::MaximumBytesExceeded),
                "{path}"
            );
            assert!(at("x".repeat(maximum)).is_ok(), "{path}");
            assert_eq!(
                at("   ".to_owned()),
                refused(path, ReviewValidationReason::TextInvalid),
                "{path}"
            );
            assert_eq!(
                at("not\u{7}eligible".to_owned()),
                refused(path, ReviewValidationReason::TextInvalid),
                "{path}"
            );
        }
    }

    #[test]
    fn input_bounds_name_the_byte_bound_before_the_text_rules() {
        let check = |reason: Option<String>, public_reason: Option<String>| {
            DecisionKind::Reject {
                outcome: "rejected".to_owned(),
                reason,
                public_reason,
                result: None,
            }
            .check_input()
        };
        for (path, maximum) in [
            ("$.reason", MAXIMUM_REVIEW_REASON_BYTES),
            ("$.publicReason", MAXIMUM_PUBLIC_REASON_BYTES),
        ] {
            let at = |text: String| {
                if path == "$.reason" {
                    check(Some(text), None)
                } else {
                    check(None, Some(text))
                }
            };
            assert_eq!(
                at("x".repeat(maximum + 1)),
                Err(ReviewValidationError::new(
                    path,
                    ReviewValidationReason::MaximumBytesExceeded
                )),
                "{path}"
            );
            assert_eq!(at("x".repeat(maximum)), Ok(()), "{path}");
            for text in ["   ", "not\u{7}eligible"] {
                assert_eq!(
                    at(text.to_owned()),
                    Err(ReviewValidationError::new(
                        path,
                        ReviewValidationReason::TextInvalid
                    )),
                    "{path}"
                );
            }
        }
    }

    fn two_approval_policy_with_conditions() -> ReviewPolicyClosure {
        let mut policy = approval_policy(vec![stage("review", 2)]);
        policy.outcomes.push(ReviewOutcomePolicy {
            id: "approved-with-conditions".to_owned(),
            label: "Approve with conditions".to_owned(),
            settlement: ReviewOutcomeSettlement::Approved,
            reason_required: false,
            public_reason: ReviewPublicReasonRule::Required,
            maximum_public_reason_length: None,
            result_required: false,
        });
        policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap()
    }

    fn approve_with_conditions(task: &ReviewTask, reviewer: IssuerPrincipal) -> Decision {
        let mut decision = approve(task, reviewer);
        decision.decision = DecisionKind::Approve {
            outcome: "approved-with-conditions".to_owned(),
            public_reason: Some("Approved; renew the permit within a year.".to_owned()),
        };
        decision
    }

    #[test]
    fn a_structured_approval_is_an_explicit_policy_contract() {
        let mut policy = approval_policy(vec![stage("review", 2)]);
        let mut snapshot = policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        let request_id = Uuid::new_v4();
        let first = task(request_id, 0, "review", 1, "a");
        let second = task(request_id, 0, "review", 2, "b");
        let sign = |task: &ReviewTask, reviewer: &str, number| {
            let mut decision = approve(task, person(reviewer));
            decision.decision = serde_json::from_value(
                json!({"type":"approve-form","outcome":"approved","result":{"number":number}}),
            )
            .unwrap();
            decision
        };
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        assert!(
            record_review_decision(&snapshot, &mut progress, &first, sign(&first, "a", 7)).is_err()
        );
        policy.result_schema = Some(json!({"type":"object","additionalProperties":false,
          "required":["number"],"properties":{"number":{"type":"integer","minimum":1,"maximum":99}}}));
        policy.outcomes[0].result_required = true;
        snapshot = policy
            .closure_with(crate::ReviewPolicyDependencies::default())
            .unwrap();
        assert_eq!(
            serde_json::to_value(snapshot.format).unwrap(),
            "registry-casework-review-policy/v4"
        );
        assert!(record_review_decision(
            &snapshot,
            &mut progress,
            &first,
            approve(&first, person("a"))
        )
        .is_err());
        record_review_decision(&snapshot, &mut progress, &first, sign(&first, "a", 7)).unwrap();
        assert!(
            record_review_decision(&snapshot, &mut progress, &second, sign(&second, "b", 8))
                .is_err()
        );
        assert_eq!(progress.decisions.len(), 1);
        let done = record_review_decision(&snapshot, &mut progress, &second, sign(&second, "b", 7))
            .unwrap();
        assert!(matches!(done, ReviewTransition::Settled { .. }));
        assert_eq!(
            serde_json::to_value(progress.settlement).unwrap()["result"],
            json!({"number":7})
        );
    }

    #[test]
    fn approvals_in_one_stage_that_agree_settle_with_their_outcome() {
        let snapshot = two_approval_policy_with_conditions();
        let request_id = Uuid::from_u128(100);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let first = task(request_id, 0, "review", 1, "a");
        record_review_decision(
            &snapshot,
            &mut progress,
            &first,
            approve_with_conditions(&first, person("a")),
        )
        .unwrap();
        let second = task(request_id, 0, "review", 2, "b");
        assert_eq!(
            record_review_decision(
                &snapshot,
                &mut progress,
                &second,
                approve_with_conditions(&second, person("b"))
            ),
            Ok(ReviewTransition::Settled {
                settlement: ReviewSettlement::Approved {
                    result: None,
                    outcome: "approved-with-conditions".to_owned(),
                    public_reason: Some("Approved; renew the permit within a year.".to_owned()),
                }
            })
        );
    }

    #[test]
    fn an_approval_naming_another_outcome_than_its_stage_already_chose_is_refused() {
        let snapshot = two_approval_policy_with_conditions();
        let request_id = Uuid::from_u128(100);
        let mut progress = ReviewProgress::new(request_id, None, None, &snapshot).unwrap();
        let first = task(request_id, 0, "review", 1, "a");
        record_review_decision(
            &snapshot,
            &mut progress,
            &first,
            approve_with_conditions(&first, person("a")),
        )
        .unwrap();
        let second = task(request_id, 0, "review", 2, "b");
        let error = record_review_decision(
            &snapshot,
            &mut progress,
            &second,
            approve(&second, person("b")),
        )
        .unwrap_err();
        assert_eq!(
            error,
            ReviewDecisionError::ApprovalOutcomeDiffers {
                chosen: "approved-with-conditions".to_owned(),
            }
        );
        assert_eq!(
            error.to_string(),
            "an earlier approval in this stage chose approved-with-conditions, and every approval in a stage names the same outcome; approve with approved-with-conditions, or request changes or reject"
        );
        assert_eq!(
            progress.decisions.len(),
            1,
            "a refused approval is not recorded"
        );
        assert!(progress.settlement.is_none());
    }

    #[test]
    fn answer_policies_require_a_configured_outcome() {
        let mut policy = answer_policy();
        policy.outcomes.clear();
        assert_eq!(policy.check(), Err(ReviewPolicyError::AnswerOutcomes));
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewTaskDecisionRequest {
    pub decision: DecisionKind,
}
