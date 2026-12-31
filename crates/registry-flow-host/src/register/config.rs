// SPDX-License-Identifier: Apache-2.0
//! Closed selections installed by an operator. API field names are external
//! identifiers, while project resources and proof roles are local identifiers.
use super::*;

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterConfig", !remote)
)]
#[serde(remote = "Self", deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    pub(crate) source: LocalId,
    pub(crate) registry_revision: Digest,
    /// Select exactly one operation. An omitted operation grants nothing.
    pub(crate) read: Option<Read>,
    pub(crate) action: Option<Action>,
    pub(crate) collection: Option<Collection>,
    pub(super) proposal: Option<Proposal>,
}

impl Config {
    pub(super) fn has_one_operation(&self) -> bool {
        usize::from(self.read.is_some())
            + usize::from(self.action.is_some())
            + usize::from(self.collection.is_some())
            + usize::from(self.proposal.is_some())
            == 1
    }
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let config = Self::deserialize(input)?;
        if !config.has_one_operation() {
            return Err(serde::de::Error::custom(
                registry_platform_yaml::Invalid::expected(
                    "exactly one register operation",
                    "Choose one of read, action, collection or proposal.",
                ),
            ));
        }
        Ok(config)
    }
}

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterRead")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Read {
    pub record_type: LocalId,
    pub route: LocalId,
    pub dataset: LocalId,
    pub record_id: ExternalId,
    /// Input holding the exact revision. Omit only for a current read.
    pub revision: Option<ExternalId>,
    /// Read the retained revision itself instead of pinning the current one.
    #[serde(default)]
    pub historical: bool,
    /// Output holding the returned record UUID, if needed.
    pub identity: Option<ExternalId>,
    /// Output holding the returned record revision, if needed.
    pub version: Option<ExternalId>,
    /// Optional exact success code for the exported status field.
    pub status: Option<LocalId>,
    /// Status when the register has a later revision of the exact record. No
    /// other output is given then. Omit to refuse such an answer.
    pub changed: Option<LocalId>,
    /// Flow output to public register field. No wildcard or implicit fields.
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
    pub fields: BTreeMap<ExternalId, ExternalId>,
    /// Only these fields carry proposed data. Omit for confirmed data only.
    #[serde(default)]
    pub proposed: UniqueList<ExternalId>,
    /// Omit for a plain record read with no trusted human filing.
    pub filing: Option<Filing>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterFiling")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Filing {
    pub subject: ExternalId,
    pub initiator: ExternalId,
    pub issuer: Url,
    pub principal_claim: ExternalId,
    pub issuer_field: ExternalId,
    pub claim_field: ExternalId,
    pub subject_field: ExternalId,
    pub first_submitted_at: ExternalId,
    #[serde(default)]
    pub subject_fields: UniqueList<ExternalId>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterAction")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Action {
    pub name: LocalId,
    pub definition_revision: Digest,
    /// Public register input to Flow input.
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
    pub inputs: BTreeMap<ExternalId, ExternalId>,
    /// One target per condition, indexed by the public reference input.
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
    pub targets: BTreeMap<ExternalId, Target>,
    /// Exact permitted receipt, indexed by the register's effect identifiers.
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::local_keys))]
    pub effects: BTreeMap<LocalId, Effect>,
    /// Omit only for a register action without an approval requirement.
    pub approval: Option<Approval>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterTarget")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Target {
    pub route: LocalId,
    pub dataset: LocalId,
    pub record_type: LocalId,
    /// A single authorized field of the original read to verify revision.
    pub field: ExternalId,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterEffect")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Effect {
    pub record_type: LocalId,
    /// Existing reference input for a patch. Omit only for a creation.
    pub target: Option<ExternalId>,
    pub record_id: Option<ExternalId>,
    pub revision: Option<ExternalId>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterApproval")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Approval {
    pub authority: LocalId,
    pub producer: LocalId,
    pub policy: PolicyPin,
    /// Exclusive business key, mapped from the original trusted filing.
    pub subject: ExternalId,
    /// Flow input mapped from the selected review receipt.
    pub receipt: ExternalId,
    pub target: ExternalId,
    pub request: ExternalId,
    pub result: ExternalId,
    pub submission: ExternalId,
    pub subject_fields: UniqueList<ExternalId>,
    pub context_fields: UniqueList<ExternalId>,
    pub context_inputs: UniqueList<ExternalId>,
    /// Required, reviewed file selections in the protected submitted display.
    /// Each has its own restricted, canonical Action input.
    #[serde(default)]
    pub context_files: UniqueList<ExternalId>,
    /// Public scalar input names checked against the exact approval form.
    #[serde(default)]
    pub result_fields: UniqueList<ExternalId>,
    /// Complete file groups from the approval, encoded by the host rather
    /// than supplied by a process or projected as business inputs.
    #[serde(default)]
    pub result_files: UniqueList<ExternalId>,
    /// Decision answer role to required proof group. Omit for no answers.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::local_keys))]
    pub answers: BTreeMap<LocalId, LocalId>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterPolicyPin")
)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyPin {
    pub id: LocalId,
    pub version: ExternalId,
    pub digest: Digest,
}

use registry_platform_yaml::BoundedU32;

/// Finite pages have a separate on-wire budget in addition to the export's
/// limit on projected rows. The smallest limit is always enforced.
#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterCollection")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Collection {
    pub status: LocalId,
    pub record_type: LocalId,
    pub route: LocalId,
    pub dataset: LocalId,
    pub output: ExternalId,
    pub identity: ExternalId,
    pub version: ExternalId,
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
    pub fields: BTreeMap<ExternalId, ExternalId>,
    pub page_size: BoundedU32<1, 100>,
    pub maximum_pages: BoundedU32<1, 100>,
    pub maximum_items: BoundedU32<1, 10000>,
    pub maximum_bytes: BoundedU32<1, 8388608>,
    pub request: CollectionRequest,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterCollectionRequest", !remote, tag = "type")
)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum CollectionRequest {
    Batch {
        ids: UniqueList<ExternalId>,
    },
    Query {
        /// When true every continuation must belong to one retained snapshot.
        snapshot: bool,
        /// Equality comparisons from public API fields to Flow input names.
        #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
        equals: BTreeMap<ExternalId, ExternalId>,
    },
    Relationship {
        source_record_type: LocalId,
        source_route: LocalId,
        path: LocalId,
        route: LocalId,
        from: ExternalId,
    },
}

registry_platform_yaml::tagged_union!(CollectionRequest);

/// The target read is a separately authorized, revision-pinned check of
/// trusted system fields. A proposed identifier alone conveys no identity.
#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterProposalFiling")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ProposalFiling {
    pub reference: ExternalId,
    pub route: LocalId,
    pub dataset: LocalId,
    pub record_type: LocalId,
    pub target_id: ExternalId,
    pub target_revision: ExternalId,
    pub submission_version: ExternalId,
    pub identity: Filing,
}

/// A Proposal is an independent BReg resource. No proposal input can claim
/// the authority or revision of a committed Record.
#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterProposal")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Proposal {
    pub status: LocalId,
    pub action: LocalId,
    pub definition_revision: Digest,
    pub maximum_bytes: BoundedU32<1, 8388608>,
    pub identity: ExternalId,
    pub submission: ExternalId,
    pub request: ProposalRequest,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "RegisterProposalRequest", !remote, tag = "type")
)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum ProposalRequest {
    Current {
        proposal_id: ExternalId,
        revision: Option<ExternalId>,
        version: ExternalId,
        state: ExternalId,
        #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
        fields: BTreeMap<ExternalId, ExternalId>,
        filing: Option<Box<ProposalFiling>>,
    },
    Retained {
        proposal_id: ExternalId,
        submission_version: ExternalId,
        current: ExternalId,
        effect: ExternalId,
        review: Option<ExternalId>,
        application: Option<ExternalId>,
    },
    ForTarget {
        target: ExternalId,
        record_type: LocalId,
        reference: ExternalId,
        version: ExternalId,
        state: ExternalId,
        output: ExternalId,
        page_size: BoundedU32<1, 100>,
        maximum_pages: BoundedU32<1, 100>,
        maximum_items: BoundedU32<1, 10000>,
    },
}

registry_platform_yaml::tagged_union!(ProposalRequest);
