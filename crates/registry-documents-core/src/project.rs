// SPDX-License-Identifier: Apache-2.0

//! The authored project document, `documents.yaml`.
//!
//! The model reads the whole project shape through the shared reader, so an
//! adopter's editor, `documentsctl check`, and the runtime refuse the same
//! documents at the same positions. It is configuration only: the decisions
//! the policies imply (who may place a document in custody, issue a grant,
//! or read a released version) are made by the runtime, and the hook
//! declarations are carried for the runtime's delivery path.

use std::collections::BTreeMap;

use registry_platform_hooks::{HookDeclaration, HookHandlerSource, HookPhase as SharedHookPhase};
use registry_platform_yaml::{
    shape_union, ApiVersion, BoundedU32, BoundedU64, Decoded, Diagnostic, DisplayText, Document,
    EnvelopeRule, Expect, ExternalId, FormatSpec, Identified, Invalid, LocalId, ProjectIdentity,
    Reader, RemovedKey, Report, RetiredApiVersion, Severity, UniqueIdList, UniqueList,
};
use serde::{Deserialize, Serialize};

use crate::custody::AllowedContentTypes;
use crate::naming::{DOCUMENTS_PROJECT_API_VERSION, DOCUMENTS_PROJECT_KIND};

/// Previous apiVersion of the authored project document, retired when the
/// person custody vocabulary was separated from acting-for representation.
const RETIRED_DOCUMENTS_PROJECT_API_VERSION: &str =
    "id.registrystack.org/formats/documents/project/v1alpha1";

/// The format a `documents.yaml` file declares (CFG-ENV-1).
pub const DOCUMENTS_PROJECT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: DOCUMENTS_PROJECT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(DOCUMENTS_PROJECT_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: RETIRED_DOCUMENTS_PROJECT_API_VERSION,
            replacement: "Update apiVersion to id.registrystack.org/formats/documents/project/v1alpha2, rename actsAs: represented-principal to actsAs: person, rename representedPrincipalProfile to personProfile, rename representedPrincipalGrants to personGrants, and rename custodian: represented-principal to custodian: person.",
        }],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/accessProfiles/*/role",
            replacement: "Write the same value as actsAs.",
        },
        RemovedKey {
            pointer: "/documentPolicies/*/representedPrincipalProfile",
            replacement: "Rename representedPrincipalProfile to personProfile.",
        },
        RemovedKey {
            pointer: "/documentPolicies/*/representedPrincipalGrants",
            replacement: "Rename representedPrincipalGrants to personGrants.",
        },
    ],
};

/// Scope names an issuer may put into a token without checking a role, so a
/// token carries them whatever the person holds. No access profile may
/// require one as its own scope.
pub const STANDARD_SCOPE_NAMES: [&str; 6] =
    ["openid", "profile", "email", "phone", "address", "roles"];

/// The largest document a deployment or a policy may admit: one gibibyte.
pub const MAXIMUM_DOCUMENT_BYTES: u64 = 1_073_741_824;

/// The largest byte quota one custodian may hold under one policy: one
/// tebibyte.
pub const MAXIMUM_CUSTODIAN_BYTES: u64 = 1_099_511_627_776;

/// The longest any grant or cleanup period may run, in hours: one year.
pub const MAXIMUM_PERIOD_HOURS: u32 = 8_760;

/// The authored project document, `documents.yaml`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DocumentsProject {
    pub api_version: String,
    pub kind: String,
    pub project: ProjectIdentity,
    /// The caller profiles a document policy names, by id.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<AccessProfile>")
    )]
    pub access_profiles: BTreeMap<LocalId, AccessProfile>,
    /// The policies a document is held under, by id.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<DocumentPolicy>")
    )]
    pub document_policies: BTreeMap<LocalId, DocumentPolicy>,
    /// After-commit observer hooks. A project with none omits the member.
    #[serde(default)]
    pub hooks: UniqueIdList<HookPolicy>,
}

impl DocumentsProject {
    /// Read one `documents.yaml` file through the shared reader. `file` is
    /// the name diagnostics carry. A refusal is the report a check command
    /// prints unchanged. A `${...}` expression is refused: substitution
    /// applies to the runtime configuration only (CFG-SEC-2).
    ///
    /// Every reference is resolved here too (CFG-ID-4): a policy that names
    /// an undeclared profile, a profile listed against its role, a
    /// requester client two profiles share, or a default grant expiry above
    /// the policy maximum is refused at the member that carries it, every
    /// finding in one report.
    pub fn decode(file: &str, bytes: &[u8]) -> Result<Decoded<Self>, Report> {
        let mut hook = registry_platform_config::AuthoredExpressions;
        let decoded = Reader::new(file)
            .with_hook(&mut hook)
            .decode::<Self>(bytes, &Expect::one(&DOCUMENTS_PROJECT_FORMAT))?;
        let findings = decoded.value.reference_findings(&decoded.document);
        if findings.is_empty() {
            Ok(decoded)
        } else {
            Err(decoded.document.report_with(findings))
        }
    }

    /// The reference and consistency findings of a decoded project.
    fn reference_findings(&self, document: &Document) -> Vec<Diagnostic> {
        let mut findings = Vec::new();
        let mut clients: BTreeMap<&str, &LocalId> = BTreeMap::new();
        // Custody and grants compare a caller by issuer, subject, and actor
        // kind, and any profile can be reached through any issuer entry that
        // admits its client, so profiles of one actor kind must read the
        // subject from one claim.
        let mut claims: BTreeMap<&str, &str> = BTreeMap::new();
        for (id, profile) in &self.access_profiles {
            let claim = profile.principal_claim.as_str();
            if *claims.entry(profile.actor_kind.as_str()).or_insert(claim) != claim {
                findings.push(document.diagnostic_at_value(
                    Severity::Error,
                    "documents.project.mixed-principal-claim",
                    &format!("/accessProfiles/{id}/principalClaim"),
                    "another access profile for this actor kind reads the caller's subject from a different claim",
                    "Name one principalClaim for every access profile of the same actorKind, so a claim value under one profile can never be taken for another profile's subject.",
                ));
            }
            for (index, client) in profile.requester_clients.as_slice().iter().enumerate() {
                if clients.insert(client.as_str(), id).is_some() {
                    findings.push(document.diagnostic_at_value(
                        Severity::Error,
                        "documents.project.shared-requester-client",
                        &format!("/accessProfiles/{id}/requesterClients/{index}"),
                        "this requester client already resolves to another access profile",
                        "List each OAuth client in exactly one access profile, so a token never resolves to two authorities.",
                    ));
                }
            }
        }
        for (id, profile) in &self.access_profiles {
            for (index, scope) in profile.required_scopes.as_slice().iter().enumerate() {
                let pointer = format!("/accessProfiles/{id}/requiredScopes/{index}");
                if !valid_scope(scope.as_str()) {
                    findings.push(document.diagnostic_at_value(
                        Severity::Error,
                        "documents.project.invalid-scope",
                        &pointer,
                        "this is not an exact scope token",
                        "Write each scope as an exact token of printable ASCII without spaces, quotes, backslashes or `*`, at most 128 bytes.",
                    ));
                } else if STANDARD_SCOPE_NAMES.contains(&scope.as_str()) {
                    findings.push(document.diagnostic_at_value(
                        Severity::Error,
                        "documents.project.standard-scope-name",
                        &pointer,
                        "this is spelled like a standard scope name, which an issuer puts into a token without checking a role",
                        "Rename the scope, for example with the product's prefix: documents:staff.",
                    ));
                }
            }
        }
        for (id, profile) in &self.access_profiles {
            if profile.acts_as == ActsAs::Operator && profile.institution.is_some() {
                findings.push(document.diagnostic_at_value(
                    Severity::Error,
                    "documents.project.operator-institution",
                    &format!("/accessProfiles/{id}/institution"),
                    "an operator profile acts for no institution",
                    "Remove institution from the operator profile: an operator reserves no document, so no issuing institution is recorded for it.",
                ));
            }
            if profile.required_scopes.is_unrestricted()
                && (profile.acts_as != ActsAs::Recipient || profile.actor_kind != ActorKind::Human)
            {
                findings.push(document.diagnostic_at_value(
                    Severity::Error,
                    "documents.project.unrestricted-scopes-not-a-person-recipient",
                    &format!("/accessProfiles/{id}/requiredScopes"),
                    "only a recipient profile for a person may require no scope",
                    "List the scopes this profile requires, or set actsAs: recipient and actorKind: human for people who only open what a document grant names.",
                ));
            }
            if profile.acts_as == ActsAs::Operator && profile.actor_kind != ActorKind::Human {
                findings.push(document.diagnostic_at_value(
                    Severity::Error,
                    "documents.project.operator-not-human",
                    &format!("/accessProfiles/{id}/actorKind"),
                    "an operator profile is for a person",
                    "Set actorKind to human: an operator replays and discards held work, and only a named person makes such a change.",
                ));
            }
        }
        for id in self.profiles_without_own_scope() {
            findings.push(document.diagnostic_at_value(
                Severity::Error,
                "documents.project.profile-without-own-scope",
                &format!("/accessProfiles/{id}/requiredScopes"),
                "every scope this access profile requires is also required by other access profiles",
                "Give the profile a requiredScopes entry that no other access profile requires, so a token carrying only another profile's scope is never admitted here.",
            ));
        }
        for (id, policy) in &self.document_policies {
            let base = format!("/documentPolicies/{id}");
            let lists = [
                ("custodyProfiles", &policy.custody_profiles, CUSTODY_ROLES),
                (
                    "grantingProfiles",
                    &policy.granting_profiles,
                    GRANTING_ROLES,
                ),
                (
                    "recipientProfiles",
                    &policy.recipient_profiles,
                    RECIPIENT_ROLES,
                ),
                (
                    "operatorProfiles",
                    &policy.operator_profiles,
                    OPERATOR_ROLES,
                ),
                (
                    "recoveryProfiles",
                    &policy.recovery_profiles,
                    OPERATOR_ROLES,
                ),
            ];
            let representatives = policy.representation.as_ref().map(|representation| {
                (
                    "representation/representativeProfiles",
                    &representation.representative_profiles,
                    PERSON_ROLES,
                )
            });
            for (member, list, roles) in lists.into_iter().chain(representatives) {
                for (index, profile) in list.iter().enumerate() {
                    let pointer = format!("{base}/{member}/{index}");
                    if let Some(finding) = self.profile_finding(document, &pointer, profile, roles)
                    {
                        findings.push(finding);
                    }
                }
            }
            for (index, profile) in policy.recovery_profiles.iter().enumerate() {
                if !policy.operator_profiles.contains(profile) {
                    findings.push(document.diagnostic_at_value(
                        Severity::Error,
                        "documents.project.recovery-profile-not-operator",
                        &format!("{base}/recoveryProfiles/{index}"),
                        "this recovery profile is not one of the policy's operator profiles",
                        "List the profile in operatorProfiles too: an operator recovers only the work it may read.",
                    ));
                }
            }
            let pointer = format!("{base}/personProfile");
            if let Some(finding) =
                self.profile_finding(document, &pointer, &policy.person_profile, PERSON_ROLES)
            {
                findings.push(finding);
            }
            let restrictions = &policy.mandatory_restrictions;
            if restrictions.grant_expiry_hours.get() > restrictions.maximum_grant_expiry_hours.get()
            {
                findings.push(document.diagnostic_at_value(
                    Severity::Error,
                    "documents.project.grant-expiry-above-maximum",
                    &format!("{base}/mandatoryRestrictions/grantExpiryHours"),
                    "the default grant expiry is above the policy's maximum grant expiry",
                    "Lower grantExpiryHours to at most maximumGrantExpiryHours, or raise the maximum.",
                ));
            }
        }
        for (index, hook) in self.hooks.iter().enumerate() {
            for (position, policy) in hook.policies.as_slice().iter().enumerate() {
                if !self.document_policies.contains_key(policy) {
                    findings.push(document.diagnostic_at_value(
                        Severity::Error,
                        "documents.project.unknown-hook-policy",
                        &format!("/hooks/{index}/policies/{position}"),
                        "this names a document policy the project does not declare",
                        "Name a policy declared under documentPolicies, or declare it.",
                    ));
                }
            }
            let allowed = hook.trigger.fields();
            for (position, field) in hook.projection.iter().enumerate() {
                if !allowed.contains(&field.as_str()) {
                    findings.push(document.diagnostic_at_value(
                        Severity::Error,
                        "documents.project.unsupported-hook-projection",
                        &format!("/hooks/{index}/projection/{position}"),
                        "this field is not in the trigger's closed projection",
                        "List only fields the trigger projects: documentId, policyId, policyVersion, versionDigest, and versionId, and for document-grant.changed also actorKind, change, expiresAt, and grantId.",
                    ));
                }
            }
        }
        findings
    }

    /// The profiles, in id order, whose every required scope another profile
    /// also requires. A person signs in through any client of the
    /// deployment, so a profile is selected safely by its client only when
    /// its scope gate cannot be met by a token meant for another profile.
    /// A sole profile has no other to share with. A profile that requires no
    /// scope is left out: a token meant for another profile gains nothing
    /// there, because it opens only a grant that names the sign-in issuer of
    /// a verified call context.
    fn profiles_without_own_scope(&self) -> Vec<&LocalId> {
        let mut holders: BTreeMap<&str, usize> = BTreeMap::new();
        for profile in self.access_profiles.values() {
            for scope in profile.required_scopes.as_slice() {
                *holders.entry(scope.as_str()).or_default() += 1;
            }
        }
        self.access_profiles
            .iter()
            .filter(|(_, profile)| {
                !profile.required_scopes.is_unrestricted()
                    && profile
                        .required_scopes
                        .as_slice()
                        .iter()
                        .all(|scope| holders[scope.as_str()] > 1)
            })
            .map(|(id, _)| id)
            .collect()
    }

    /// The shared declarations of the project's observer hooks, in
    /// declaration order.
    #[must_use]
    pub fn hook_declarations(&self) -> Vec<HookDeclaration> {
        self.hooks.iter().map(HookPolicy::declaration).collect()
    }

    /// The finding for one profile reference, if it names no declared
    /// profile or a profile whose role the member does not admit.
    fn profile_finding(
        &self,
        document: &Document,
        pointer: &str,
        profile: &LocalId,
        roles: &[ActsAs],
    ) -> Option<Diagnostic> {
        match self.access_profiles.get(profile) {
            None => Some(document.diagnostic_at_value(
                Severity::Error,
                "documents.project.unknown-profile",
                pointer,
                "this names an access profile the project does not declare",
                "Name a profile declared under accessProfiles, or declare it.",
            )),
            Some(declared) if !roles.contains(&declared.acts_as) => {
                Some(document.diagnostic_at_value(
                    Severity::Error,
                    "documents.project.profile-role-mismatch",
                    pointer,
                    "this names an access profile whose role this member does not admit",
                    "Custody profiles have the custodian or person role, granting profiles the custodian role, the person profile and representative profiles the person role, recipient profiles the recipient role, and operator and recovery profiles the operator role.",
                ))
            }
            Some(_) => None,
        }
    }
}

/// The roles a policy's custody profiles may have.
const CUSTODY_ROLES: &[ActsAs] = &[ActsAs::Custodian, ActsAs::Person];
/// The roles a policy's granting profiles may have.
const GRANTING_ROLES: &[ActsAs] = &[ActsAs::Custodian];
/// The roles a policy's person profile may have.
const PERSON_ROLES: &[ActsAs] = &[ActsAs::Person];
/// The roles a policy's recipient profiles may have.
const RECIPIENT_ROLES: &[ActsAs] = &[ActsAs::Recipient];
/// The roles a policy's operator and recovery profiles may have.
const OPERATOR_ROLES: &[ActsAs] = &[ActsAs::Operator];

/// One declared caller profile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessProfile {
    /// A name for the profile, accepted for authoring and tooling; never matched against a caller.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    /// What the profile is for, accepted for authoring and tooling; never matched against a caller.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    /// `sub`, or the name of another string claim identifying the principal.
    /// Every profile of one actor kind names the same claim.
    pub principal_claim: ExternalId,
    /// The scopes a token must carry, at least one, or `unrestricted`. A
    /// person whose profile is `unrestricted` lists and downloads only what
    /// document grants naming their sign-in issuer release to them.
    pub required_scopes: RequiredScopes,
    /// The OAuth clients whose tokens resolve to this profile; at least one.
    pub requester_clients: ListedIds,
    /// The actor kind the token must claim.
    pub actor_kind: ActorKind,
    /// What a caller resolved to this profile is to a document.
    pub acts_as: ActsAs,
    /// The institution this profile acts for. The Document Store records it
    /// as the issuing institution of every document version a caller under
    /// this profile reserves; a profile that names none records none.
    #[serde(default)]
    pub institution: Option<ExternalId>,
}

/// One RFC 6749 scope token, without the wildcard and within the length the
/// identity facts allow, so the project reader and the facts reader accept
/// the same spellings.
fn valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 128
        && !scope.contains('*')
        && scope.bytes().all(|byte| {
            byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
        })
}

/// A list of at least one distinct identifier, external unless named
/// otherwise. An empty list is refused, because it reads as both "none" and
/// "any" (CFG-EMPTY-2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListedIds<T = ExternalId>(Vec<T>);

impl<T> ListedIds<T> {
    /// The listed identifiers, in authored order.
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }
}

impl<'de, T> Deserialize<'de> for ListedIds<T>
where
    T: Deserialize<'de> + Eq + std::hash::Hash,
{
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = UniqueList::<T>::deserialize(deserializer)?.into_vec();
        if items.is_empty() {
            return Err(Invalid::expected(
                "a list of at least one entry",
                "List at least one entry; an empty list does not restrict anything.",
            )
            .into_error());
        }
        Ok(Self(items))
    }
}

#[cfg(feature = "schema")]
impl<T: schemars::JsonSchema> schemars::JsonSchema for ListedIds<T> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        format!("ListedIds_{}", T::schema_name()).into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = generator.subschema_for::<UniqueList<T>>();
        schema.insert("minItems".to_owned(), 1.into());
        schema
    }
}

const SCOPES_EXPECTED: &str = "unrestricted, or a list of at least one scope";
const SCOPES_ACTION: &str =
    "List the scopes a token must carry, or write unrestricted to require none.";

/// The keyword `unrestricted`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnrestrictedKeyword;

impl<'de> Deserialize<'de> for UnrestrictedKeyword {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if String::deserialize(deserializer)? == "unrestricted" {
            Ok(Self)
        } else {
            Err(Invalid::expected(SCOPES_EXPECTED, SCOPES_ACTION).into_error())
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for UnrestrictedKeyword {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "UnrestrictedKeyword".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Require no scope.",
            "type": "string",
            "const": "unrestricted",
        })
    }
}

/// The scopes an access profile requires: the keyword `unrestricted`, or a
/// list of at least one scope. An empty list is refused, because it reads as
/// both "none" and "any" (CFG-EMPTY-2).
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
pub enum RequiredScopes {
    Unrestricted(UnrestrictedKeyword),
    Listed(ListedIds),
}

shape_union!(RequiredScopes { scalar => Unrestricted, list => Listed });

impl RequiredScopes {
    /// Whether a token needs no scope at all.
    #[must_use]
    pub const fn is_unrestricted(&self) -> bool {
        matches!(self, Self::Unrestricted(_))
    }

    /// The listed scopes, in authored order; none for `unrestricted`.
    #[must_use]
    pub fn as_slice(&self) -> &[ExternalId] {
        match self {
            Self::Unrestricted(_) => &[],
            Self::Listed(scopes) => scopes.as_slice(),
        }
    }
}

/// An actor kind: a service, or a human person.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ActorKind {
    Service,
    Human,
}

impl ActorKind {
    /// Every actor kind, so a caller that sweeps the kinds follows a new one.
    pub const ALL: [Self; 2] = [Self::Service, Self::Human];

    /// The spelling the project and the store use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Human => "human",
        }
    }

    /// The kind `text` spells, if any.
    #[must_use]
    pub fn from_str_exact(text: &str) -> Option<Self> {
        match text {
            "service" => Some(Self::Service),
            "human" => Some(Self::Human),
            _ => None,
        }
    }
}

/// What a caller resolved to an access profile is to a document.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ActsAs {
    /// Places documents in custody and issues document grants.
    Custodian,
    /// The person a document is held for, signing in as themselves.
    Person,
    /// Reads exactly the document version a document grant names.
    Recipient,
    /// Lists and reads the verification, erasure, and hook delivery work of
    /// the policies that name it in `operatorProfiles`; never a document's
    /// content, and never a custodian, grantor, or recipient.
    Operator,
}

/// One document policy: who may hold, grant, and receive a document held
/// under it, and the restrictions every such document carries.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DocumentPolicy {
    pub version: String,
    pub label: DisplayText,
    /// Profiles that may place a document in custody under this policy.
    pub custody_profiles: UniqueList<LocalId>,
    /// Profiles that may issue a document grant on a document they hold in
    /// custody under this policy. A system that only reserved a document for
    /// another custodian never grants on it.
    pub granting_profiles: UniqueList<LocalId>,
    /// The profile the person a document is held for authenticates under.
    pub person_profile: LocalId,
    /// Whether the person a document is held for may issue document grants themselves.
    pub person_grants: PersonGrants,
    /// Who holds a document a service places for a named person: the
    /// reserving system for its institution, or that person.
    pub custodian: CustodianRule,
    /// Profiles a document grant may name as its recipient.
    pub recipient_profiles: UniqueList<LocalId>,
    /// Operator profiles that may list and read this policy's verification
    /// jobs, erasure jobs, and hook deliveries. Empty grants nobody.
    pub operator_profiles: UniqueList<LocalId>,
    /// Operator profiles that may replay or discard that work. Each is also
    /// one of the `operatorProfiles`. Empty grants nobody.
    pub recovery_profiles: UniqueList<LocalId>,
    /// Omit to grant no representative access and preserve the policy binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub representation: Option<Representation>,
    pub mandatory_restrictions: MandatoryRestrictions,
}

/// How a signed-in person may represent a party under this policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Representation {
    /// Local id bound by the runtime's `mandateChecks`.
    pub register: LocalId,
    /// Membership source Record types in that register.
    #[serde(deserialize_with = "mandate_sources")]
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1, "maxItems" = 8)))]
    pub mandate_sources: UniqueList<LocalId>,
    /// Profiles with `actsAs: person` that may act for the party.
    pub representative_profiles: UniqueList<LocalId>,
}

fn mandate_sources<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<UniqueList<LocalId>, D::Error> {
    let sources = UniqueList::deserialize(deserializer)?;
    if !(1..=8).contains(&sources.len()) {
        return Err(Invalid::expected(
            "a list of one to eight mandate sources",
            "List one to eight membership source Record types in the named register.",
        )
        .into_error());
    }
    Ok(sources)
}

/// Who holds a document a service places for a named person.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CustodianRule {
    /// Custody stays with the reserving system, acting for its
    /// institution. The named person is recorded on the document and has
    /// no standing on it; only a document grant releases it to them.
    Institution,
    /// The named person is the custodian. The reserving system sees the
    /// document's metadata and status but is neither released its content
    /// nor allowed to grant on it.
    Person,
}

/// Whether the person a document is held for may issue document grants themselves.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum PersonGrants {
    Refused,
    Permitted,
}

/// The restrictions every document held under a policy carries.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MandatoryRestrictions {
    /// The largest document a reservation may declare. It may not exceed
    /// the deployment ceiling `storage.maximumDocumentBytes`; the runtime
    /// refuses to start otherwise.
    pub maximum_document_bytes: BoundedU64<1, MAXIMUM_DOCUMENT_BYTES>,
    /// The bytes one custodian may hold under this policy, counted over
    /// every reserved or stored version not yet erased and checked at
    /// reservation.
    pub maximum_custodian_bytes: BoundedU64<1, MAXIMUM_CUSTODIAN_BYTES>,
    /// The media types a document may be declared as, matched exactly.
    pub allowed_content_types: AllowedContentTypes,
    pub grant_expiry_hours: BoundedU32<1, MAXIMUM_PERIOD_HOURS>,
    pub maximum_grant_expiry_hours: BoundedU32<1, MAXIMUM_PERIOD_HOURS>,
    /// Time between the custodian's removal request, or a rejection, and
    /// erasure of the bytes, and the length of a reservation's upload
    /// window. At least one hour, so an operator always has a window to
    /// restore from a mistaken request. Grant expiry and revocation erase
    /// nothing: they only stop a grant releasing.
    pub cleanup_grace_hours: BoundedU32<1, MAXIMUM_PERIOD_HOURS>,
}

/// One after-commit observer hook.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HookPolicy {
    pub id: LocalId,
    pub phase: HookPhase,
    pub trigger: HookTrigger,
    /// The document policies whose documents the observer hears about: a
    /// change to a document held under any other policy captures nothing
    /// for it. Listing them is the operator's declaration of who may
    /// receive which documents' events.
    pub policies: ListedIds<LocalId>,
    /// The fields of the trigger's projection the observer receives.
    pub projection: UniqueList<ExternalId>,
    pub handler: HookHandler,
}

impl Identified for HookPolicy {
    fn id(&self) -> &str {
        self.id.as_str()
    }
}

/// When an observer hook runs relative to the triggering transaction.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum HookPhase {
    After,
}

/// The committed change an observer hook follows.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum HookTrigger {
    #[serde(rename = "document-version.ready")]
    DocumentVersionReady,
    #[serde(rename = "document-version.rejected")]
    DocumentVersionRejected,
    #[serde(rename = "document-grant.changed")]
    DocumentGrantChanged,
}

/// The closed fields a version observer may project: which version of which
/// document, and under which policy. Content, labels, media types, names,
/// subjects, the actors involved, and anything about the person a document
/// describes are not representable.
pub const DOCUMENT_VERSION_EVENT_FIELDS: &[&str] = &[
    "documentId",
    "policyId",
    "policyVersion",
    "versionDigest",
    "versionId",
];

/// The closed fields a grant observer may project: the version fields, the
/// grant, whether it was issued or revoked, the kind of the caller that
/// issued or revoked it, and the expiry frozen into it at issue. A grant
/// that reaches its expiry emits no event, so an observer that tracks
/// access reads the expiry here. The recipient is not representable.
pub const DOCUMENT_GRANT_EVENT_FIELDS: &[&str] = &[
    "actorKind",
    "change",
    "documentId",
    "expiresAt",
    "grantId",
    "policyId",
    "policyVersion",
    "versionDigest",
    "versionId",
];

impl HookTrigger {
    /// Every trigger, in declaration order.
    pub const ALL: [Self; 3] = [
        Self::DocumentVersionReady,
        Self::DocumentVersionRejected,
        Self::DocumentGrantChanged,
    ];

    /// The trigger as it is spelled in `documents.yaml`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DocumentVersionReady => "document-version.ready",
            Self::DocumentVersionRejected => "document-version.rejected",
            Self::DocumentGrantChanged => "document-grant.changed",
        }
    }

    /// The closed fields an observer of this trigger may project, sorted.
    #[must_use]
    pub const fn fields(self) -> &'static [&'static str] {
        match self {
            Self::DocumentVersionReady | Self::DocumentVersionRejected => {
                DOCUMENT_VERSION_EVENT_FIELDS
            }
            Self::DocumentGrantChanged => DOCUMENT_GRANT_EVENT_FIELDS,
        }
    }

    /// `$id` of the data schema every event of this trigger carries as its
    /// `dataschema`, so a consumer can name the event exactly.
    #[must_use]
    pub const fn data_schema_id(self) -> &'static str {
        match self {
            Self::DocumentVersionReady => crate::DOCUMENT_VERSION_READY_EVENT_SCHEMA_ID,
            Self::DocumentVersionRejected => crate::DOCUMENT_VERSION_REJECTED_EVENT_SCHEMA_ID,
            Self::DocumentGrantChanged => crate::DOCUMENT_GRANT_CHANGED_EVENT_SCHEMA_ID,
        }
    }

    /// File name of the published data schema of this trigger.
    #[must_use]
    pub const fn data_schema_file(self) -> &'static str {
        match self {
            Self::DocumentVersionReady => crate::DOCUMENT_VERSION_READY_EVENT_SCHEMA_FILE,
            Self::DocumentVersionRejected => crate::DOCUMENT_VERSION_REJECTED_EVENT_SCHEMA_FILE,
            Self::DocumentGrantChanged => crate::DOCUMENT_GRANT_CHANGED_EVENT_SCHEMA_FILE,
        }
    }

    /// The trigger a shared declaration spells, if it is one of these.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|trigger| trigger.as_str() == name)
    }
}

impl HookPolicy {
    /// The shared declaration the hook runtime reads. A Document Store hook
    /// has no condition and no proposal principal, so the declaration carries
    /// neither.
    #[must_use]
    pub fn declaration(&self) -> HookDeclaration {
        let HookHandler::Url { destination_id } = &self.handler;
        HookDeclaration {
            id: self.id.as_str().to_owned(),
            phase: match self.phase {
                HookPhase::After => SharedHookPhase::After,
            },
            trigger: self.trigger.as_str().to_owned(),
            when: None,
            principal: None,
            projection: self
                .projection
                .iter()
                .map(|field| field.as_str().to_owned())
                .collect(),
            handler: HookHandlerSource::Url {
                destination_id: destination_id.as_str().to_owned(),
            },
        }
    }
}

/// Where an observer hook delivers, chosen by its `type` member: a URL
/// destination the runtime configuration binds under `destinations.hooks`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum HookHandler {
    Url { destination_id: LocalId },
}
registry_platform_yaml::tagged_union!(HookHandler);

/// The schema of a map keyed by local identifiers: an object whose property
/// names are `LocalId` and whose values are `V`.
#[cfg(feature = "schema")]
pub fn local_id_map_schema<V: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    let names = generator.subschema_for::<LocalId>();
    schemars::json_schema!({
        "type": "object",
        "propertyNames": names,
        "additionalProperties": generator.subschema_for::<V>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const STARTER: &str =
        include_str!("../../../products/documents/examples/starter/documents.yaml");
    const DEVELOPMENT_STARTER: &str =
        include_str!("../../../products/documents/examples/development-starter/documents.yaml");

    #[test]
    fn the_development_starter_project_reads_as_written() {
        let decoded = DocumentsProject::decode("documents.yaml", DEVELOPMENT_STARTER.as_bytes())
            .unwrap_or_else(|report| {
                panic!("the development starter project is refused: {report:?}")
            });
        let project = decoded.value;
        assert_eq!(project.api_version, DOCUMENTS_PROJECT_API_VERSION);
        assert_eq!(project.project.id.as_str(), "civil-registry-documents");
        assert_eq!(project.access_profiles.len(), 5);
        assert_eq!(
            project.access_profiles[&LocalId::new("citizen").unwrap()].acts_as,
            ActsAs::Person
        );
        assert_eq!(project.document_policies.len(), 3);
        let delivery = &project.document_policies[&LocalId::new("citizen-delivery").unwrap()];
        assert_eq!(delivery.person_profile.as_str(), "citizen");
        assert_eq!(delivery.person_grants, PersonGrants::Permitted);
        assert_eq!(delivery.custodian, CustodianRule::Person);
        let institutional =
            &project.document_policies[&LocalId::new("institutional-custody").unwrap()];
        assert_eq!(institutional.person_profile.as_str(), "citizen");
        assert_eq!(institutional.person_grants, PersonGrants::Refused);
        assert_eq!(institutional.custodian, CustodianRule::Institution);
        assert!(project.hooks.is_empty());
    }

    #[test]
    fn a_v1alpha1_project_is_refused_as_retired_naming_every_rename() {
        let text = STARTER.replacen(
            DOCUMENTS_PROJECT_API_VERSION,
            RETIRED_DOCUMENTS_PROJECT_API_VERSION,
            1,
        );
        assert_ne!(text, STARTER);
        let report = DocumentsProject::decode("documents.yaml", text.as_bytes())
            .expect_err("v1alpha1 must be refused as retired");
        let retired = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "config.retired-api-version")
            .unwrap_or_else(|| {
                panic!(
                    "expected config.retired-api-version, got {:?}",
                    report.diagnostics()
                )
            });
        assert_eq!(retired.path, "/apiVersion");
        for expected in [
            DOCUMENTS_PROJECT_API_VERSION,
            "actsAs: represented-principal",
            "actsAs: person",
            "representedPrincipalProfile",
            "personProfile",
            "representedPrincipalGrants",
            "personGrants",
            "custodian: represented-principal",
            "custodian: person",
        ] {
            assert!(
                retired.suggested_action.contains(expected),
                "retired replacement missing `{expected}`: {:?}",
                retired.suggested_action
            );
        }
    }

    #[test]
    fn half_migrated_represented_principal_keys_name_their_v1alpha2_replacements() {
        let text = STARTER
            .replacen(
                "    personProfile: citizen\n",
                "    representedPrincipalProfile: citizen\n",
                1,
            )
            .replacen(
                "    personGrants: permitted\n",
                "    representedPrincipalGrants: permitted\n",
                1,
            );
        assert_ne!(text, STARTER);
        let report = DocumentsProject::decode("documents.yaml", text.as_bytes())
            .expect_err("half-migrated keys must be refused");
        let removed: Vec<(&str, &str)> = report
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "config.removed-key")
            .map(|diagnostic| {
                (
                    diagnostic.path.as_str(),
                    diagnostic.suggested_action.as_str(),
                )
            })
            .collect();
        assert_eq!(
            removed.len(),
            2,
            "expected two config.removed-key diagnostics, got {:?}",
            report.diagnostics()
        );
        assert_eq!(
            removed[0].0,
            "/documentPolicies/citizen-delivery/representedPrincipalProfile"
        );
        assert!(
            removed[0].1.contains("personProfile"),
            "missing personProfile guidance: {:?}",
            removed[0].1
        );
        assert_eq!(
            removed[1].0,
            "/documentPolicies/citizen-delivery/representedPrincipalGrants"
        );
        assert!(
            removed[1].1.contains("personGrants"),
            "missing personGrants guidance: {:?}",
            removed[1].1
        );
    }

    #[test]
    fn retired_represented_principal_enum_values_are_refused_and_guide_to_person() {
        for (written, replaced, expected_path) in [
            (
                "    actsAs: person\n",
                "    actsAs: represented-principal\n",
                "/accessProfiles/citizen/actsAs",
            ),
            (
                "    custodian: person\n",
                "    custodian: represented-principal\n",
                "/documentPolicies/citizen-delivery/custodian",
            ),
        ] {
            let text = STARTER.replacen(written, replaced, 1);
            assert_ne!(text, STARTER, "{expected_path}");
            let report = DocumentsProject::decode("documents.yaml", text.as_bytes())
                .expect_err("retired enum value must be refused");
            let diagnostic = report
                .diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.path == expected_path)
                .unwrap_or_else(|| {
                    panic!(
                        "expected diagnostic at {expected_path}, got {:?}",
                        report.diagnostics()
                    )
                });
            assert_eq!(diagnostic.code, "config.unknown-variant");
            assert!(
                diagnostic.suggested_action.contains("person"),
                "expected guidance to `person`, got {:?}",
                diagnostic.suggested_action
            );
        }
    }

    #[test]
    fn the_project_block_reads_a_label_and_description_that_leave_policy_bindings_unchanged() {
        let labelled_text = STARTER.replacen(
            "  version: \"1\"\n",
            "  version: \"1\"\n  label: Civil registry documents\n  description: Holds civil registry documents.\n",
            1,
        );
        let plain = DocumentsProject::decode("documents.yaml", STARTER.as_bytes())
            .expect("the starter reads")
            .value;
        let labelled = DocumentsProject::decode("documents.yaml", labelled_text.as_bytes())
            .expect("the project block reads a label and description")
            .value;
        assert_eq!(plain.project.label, None);
        assert_eq!(
            labelled.project.label.as_deref(),
            Some("Civil registry documents")
        );
        assert_eq!(
            labelled.project.description.as_deref(),
            Some("Holds civil registry documents.")
        );
        for (id, policy) in &plain.document_policies {
            assert_eq!(
                policy.binding(id).unwrap(),
                labelled.document_policies[id].binding(id).unwrap()
            );
        }
    }

    #[test]
    fn the_starter_project_reads_as_written() {
        let decoded = DocumentsProject::decode("documents.yaml", STARTER.as_bytes())
            .unwrap_or_else(|report| panic!("the starter project is refused: {report:?}"));
        let project = decoded.value;
        assert_eq!(project.project.id.as_str(), "civil-registry-documents");
        assert_eq!(project.access_profiles.len(), 5);
        assert_eq!(project.document_policies.len(), 3);
        assert_eq!(project.hooks.len(), 3);
        assert_eq!(
            project.hooks[0].handler,
            HookHandler::Url {
                destination_id: LocalId::new("owning-system-events").unwrap()
            }
        );
    }

    fn refusal_codes(text: &str) -> Vec<String> {
        let report = DocumentsProject::decode("documents.yaml", text.as_bytes())
            .expect_err("the document is refused");
        report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.clone())
            .collect()
    }

    #[test]
    fn an_access_profile_reads_a_label_and_a_description() {
        let text = STARTER.replacen(
            "    actsAs: custodian\n",
            "    actsAs: custodian\n    label: Custodian\n    description: Holds documents.\n",
            1,
        );
        let decoded = DocumentsProject::decode("documents.yaml", text.as_bytes())
            .unwrap_or_else(|report| panic!("the labelled profile is refused: {report:?}"));
        let labelled = decoded
            .value
            .access_profiles
            .values()
            .filter(|profile| profile.label.as_deref() == Some("Custodian"))
            .count();
        assert_eq!(labelled, 1);
    }

    #[test]
    fn an_unknown_member_is_refused() {
        let text = STARTER.replace(
            "    actsAs: custodian\n",
            "    actsAs: custodian\n    admin: true\n",
        );
        assert!(refusal_codes(&text)
            .iter()
            .any(|code| code == "config.unknown-key"));
    }

    #[test]
    fn another_format_is_refused_by_its_envelope() {
        let text = STARTER.replace("kind: DocumentsProject", "kind: NotificationsProject");
        assert!(!refusal_codes(&text).is_empty());
    }

    #[test]
    fn an_unknown_trigger_is_refused() {
        let text = STARTER.replace(
            "trigger: document-version.rejected",
            "trigger: document.deleted",
        );
        assert!(!refusal_codes(&text).is_empty());
    }

    #[test]
    fn a_restriction_outside_its_bounds_is_refused() {
        let text = STARTER.replacen(
            "maximumDocumentBytes: 16777216",
            "maximumDocumentBytes: 0",
            1,
        );
        assert!(refusal_codes(&text)
            .iter()
            .any(|code| code == "config.out-of-range"));
    }

    #[test]
    fn a_zero_hour_cleanup_grace_is_refused_at_its_path() {
        let text = STARTER.replacen("cleanupGraceHours: 24", "cleanupGraceHours: 0", 1);
        assert_ne!(text, STARTER);
        assert_eq!(
            refusals(&text),
            [(
                "config.out-of-range".to_owned(),
                "/documentPolicies/citizen-delivery/mandatoryRestrictions/cleanupGraceHours"
                    .to_owned()
            )]
        );
    }

    #[test]
    fn a_substitution_expression_is_refused_in_the_authored_file() {
        let text = STARTER.replacen(
            "maximumDocumentBytes: 16777216",
            "maximumDocumentBytes: \"${DOCUMENT_BYTES}\"",
            1,
        );
        assert_ne!(text, STARTER);
        assert_eq!(refusal_codes(&text), ["config.substitution-not-allowed"]);
    }

    #[test]
    fn an_empty_scope_or_client_list_is_refused_at_its_member() {
        for (member, written) in [
            (
                "requiredScopes",
                "    requiredScopes: [documents:custody]\n",
            ),
            (
                "requesterClients",
                "    requesterClients: [civil-registry-app]\n",
            ),
        ] {
            let text = STARTER.replacen(written, &format!("    {member}: []\n"), 1);
            assert_ne!(text, STARTER, "{member}");
            let report = DocumentsProject::decode("documents.yaml", text.as_bytes())
                .expect_err("an empty list is refused");
            let paths: Vec<&str> = report
                .diagnostics()
                .iter()
                .map(|diagnostic| diagnostic.path.as_str())
                .collect();
            assert_eq!(paths, [format!("/accessProfiles/custodian-app/{member}")]);
        }
    }

    #[test]
    fn the_former_role_spelling_names_actsas_as_its_replacement() {
        let text = STARTER.replacen(
            "    requiredScopes: [documents:custody]\n",
            "    requiredScopes: [documents:custody]\n    role: custodian\n",
            1,
        );
        assert_ne!(text, STARTER);
        let report = DocumentsProject::decode("documents.yaml", text.as_bytes())
            .expect_err("the former spelling is refused");
        let removed = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "config.removed-key")
            .expect("a removed-key diagnostic");
        assert_eq!(removed.path, "/accessProfiles/custodian-app/role");
        assert!(format!("{removed:?}").contains("actsAs"), "{removed:?}");
    }

    #[test]
    fn allowed_content_types_follow_the_exact_match_grammar() {
        let written = "      allowedContentTypes: [application/pdf]\n";
        assert!(STARTER.contains(written));
        let seventeen = (0..17)
            .map(|index| format!("application/x-{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        for refused in [
            "[]".to_owned(),
            "[application/*]".to_owned(),
            "[Application/PDF]".to_owned(),
            "[\"application/pdf; charset=binary\"]".to_owned(),
            "[application/pdf, application/pdf]".to_owned(),
            format!("[{seventeen}]"),
        ] {
            let text = STARTER.replacen(
                written,
                &format!("      allowedContentTypes: {refused}\n"),
                1,
            );
            assert!(!refusal_codes(&text).is_empty(), "{refused}");
        }
    }

    #[test]
    fn every_policy_names_a_custodian_quota() {
        let text = STARTER.replacen("      maximumCustodianBytes: 1073741824\n", "", 1);
        assert_ne!(text, STARTER);
        assert!(!refusal_codes(&text).is_empty());
        let text = STARTER.replacen(
            "maximumCustodianBytes: 1073741824",
            "maximumCustodianBytes: 0",
            1,
        );
        assert!(refusal_codes(&text)
            .iter()
            .any(|code| code == "config.out-of-range"));
    }

    #[test]
    fn a_profile_names_the_institution_it_acts_for() {
        let project = DocumentsProject::decode("documents.yaml", STARTER.as_bytes())
            .unwrap()
            .value;
        let profile = |id: &str| &project.access_profiles[&LocalId::new(id).unwrap()];
        assert_eq!(
            profile("custodian-app")
                .institution
                .as_ref()
                .map(ExternalId::as_str),
            Some("civil-registry")
        );
        assert_eq!(profile("citizen").institution, None);
    }

    fn refusals(text: &str) -> Vec<(String, String)> {
        let report = DocumentsProject::decode("documents.yaml", text.as_bytes())
            .expect_err("the document is refused");
        report
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect()
    }

    fn represented_delivery(profiles: &str, sources: &str) -> String {
        STARTER.replace(
            "    label: Citizen delivery",
            &format!(
                "    label: Citizen delivery
    representation:
      register: civil-register
      mandateSources: [{sources}]
      representativeProfiles: [{profiles}]"
            ),
        )
    }

    #[test]
    fn project_refuses_representation_with_an_unknown_or_non_person_profile_or_nine_sources() {
        let eight = "one, two, three, four, five, six, seven, eight";
        DocumentsProject::decode(
            "documents.yaml",
            represented_delivery("citizen", eight).as_bytes(),
        )
        .expect("a person profile and eight mandate sources are valid");

        for (profile, code) in [
            ("absent", "documents.project.unknown-profile"),
            ("staff", "documents.project.profile-role-mismatch"),
        ] {
            assert_eq!(
                refusals(&represented_delivery(profile, eight)),
                [(
                    code.to_owned(),
                    "/documentPolicies/citizen-delivery/representation/representativeProfiles/0"
                        .to_owned(),
                )],
                "{profile}"
            );
        }
        for sources in ["", "one, two, three, four, five, six, seven, eight, nine"] {
            assert_eq!(
                refusals(&represented_delivery("citizen", sources)),
                [(
                    "config.invalid-value".to_owned(),
                    "/documentPolicies/citizen-delivery/representation/mandateSources".to_owned(),
                )],
                "{sources}"
            );
        }
    }

    #[test]
    fn policy_without_representation_keeps_its_digest() {
        let project = DocumentsProject::decode("documents.yaml", STARTER.as_bytes())
            .unwrap()
            .value;
        // SHA-256 of each original v1 canonical binding, with no representation member.
        for (name, expected) in [
            (
                "citizen-delivery",
                "9c0da7a924075da25ea5d7536416b9ef6c533e3511728910ad4d9b85aef732da",
            ),
            (
                "institutional-custody",
                "7d53f211d2caadb64f10b9176efda11f812c287afdad05f5f4db4494fa83ee82",
            ),
            (
                "named-share",
                "d54b4bdd5ac18b79bd403d6ce2bdf43ec8b602d7dd3019715275a262a510c026",
            ),
        ] {
            let id = LocalId::new(name).unwrap();
            let binding = project.document_policies[&id].binding(&id).unwrap();
            assert_eq!(binding.digest.hex(), expected, "{name}");
        }
    }

    #[test]
    fn a_policy_naming_an_undeclared_profile_is_refused_at_the_reference() {
        for (written, replaced, path) in [
            (
                "    custodyProfiles: [custodian-app]
    # Profiles that may issue",
                "    custodyProfiles: [archive-app]
    # Profiles that may issue",
                "/documentPolicies/citizen-delivery/custodyProfiles/0",
            ),
            (
                "    grantingProfiles: [custodian-app]
    # The person the document concerns",
                "    grantingProfiles: [archive-app]
    # The person the document concerns",
                "/documentPolicies/institutional-custody/grantingProfiles/0",
            ),
            (
                "    personProfile: citizen
    # Whether",
                "    personProfile: resident
    # Whether",
                "/documentPolicies/citizen-delivery/personProfile",
            ),
            (
                "    recipientProfiles: [reader, staff]
",
                "    recipientProfiles: [reader, auditor]
",
                "/documentPolicies/named-share/recipientProfiles/1",
            ),
        ] {
            let text = STARTER.replacen(written, replaced, 1);
            assert_ne!(text, STARTER, "{path}");
            assert_eq!(
                refusals(&text),
                [(
                    "documents.project.unknown-profile".to_owned(),
                    path.to_owned()
                )]
            );
        }
    }

    #[test]
    fn a_requester_client_shared_by_two_profiles_is_refused() {
        let text = STARTER.replacen(
            "requesterClients: [citizen-portal]",
            "requesterClients: [civil-registry-app]",
            1,
        );
        assert_eq!(
            refusals(&text),
            [(
                "documents.project.shared-requester-client".to_owned(),
                "/accessProfiles/custodian-app/requesterClients/0".to_owned()
            )]
        );
    }

    fn own_scope_refusals(text: &str) -> Vec<String> {
        let report = DocumentsProject::decode("documents.yaml", text.as_bytes())
            .expect_err("the document is refused");
        report
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "documents.project.profile-without-own-scope")
            .map(|diagnostic| diagnostic.path.clone())
            .collect()
    }

    #[test]
    fn both_profiles_sharing_one_scope_are_refused() {
        let text = STARTER.replacen(
            "requiredScopes: [documents:staff]\n    requesterClients: [case-portal]",
            "requiredScopes: [documents:own]\n    requesterClients: [case-portal]",
            1,
        );
        assert_ne!(text, STARTER);
        assert_eq!(
            own_scope_refusals(&text),
            [
                "/accessProfiles/citizen/requiredScopes",
                "/accessProfiles/staff/requiredScopes"
            ]
        );
    }

    #[test]
    fn a_profile_with_one_scope_of_its_own_among_shared_ones_is_admitted() {
        let shared = |staff: &str, reader: &str| {
            STARTER
                .replacen(
                    "requiredScopes: [documents:staff]",
                    &format!("requiredScopes: {staff}"),
                    1,
                )
                .replacen(
                    "requiredScopes: [documents:read]",
                    &format!("requiredScopes: {reader}"),
                    1,
                )
        };
        // Each shares documents:read and keeps a scope no one else requires.
        let admitted = shared(
            "[documents:read, documents:staff]",
            "[documents:read, documents:partner]",
        );
        assert_ne!(admitted, STARTER);
        DocumentsProject::decode("documents.yaml", admitted.as_bytes())
            .expect("one scope of its own is enough");
        // Drop the reader's own scope and the reader is refused, the staff
        // profile keeps its own.
        let refused = shared("[documents:read, documents:staff]", "[documents:read]");
        assert_eq!(
            own_scope_refusals(&refused),
            ["/accessProfiles/reader/requiredScopes"]
        );
    }

    #[test]
    fn scopes_held_across_several_other_profiles_still_cover_a_profile() {
        // P [a, b], Q [a, x], R [b, y]: a person who holds Q and R holds a
        // and b, so P has no scope of its own although no single other
        // profile covers it.
        let text = STARTER
            .replacen(
                "requiredScopes: [documents:staff]",
                "requiredScopes: [documents:a, documents:b]",
                1,
            )
            .replacen(
                "requiredScopes: [documents:read]",
                "requiredScopes: [documents:a, documents:x]",
                1,
            )
            .replacen(
                "requiredScopes: [documents:own]",
                "requiredScopes: [documents:b, documents:y]",
                1,
            );
        assert_eq!(
            own_scope_refusals(&text),
            ["/accessProfiles/staff/requiredScopes"]
        );
    }

    #[test]
    fn unrestricted_scopes_are_only_for_a_human_recipient() {
        let unrestricted = |scope: &str| {
            let text = STARTER.replacen(
                &format!("requiredScopes: [{scope}]"),
                "requiredScopes: unrestricted",
                1,
            );
            assert_ne!(text, STARTER, "{scope}");
            text
        };
        let project =
            DocumentsProject::decode("documents.yaml", unrestricted("documents:read").as_bytes())
                .expect("a recipient profile for a person may require no scope")
                .value;
        let reader = &project.access_profiles[&LocalId::new("reader").unwrap()];
        assert!(reader.required_scopes.is_unrestricted());
        assert!(reader.required_scopes.as_slice().is_empty());

        let refused = "documents.project.unrestricted-scopes-not-a-person-recipient";
        for (scope, profile) in [
            ("documents:custody", "custodian-app"),
            ("documents:own", "citizen"),
            ("documents:operate", "operations"),
        ] {
            assert_eq!(
                refusals(&unrestricted(scope)),
                [(
                    refused.to_owned(),
                    format!("/accessProfiles/{profile}/requiredScopes")
                )]
            );
        }
        // A recipient that is a service is no person either.
        let service = unrestricted("documents:read").replacen(
            "requesterClients: [partner-portal]\n    actorKind: human",
            "requesterClients: [partner-portal]\n    actorKind: service",
            1,
        );
        assert!(service.contains("requesterClients: [partner-portal]\n    actorKind: service"));
        assert_eq!(
            refusals(&service),
            [(
                refused.to_owned(),
                "/accessProfiles/reader/requiredScopes".to_owned()
            )]
        );
    }

    #[test]
    fn required_scopes_are_a_list_or_the_one_word() {
        for written in ["any", "[]", "null"] {
            let text = STARTER.replacen(
                "requiredScopes: [documents:read]",
                &format!("requiredScopes: {written}"),
                1,
            );
            assert_ne!(text, STARTER, "{written}");
            assert!(
                refusals(&text)
                    .iter()
                    .all(|(_, path)| path == "/accessProfiles/reader/requiredScopes"),
                "{written}"
            );
        }
    }

    #[test]
    fn two_profiles_with_the_same_scope_are_still_refused() {
        // A third profile requires none, which excuses only itself.
        let text = STARTER
            .replacen(
                "requiredScopes: [documents:read]",
                "requiredScopes: unrestricted",
                1,
            )
            .replacen(
                "requiredScopes: [documents:staff]",
                "requiredScopes: [documents:own]",
                1,
            );
        assert_eq!(
            own_scope_refusals(&text),
            [
                "/accessProfiles/citizen/requiredScopes",
                "/accessProfiles/staff/requiredScopes"
            ]
        );
    }

    #[test]
    fn a_sole_profile_with_a_scope_is_admitted() {
        let project = DocumentsProject::decode("documents.yaml", STARTER.as_bytes())
            .unwrap()
            .value;
        assert!(project.profiles_without_own_scope().is_empty());
        let id = LocalId::new("custodian-app").unwrap();
        let mut alone = project.clone();
        alone.access_profiles.retain(|key, _| *key == id);
        assert!(alone.profiles_without_own_scope().is_empty());
        // The same profile, given a second holder of its scope, is flagged.
        let mut shared = project;
        let custody = shared.access_profiles[&id].clone();
        shared
            .access_profiles
            .get_mut(&LocalId::new("staff").unwrap())
            .unwrap()
            .required_scopes = custody.required_scopes;
        assert_eq!(shared.profiles_without_own_scope().len(), 2);
    }

    #[test]
    fn a_standard_scope_name_is_never_a_profiles_own_scope() {
        for name in STANDARD_SCOPE_NAMES {
            let text = STARTER.replacen(
                "requiredScopes: [documents:staff]",
                &format!("requiredScopes: [{name}]"),
                1,
            );
            assert_ne!(text, STARTER);
            assert_eq!(
                refusals(&text),
                [(
                    "documents.project.standard-scope-name".to_owned(),
                    "/accessProfiles/staff/requiredScopes/0".to_owned()
                )],
                "{name}"
            );
        }
    }

    #[test]
    fn a_standard_scope_name_among_other_scopes_is_refused_at_its_entry() {
        let text = STARTER.replacen(
            "requiredScopes: [documents:staff]",
            "requiredScopes: [documents:staff, openid]",
            1,
        );
        assert_eq!(
            refusals(&text),
            [(
                "documents.project.standard-scope-name".to_owned(),
                "/accessProfiles/staff/requiredScopes/1".to_owned()
            )]
        );
    }

    #[test]
    fn a_scope_that_is_not_an_exact_scope_token_is_refused() {
        for scope in [
            "\"documents:staff \"",
            "\"documents staff\"",
            "\"documents:*\"",
            "\"documents:stäff\"",
        ] {
            let text = STARTER.replacen(
                "requiredScopes: [documents:staff]",
                &format!("requiredScopes: [{scope}]"),
                1,
            );
            assert_ne!(text, STARTER);
            assert_eq!(
                refusals(&text),
                [(
                    "documents.project.invalid-scope".to_owned(),
                    "/accessProfiles/staff/requiredScopes/0".to_owned()
                )],
                "{scope}"
            );
        }
    }

    #[test]
    fn profiles_of_one_actor_kind_reading_different_principal_claims_are_refused() {
        let text = STARTER.replacen(
            "  staff:\n    principalClaim: sub",
            "  staff:\n    principalClaim: employee_id",
            1,
        );
        assert_eq!(
            refusals(&text),
            [(
                "documents.project.mixed-principal-claim".to_owned(),
                "/accessProfiles/staff/principalClaim".to_owned()
            )]
        );
    }

    #[test]
    fn profiles_of_different_actor_kinds_may_read_different_principal_claims() {
        let text = STARTER.replacen(
            "  custodian-app:\n    principalClaim: sub",
            "  custodian-app:\n    principalClaim: client_id",
            1,
        );
        DocumentsProject::decode("documents.yaml", text.as_bytes())
            .expect("a service profile may read another claim than a human profile");
    }

    #[test]
    fn a_profile_listed_against_its_role_is_refused() {
        for (written, replaced, path) in [
            (
                "    recipientProfiles: [reader]
",
                "    recipientProfiles: [custodian-app]
",
                "/documentPolicies/citizen-delivery/recipientProfiles/0",
            ),
            (
                "    custodyProfiles: [custodian-app, citizen]
",
                "    custodyProfiles: [custodian-app, reader]
",
                "/documentPolicies/named-share/custodyProfiles/1",
            ),
            (
                "    grantingProfiles: [custodian-app]
    # The person the document concerns",
                "    grantingProfiles: [staff]
    # The person the document concerns",
                "/documentPolicies/institutional-custody/grantingProfiles/0",
            ),
            (
                "    personProfile: citizen
    # Whether",
                "    personProfile: reader
    # Whether",
                "/documentPolicies/citizen-delivery/personProfile",
            ),
        ] {
            let text = STARTER.replacen(written, replaced, 1);
            assert_ne!(text, STARTER, "{path}");
            assert_eq!(
                refusals(&text),
                [(
                    "documents.project.profile-role-mismatch".to_owned(),
                    path.to_owned()
                )]
            );
        }
    }

    /// The starter's `citizen-delivery` operator lines, rewritten to `with`.
    fn citizen_delivery_operators(with: &str) -> String {
        let written = "    operatorProfiles: [operations]\n    recoveryProfiles: [operations]\n";
        assert!(STARTER.contains(written));
        let text = STARTER.replacen(written, with, 1);
        assert_ne!(text, STARTER);
        text
    }

    #[test]
    fn every_starter_policy_names_its_operator_and_recovery_profiles() {
        let project = DocumentsProject::decode("documents.yaml", STARTER.as_bytes())
            .expect("the starter reads")
            .value;
        let operations = LocalId::new("operations").unwrap();
        assert_eq!(
            project.access_profiles[&operations].acts_as,
            ActsAs::Operator
        );
        assert_eq!(project.access_profiles[&operations].institution, None);
        for (id, policy) in &project.document_policies {
            assert_eq!(
                &policy.operator_profiles[..],
                std::slice::from_ref(&operations),
                "{id}"
            );
            assert_eq!(
                &policy.recovery_profiles[..],
                std::slice::from_ref(&operations),
                "{id}"
            );
        }
    }

    #[test]
    fn empty_operator_and_recovery_lists_grant_nobody_and_are_admitted() {
        let text =
            citizen_delivery_operators("    operatorProfiles: []\n    recoveryProfiles: []\n");
        let project = DocumentsProject::decode("documents.yaml", text.as_bytes())
            .expect("empty operator lists are admitted")
            .value;
        let policy = &project.document_policies[&LocalId::new("citizen-delivery").unwrap()];
        assert!(policy.operator_profiles.is_empty());
        assert!(policy.recovery_profiles.is_empty());
    }

    #[test]
    fn a_policy_without_operator_or_recovery_profiles_is_refused() {
        for kept in [
            "    operatorProfiles: [operations]\n",
            "    recoveryProfiles: [operations]\n",
        ] {
            let paths: Vec<String> = refusals(&citizen_delivery_operators(kept))
                .into_iter()
                .map(|(_, path)| path)
                .collect();
            assert_eq!(paths, ["/documentPolicies/citizen-delivery"], "{kept}");
        }
    }

    #[test]
    fn an_operator_list_naming_an_undeclared_or_non_operator_profile_is_refused() {
        for (written, code, path) in [
            (
                "    operatorProfiles: [auditor]\n    recoveryProfiles: []\n",
                "documents.project.unknown-profile",
                "/documentPolicies/citizen-delivery/operatorProfiles/0",
            ),
            (
                "    operatorProfiles: [reader]\n    recoveryProfiles: []\n",
                "documents.project.profile-role-mismatch",
                "/documentPolicies/citizen-delivery/operatorProfiles/0",
            ),
            (
                "    operatorProfiles: [operations, custodian-app]\n    recoveryProfiles: [operations]\n",
                "documents.project.profile-role-mismatch",
                "/documentPolicies/citizen-delivery/operatorProfiles/1",
            ),
        ] {
            assert_eq!(
                refusals(&citizen_delivery_operators(written)),
                [(code.to_owned(), path.to_owned())],
                "{written}"
            );
        }
    }

    #[test]
    fn a_recovery_profile_outside_the_operator_profiles_is_refused() {
        let text = citizen_delivery_operators(
            "    operatorProfiles: []\n    recoveryProfiles: [operations]\n",
        );
        assert_eq!(
            refusals(&text),
            [(
                "documents.project.recovery-profile-not-operator".to_owned(),
                "/documentPolicies/citizen-delivery/recoveryProfiles/0".to_owned()
            )]
        );
        let text = citizen_delivery_operators(
            "    operatorProfiles: [operations]\n    recoveryProfiles: [citizen]\n",
        );
        let codes: Vec<String> = refusals(&text).into_iter().map(|(code, _)| code).collect();
        assert_eq!(
            codes,
            [
                "documents.project.profile-role-mismatch",
                "documents.project.recovery-profile-not-operator"
            ]
        );
    }

    #[test]
    fn an_operator_profile_in_a_custody_granting_recipient_or_represented_slot_is_refused() {
        for (written, replaced, path) in [
            (
                "    recipientProfiles: [reader]\n    # Operator",
                "    recipientProfiles: [reader, operations]\n    # Operator",
                "/documentPolicies/citizen-delivery/recipientProfiles/1",
            ),
            (
                "    custodyProfiles: [custodian-app, citizen]\n",
                "    custodyProfiles: [custodian-app, operations]\n",
                "/documentPolicies/named-share/custodyProfiles/1",
            ),
            (
                "    grantingProfiles: [custodian-app]\n    # The person the document concerns",
                "    grantingProfiles: [operations]\n    # The person the document concerns",
                "/documentPolicies/institutional-custody/grantingProfiles/0",
            ),
            (
                "    personProfile: citizen\n    # Whether",
                "    personProfile: operations\n    # Whether",
                "/documentPolicies/citizen-delivery/personProfile",
            ),
        ] {
            let text = STARTER.replacen(written, replaced, 1);
            assert_ne!(text, STARTER, "{path}");
            assert_eq!(
                refusals(&text),
                [(
                    "documents.project.profile-role-mismatch".to_owned(),
                    path.to_owned()
                )]
            );
        }
    }

    #[test]
    fn an_operator_profile_naming_an_institution_is_refused() {
        let written = "    # operator: reads the stuck work of the policies that list it, never content.\n    actsAs: operator\n";
        assert!(STARTER.contains(written));
        let text = STARTER.replacen(
            written,
            &format!("{written}    institution: civil-registry\n"),
            1,
        );
        assert_eq!(
            refusals(&text),
            [(
                "documents.project.operator-institution".to_owned(),
                "/accessProfiles/operations/institution".to_owned()
            )]
        );
    }

    #[test]
    fn an_operator_profile_for_a_service_is_refused() {
        // Operators replay and discard held work, and only a person makes such
        // a change permanent, so a service token never resolves to an operator.
        let written = "    requesterClients: [operations-console]\n    actorKind: human\n";
        assert!(STARTER.contains(written));
        let text = STARTER.replacen(
            written,
            "    requesterClients: [operations-console]\n    actorKind: service\n",
            1,
        );
        assert_eq!(
            refusals(&text),
            [(
                "documents.project.operator-not-human".to_owned(),
                "/accessProfiles/operations/actorKind".to_owned()
            )]
        );
    }

    #[test]
    fn a_default_grant_expiry_above_the_maximum_is_refused() {
        let text = STARTER.replacen(
            "      grantExpiryHours: 24
      maximumGrantExpiryHours: 24
",
            "      grantExpiryHours: 48
      maximumGrantExpiryHours: 24
",
            1,
        );
        assert_ne!(text, STARTER);
        assert_eq!(
            refusals(&text),
            [(
                "documents.project.grant-expiry-above-maximum".to_owned(),
                "/documentPolicies/citizen-delivery/mandatoryRestrictions/grantExpiryHours"
                    .to_owned()
            )]
        );
    }

    #[test]
    fn every_reference_finding_is_reported_in_one_run() {
        let text = STARTER
            .replacen(
                "    recipientProfiles: [reader]
",
                "    recipientProfiles: [auditor]
",
                1,
            )
            .replacen(
                "      grantExpiryHours: 24
      maximumGrantExpiryHours: 24
",
                "      grantExpiryHours: 48
      maximumGrantExpiryHours: 24
",
                1,
            );
        let codes: Vec<String> = refusals(&text).into_iter().map(|(code, _)| code).collect();
        assert!(codes.contains(&"documents.project.unknown-profile".to_owned()));
        assert!(codes.contains(&"documents.project.grant-expiry-above-maximum".to_owned()));
    }

    #[test]
    fn a_repeated_hook_id_is_refused() {
        let text = STARTER.replace(
            "id: document-version-rejected",
            "id: document-version-ready",
        );
        assert!(refusal_codes(&text)
            .iter()
            .any(|code| code == "config.duplicate-id"));
    }

    /// The first hook's `policies` line in the starter, rewritten to `with`.
    fn first_hook_policies(with: &str) -> String {
        let written = "    policies: [citizen-delivery, institutional-custody, named-share]\n";
        assert!(STARTER.contains(written));
        STARTER.replacen(written, with, 1)
    }

    #[test]
    fn a_hook_names_the_policies_whose_documents_it_hears_about() {
        let project = DocumentsProject::decode("documents.yaml", STARTER.as_bytes())
            .expect("the starter reads")
            .value;
        for hook in project.hooks.iter() {
            let policies: Vec<&str> = hook
                .policies
                .as_slice()
                .iter()
                .map(LocalId::as_str)
                .collect();
            assert_eq!(
                policies,
                ["citizen-delivery", "institutional-custody", "named-share"]
            );
        }
    }

    #[test]
    fn a_hook_without_policies_is_refused() {
        assert!(!refusal_codes(&first_hook_policies("")).is_empty());
    }

    #[test]
    fn an_empty_hook_policy_list_is_refused_at_its_member() {
        let text = first_hook_policies("    policies: []\n");
        let report = DocumentsProject::decode("documents.yaml", text.as_bytes())
            .expect_err("an empty list is refused");
        let paths: Vec<&str> = report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.path.as_str())
            .collect();
        assert_eq!(paths, ["/hooks/0/policies"]);
    }

    #[test]
    fn a_repeated_hook_policy_is_refused() {
        let text = first_hook_policies("    policies: [named-share, named-share]\n");
        assert_eq!(refusal_codes(&text), ["config.duplicate-item"]);
    }

    #[test]
    fn a_hook_policy_the_project_does_not_declare_is_refused() {
        let text = first_hook_policies("    policies: [named-share, passport-renewal]\n");
        assert_eq!(
            refusals(&text),
            [(
                "documents.project.unknown-hook-policy".to_owned(),
                "/hooks/0/policies/1".to_owned()
            )]
        );
    }

    #[test]
    fn a_hook_projection_names_only_its_trigger_s_closed_fields() {
        let text = STARTER.replacen(
            "projection: [documentId, versionId",
            "projection: [documentId, label, versionId",
            1,
        );
        assert!(refusals(&text).contains(&(
            "documents.project.unsupported-hook-projection".to_owned(),
            "/hooks/0/projection/1".to_owned()
        )));
    }

    #[test]
    fn a_grant_field_is_refused_on_a_version_trigger() {
        let text = STARTER.replacen(
            "projection: [documentId, versionId",
            "projection: [grantId, versionId",
            1,
        );
        assert!(refusals(&text).contains(&(
            "documents.project.unsupported-hook-projection".to_owned(),
            "/hooks/0/projection/0".to_owned()
        )));
    }

    #[test]
    fn a_hook_condition_or_principal_is_refused() {
        for member in ["    when: {field: policyId}\n", "    principal: clerk\n"] {
            let text = STARTER.replacen(
                "    trigger: document-version.ready\n",
                &format!("    trigger: document-version.ready\n{member}"),
                1,
            );
            assert!(
                refusal_codes(&text)
                    .iter()
                    .any(|code| code == "config.unknown-key"),
                "{member} is refused"
            );
        }
    }

    #[test]
    fn a_local_hook_handler_kind_is_refused() {
        let text = STARTER.replacen(
            "      type: url\n      destinationId: owning-system-events\n",
            "      type: rhai\n      script: hooks/notify.rhai\n      abi: registry.hook-handler/v1\n",
            1,
        );
        assert!(refusals(&text)
            .iter()
            .any(|(_, path)| path == "/hooks/0/handler/type"));
    }

    #[test]
    fn a_before_phase_hook_is_refused() {
        let text = STARTER.replacen("phase: after", "phase: before", 1);
        assert!(!refusal_codes(&text).is_empty());
    }

    #[test]
    fn each_trigger_names_its_closed_projection_fields() {
        let version = [
            "documentId",
            "policyId",
            "policyVersion",
            "versionDigest",
            "versionId",
        ];
        assert_eq!(HookTrigger::DocumentVersionReady.fields(), version);
        assert_eq!(HookTrigger::DocumentVersionRejected.fields(), version);
        assert_eq!(
            HookTrigger::DocumentGrantChanged.fields(),
            [
                "actorKind",
                "change",
                "documentId",
                "expiresAt",
                "grantId",
                "policyId",
                "policyVersion",
                "versionDigest",
                "versionId",
            ]
        );
        for trigger in HookTrigger::ALL {
            let spelled: HookTrigger = serde_json::from_value(serde_json::json!(trigger.as_str()))
                .expect("the trigger reads as it is spelled");
            assert_eq!(spelled, trigger);
        }
    }

    #[test]
    fn a_hook_reads_as_a_url_only_shared_declaration() {
        let project = DocumentsProject::decode("documents.yaml", STARTER.as_bytes())
            .expect("the starter project reads")
            .value;
        let declarations = project.hook_declarations();
        assert_eq!(declarations.len(), 3);
        registry_platform_hooks::validate_hooks(&declarations)
            .expect("the shared hook rules accept the starter hooks");
        registry_platform_hooks::HookCapabilities::URL_ONLY
            .check_declarations(&declarations)
            .expect("the starter hooks stay inside the url-only capabilities");
        let ready = &declarations[0];
        assert_eq!(ready.id, "document-version-ready");
        assert_eq!(ready.phase, registry_platform_hooks::HookPhase::After);
        assert_eq!(ready.trigger, "document-version.ready");
        assert_eq!(ready.when, None);
        assert_eq!(ready.principal, None);
        assert_eq!(
            ready.handler,
            registry_platform_hooks::HookHandlerSource::Url {
                destination_id: "owning-system-events".to_owned()
            }
        );
    }
}
