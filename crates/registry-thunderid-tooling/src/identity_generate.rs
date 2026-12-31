//! The identity generator: ThunderID deployment configuration derived from
//! the products' identity facts and one operator deployment file.
//!
//! [`generate`] is pure: it takes the bytes of its inputs and returns the
//! bytes of its outputs, opens no file, reads no environment variable and
//! resolves no secret. [`generate_to_directory`] is the file-system front
//! end: it reads only the deployment file, the facts files and the public key
//! files the deployment names, and writes a new directory.
//!
//! Identifiers are [`crate::local::derived_uuid`] of
//! `{seed}:{kind}:{id}` (kinds: `machine`, `application`, `user`, `user-type`,
//! `connection`, `organization-unit`, and `role:{kind}`), where the seed
//! comes from the issuer, so each kind has its own namespace and a
//! principal's `sub` is reproducible from the receipt alone. The scope tree
//! is that of [`crate::local::declare_resource`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use registry_platform_config::service_roles::{assign_roles, decode_role_document, RoleAssignment};
use registry_platform_yaml::{escape_pointer_segment, Diagnostic, Document, Severity};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::description::{
    ChildUnit, ExchangeAttributeKind, ExchangeIssuer, ExchangeMapping, InteractiveApplication,
    MachineClient, OrganizationUnit, Profile, Role, SessionIdentity, SessionSignIn, SyntheticUser,
    TokenExchangeClient, DEFAULT_OU_HANDLE, DEFAULT_OU_ID, PRIVATE_JWK_MEMBERS,
};
use crate::identity_deployment::{
    self as deployment_file, relative_path, ClaimValue, IdentityDeployment, Side,
};
use crate::identity_facts::{
    self as facts_file, https_url, valid_client_id, AccessProfile, ActorKind, Admission,
    AssertionMapping, ClaimType, MergedFacts, ProductFacts, ACTOR_KIND_CLAIM,
};
use crate::render::{Area, DeploymentExtras, ExtensionUserType, Mode};
use crate::version::ThunderIdPin;
use crate::{local, ToolingError};

pub mod flow_pages;
mod flow_runtime;
mod functions;
#[cfg(any(feature = "function-call", test))]
mod key_custody;
mod session_exchange;
pub(crate) use session_exchange::Projection;
pub mod session_receipt;

pub const RECEIPT_API_VERSION: &str = "id.registrystack.org/formats/platform/identity-receipt/v1";
pub const RECEIPT_KIND: &str = "PlatformIdentityReceipt";
/// The receipt's file name; it is the last entry published.
const RECEIPT_FILE: &str = "identity-receipt.json";

/// The largest input file the generator reads, in bytes.
pub const MAXIMUM_INPUT_BYTES: u64 = 1024 * 1024;

/// True when the generated attribute mapping for an assertion issuer adds no
/// delegation claim. `InstitutionalGrant` maps fixed grant and provenance
/// claims, and `FirstParty` maps only `registry_assertion_issuer` plus
/// `projectedClaims` validated against the shared protocol claims (which
/// include `act`, `may_act` and `cnf`). The issuer can still add `act` when the
/// exchange request carries an actor token, whatever the mapping says. Such a
/// token, or one carrying `may_act` or `cnf`, is refused by the product at
/// runtime.
fn mapping_adds_no_delegation_claim(mapping: AssertionMapping) -> bool {
    match mapping {
        AssertionMapping::InstitutionalGrant | AssertionMapping::FirstParty => true,
    }
}

/// One input's bytes and the name diagnostics call it.
#[derive(Debug, Clone, Copy)]
pub struct Source<'a> {
    pub label: &'a str,
    pub bytes: &'a [u8],
}

/// Everything [`generate`] reads.
#[derive(Debug, Clone, Copy)]
pub struct Inputs<'a> {
    pub deployment: Source<'a>,
    pub service: Source<'a>,
    pub facts: &'a [Source<'a>],
    /// The bytes of each public key file, by the path the deployment writes.
    pub public_jwks: &'a BTreeMap<String, Vec<u8>>,
}

/// The host reports only what happened to each signing key, never its contents.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SigningKeys {
    pub session_created: Option<bool>,
    pub clients: BTreeMap<String, ClientKeyAction>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ClientKeyAction {
    Created,
    Kept,
    Rotated,
}

/// What a run produced. The issuer is available for callers to verify.
/// Operator reports expose the counts, names and relative paths.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Summary {
    pub issuer: String,
    /// Relative paths of the generated files, sorted.
    pub files: Vec<String>,
    pub resource_servers: usize,
    pub machine_clients: usize,
    pub browser_apps: usize,
    pub session_apps: usize,
    pub users: usize,
    /// The environment variables the placeholders name, sorted. The
    /// operator must provide each to ThunderID.
    pub required_environment: Vec<String>,
    /// Plain-word summary lines for each external sign-in exchange grant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exchange_grants: Vec<String>,
    #[serde(default)]
    pub signing_keys: SigningKeys,
    /// One line for each client that the previous bundle had and this one lacks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_clients: Vec<String>,
    /// Values to verify where Flow resolves its environment expressions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flow_checks: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Generated {
    /// File bytes by path relative to the output directory.
    pub files: BTreeMap<String, Vec<u8>>,
    pub summary: Summary,
}

/// The identifier seed for one issuer. It is stable for an issuer and never
/// the URL itself, which can exceed the seed's bound.
pub(crate) fn deployment_session_id(issuer: &str) -> String {
    let digest = Sha256::digest(format!("registry-identity-deployment:{issuer}").as_bytes());
    hex(&digest)[..32].to_owned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

/// Diagnostics about the deployment file, positioned in it.
struct Findings<'a> {
    document: &'a Document,
    found: Vec<Diagnostic>,
}

impl Findings<'_> {
    fn error(&mut self, pointer: &str, code: &str, message: &str, action: &str) {
        self.found.push(self.document.diagnostic_at_value(
            Severity::Error,
            code,
            pointer,
            message,
            action,
        ));
    }
}

/// A principal's resolved grants, each paired with its instance reference.
type Granted<'a> = Vec<(&'a str, &'a AccessProfile)>;

fn requester_allows(profile: &AccessProfile, client: &str) -> bool {
    profile
        .requester_clients
        .as_ref()
        .is_none_or(|clients| clients.iter().any(|allowed| allowed == client))
}

/// Whether a token from one of `clients` can reach `profile`: the product
/// admits the client and the profile's requester clients name it. A product
/// that restricts neither admits every principal, including one no listed
/// client reaches.
fn admits_any(product: &ProductFacts, profile: &AccessProfile, clients: &[String]) -> bool {
    let unrestricted = matches!(product.allowed_clients, Admission::Unrestricted)
        && profile.requester_clients.is_none();
    unrestricted
        || clients.iter().any(|client| {
            product.allowed_clients.admits(client) && requester_allows(profile, client)
        })
}

/// Resolve grants against the merged facts. `clients` are the client ids
/// whose tokens reach the product for this principal: the client itself, or
/// for a user every browser application that signs them in.
fn resolve_profiles<'a>(
    findings: &mut Findings<'_>,
    facts: &'a MergedFacts,
    pointer: &str,
    assignment: Option<&RoleAssignment<'_>>,
    reaching: &dyn Fn(&str) -> Vec<String>,
) -> Granted<'a> {
    let mut resolved = Vec::new();
    for (product, profiles) in assignment.into_iter().flat_map(|role| &role.profiles) {
        let at = format!("{pointer}/roles");
        // All assigned product and profile references were validated against these facts.
        let (product, product_facts) = facts
            .products
            .get_key_value(*product)
            .expect("assigned role product was validated");
        for id in profiles {
            let profile = &product_facts.access_profiles[*id];
            let reachable = reaching(product);
            if !reachable.iter().any(|client| {
                product_facts.allowed_clients.admits(client) && requester_allows(profile, client)
            }) {
                findings.error(
                    &at,
                    "identity.deployment.client-not-admitted",
                    "the product does not admit the client that would present this profile",
                    "Admit the client in the product's configuration and regenerate its facts, name the client in the profile's requesterClients, or change the principal's roles.",
                );
                continue;
            }
            resolved.push((product.as_str(), profile));
        }
    }
    resolved
}

/// Permissions grouped by resource server id, scopes sorted and distinct.
fn permissions(
    description: &crate::description::IssuerDescription,
    facts: &MergedFacts,
    granted: &Granted<'_>,
) -> Vec<(String, Vec<String>)> {
    permissions_with_roles(description, facts, granted, std::iter::empty())
}

fn permissions_with_roles<'a>(
    description: &crate::description::IssuerDescription,
    facts: &MergedFacts,
    granted: &Granted<'_>,
    role_grants: impl Iterator<Item = &'a (String, String)>,
) -> Vec<(String, Vec<String>)> {
    let mut by_server: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (server, scope) in role_grants {
        by_server
            .entry(server.clone())
            .or_default()
            .insert(scope.clone());
    }
    for (product, profile) in granted {
        if profile.exchange.is_some() {
            continue;
        }
        if let Some(server) = description
            .resource_servers
            .iter()
            .find(|server| server.identifier == facts.products[*product].audience)
        {
            by_server
                .entry(server.id.clone())
                .or_default()
                .extend(profile.scopes.iter().cloned());
        }
    }
    by_server
        .into_iter()
        .map(|(server, scopes)| (server, scopes.into_iter().collect()))
        .collect()
}

/// The claim that says what kind of principal a token represents.
const ACTOR_KIND: &str = ACTOR_KIND_CLAIM;
const HUMAN: &str = "human";
/// The claim that says in which organization unit a principal is placed.
/// The issuer computes it from the unit, so a principal states it in its
/// deployment claims and it never becomes an attribute.
const UNIT_CLAIM: &str = crate::description::UNIT_CLAIM;
/// The claim that says for which purpose a token is used.
const PURPOSE: &str = "registry_purpose";
/// The most token attributes a browser application may carry, as the
/// deployment file and the description both bound them.
const MAXIMUM_TOKEN_ATTRIBUTES: usize = 16;

/// Whether `claims` carry every value `selected_by` requires: a string claim
/// equals the single required value, and a string-array claim contains every
/// required value. A claim the principal lacks, or of another shape, selects
/// nothing. An empty `selected_by` is always satisfied.
pub fn selects(
    selected_by: &BTreeMap<String, Vec<String>>,
    claims: &BTreeMap<String, Value>,
) -> bool {
    selected_by
        .iter()
        .all(|(name, required)| match claims.get(name) {
            Some(Value::String(one)) => required.len() == 1 && required[0] == *one,
            Some(Value::Array(many)) => required
                .iter()
                .all(|value| many.iter().any(|carried| carried.as_str() == Some(value))),
            _ => false,
        })
}

/// Verify the profile's actor-kind constraints after the role fixes the kind.
fn check_required_actor_kind(
    findings: &mut Findings<'_>,
    pointer: &str,
    granted: &Granted<'_>,
    carried: &str,
) {
    for (_, profile) in granted {
        let at = format!("{pointer}/roles");
        if let Some(required) = profile.actor_kind {
            if carried != required.as_str() {
                findings.error(
                    &at,
                    "identity.deployment.profile-requires-actor-kind",
                    "the access profile requires a registry_actor_kind this principal does not carry",
                    "Grant the profile to a principal of the kind it requires, or state that kind in the principal's claims.",
                );
            }
        }
        if !profile.admitted_actor_kinds.is_empty()
            && !profile
                .admitted_actor_kinds
                .iter()
                .any(|kind| carried == kind.as_str())
        {
            findings.error(
                &at,
                "identity.deployment.profile-refuses-actor-kind",
                "the access profile does not admit this principal's registry_actor_kind, so the product would refuse its tokens",
                "Grant the profile to a principal of a kind it admits, or remove the grant.",
            );
        }
    }
}

/// The claims a principal's granted profiles require of every token.
/// Exchange profiles require nothing of the
/// principal: their token's claims come from the exchanged assertion.
fn required_claims<'a>(granted: &Granted<'a>) -> BTreeSet<&'a str> {
    granted
        .iter()
        .filter(|(_, profile)| profile.exchange.is_none())
        .flat_map(|(_, profile)| profile.required_claims.iter().map(String::as_str))
        .collect()
}

/// A principal must carry every claim its granted profiles require: the
/// product refuses a token without one at authentication, after generation
/// would otherwise have passed it. Run after the actor kind and purpose are
/// settled, so a claim the generator derives counts as carried.
fn check_required_claims(
    findings: &mut Findings<'_>,
    pointer: &str,
    granted: &Granted<'_>,
    claims: &BTreeMap<String, Value>,
) {
    if required_claims(granted)
        .iter()
        .any(|name| !claims.contains_key(*name))
    {
        findings.error(
            &format!("{pointer}/claims"),
            "identity.deployment.required-claim-missing",
            "a granted access profile requires a claim this principal does not carry, so the product would refuse its tokens",
            "State the claim in the principal's claims, or remove the grant.",
        );
    }
}

/// A principal must carry no claim its granted profiles refuse: the product
/// never selects such a profile for its tokens. Exchange profiles refuse
/// nothing of the principal: their token's claims come from the exchanged
/// assertion.
fn check_refused_claims(
    findings: &mut Findings<'_>,
    pointer: &str,
    granted: &Granted<'_>,
    claims: &BTreeMap<String, Value>,
) {
    if granted
        .iter()
        .filter(|(_, profile)| profile.exchange.is_none())
        .flat_map(|(_, profile)| &profile.refused_claims)
        .any(|name| claims.contains_key(name))
    {
        findings.error(
            &format!("{pointer}/claims"),
            "identity.deployment.profile-refuses-claim",
            "the principal carries a claim a granted access profile refuses, so the product would refuse its tokens",
            "Remove the claim from the principal, or remove the grant.",
        );
    }
}

/// A hosted holder has one static purpose attribute. Each assigned product
/// that reads it must agree on the value, selected from its own profiles.
fn settle_purpose(
    findings: &mut Findings<'_>,
    facts: &MergedFacts,
    pointer: &str,
    granted: &Granted<'_>,
    claims: &mut BTreeMap<String, Value>,
) {
    let mut by_product: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (product, profile) in granted {
        if profile.exchange.is_none() && reads_purpose(&facts.products[*product]) {
            by_product
                .entry(product)
                .or_default()
                .extend(profile.purposes.iter().map(String::as_str));
        }
    }
    let mut products = by_product.values();
    let mut common = products.next().cloned().unwrap_or_default();
    for purposes in products {
        common.retain(|purpose| purposes.contains(purpose));
    }
    match claims.get(PURPOSE).and_then(Value::as_str) {
        Some(explicit) if !common.contains(explicit) => findings.error(
            &format!("{pointer}/claims"),
            "identity.deployment.purpose-not-granted",
            "the stated registry_purpose does not come from every assigned product that reads it",
            "Use a purpose shared by the assigned products, or use separate principals.",
        ),
        Some(_) => {}
        None if common.len() == 1 => {
            claims.insert(PURPOSE.to_owned(), json!(common.first()));
        }
        None if !common.is_empty() => findings.error(
            &format!("{pointer}/claims"),
            "identity.deployment.ambiguous-purpose",
            "the assigned products share several purposes and no registry_purpose claim chooses one",
            "Choose one of the shared purposes.",
        ),
        None if by_product.values().any(|purposes| !purposes.is_empty()) => findings.error(
            &format!("{pointer}/roles"),
            "identity.deployment.incompatible-product-purposes",
            "the assigned products cannot share a static registry_purpose claim",
            "Use separate principals or assign profiles that share a purpose.",
        ),
        None => {}
    }
}

/// Whether `product` reads `registry_purpose` from its tokens.
fn reads_purpose(product: &ProductFacts) -> bool {
    product.claims.get(PURPOSE) == Some(&ClaimType::String)
}

/// Settle `registry_actor_kind` from the principal: a user is human, a
/// machine client is not, and an operator value that contradicts either is
/// refused. Declares nothing when no product reads the claim. `false` means
/// no kind could be derived, so the selection check would only repeat it.
fn check_role_claims<'a>(
    findings: &mut Findings<'_>,
    pointer: &str,
    assignment: Option<&RoleAssignment<'_>>,
    facts: &MergedFacts,
    granted: &Granted<'_>,
    claims: impl Iterator<Item = (&'a String, ClaimType)>,
) {
    if let Some(assignment) = assignment {
        let scope_claims = scope_claims(facts);
        for (claim, kind) in claims {
            let at = format!("{pointer}/claims/{}", escape_pointer_segment(claim));
            // Unit placement is an issuer input. Actor kind and purpose are
            // settled separately, including existing explicit purpose choices.
            if !matches!(claim.as_str(), UNIT_CLAIM | ACTOR_KIND | PURPOSE)
                && !assignment.claims.contains(claim.as_str())
                && !scope_claims.contains_key(claim.as_str())
            {
                findings.error(
                    &at,
                    "identity.deployment.claim-not-in-role",
                    "a holder claim is missing from its assigned roles",
                    "List this claim name in the holder's role in service.yaml, or remove the holder value.",
                );
            } else if !matches!(claim.as_str(), UNIT_CLAIM | ACTOR_KIND | PURPOSE)
                && !scope_claims.contains_key(claim.as_str())
                && facts.claims.get(claim) == Some(&kind)
                && !granted
                    .iter()
                    .any(|(product, _)| facts.products[*product].claims.contains_key(claim))
            {
                findings.error(
                    &at,
                    "identity.deployment.claim-outside-role-products",
                    "no product reached by the holder's assigned profiles declares this token claim",
                    "Remove the holder claim, or assign a profile of the product that declares it.",
                );
            }
        }
    }
}

fn settle_actor_kind(
    findings: &mut Findings<'_>,
    facts: &MergedFacts,
    pointer: &str,
    human: bool,
    assignment: Option<&RoleAssignment<'_>>,
    granted: &Granted<'_>,
    claims: &mut BTreeMap<String, Value>,
) -> bool {
    let Some(assignment) = assignment else {
        return false;
    };
    let kind = assignment.actor_kind.as_str();
    if !human
        && granted.iter().any(|(_, profile)| {
            profile.actor_kind == Some(ActorKind::Human)
                || (profile.exchange.is_none()
                    && profile
                        .selected_by
                        .get(ACTOR_KIND)
                        .is_some_and(|kinds| kinds == &[HUMAN]))
        })
    {
        findings.error(
            &format!("{pointer}/roles"),
            "identity.deployment.machine-requires-human",
            "a machine client is assigned an access profile that only human principals can use",
            "Assign the profile to a human role, or remove the role from this client.",
        );
        return false;
    }
    if (kind == HUMAN) != human || claims.contains_key(ACTOR_KIND) {
        findings.error(
            &format!("{pointer}/roles"),
            "identity.deployment.actor-kind-mismatch",
            "actor kind must come from an assigned role of the matching principal kind",
            "Assign roles whose actorKind fits the principal and omit the existing registry_actor_kind claim.",
        );
        return false;
    }
    if facts.claims.get(ACTOR_KIND) == Some(&ClaimType::String) {
        claims.insert(ACTOR_KIND.to_owned(), json!(kind));
    }
    check_required_actor_kind(findings, pointer, granted, kind);
    true
}

/// A principal's claims must select exactly the profiles it is granted
/// among those the products select by claim values. A profile that states
/// no selector is not checked: the facts do not determine its selection.
///
/// A profile none of the principal's `reaching` clients can present is
/// never selected for it, whatever its claims: Notifications resolves a profile
/// by client id before it reads a scope, so two profiles may require the
/// same scopes for disjoint requester clients. A user reaches a product
/// through any of that product's browser and session applications, as for
/// its grants.
///
/// That skip is safe only while every product that selects by claims states a
/// selector on each such profile. Evidence does: it requires at least one
/// requester tag on every profile, so its writer always emits a selector. A
/// writer that meant "any principal" by an empty selector would pass here
/// unchecked, so each writer must state a selector for every profile it
/// selects by claims.
fn check_selection(
    findings: &mut Findings<'_>,
    facts: &MergedFacts,
    pointer: &str,
    claims: &BTreeMap<String, Value>,
    granted: &Granted<'_>,
    reaching: &dyn Fn(&str) -> Vec<String>,
) {
    for (product, product_facts) in &facts.products {
        let clients = reaching(product);
        for profile in product_facts.access_profiles.values() {
            if profile.selected_by.is_empty()
                || profile.exchange.is_some()
                || !admits_any(product_facts, profile, &clients)
            {
                continue;
            }
            let is_granted = granted
                .iter()
                .any(|(name, held)| name == product && held.id == profile.id);
            let selected = selects(&profile.selected_by, claims);
            if selected && !is_granted {
                findings.error(
                    &format!("{pointer}/claims"),
                    "identity.deployment.claims-select-ungranted-profile",
                    "the claims select an access profile the principal was not granted",
                    "Change the claim values so they select only granted profiles, or grant the profile.",
                );
            } else if !selected && is_granted {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.deployment.profile-not-selectable",
                    "the claims cannot select a granted access profile",
                    "State the claim values the profile requires, or remove the grant.",
                );
            }
        }
    }
}

/// The claims products read as their scopes, under whatever names they
/// renamed them to, with the products that read each: a claim whose selector
/// value, in some profile, is that profile's scopes.
fn scope_claims(facts: &MergedFacts) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut claims: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (product, product_facts) in &facts.products {
        for profile in product_facts.access_profiles.values() {
            for (name, values) in &profile.selected_by {
                if same_members(values, &profile.scopes) {
                    claims.entry(name).or_default().insert(product);
                }
            }
        }
    }
    claims
}

fn same_members(left: &[String], right: &[String]) -> bool {
    left.iter().collect::<BTreeSet<_>>() == right.iter().collect::<BTreeSet<_>>()
}

/// A scope claim's static values must be scopes the principal's grants give
/// for the products that read that claim; anything more would let the token
/// carry a scope nothing granted. Exchange profiles give none: their token
/// is exchanged, not selected by claim.
fn check_scope_claims(
    findings: &mut Findings<'_>,
    facts: &MergedFacts,
    pointer: &str,
    claims: &BTreeMap<String, Value>,
    granted: &Granted<'_>,
) {
    for (name, products) in scope_claims(facts) {
        let Some(Value::Array(carried)) = claims.get(name) else {
            continue;
        };
        let mut by_product: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (product, profile) in granted {
            if products.contains(*product) && profile.exchange.is_none() {
                by_product
                    .entry(product)
                    .or_default()
                    .extend(profile.scopes.iter().map(String::as_str));
            }
        }
        if carried.iter().any(|scope| {
            scope.as_str().is_none_or(|scope| {
                by_product.is_empty() || by_product.values().any(|given| !given.contains(scope))
            })
        }) {
            findings.error(
                &format!("{pointer}/claims"),
                "identity.deployment.scope-claim-exceeds-grants",
                "a scope claim carries a scope outside the profiles of an assigned product",
                "Use the exact scopes of each product that reads this claim, or use separate principals.",
            );
        } else if by_product.values().any(|given| {
            carried.len() != given.len()
                || &carried
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<BTreeSet<_>>()
                    != given
        }) {
            findings.error(
                &format!("{pointer}/claims"),
                "identity.deployment.scope-claim-incomplete-role-union",
                "a scope claim must equal the exact scopes derived from the assigned profiles",
                "Use the complete set of scopes the assigned profiles give.",
            );
        }
    }
}

fn claim_kind(value: &ClaimValue) -> ClaimType {
    match value {
        ClaimValue::One(_) => ClaimType::String,
        ClaimValue::Many(_) => ClaimType::StringArray,
    }
}

fn claim_value(value: &ClaimValue) -> Value {
    match value {
        ClaimValue::One(one) => json!(one),
        ClaimValue::Many(many) => json!(many),
    }
}

/// The unit claim is the issuer's, so no product has to declare it. A
/// product that does must read it as a string, as a unit is single-valued.
fn check_unit_claim(findings: &mut Findings<'_>, facts: &MergedFacts, pointer: &str) {
    if facts
        .claims
        .get(UNIT_CLAIM)
        .is_some_and(|declared| *declared != ClaimType::String)
    {
        findings.error(
            pointer,
            "identity.deployment.claim-type",
            "the claim's value type differs from the type the products declare",
            "Write the value in the declared type: a string or a list of strings.",
        );
    }
}

/// Take the unit handle out of a principal's claims, once every check that
/// counts it as carried has run.
fn take_unit(claims: &mut BTreeMap<String, Value>) -> Option<String> {
    match claims.remove(UNIT_CLAIM)? {
        Value::String(handle) => Some(handle),
        _ => None,
    }
}

/// A claim must be one a product declares, with the type it declares. A claim
/// named without a value (`None`) may have either type.
fn check_claim(
    findings: &mut Findings<'_>,
    facts: &MergedFacts,
    pointer: &str,
    name: &str,
    kind: Option<ClaimType>,
) {
    match facts.claims.get(name) {
        None => findings.error(
            pointer,
            "identity.deployment.unknown-claim",
            "no product declares a claim with this name",
            "Declare the claim in the product's configuration, or remove it.",
        ),
        Some(declared) if kind.is_some_and(|kind| *declared != kind) => findings.error(
            pointer,
            "identity.deployment.claim-type",
            "the claim's value type differs from the type the products declare",
            "Write the value in the declared type: a string or a list of strings.",
        ),
        Some(_) => {}
    }
}

/// A key file's refusal: code, message and fix. Repeats no value read.
pub(crate) type KeyFileRefusal = (&'static str, &'static str, &'static str);

/// Why a public key file is unusable, if it is. `None` means the file is a
/// JWKS of 1 to 8 public keys.
pub(crate) fn key_file_refusal(bytes: Option<&[u8]>) -> Option<KeyFileRefusal> {
    const MISSING: KeyFileRefusal = (
        "identity.deployment.missing-key-file",
        "the key file was not supplied or could not be read",
        "Provide the public JWKS file at this path.",
    );
    const PRIVATE: KeyFileRefusal = (
        "identity.deployment.private-key-material",
        "the key file carries private key material",
        "Publish the public key only: remove d, p, q, dp, dq, qi, k and oth, and keep the private key with its workload.",
    );
    const INVALID: KeyFileRefusal = (
        "identity.deployment.invalid-key-file",
        "the key file is not a JWKS with 1 to 8 keys",
        "Provide a JSON object with a `keys` array of public JWKs.",
    );
    let Some(bytes) = bytes else {
        return Some(MISSING);
    };
    let parsed: Option<Value> = serde_json::from_slice(bytes).ok();
    let keys = parsed
        .as_ref()
        .and_then(|jwks| jwks.get("keys"))
        .and_then(Value::as_array);
    let Some(keys) = keys.filter(|keys| !keys.is_empty() && keys.len() <= 8) else {
        return Some(INVALID);
    };
    if unexpected_member(parsed.as_ref()).is_some() {
        return Some((
            "identity.deployment.unexpected-key-file-member",
            "the key file holds a top-level member other than `keys`",
            "Publish a JSON object whose only member is the `keys` array.",
        ));
    }
    if keys.iter().any(|key| !key.is_object()) {
        return Some((
            INVALID.0,
            "a key in the key file is not a JSON object",
            INVALID.2,
        ));
    }
    if keys.iter().any(|key| {
        PRIVATE_JWK_MEMBERS
            .iter()
            .any(|member| key.get(member).is_some())
    }) {
        return Some(PRIVATE);
    }
    if keys.iter().any(carries_template_syntax) {
        return Some((
            "identity.deployment.template-syntax-in-key-file",
            "a key file member holds the delimiters reserved for generated placeholders",
            "Remove `{{` and `}}` from every key member name and value.",
        ));
    }
    if keys.iter().any(|key| !is_public_jwk(key)) {
        return Some((
            INVALID.0,
            "a key in the key file is not a public RSA, EC or OKP key of a length ThunderID accepts",
            "Publish each key with its type (kty RSA, EC or OKP), a curve ThunderID verifies (P-256, P-384, P-521 or Ed25519) and exactly its public members, written as base64url. EC coordinates are 32, 48 or 66 bytes, an Ed25519 x is 32 bytes, an RSA modulus is 256 to 1024 bytes and its exponent is odd.",
        ));
    }
    let mut kids = BTreeSet::new();
    if !keys.iter().all(|key| {
        key.get("kid")
            .and_then(Value::as_str)
            .is_some_and(|kid| !kid.is_empty() && kids.insert(kid))
    }) {
        return Some((
            INVALID.0,
            "a key in the key file has no non-empty `kid` string, or two keys share one",
            "Give every key a distinct, non-empty `kid`: ThunderID matches a client assertion's `kid` header against it.",
        ));
    }
    None
}

/// The first top-level member of a JWKS other than `keys`, if any. A plain
/// name is returned as written so the finding can place it; any other name is
/// reported as `other`, since a key file's text is never repeated.
fn unexpected_member(jwks: Option<&Value>) -> Option<String> {
    let name = jwks?.as_object()?.keys().find(|name| *name != "keys")?;
    let plain = name.len() <= 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    Some(if plain {
        name.clone()
    } else {
        "other".to_owned()
    })
}

/// Whether any member name or string value in `value`, at any depth, holds
/// the delimiters reserved for generated placeholders. It reads the parsed
/// JSON, so an escaped delimiter is found too.
fn carries_template_syntax(value: &Value) -> bool {
    match value {
        Value::String(text) => facts_file::has_template_syntax(text),
        Value::Array(items) => items.iter().any(carries_template_syntax),
        Value::Object(members) => members.iter().any(|(name, member)| {
            facts_file::has_template_syntax(name) || carries_template_syntax(member)
        }),
        _ => false,
    }
}

/// Whether `key` is a public key ThunderID can verify with: a known type
/// with exactly its public members, each a non-empty unpadded base64url
/// string, an EC or OKP curve on the allowlist, and metadata of the
/// registered JWK types (`kid`, `use` and `alg` strings, `key_ops` a list of
/// strings). Lengths follow ThunderID's runtime key parsing: EC coordinates
/// of 32, 48 or 66 bytes by curve, an Ed25519 `x` of 32 bytes, an RSA
/// modulus of 256 to 1024 bytes and an odd exponent of 1 to 4 bytes that is
/// at least 3, each without a leading zero. Whether a point lies on its curve is
/// left to ThunderID.
fn is_public_jwk(key: &Value) -> bool {
    let Some(members) = key.as_object() else {
        return false;
    };
    let (required, curves): (&[&str], &[&str]) = match key.get("kty").and_then(Value::as_str) {
        Some("RSA") => (&["n", "e"], &[]),
        Some("EC") => (&["x", "y"], &["P-256", "P-384", "P-521"]),
        Some("OKP") => (&["x"], &["Ed25519"]),
        _ => return false,
    };
    let curve_fits = match members.get("crv") {
        None => curves.is_empty(),
        Some(curve) => curve.as_str().is_some_and(|curve| curves.contains(&curve)),
    };
    let decoded = |name: &str| {
        members
            .get(name)
            .and_then(Value::as_str)
            .and_then(decode_base64url)
    };
    let public_members_fit = required.iter().all(|name| decoded(name).is_some())
        && match (
            key.get("kty").and_then(Value::as_str),
            key.get("crv").and_then(Value::as_str),
        ) {
            (Some("EC"), Some(curve)) => {
                let length = match curve {
                    "P-256" => 32,
                    "P-384" => 48,
                    _ => 66,
                };
                ["x", "y"]
                    .iter()
                    .all(|name| decoded(name).is_some_and(|bytes| bytes.len() == length))
            }
            (Some("OKP"), _) => decoded("x").is_some_and(|bytes| bytes.len() == 32),
            _ => {
                decoded("n")
                    .is_some_and(|modulus| (256..=1024).contains(&modulus.len()) && modulus[0] != 0)
                    && decoded("e").is_some_and(|exponent| {
                        (1..=4).contains(&exponent.len())
                            && exponent[0] != 0
                            && exponent
                                .iter()
                                .fold(0u32, |value, byte| value << 8 | u32::from(*byte))
                                >= 3
                            && exponent[exponent.len() - 1] % 2 == 1
                    })
            }
        };
    let every_member_known = members.iter().all(|(name, value)| match name.as_str() {
        "kty" | "crv" => true,
        "kid" | "use" | "alg" => value.is_string(),
        "key_ops" => value
            .as_array()
            .is_some_and(|operations| operations.iter().all(Value::is_string)),
        name => required.contains(&name),
    });
    curve_fits && public_members_fit && every_member_known
}

/// The bytes of non-empty unpadded base64url with no stray bits.
fn decode_base64url(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    if text.is_empty() {
        return None;
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

/// Read a public JWKS and re-serialize it canonically.
fn read_jwks(
    findings: &mut Findings<'_>,
    pointer: &str,
    bytes: Option<&Vec<u8>>,
) -> Option<String> {
    if let Some((code, message, action)) = key_file_refusal(bytes.map(Vec::as_slice)) {
        let member = bytes
            .filter(|_| code == "identity.deployment.unexpected-key-file-member")
            .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
            .and_then(|jwks| unexpected_member(Some(&jwks)));
        match member {
            Some(member) => findings.error(&format!("{pointer}/{member}"), code, message, action),
            None => findings.error(pointer, code, message, action),
        }
        return None;
    }
    serde_json::to_string(&serde_json::from_slice::<Value>(bytes?).ok()?).ok()
}

fn refused(document: &Document, found: Vec<Diagnostic>) -> ToolingError {
    let mut report = document.warnings();
    for diagnostic in found {
        report.push(diagnostic);
    }
    ToolingError::FileRefused {
        what: "the identity deployment file",
        fix: "Correct the reported members, or the products' facts they are checked against.",
        report: Box::new(report),
    }
}

/// Every `{{` the output holds opens a placeholder this run emitted: each
/// `{{.NAME}}` form for the environment variables the deployment names
/// appears exactly once, and the output holds no other template opener or
/// closer. An input string that slipped through would add one, including a
/// verbatim copy of a placeholder this run emits.
fn assert_only_known_placeholders(
    files: &BTreeMap<String, Vec<u8>>,
    environment: &[String],
) -> Result<(), ToolingError> {
    let count = |needle: &str| -> usize {
        files
            .values()
            .map(|bytes| String::from_utf8_lossy(bytes).matches(needle).count())
            .sum()
    };
    let names: BTreeSet<&String> = environment.iter().collect();
    let each_once = names
        .iter()
        .all(|name| count(&format!("{{{{.{name}}}}}")) == 1);
    if !each_once || count("{{") != names.len() || count("}}") != names.len() {
        return Err(ToolingError::InvalidRender {
            reason: "the output holds template syntax that is not a generated placeholder",
        });
    }
    Ok(())
}

/// The permissions of one role are bounded per resource server, and a
/// shared server pools its members' scopes into one.
const MAXIMUM_PERMISSIONS_PER_SERVER: usize = 32;

fn check_permission_bound(
    findings: &mut Findings<'_>,
    pointer: &str,
    permissions: &[(String, Vec<String>)],
) {
    if permissions
        .iter()
        .any(|(_, scopes)| scopes.len() > MAXIMUM_PERMISSIONS_PER_SERVER)
    {
        findings.error(
            &format!("{pointer}/roles"),
            "identity.deployment.too-many-permissions",
            "the grants resolve to more than 32 permissions on one resource server, which a role cannot hold",
            "Grant fewer access profiles, or give a product its own audience.",
        );
    }
}

/// A person can sign in through any browser or session application, and the
/// application decides which access profile a token is presented for: a
/// product picks the profile from the client id, or admits it only for the
/// clients it names (Document Store and Notifications select by client, BReg lets
/// the caller pick and gates it). So a profile that an interactive client can
/// reach, because its `requesterClients` name the client or it names none and
/// the product admits the client, must state a scope that no other profile of
/// the product states. Otherwise a token obtained for another profile would
/// also satisfy it. The rule needs no user model and holds on every audience.
/// Machine clients keep client binding: their subject is the client itself.
fn check_profile_scopes(
    findings: &mut Findings<'_>,
    facts: &MergedFacts,
    interactive: &[(String, &str)],
) {
    for (name, product) in &facts.products {
        for profile in product.access_profiles.values() {
            if profile.exchange.is_some() || profile.scopes.is_empty() {
                continue;
            }
            let Some((pointer, _)) = interactive.iter().find(|(_, client)| {
                product.allowed_clients.admits(client) && requester_allows(profile, client)
            }) else {
                continue;
            };
            let others: BTreeSet<&String> = product
                .access_profiles
                .values()
                .filter(|other| other.id != profile.id)
                .flat_map(|other| other.scopes.iter())
                .collect();
            if profile.scopes.iter().any(|scope| !others.contains(scope)) {
                continue;
            }
            findings.error(
                pointer,
                "identity.deployment.profile-without-own-scope",
                &format!(
                    "the {name} access profile {} can be reached through this application but states no scope that another profile of the product lacks, so a token obtained for another profile would also satisfy it",
                    profile.id
                ),
                "Give the profile a scope of its own, so no other profile's token carries all of it.",
            );
        }
    }
}

/// The token attributes an application's tokens carry: those it lists, and
/// the actor kind, purpose and unit claim needed by the products it reaches.
fn project_token_attributes(
    findings: &mut Findings<'_>,
    facts: &MergedFacts,
    pointer: &str,
    listed: &[String],
    products: &[&ProductFacts],
) -> Vec<String> {
    for name in listed {
        check_claim(
            findings,
            facts,
            &format!("{pointer}/tokenAttributes"),
            name,
            None,
        );
    }
    // Every user is given registry_actor_kind when a product reads it
    // (BReg refuses a non-delegated token without it), and the purpose
    // their grants give when one of the application's products requires one
    // (BReg refuses a token for such a profile without it). The
    // application's tokens carry both as a machine client's do, listed
    // or not.
    let reads_purpose = products.iter().any(|product| {
        reads_purpose(product)
            && product
                .access_profiles
                .values()
                .any(|profile| profile.exchange.is_none() && !profile.purposes.is_empty())
    });
    let required = [
        (
            ACTOR_KIND,
            facts.claims.get(ACTOR_KIND) == Some(&ClaimType::String),
            "identity.deployment.actor-kind-not-projected",
            "the application lists the most token attributes it may carry, so its tokens cannot also carry registry_actor_kind, which the products require",
            "List registry_actor_kind among the token attributes, or remove one so the generator can add it.",
        ),
        (
            PURPOSE,
            reads_purpose,
            "identity.deployment.purpose-not-projected",
            "the application lists the most token attributes it may carry, so its tokens cannot also carry registry_purpose, which its product requires",
            "List registry_purpose among the token attributes, or remove one so the generator can add it.",
        ),
        (
            UNIT_CLAIM,
            products
                .iter()
                .any(|product| product.claims.get(UNIT_CLAIM) == Some(&ClaimType::String)),
            "identity.deployment.unit-claim-not-projected",
            "the application lists the most token attributes it may carry, so its tokens cannot also carry ouHandle, which a product reads",
            "List ouHandle among the token attributes, or remove one so the generator can add it.",
        ),
    ];
    let mut token_attributes = listed.to_vec();
    for (name, read, code, message, remedy) in required {
        if !read || token_attributes.iter().any(|attribute| attribute == name) {
            continue;
        }
        if token_attributes.len() >= MAXIMUM_TOKEN_ATTRIBUTES {
            findings.error(&format!("{pointer}/tokenAttributes"), code, message, remedy);
            continue;
        }
        token_attributes.push(name.to_owned());
    }
    token_attributes
}

/// The issuer, the merged facts, and the operator file, turned into
/// ThunderID configuration. Pure: see the module documentation.
pub fn generate(inputs: &Inputs<'_>) -> Result<Generated, ToolingError> {
    generate_with_session_runtime(inputs, None)
}

/// Generate issuer resources from the usual inputs and an optional Session
/// runtime. The caller supplies public JWKS bytes for the exchange clients.
pub fn generate_with_session_runtime(
    inputs: &Inputs<'_>,
    session_runtime: Option<Source<'_>>,
) -> Result<Generated, ToolingError> {
    session_exchange::project(session_runtime)?.generate(inputs)
}

#[cfg(test)]
fn generate_with_session_runtime_enforcement(
    inputs: &Inputs<'_>,
    session_runtime: Option<Source<'_>>,
    enforces_exchange_grants: bool,
) -> Result<Generated, ToolingError> {
    let projection = session_exchange::project(session_runtime)?;
    generate_with_function_keys(inputs, None, &projection, None, enforces_exchange_grants)
}

fn generate_with_function_keys(
    inputs: &Inputs<'_>,
    key_output: Option<(&Path, &FunctionKeys)>,
    projection: &session_exchange::Projection,
    breg_access: Option<&Value>,
    enforces_exchange_grants: bool,
) -> Result<Generated, ToolingError> {
    let pin = ThunderIdPin::load()?;
    let mut documents = inputs
        .facts
        .iter()
        .map(|source| facts_file::read(source.label, source.bytes))
        .collect::<Result<Vec<_>, _>>()?;
    let page_document = flow_pages::separate(&mut documents)?;
    let pages_only = documents.iter().any(flow_pages::active);
    let has_pages = pages_only || page_document.is_some();
    let booking_facts = documents
        .iter()
        .find(|document| document.product == "booking")
        .cloned();
    // Decode the deployment before merging so we know the shared audience
    // and the names of repeated instances. Report both refusals together.
    let decoded = deployment_file::decode(inputs.deployment.label, inputs.deployment.bytes);
    let merged = match &decoded {
        Ok(deployment) => facts_file::merge_with_audiences(
            documents,
            deployment.value.person_audience.as_deref(),
            &deployment.value.audiences,
        ),
        Err(_) => facts_file::merge(documents),
    };
    let checked = decoded.and_then(deployment_file::check_decoded);
    let facts = match merged {
        Ok(facts) => facts,
        Err(ToolingError::IdentityRefused {
            code,
            message,
            location,
        }) => {
            return Err(match checked {
                Ok(_) => ToolingError::IdentityRefused {
                    code,
                    message,
                    location,
                },
                Err(ToolingError::FileRefused {
                    what,
                    fix,
                    mut report,
                }) => {
                    report.push(Diagnostic::error(
                        code,
                        location,
                        message,
                        "Correct the products' identity facts, or the deployment file member the location names.",
                    ));
                    ToolingError::FileRefused { what, fix, report }
                }
                Err(other) => other,
            });
        }
        Err(other) => return Err(other),
    };
    if !https_url(&facts.issuer) {
        return Err(ToolingError::IdentityRefused {
            code: "identity.facts.issuer-not-https",
            message: "a deployment's issuer must be an https URL",
            location: "facts/issuer".to_owned(),
        });
    }
    let (deployment, document) = checked?;
    let mut findings = Findings {
        document: &document,
        found: Vec::new(),
    };
    let service_refusal = |report| ToolingError::FileRefused {
        what: "the service file",
        fix: "Correct the roles in service.yaml.",
        report: Box::new(report),
    };
    let service = decode_role_document(inputs.service.label, inputs.service.bytes)
        .map_err(service_refusal)?;
    let mut function_bindings =
        functions::bind(inputs.service, &deployment, &document, &service.roles)?;
    projection.bind_keys(&deployment, &mut function_bindings)?;
    let pages = if has_pages {
        flow_pages::bind_client(&deployment, &mut function_bindings)?;
        let page_facts = page_document
            .map(|document| facts_file::merge(vec![document]))
            .transpose()?;
        let product = page_facts
            .as_ref()
            .unwrap_or(&facts)
            .products
            .get("flow")
            .ok_or(ToolingError::InvalidDescription {
                reason: "page callers need one Flow resource",
            })?;
        Some(flow_pages::Pages::read(product, projection, &deployment)?)
    } else {
        None
    };
    if !projection.check_without_runtime {
        let names = pages
            .iter()
            .flat_map(|p| p.roles.keys())
            .map(|id| id.as_str())
            .collect();
        service
            .validate_page_role_uses(&names)
            .map_err(service_refusal)?;
    }
    let has_functions = function_bindings.has_functions;
    // asService binds by kind. Even a reference spelled like that kind
    // cannot select one of several instances or an instance of another kind.
    for role in function_bindings.roles.values() {
        if role.products.keys().any(|kind| {
            let references = facts.products.iter().filter_map(|(reference, instance)| {
                (&instance.product == kind && !(pages_only && instance.product == "flow"))
                    .then_some(reference)
            });
            !references.eq([kind])
        }) {
            findings.error(
                "/clients",
                "identity.deployment.function-product-facts-required",
                "a generated function identity targets a product that is not stated by exactly one identity facts document",
                "Supply one identity facts document for every product reached by an asService role.",
            );
        }
    }
    if !findings.found.is_empty() {
        return Err(refused(&document, findings.found));
    }
    let person_roles = functions::person_roles(
        inputs.service,
        &service.roles,
        &facts,
        &deployment,
        projection,
        &function_bindings.page_roles,
        pages.as_ref().map(|p| p.roles.clone()).unwrap_or_default(),
    )?;
    let assigned_roles: BTreeSet<&str> = deployment
        .clients
        .iter()
        .flat_map(|principal| &principal.roles)
        .chain(
            deployment
                .browser_apps
                .iter()
                .flat_map(|principal| &principal.roles),
        )
        .chain(
            deployment
                .session_apps
                .iter()
                .flat_map(|principal| &principal.roles),
        )
        .chain(
            deployment
                .session_exchange_clients
                .iter()
                .flat_map(|principal| &principal.roles),
        )
        .chain(
            deployment
                .users
                .iter()
                .flat_map(|principal| &principal.roles),
        )
        .map(String::as_str)
        .collect();
    service
        .validate_references_by_actor(
            &assigned_roles,
            |actor, reference, profile| {
                if pages_only && actor == ActorKind::Service && reference == "flow" {
                    return None;
                }
                facts
                    .products
                    .get(reference)
                    .map(|facts| facts.access_profiles.contains_key(profile))
            },
            |actor, product| {
                !(pages_only && actor == ActorKind::Service && product == "flow")
                    && facts
                        .products
                        .values()
                        .any(|facts| facts.product == product)
            },
        )
        .map_err(service_refusal)?;
    let assign = |findings: &mut Findings<'_>, pointer: &str, ids: &[String]| {
        assign_roles(&service.roles, ids).map_or_else(
            |error| {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.deployment.invalid-role-assignment",
                    &error.to_string(),
                    "Assign compatible roles declared in service.yaml.",
                );
                None
            },
            Some,
        )
    };
    // An explicit empty list still describes a human. Keep checking the
    // account's claims, including any that could select a product profile.
    let assign_human = |findings: &mut Findings<'_>, pointer: &str, ids: &[String]| {
        if ids.is_empty() {
            Some(RoleAssignment {
                actor_kind: ActorKind::Human,
                claims: BTreeSet::new(),
                profiles: BTreeMap::new(),
            })
        } else {
            assign(findings, pointer, ids)
        }
    };
    let sid = deployment_session_id(&facts.issuer);

    let unit = &deployment.organization_unit;
    let default_unit = unit.handle == DEFAULT_OU_HANDLE;
    let mut description = crate::description::IssuerDescription {
        session: SessionIdentity {
            label: "identity-deployment".to_owned(),
            id: sid.clone(),
        },
        port: 0,
        state_root: PathBuf::new(),
        units: unit
            .units
            .iter()
            .map(|child| ChildUnit {
                id: local::derived_uuid(&format!(
                    "{sid}:organization-unit:{}/{}",
                    unit.handle, child.handle
                )),
                handle: child.handle.clone(),
                name: child.name_or_handle().to_owned(),
                description: child.name_or_handle().to_owned(),
            })
            .collect(),
        organization_unit: OrganizationUnit {
            id: if default_unit {
                DEFAULT_OU_ID.to_owned()
            } else {
                local::derived_uuid(&format!("{sid}:organization-unit:{}", unit.handle))
            },
            handle: unit.handle.clone(),
            name: unit.name.clone(),
            description: unit
                .description
                .clone()
                .unwrap_or_else(|| unit.name.clone()),
        },
        resource_servers: Vec::new(),
        roles: Vec::new(),
        machine_clients: Vec::new(),
        compatibility_clients: Vec::new(),
        interactive_applications: Vec::new(),
        synthetic_users: Vec::new(),
        exchange_issuers: Vec::new(),
        schema_attributes: Vec::new(),
    };

    // Every product audience is a resource server holding the exact scopes
    // its access profiles name. Declaring a scope grants nothing.
    for product in facts.products.values() {
        let scopes: BTreeSet<String> = product
            .access_profiles
            .values()
            .flat_map(|profile| profile.scopes.iter().cloned())
            .collect();
        if !scopes.is_empty() {
            local::declare_resource_as(
                &mut description,
                &product.audience,
                &scopes.into_iter().collect::<Vec<_>>(),
                local::Wording::Deployment,
            )?;
        }
    }
    if let Some(page) = &pages {
        local::declare_resource_as(
            &mut description,
            &page.audience,
            &flow_pages::PERMISSIONS.map(str::to_owned),
            local::Wording::Deployment,
        )?;
    }
    // A shared profile still grants exactly its product permissions. A
    // separate role permission belongs only to the user who holds the role.
    let mut role_grants = BTreeMap::new();
    for (name, binding) in person_roles.issued() {
        let scope = binding.scope.as_str().to_owned();
        let server = local::declare_resource_as(
            &mut description,
            binding.audience.as_str(),
            std::slice::from_ref(&scope),
            local::Wording::Deployment,
        )?;
        role_grants.insert(name.as_str(), (server, scope));
    }
    let bootstrap_scopes: BTreeSet<(String, String)> = facts
        .products
        .values()
        .flat_map(|product| product.access_profiles.values())
        .filter_map(|profile| profile.exchange.as_ref())
        .map(|exchange| {
            (
                exchange.bootstrap_audience.clone(),
                exchange.bootstrap_scope.clone(),
            )
        })
        .collect();
    for (audience, scope) in bootstrap_scopes {
        local::declare_resource_as(
            &mut description,
            &audience,
            &[scope],
            local::Wording::Deployment,
        )?;
    }
    if let Some(audience) = &function_bindings.audience {
        if deployment.person_audience.as_ref() == Some(audience)
            || facts
                .products
                .values()
                .any(|product| &product.audience == audience)
            || description
                .resource_servers
                .iter()
                .any(|server| &server.identifier == audience)
        {
            return Err(ToolingError::IdentityRefused {
                code: "identity.deployment.function-audience-collision",
                message: "the functions audience must be distinct from all product, person and exchange audiences",
                location: "service.yaml:/service/publicService".to_owned(),
            });
        }
        if description.resource_servers.len() >= crate::description::MAXIMUM_RESOURCE_SERVERS {
            return Err(ToolingError::IdentityRefused {
                code: "identity.deployment.too-many-function-resources",
                message:
                    "the functions resource would exceed the issuer's eight-resource-server bound",
                location: "service.yaml:/functions".to_owned(),
            });
        }
        local::declare_resource_as(
            &mut description,
            audience,
            &function_bindings.scopes.iter().cloned().collect::<Vec<_>>(),
            local::Wording::Deployment,
        )?;
    }
    let server_id = |description: &crate::description::IssuerDescription, audience: &str| {
        description
            .resource_servers
            .iter()
            .find(|server| server.identifier == audience)
            .map(|server| server.id.clone())
    };

    // A user reaches a product through any browser application of that
    // product and any session application that lists it. ThunderID uses an
    // application's user types for registration only, not to limit who signs
    // in, so a user type never narrows reach.
    let user_reaching = |product: &str| {
        deployment
            .browser_apps
            .iter()
            .filter(|app| app.product == product)
            .map(|app| app.id.clone())
            .chain(
                deployment
                    .session_apps
                    .iter()
                    .filter(|app| app.products.iter().any(|listed| listed == product))
                    .map(|app| app.id.clone()),
            )
            .collect::<Vec<_>>()
    };

    let mut extras = DeploymentExtras::default();
    let mut schema_attributes = BTreeSet::new();
    let mut used_issuers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut identities: BTreeMap<String, Value> = BTreeMap::new();
    // Users have their own namespace, so a user and a client may share an id.
    let mut user_identities: BTreeMap<String, Value> = BTreeMap::new();
    let mut jwks_digests: BTreeMap<String, String> = BTreeMap::new();
    // For each browser application, the claims the profiles reached through
    // it require: its own grants' and those of every user it signs in.
    let mut projected_requirements: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // For each session application, what a session service reads from the
    // receipt: its products and the audiences it fetches tokens for.
    let mut session_receipts: BTreeMap<String, Value> = BTreeMap::new();
    let mut service_role_receipts = BTreeMap::new();

    let interactive: Vec<(String, &str)> = deployment
        .browser_apps
        .iter()
        .enumerate()
        .map(|(index, app)| (format!("/browserApps/{index}"), app.id.as_str()))
        .chain(
            deployment
                .session_apps
                .iter()
                .enumerate()
                .map(|(index, app)| (format!("/sessionApps/{index}"), app.id.as_str())),
        )
        .chain(
            deployment
                .session_exchange_clients
                .iter()
                .enumerate()
                .map(|(index, client)| {
                    (
                        format!("/sessionExchangeClients/{index}"),
                        client.id.as_str(),
                    )
                }),
        )
        .collect();
    check_profile_scopes(&mut findings, &facts, &interactive);

    let page_server = pages
        .as_ref()
        .map(|page| server_id(&description, &page.audience).expect("declared page resource"));
    let function_server = function_bindings
        .audience
        .as_deref()
        .and_then(|audience| server_id(&description, audience));
    let function_clients = function_bindings
        .function_clients()
        .map(|id| deployment_file::Client {
            id: id.to_owned(),
            public_jwks_file: functions::jwks_file(id),
            side: None,
            roles: function_bindings
                .roles
                .get(id)
                .map(|role| vec![role.id.as_str().to_owned()])
                .unwrap_or_default(),
            claims: BTreeMap::new(),
        });
    for (index, client) in deployment
        .clients
        .iter()
        .cloned()
        .chain(function_clients)
        .enumerate()
    {
        let pointer = if index < deployment.clients.len() {
            format!("/clients/{index}")
        } else {
            "/clients".to_owned()
        };
        let is_page = function_bindings.page_client.as_ref() == Some(&client.id);
        let is_default = function_bindings.caller.as_ref() == Some(&client.id);
        let function_role = function_bindings.roles.get(&client.id);
        let reaching = |_: &str| vec![client.id.clone()];
        let found_before = findings.found.len();
        let mut assignment = (!client.roles.is_empty())
            .then(|| assign(&mut findings, &pointer, &client.roles))
            .flatten();
        if let (Some(assignment), Some(role)) = (&mut assignment, function_role) {
            assignment
                .profiles
                .retain(|product, _| role.products.contains_key(*product));
        }
        let granted = resolve_profiles(
            &mut findings,
            &facts,
            &pointer,
            assignment.as_ref(),
            &reaching,
        );
        let resolved = findings.found.len() == found_before;
        if let Some(role) = function_role.filter(|role| role.public && resolved) {
            if let Err(message) = role.check_public_authority(
                &client.id,
                breg_access,
                booking_facts.as_ref(),
                &granted,
            ) {
                findings.error(
                    &pointer,
                    "identity.deployment.public-function-authority",
                    &message,
                    "Use the checked BReg project and Record profiles or Booking's availability profile for the public function.",
                );
                continue;
            }
        }
        let jwks_bytes = inputs.public_jwks.get(&client.public_jwks_file);
        let jwks = read_jwks(
            &mut findings,
            &format!("{pointer}/publicJwksFile"),
            jwks_bytes,
        );
        if let Some(bytes) = jwks_bytes {
            jwks_digests.insert(client.id.clone(), digest_of(bytes));
        }
        if resolved {
            check_role_claims(
                &mut findings,
                &pointer,
                assignment.as_ref(),
                &facts,
                &granted,
                client
                    .claims
                    .iter()
                    .map(|(name, value)| (name, claim_kind(value))),
            );
        }
        let mut attributes: BTreeMap<String, Value> = BTreeMap::new();
        for (name, value) in &client.claims {
            let at = format!("{pointer}/claims/{}", escape_pointer_segment(name));
            if name == UNIT_CLAIM {
                check_unit_claim(&mut findings, &facts, &at);
            } else {
                check_claim(&mut findings, &facts, &at, name, Some(claim_kind(value)));
            }
            attributes.insert(name.clone(), claim_value(value));
        }
        settle_purpose(&mut findings, &facts, &pointer, &granted, &mut attributes);
        let settled = settle_actor_kind(
            &mut findings,
            &facts,
            &pointer,
            false,
            assignment.as_ref(),
            &granted,
            &mut attributes,
        );
        if is_page || function_bindings.clients.contains_key(&client.id) {
            if assignment
                .as_ref()
                .is_some_and(|role| role.actor_kind != ActorKind::Service)
            {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.deployment.function-client-role",
                    "a functions caller must have actorKind service in its assigned roles",
                    "Assign only service roles to the function caller.",
                );
            }
            attributes.insert(ACTOR_KIND.to_owned(), json!(ActorKind::Service.as_str()));
        }
        if settled {
            check_required_claims(&mut findings, &pointer, &granted, &attributes);
            check_refused_claims(&mut findings, &pointer, &granted, &attributes);
        }
        if resolved && settled {
            check_selection(
                &mut findings,
                &facts,
                &pointer,
                &attributes,
                &granted,
                &reaching,
            );
            check_scope_claims(&mut findings, &facts, &pointer, &attributes, &granted);
        }
        let placed_in = take_unit(&mut attributes);
        schema_attributes.extend(attributes.keys().cloned());

        // A client granted an exchange profile presents an assertion; its
        // only direct permission is the bootstrap scope.
        let exchanges: BTreeSet<_> = granted
            .iter()
            .filter_map(|(_, profile)| profile.exchange.as_ref())
            .collect();
        let agent_id = local::derived_uuid(&format!("{sid}:machine:{}", client.id));
        let mut role_permissions = permissions(&description, &facts, &granted);
        if is_page {
            role_permissions.push((
                page_server.clone().expect("page client has a server"),
                flow_pages::PERMISSIONS.map(str::to_owned).to_vec(),
            ));
        }
        if let (Some(server), Some(scopes)) =
            (&function_server, function_bindings.clients.get(&client.id))
        {
            role_permissions.push((server.clone(), scopes.iter().cloned().collect()));
        }
        check_permission_bound(&mut findings, &pointer, &role_permissions);
        let mut token_exchange = None;
        if !exchanges.is_empty() && client.side != Some(Side::Registry) {
            findings.error(
                &format!("{pointer}/roles"),
                "identity.deployment.exchange-on-host-client",
                "an exchange profile is granted to a client that does not declare side: registry, and a client holding the token-exchange grant can re-audience any live person token",
                "Declare side: registry on a client of the Registry Stack, or remove the exchange grant from the host's client.",
            );
        }
        if let Some(exchange) = exchanges.iter().next() {
            if exchanges.len() > 1 {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.deployment.conflicting-exchange",
                    "the granted exchange profiles name different assertion issuers or bootstrap permissions",
                    "Grant exchange profiles that share one assertion issuer and bootstrap scope, or split the client.",
                );
            }
            let bootstrap = server_id(&description, &exchange.bootstrap_audience)
                .expect("bootstrap resources are declared above");
            if role_permissions
                .iter()
                .any(|(server, _)| *server == bootstrap)
            {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.deployment.exchange-bootstrap-overlap",
                    "a directly granted profile shares the bootstrap resource of an exchange profile",
                    "Remove the overlapping grant; an exchange client holds only its bootstrap permission there.",
                );
            }
            token_exchange = Some(TokenExchangeClient {
                assertion_resource_server_id: bootstrap.clone(),
                assertion_scope: exchange.bootstrap_scope.clone(),
                ordinary_resource_permissions: role_permissions.clone(),
            });
            role_permissions.insert(0, (bootstrap, vec![exchange.bootstrap_scope.clone()]));
            used_issuers
                .entry(exchange.assertion_issuer_id.clone())
                .or_default()
                .push(client.id.clone());
        }
        if token_exchange.is_some() {
            for (product_name, product_facts) in &facts.products {
                if !product_facts.allowed_clients.admits(&client.id)
                    || product_facts.delegating_clients.contains(&client.id)
                {
                    continue;
                }
                let declared_exchange_on_product =
                    granted.iter().any(|(granted_product, profile)| {
                        *granted_product == product_name
                            && profile.exchange.as_ref().is_some_and(|exchange| {
                                facts
                                    .assertion_issuers
                                    .get(&exchange.assertion_issuer_id)
                                    .is_some_and(|issuer| {
                                        mapping_adds_no_delegation_claim(issuer.mapping)
                                    })
                            })
                    });
                let is_bootstrap_audience = exchanges
                    .iter()
                    .any(|exchange| exchange.bootstrap_audience == product_facts.audience);
                if !declared_exchange_on_product && !is_bootstrap_audience {
                    findings.error(
                        &pointer,
                        "identity.deployment.delegating-client-not-allowed",
                        &format!(
                            "exchange-capable client {} is admitted by allowedClients of {}, which does not declare delegation for this client",
                            client.id, product_name
                        ),
                        "Remove the client from that product's allowedClients (or list explicit allowedClients instead of unrestricted), or use a client without a token-exchange grant.",
                    );
                }
            }
        }
        let Some(public_jwks) = jwks else { continue };
        description.roles.push(Role {
            id: local::derived_uuid(&format!("{sid}:role:machine:{}", client.id)),
            name: format!("Deployment {}", client.id),
            description: "Explicit deployment client permissions".to_owned(),
            permissions: role_permissions,
            assigned_agents: vec![agent_id.clone()],
            assigned_users: vec![],
            assigned_applications: vec![],
        });
        let holds_exchange = token_exchange.is_some();
        description.machine_clients.push(MachineClient {
            agent_id: agent_id.clone(),
            name: format!("Client {}", client.id),
            description: "Deployment machine client".to_owned(),
            client_id: client.id.clone(),
            public_jwks,
            token_attributes: attributes
                .keys()
                .cloned()
                .chain(placed_in.iter().map(|_| UNIT_CLAIM.to_owned()))
                .collect(),
            attributes,
            unit: placed_in,
            access_token_lifetime_seconds: 300,
            token_exchange,
            identity_exchange_only: false,
        });
        let mut identity = json!({"kind": "machine", "sub": agent_id});
        if has_functions && !is_page && !is_default && function_role.is_none() {
            identity["roles"] = json!(client.roles);
        }
        if is_page || is_default || function_role.is_some() {
            identity["publicJwksFile"] = json!(client.public_jwks_file);
            if let Some((_, keys)) = key_output {
                identity["signingKeyRef"] = json!(keys.references[&client.id]);
            }
        }
        if holds_exchange {
            // Only a client declaring `side: registry` reaches here.
            identity["exchange"] = json!(true);
            identity["side"] = json!("registry");
        }
        identities.insert(client.id.clone(), identity);
        if let Some(role) = function_role.filter(|_| findings.found.len() == found_before) {
            service_role_receipts
                .insert(role.id.clone(), role.receipt(&client.id, &facts, &granted));
        }
    }

    extras.list_claims = facts
        .claims
        .iter()
        .filter(|(_, kind)| **kind == ClaimType::StringArray)
        .map(|(name, _)| name.clone())
        .collect();
    for user_type in &deployment.user_types {
        extras.user_types.push(ExtensionUserType {
            id: local::derived_uuid(&format!("{sid}:user-type:{}", user_type.id)),
            name: user_type.name.clone(),
            attributes: user_type.attributes.clone(),
        });
    }
    let type_name = |id: &str| {
        deployment
            .user_types
            .iter()
            .find(|user_type| user_type.id == id)
            .map(|user_type| user_type.name.clone())
    };

    for (index, app) in deployment.browser_apps.iter().enumerate() {
        let pointer = format!("/browserApps/{index}");
        let reaching = |_: &str| vec![app.id.clone()];
        let assignment = assign(&mut findings, &pointer, &app.roles);
        let granted = resolve_profiles(
            &mut findings,
            &facts,
            &pointer,
            assignment.as_ref(),
            &reaching,
        );
        if let Some(role) = &assignment {
            if role.actor_kind != ActorKind::Human {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.deployment.actor-kind-mismatch",
                    "an interactive client must use roles for the humans who sign in",
                    "Assign human roles to the interactive client.",
                );
            }
            check_required_actor_kind(&mut findings, &pointer, &granted, role.actor_kind.as_str());
        }
        if granted
            .iter()
            .any(|(_, profile)| profile.exchange.is_some())
        {
            findings.error(
                &format!("{pointer}/roles"),
                "identity.deployment.exchange-not-interactive",
                "an exchange profile cannot be granted to a browser application",
                "Grant exchange profiles to a machine client.",
            );
        }
        let Some(product) = facts.products.get(&app.product) else {
            findings.error(
                &format!("{pointer}/product"),
                "identity.deployment.unknown-product",
                "the application names a product no identity facts document describes",
                "Supply the product's identity facts, or name another product.",
            );
            continue;
        };
        for name in assignment.iter().flat_map(|role| role.profiles.keys()) {
            if let Some(other) = facts.products.get(*name) {
                // Products in the shared person audience may use this token.
                if other.audience != product.audience {
                    findings.error(
                        &format!("{pointer}/roles"),
                        "identity.deployment.grant-outside-products",
                        "the role names a product outside the browser application's audience",
                        "Assign a role that uses the application's product or a product in its shared person audience.",
                    );
                }
            }
        }
        let token_attributes = project_token_attributes(
            &mut findings,
            &facts,
            &pointer,
            &app.token_attributes,
            &[product],
        );
        projected_requirements
            .entry(app.id.clone())
            .or_default()
            .extend(required_claims(&granted).into_iter().map(str::to_owned));
        let app_id = local::derived_uuid(&format!("{sid}:application:{}", app.id));
        description
            .interactive_applications
            .push(InteractiveApplication {
                id: app_id.clone(),
                client_id: app.id.clone(),
                client_secret_file: Path::new("env").join(app.client_secret_ref.name()),
                origin: app.origin.clone(),
                redirect_uris: app.redirect_uris.clone(),
                audience: product.audience.clone(),
                token_attributes,
                session: None,
            });
        let role_permissions = permissions(&description, &facts, &granted);
        check_permission_bound(&mut findings, &pointer, &role_permissions);
        description.roles.push(Role {
            id: local::derived_uuid(&format!("{sid}:role:application:{}", app.id)),
            name: format!("Browser {}", app.id),
            description: "Explicit deployment browser application permissions".to_owned(),
            permissions: role_permissions,
            assigned_agents: vec![],
            assigned_users: vec![],
            assigned_applications: vec![app_id.clone()],
        });
        extras.app_user_types.insert(
            app_id.clone(),
            app.user_types
                .iter()
                .filter_map(|id| type_name(id))
                .collect(),
        );
        if let Some(logo) = &app.logo_url {
            extras.app_logo_urls.insert(app_id.clone(), logo.clone());
        }
        identities.insert(app.id.clone(), json!({"kind": "browser", "sub": app_id}));
    }

    for (index, app) in deployment.session_apps.iter().enumerate() {
        let pointer = format!("/sessionApps/{index}");
        let reaching = |_: &str| vec![app.id.clone()];
        let assignment = assign_human(&mut findings, &pointer, &app.roles);
        let granted = resolve_profiles(
            &mut findings,
            &facts,
            &pointer,
            assignment.as_ref(),
            &reaching,
        );
        if let Some(role) = &assignment {
            if role.actor_kind != ActorKind::Human {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.deployment.actor-kind-mismatch",
                    "an interactive client must use roles for the humans who sign in",
                    "Assign human roles to the interactive client.",
                );
            }
            check_required_actor_kind(&mut findings, &pointer, &granted, role.actor_kind.as_str());
        }
        if granted
            .iter()
            .any(|(_, profile)| profile.exchange.is_some())
        {
            findings.error(
                &format!("{pointer}/roles"),
                "identity.deployment.exchange-not-interactive",
                "an exchange profile cannot be granted to a session application",
                "Grant exchange profiles to a machine client.",
            );
        }
        for product in assignment.iter().flat_map(|role| role.profiles.keys()) {
            if !app.products.iter().any(|name| name == product) {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.deployment.grant-outside-products",
                    "the grant names a product the session application does not list, so its tokens never reach it",
                    "List the product in the application's products, or remove the grant.",
                );
            }
        }
        let mut reached: Vec<&ProductFacts> = Vec::new();
        for (position, name) in app.products.iter().enumerate() {
            let Some(product) = facts.products.get(name) else {
                findings.error(
                    &format!("{pointer}/products/{position}"),
                    "identity.deployment.unknown-product",
                    "the application names a product no identity facts document describes",
                    "Supply the product's identity facts, or name another product.",
                );
                continue;
            };
            if server_id(&description, &product.audience).is_none() {
                findings.error(
                    &format!("{pointer}/products/{position}"),
                    "identity.deployment.product-without-resource-server",
                    "the product states no access profile, so no resource server carries its audience",
                    "Remove the product from the application, or regenerate its facts with an access profile.",
                );
            }
            // Listing Flow reaches its pages through Session. Only the
            // generated page client can present a page call to Flow.
            let admitted = if let Some(page) = pages.as_ref().filter(|_| name == "flow") {
                page.admits(&app.id)
                    && !assignment
                        .as_ref()
                        .is_some_and(|role| role.profiles.contains_key("flow"))
            } else {
                product.allowed_clients.admits(&app.id)
            };
            if !admitted {
                findings.error(
                    &format!("{pointer}/products/{position}"),
                    "identity.deployment.client-not-admitted",
                    "the product does not admit the session application's client",
                    "Admit the client in the product's configuration and regenerate its facts, or remove the product.",
                );
            }
            reached.push(product);
        }
        if reached.len() != app.products.len() {
            continue;
        }
        let token_attributes = project_token_attributes(
            &mut findings,
            &facts,
            &pointer,
            &app.token_attributes,
            &reached,
        );
        projected_requirements
            .entry(app.id.clone())
            .or_default()
            .extend(required_claims(&granted).into_iter().map(str::to_owned));
        // Products that share an audience count it once.
        let mut audiences: Vec<String> = Vec::new();
        for product in &reached {
            if product.product == "flow" && pages.is_some() {
                continue;
            }
            if !audiences.contains(&product.audience) {
                audiences.push(product.audience.clone());
            }
        }
        if let Some(page) = pages.as_ref().filter(|p| p.needs_role_token(&app.id)) {
            if !audiences.contains(&page.audience) {
                audiences.push(page.audience.clone());
            }
            if audiences.len() > 4 {
                findings.error(
                    &format!("{pointer}/products"),
                    "identity.deployment.role-audience-limit",
                    "A sign-in can reach at most four audiences.",
                    "Use fewer audiences or separate sign-ins.",
                );
            }
        }
        let role_permissions = permissions(&description, &facts, &granted);
        check_permission_bound(&mut findings, &pointer, &role_permissions);
        // A session service fetches the person audience first, then the
        // others in sorted order.
        let mut fetch_order = audiences.clone();
        fetch_order.sort();
        if let Some(position) = deployment
            .person_audience
            .as_ref()
            .and_then(|person| fetch_order.iter().position(|audience| audience == person))
        {
            let person = fetch_order.remove(position);
            fetch_order.insert(0, person);
        }
        let mut products = app.products.clone();
        if pages.as_ref().is_some_and(|p| p.needs_role_token(&app.id))
            && !products.iter().any(|id| id == "flow")
        {
            products.push("flow".to_owned());
        }
        let mut receipt = json!({"products": products, "audiences": fetch_order});
        if has_functions || pages.is_some() {
            receipt["roles"] = json!(app.roles);
        }
        session_receipts.insert(app.id.clone(), receipt);
        // An open page needs only the ID token. ThunderID still needs a
        // default resource for the app. It grants no permissions and the
        // empty audience list in the receipt tells Session to fetch none.
        if audiences.is_empty() {
            audiences.push(reached[0].audience.clone());
        }
        let app_id = local::derived_uuid(&format!("{sid}:application:{}", app.id));
        description
            .interactive_applications
            .push(InteractiveApplication {
                id: app_id.clone(),
                client_id: app.id.clone(),
                client_secret_file: Path::new("env").join(app.client_secret_ref.name()),
                origin: app.origin.clone(),
                redirect_uris: app.redirect_uris.clone(),
                audience: audiences[0].clone(),
                token_attributes,
                session: Some(SessionSignIn {
                    post_logout_redirect_uris: app.post_logout_redirect_uris.clone(),
                    audiences,
                }),
            });
        // A page role belongs to the person. A Session app without any
        // product permissions needs no application role in ThunderID.
        if !role_permissions.is_empty() {
            description.roles.push(Role {
                id: local::derived_uuid(&format!("{sid}:role:application:{}", app.id)),
                name: format!("Session {}", app.id),
                description: "Explicit deployment session application permissions".to_owned(),
                permissions: role_permissions,
                assigned_agents: vec![],
                assigned_users: vec![],
                assigned_applications: vec![app_id.clone()],
            });
        }
        extras.app_user_types.insert(
            app_id.clone(),
            app.user_types
                .iter()
                .filter_map(|id| type_name(id))
                .collect(),
        );
        if let Some(logo) = &app.logo_url {
            extras.app_logo_urls.insert(app_id.clone(), logo.clone());
        }
        identities.insert(app.id.clone(), json!({"kind": "session", "sub": app_id}));
    }

    for (index, user) in deployment.users.iter().enumerate() {
        let pointer = format!("/users/{index}");
        let reaching = |product: &str| user_reaching(product);
        let found_before = findings.found.len();
        let assignment = assign_human(&mut findings, &pointer, &user.roles);
        let granted = resolve_profiles(
            &mut findings,
            &facts,
            &pointer,
            assignment.as_ref(),
            &reaching,
        );
        let resolved = findings.found.len() == found_before;
        if granted
            .iter()
            .any(|(_, profile)| profile.exchange.is_some())
        {
            findings.error(
                &format!("{pointer}/roles"),
                "identity.deployment.exchange-not-interactive",
                "an exchange profile cannot be granted to a user",
                "Grant exchange profiles to a machine client.",
            );
        }
        if resolved {
            check_role_claims(
                &mut findings,
                &pointer,
                assignment.as_ref(),
                &facts,
                &granted,
                user.claims
                    .iter()
                    .map(|(name, value)| (name, claim_kind(value))),
            );
        }
        let mut user_claims: BTreeMap<String, Value> = BTreeMap::new();
        for (name, value) in &user.claims {
            let at = format!("{pointer}/claims/{}", escape_pointer_segment(name));
            if name == UNIT_CLAIM {
                check_unit_claim(&mut findings, &facts, &at);
            } else {
                check_claim(&mut findings, &facts, &at, name, Some(claim_kind(value)));
            }
            user_claims.insert(name.clone(), claim_value(value));
        }
        settle_purpose(&mut findings, &facts, &pointer, &granted, &mut user_claims);
        // A user is always human, so settling a user's kind cannot fail.
        let _ = settle_actor_kind(
            &mut findings,
            &facts,
            &pointer,
            true,
            assignment.as_ref(),
            &granted,
            &mut user_claims,
        );
        check_required_claims(&mut findings, &pointer, &granted, &user_claims);
        check_refused_claims(&mut findings, &pointer, &granted, &user_claims);
        // The applications that sign this user in carry its tokens, so they
        // must project what its granted profiles require.
        for (product, profile) in &granted {
            if profile.exchange.is_some() {
                continue;
            }
            for app in user_reaching(product) {
                projected_requirements
                    .entry(app)
                    .or_default()
                    .extend(profile.required_claims.iter().cloned());
            }
        }
        let user_permissions = permissions_with_roles(
            &description,
            &facts,
            &granted,
            user.roles
                .iter()
                .filter_map(|name| role_grants.get(name.as_str())),
        );
        if resolved {
            check_permission_bound(&mut findings, &pointer, &user_permissions);
            check_selection(
                &mut findings,
                &facts,
                &pointer,
                &user_claims,
                &granted,
                &reaching,
            );
            check_scope_claims(&mut findings, &facts, &pointer, &user_claims, &granted);
        }
        let placed_in = take_unit(&mut user_claims);
        let user_id = local::derived_uuid(&format!("{sid}:user:{}", user.id));
        user_identities.insert(user.id.clone(), json!({"kind": "user", "sub": user_id}));
        description.synthetic_users.push(SyntheticUser {
            id: user_id.clone(),
            username: user.username.clone(),
            email: user.email.clone(),
            password_file: Path::new("env").join(user.password_ref.name()),
            attributes: user_claims,
            unit: placed_in,
        });
        if !user.roles.is_empty() {
            description.roles.push(Role {
                id: local::derived_uuid(&format!("{sid}:role:user:{}", user.id)),
                name: format!("User {}", user.id),
                description: "Explicit deployment user permissions".to_owned(),
                permissions: user_permissions,
                assigned_agents: vec![],
                assigned_users: vec![user_id.clone()],
                assigned_applications: vec![],
            });
        }
        if let Some(name) = user.user_type.as_deref().and_then(type_name) {
            extras.user_type_of.insert(user_id, name);
        }
    }

    // An application's tokens carry only the attributes it projects, so a
    // claim a profile reached through it requires must be among them; the
    // actor kind and purpose it is given were added above.
    let applications = deployment
        .browser_apps
        .iter()
        .enumerate()
        .map(|(index, app)| (format!("/browserApps/{index}"), &app.id))
        .chain(
            deployment
                .session_apps
                .iter()
                .enumerate()
                .map(|(index, app)| (format!("/sessionApps/{index}"), &app.id)),
        );
    for (pointer, id) in applications {
        let Some(projected) = description
            .interactive_applications
            .iter()
            .find(|projected| &projected.client_id == id)
        else {
            continue;
        };
        if projected_requirements
            .get(id)
            .into_iter()
            .flatten()
            .any(|name| !projected.token_attributes.contains(name))
        {
            findings.error(
                &format!("{pointer}/tokenAttributes"),
                "identity.deployment.required-claim-not-projected",
                "the application's tokens do not carry a claim that an access profile reached through it requires, so the product would refuse them",
                "List the claim among the application's token attributes.",
            );
        }
    }

    // Trust only the assertion authorities a client actually exchanges for.
    for (id, clients) in &used_issuers {
        let issuer = &facts.assertion_issuers[id];
        description.exchange_issuers.push(ExchangeIssuer {
            id: local::derived_uuid(&format!("{sid}:connection:{id}")),
            name: format!("Assertion authority {id}"),
            issuer: issuer.issuer.clone(),
            jwks_endpoint: issuer.jwks_url.clone(),
            mapping: match issuer.mapping {
                AssertionMapping::InstitutionalGrant => ExchangeMapping::InstitutionalGrant,
                AssertionMapping::FirstParty => ExchangeMapping::FirstParty,
            },
            clients: match issuer.mapping {
                AssertionMapping::InstitutionalGrant => Vec::new(),
                AssertionMapping::FirstParty => clients.clone(),
            },
            token_attributes: issuer
                .projected_claims
                .iter()
                .map(|(name, kind)| {
                    (
                        name.clone(),
                        match kind {
                            ClaimType::String => ExchangeAttributeKind::String,
                            ClaimType::StringArray => ExchangeAttributeKind::StringArray,
                        },
                    )
                })
                .collect(),
        });
    }
    let (session_exchange_receipts, exchange_grants) = projection.apply(
        &deployment,
        pages.as_ref(),
        &service.roles,
        &facts,
        inputs,
        &mut findings,
        &mut description,
        &mut identities,
        enforces_exchange_grants,
    )?;
    description.schema_attributes = schema_attributes.into_iter().collect();

    if !findings.found.is_empty() {
        let Findings { found, .. } = findings;
        return Err(refused(&document, found));
    }
    description.validate_for(Profile::Deployment {
        issuer: &facts.issuer,
    })?;
    // The extension user types are derived beside the description; every
    // derived identifier must be distinct across all of them.
    if !crate::description::all_distinct(
        description.derived_ids().into_iter().chain(
            extras
                .user_types
                .iter()
                .map(|user_type| user_type.id.as_str()),
        ),
    ) {
        return Err(ToolingError::InvalidDescription {
            reason: "two derived identifiers are the same",
        });
    }

    let built = crate::render::build(&description, &Mode::Deployment { extras: &extras })?;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut resources = Vec::new();
    for output in built.outputs {
        match output.area {
            Area::Resources => {
                resources.extend_from_slice(b"---\n");
                resources.extend_from_slice(&output.bytes);
            }
            Area::Bootstrap => {
                files.insert(
                    format!("{}/{}", crate::render::BOOTSTRAP_DIR, output.path.display()),
                    output.bytes,
                );
            }
            Area::Assets => {}
        }
    }
    files.insert(
        format!("{}/resources.yaml", crate::render::RESOURCES_DIR),
        resources,
    );
    files.insert(
        "deployment.yaml".to_owned(),
        deployment_yaml(&facts.issuer, &pin).into_bytes(),
    );
    files.insert(
        crate::front_gateway::FILE.to_owned(),
        crate::front_gateway::render(&pin.version).into_bytes(),
    );
    for client in function_bindings.generated_clients() {
        let path = functions::jwks_file(client);
        let key = &inputs.public_jwks[&path];
        files.insert(path, key.clone());
    }
    if let (Some(client), Some(origin), Some(audience), Some((output, keys))) = (
        &function_bindings.caller,
        &deployment.public_origin,
        &function_bindings.audience,
        key_output,
    ) {
        let directory = functions::signing_directory(&function_bindings, client);
        let caller = crate::function_caller::FunctionCaller {
            api_version: crate::function_caller::API_VERSION.to_owned(),
            kind: crate::function_caller::KIND.to_owned(),
            base_url: origin.clone(),
            token_endpoint: registry_platform_yaml::Url::new(format!(
                "{}/oauth2/token",
                facts.issuer.trim_end_matches('/')
            ))
            .map_err(|_| ToolingError::InvalidRender {
                reason: "the issuer has no usable function caller token endpoint",
            })?,
            client_assertion_audience: registry_platform_yaml::ExternalId::new(
                facts.issuer.as_str(),
            )
            .map_err(|_| ToolingError::InvalidRender {
                reason: "the function caller's assertion issuer is invalid",
            })?,
            client_id: registry_platform_yaml::LocalId::new(client.as_str())
                .expect("generated client was checked"),
            audience: audience.clone(),
            signing_key_ref: keys.references[client].clone(),
            secret_providers: registry_platform_config::StrictSecretProvidersConfig {
                file: Some(registry_platform_config::StrictFileSecretProviderConfig {
                    root: output.join(directory),
                }),
                environment: None,
            },
            ca_file: None,
        };
        let bytes = serde_norway::to_string(&caller).map_err(|_| ToolingError::InvalidRender {
            reason: "the function caller file did not serialize",
        })?;
        files.insert(
            format!("{directory}/{}", crate::function_caller::FILE),
            bytes.into_bytes(),
        );
    }

    let required_environment = deployment.required_environment();
    let mut inputs_receipt = json!({
        "deployment": {"digest": digest_of(inputs.deployment.bytes)},
        "service": {"digest": digest_of(inputs.service.bytes)},
        "facts": {},
        "publicJwks": {},
    });
    if let Some(digest) = &projection.runtime_digest {
        inputs_receipt["sessionRuntime"] = json!({"digest": digest});
    }
    for (client, path) in function_bindings
        .exchange_keys
        .keys()
        .map(|client| (client, functions::jwks_file(client)))
    {
        inputs_receipt["publicJwks"][client] =
            json!({"digest": digest_of(&inputs.public_jwks[&path])});
    }
    for source in inputs.facts {
        // The product and audience identify the input even on a shared
        // person audience. The label (often a path) is never recorded.
        let document = facts_file::read(source.label, source.bytes)?;
        if !pages_only && flow_pages::active(&document) {
            // The supplied facts keep their digest. The generated Session
            // settings below record page calls and the derived role bindings.
            continue;
        }
        let (reference, _) = facts
            .products
            .iter()
            .find(|(_, instance)| {
                instance.product == document.product && instance.audience == document.audience
            })
            .expect("each facts document was merged under one reference");
        inputs_receipt["facts"][reference] = json!({"digest": digest_of(source.bytes)});
    }
    for (client, digest) in &jwks_digests {
        inputs_receipt["publicJwks"][client] = json!({"digest": digest});
    }
    let mut receipt = json!({
        "apiVersion": RECEIPT_API_VERSION,
        "kind": RECEIPT_KIND,
        "issuer": facts.issuer,
        "thunderid": {"version": pin.version, "image": pin.image},
        "inputs": inputs_receipt,
        "clients": identities,
        "users": user_identities,
        "requiredEnvironment": required_environment,
    });
    if let Some(audience) = &deployment.person_audience {
        let members: Vec<&String> = facts
            .products
            .iter()
            .filter(|(_, product)| &product.audience == audience)
            .map(|(name, _)| name)
            .collect();
        receipt["personAudience"] = json!({"audience": audience, "products": members});
    }
    if !session_receipts.is_empty() {
        receipt["sessionApps"] = json!(session_receipts);
    }
    if !person_roles.bindings.is_empty() {
        receipt["personRoles"] = json!(person_roles.bindings);
    }
    if !session_exchange_receipts.is_empty() {
        receipt["sessionExchangeClients"] = json!(session_exchange_receipts);
    }
    if has_functions {
        receipt["functionBindings"] = json!(session_receipt::FunctionBindings {
            machine_audience: function_bindings.audience.clone(),
            service_roles: service_role_receipts,
        });
    }
    let flow_checks = flow_pages::write_settings(
        projection,
        pages.as_ref(),
        &receipt,
        &person_roles.bindings,
        key_output.and_then(|(_, keys)| keys.context.as_ref()),
        &mut files,
    )?;
    if let Some(session) = files.get("session.yaml") {
        receipt["inputs"]["sessionRuntime"] = json!({"digest": digest_of(session)});
    }
    let mut receipt_text =
        serde_json::to_string_pretty(&receipt).map_err(|_| ToolingError::InvalidRender {
            reason: "the identity receipt did not serialize",
        })?;
    receipt_text.push('\n');
    files.insert(RECEIPT_FILE.to_owned(), receipt_text.into_bytes());

    assert_only_known_placeholders(&files, &required_environment)?;

    let summary = Summary {
        issuer: facts.issuer.clone(),
        files: files.keys().cloned().collect(),
        resource_servers: description.resource_servers.len(),
        machine_clients: description.machine_clients.len(),
        browser_apps: description
            .interactive_applications
            .iter()
            .filter(|app| app.session.is_none())
            .count(),
        session_apps: description
            .interactive_applications
            .iter()
            .filter(|app| app.session.is_some())
            .count(),
        users: description.synthetic_users.len(),
        required_environment,
        exchange_grants,
        signing_keys: SigningKeys::default(),
        removed_clients: Vec::new(),
        flow_checks,
    };
    Ok(Generated { files, summary })
}

/// The server members this generator owns, to merge into the environment's
/// own `deployment.yaml`; the database, TLS and signing material stay with
/// the environment.
fn deployment_yaml(issuer: &str, pin: &ThunderIdPin) -> String {
    format!(
        "# Generated for ThunderID {} by the Registry Stack identity generator.\n\
         # Merge these members into the environment's deployment.yaml; the\n\
         # database, TLS and signing material stay with the environment.\n\
         server:\n  public_url: {issuer}\n\
         resource:\n  store: composite\n\
         role:\n  store: composite\n\
         theme:\n  store: composite\n\
         layout:\n  store: composite\n\
         identity_provider:\n  store: composite\n",
        pin.version
    )
}

/// The public key files a deployment names, by the path it writes. A path
/// outside the deployment directory is refused by the reader; a file that
/// cannot be read is left out and reported with its member.
pub(crate) fn read_public_jwks(
    base: &Path,
    deployment: &IdentityDeployment,
) -> BTreeMap<String, Vec<u8>> {
    let mut public_jwks = BTreeMap::new();
    for file in deployment.jwks_files() {
        if relative_path(file) {
            if let Ok(bytes) = read_bounded(&base.join(file)) {
                public_jwks.insert(file.to_owned(), bytes);
            }
        }
    }
    public_jwks
}

pub(crate) fn read_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAXIMUM_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAXIMUM_INPUT_BYTES {
        return Err(std::io::Error::other("input too large"));
    }
    Ok(bytes)
}

fn function_bindings(
    source: Source<'_>,
    deployment: &IdentityDeployment,
    document: &Document,
) -> Result<functions::FunctionBindings, ToolingError> {
    let service = decode_role_document(source.label, source.bytes).map_err(|report| {
        ToolingError::FileRefused {
            what: "the service file",
            fix: "Correct the roles in service.yaml.",
            report: Box::new(report),
        }
    })?;
    functions::bind(source, deployment, document, &service.roles)
}

pub(crate) fn prepare_check(
    source: Source<'_>,
    deployment: &IdentityDeployment,
    document: &Document,
    jwks: &mut BTreeMap<String, Vec<u8>>,
    runtime: Option<&Path>,
) -> Result<Projection, ToolingError> {
    let mut projection = session_exchange::read(runtime)?;
    projection.check_without_runtime = runtime.is_none();
    let mut bindings = function_bindings(source, deployment, document)?;
    projection.functions_not_checked = runtime.is_none() && bindings.has_signed_functions;
    projection.bind_keys(deployment, &mut bindings)?;
    // The offline check discards its render. Reuse a fixture's public half
    // to exercise the same validations without creating a private key.
    let example = include_bytes!("../fixtures/identity/keys/case-portal.jwks.json");
    for client in bindings.generated_clients() {
        if jwks
            .insert(functions::jwks_file(client), example.to_vec())
            .is_some()
        {
            return Err(ToolingError::InvalidDescription {
                reason: "an authored JWKS uses a generated function key path",
            });
        }
    }
    Ok(projection)
}

impl Projection {
    pub(crate) fn check(&self, inputs: &Inputs<'_>) -> Result<(), ToolingError> {
        self.generate(inputs).map(|_| ())
    }

    fn generate(&self, inputs: &Inputs<'_>) -> Result<Generated, ToolingError> {
        generate_with_function_keys(
            inputs,
            None,
            self,
            None,
            session_exchange::PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS,
        )
    }
}

#[derive(Default)]
struct FunctionKeys {
    report: SigningKeys,
    /// The clients in the receipt of the previous bundle.
    previous_clients: serde_json::Map<String, Value>,
    private: functions::PrivateFiles,
    context: Option<(registry_platform_config::SecretReference, Vec<u8>)>,
    references: BTreeMap<String, registry_platform_config::SecretReference>,
}

#[derive(Clone, Copy, Default)]
pub struct FunctionKeyOptions<'a> {
    /// Complete output bundle from the previous generation of this issuer.
    pub previous: Option<&'a Path>,
    pub change: Option<FunctionKeyChange<'a>>,
}

#[derive(Clone, Copy)]
pub enum FunctionKeyChange<'a> {
    Rotate { client: &'a str },
    Retire { client: &'a str, kid: &'a str },
}

impl FunctionKeyChange<'_> {
    #[cfg(any(feature = "function-call", test))]
    fn client(&self) -> &str {
        match self {
            Self::Rotate { client } | Self::Retire { client, .. } => client,
        }
    }
}

fn without_function_keys(
    bindings: &functions::FunctionBindings,
    _: &mut BTreeMap<String, Vec<u8>>,
    _: Option<&str>,
    _: &Projection,
) -> Result<FunctionKeys, ToolingError> {
    if bindings.generated_clients().next().is_some() {
        return Err(ToolingError::FunctionKeyHostRequired);
    }
    Ok(FunctionKeys::default())
}

/// Read the deployment file, the facts files and the public key files the
/// deployment names, and write the generated tree into `output`, which must
/// not exist. Opens no other file; a secret is never read.
pub fn generate_to_directory(
    deployment: &Path,
    facts: &[PathBuf],
    output: &Path,
) -> Result<Summary, ToolingError> {
    generate_to_directory_with_expected_issuer(deployment, facts, output, None)
}

/// Generate and check the exact issuer before publishing any output.
pub fn generate_to_directory_with_expected_issuer(
    deployment: &Path,
    facts: &[PathBuf],
    output: &Path,
    expected_issuer: Option<&str>,
) -> Result<Summary, ToolingError> {
    generate_to_directory_with_session_runtime(deployment, facts, output, expected_issuer, None)
}

/// Generate from an optional Session runtime, delegating generated keys to
/// the host when needed.
pub fn generate_to_directory_with_session_runtime(
    deployment: &Path,
    facts: &[PathBuf],
    output: &Path,
    expected_issuer: Option<&str>,
    session_runtime: Option<&Path>,
) -> Result<Summary, ToolingError> {
    generate_to_directory_with_keys(
        deployment,
        facts,
        output,
        expected_issuer,
        session_runtime.into(),
        without_function_keys,
        |_| None,
    )
}

/// Generate the identity tree and its private function keys inside a product CLI.
#[cfg(any(feature = "function-call", test))]
pub fn generate_on_host(
    deployment: &Path,
    facts: &[PathBuf],
    output: &Path,
    expected_issuer: Option<&str>,
    keys: FunctionKeyOptions<'_>,
) -> Result<Summary, ToolingError> {
    generate_on_host_with_session_runtime(deployment, facts, output, expected_issuer, keys, None)
}

/// Generate the issuer tree and its private function and Session exchange keys.
#[cfg(any(feature = "function-call", test))]
pub fn generate_on_host_with_session_runtime(
    deployment: &Path,
    facts: &[PathBuf],
    output: &Path,
    expected_issuer: Option<&str>,
    keys: FunctionKeyOptions<'_>,
    session_runtime: Option<&Path>,
) -> Result<Summary, ToolingError> {
    generate_on_host_with_breg_access(
        deployment,
        facts,
        output,
        expected_issuer,
        keys,
        session_runtime,
        |_| None,
    )
}

/// Operator inputs copied into the new bundle, never edited in place.
pub struct RuntimeFiles<'a> {
    pub session: Option<&'a Path>,
    pub flow: Option<&'a Path>,
}

impl<'a> From<Option<&'a Path>> for RuntimeFiles<'a> {
    fn from(session: Option<&'a Path>) -> Self {
        Self {
            session,
            flow: None,
        }
    }
}

/// Generate hosted identity, asking the owner for a public BReg access
/// explanation of the project named in the exact service file being read.
#[cfg(any(feature = "function-call", test))]
pub fn generate_on_host_with_breg_access<'a>(
    deployment: &Path,
    facts: &[PathBuf],
    output: &Path,
    expected_issuer: Option<&str>,
    keys: FunctionKeyOptions<'_>,
    runtimes: impl Into<RuntimeFiles<'a>>,
    explain_breg: impl FnOnce(&Path) -> Option<Value>,
) -> Result<Summary, ToolingError> {
    generate_to_directory_with_keys(
        deployment,
        facts,
        output,
        expected_issuer,
        runtimes.into(),
        |bindings, jwks, issuer, projection| {
            key_custody::prepare(bindings, jwks, issuer, keys, projection)
        },
        explain_breg,
    )
}

fn generate_to_directory_with_keys(
    deployment: &Path,
    facts: &[PathBuf],
    output: &Path,
    expected_issuer: Option<&str>,
    runtimes: RuntimeFiles<'_>,
    generate_keys: impl FnOnce(
        &functions::FunctionBindings,
        &mut BTreeMap<String, Vec<u8>>,
        Option<&str>,
        &Projection,
    ) -> Result<FunctionKeys, ToolingError>,
    explain_breg: impl FnOnce(&Path) -> Option<Value>,
) -> Result<Summary, ToolingError> {
    if fs::symlink_metadata(output).is_ok() {
        return Err(ToolingError::OutputExists);
    }
    let unreadable = |_| ToolingError::Filesystem {
        reason: "an input file could not be read",
    };
    let deployment_bytes = read_bounded(deployment).map_err(unreadable)?;
    let deployment_label = deployment.display().to_string();
    let (parsed, document): (IdentityDeployment, _) =
        deployment_file::read(&deployment_label, &deployment_bytes)?;
    let base = deployment.parent().unwrap_or_else(|| Path::new("."));
    let service_path = base.join("service.yaml");
    let service_bytes = read_bounded(&service_path).map_err(|_| ToolingError::Filesystem {
        reason: "the identity deployment requires a readable sibling service.yaml",
    })?;
    let service_label = service_path.display().to_string();
    let mut public_jwks = read_public_jwks(base, &parsed);
    let service = Source {
        label: &service_label,
        bytes: &service_bytes,
    };
    let mut projection = session_exchange::read(runtimes.session)?;
    projection.flow_runtime = runtimes.flow.map(flow_runtime::read).transpose()?;
    let mut bindings = function_bindings(service, &parsed, &document)?;
    projection.bind_keys(&parsed, &mut bindings)?;
    let labels: Vec<String> = facts
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    let fact_bytes = facts
        .iter()
        .map(|path| read_bounded(path).map_err(unreadable))
        .collect::<Result<Vec<_>, _>>()?;
    let sources: Vec<Source<'_>> = labels
        .iter()
        .zip(&fact_bytes)
        .map(|(label, bytes)| Source { label, bytes })
        .collect();
    let first_facts = sources
        .first()
        .map(|source| facts_file::read(source.label, source.bytes))
        .transpose()?;
    let issuer = first_facts.as_ref().map(|facts| facts.issuer.as_str());
    for source in &sources {
        let product = facts_file::read(source.label, source.bytes)?;
        if flow_pages::active(&product) {
            flow_pages::bind_client(&parsed, &mut bindings)?;
        }
    }
    let keys = generate_keys(&bindings, &mut public_jwks, issuer, &projection)?;
    let breg_access = bindings
        .public_breg_path
        .as_ref()
        .filter(|path| !path.as_os_str().is_empty() && path.is_relative())
        .and_then(|path| explain_breg(&base.join(path)));
    let absolute_output = if keys.references.is_empty() {
        None
    } else {
        let parent = output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let root = parent
            .canonicalize()
            .ok()
            .zip(output.file_name())
            .map(|(parent, name)| parent.join(name))
            .ok_or(ToolingError::Filesystem {
                reason: "the output directory's parent must exist",
            })?;
        Some(root)
    };
    let mut generated = generate_with_function_keys(
        &Inputs {
            deployment: Source {
                label: &deployment_label,
                bytes: &deployment_bytes,
            },
            service,
            facts: &sources,
            public_jwks: &public_jwks,
        },
        absolute_output.as_deref().map(|root| (root, &keys)),
        &projection,
        breg_access.as_ref(),
        session_exchange::PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS,
    )?;
    if expected_issuer.is_some_and(|expected| expected != generated.summary.issuer) {
        return Err(ToolingError::IdentityRefused {
            code: "identity.facts.issuer-mismatch",
            message: "the selected issuer does not match --expected-issuer",
            location: "facts".to_owned(),
        });
    }
    write_private_tree(output, &generated.files, &keys.private)?;
    generated.summary.signing_keys = keys.report;
    generated.summary.removed_clients =
        removed_clients(&keys.previous_clients, &generated.files[RECEIPT_FILE])?;
    generated.summary.files.extend(keys.private.into_keys());
    generated.summary.files.sort();
    Ok(generated.summary)
}

/// ThunderID registers a machine client from its file and never removes it,
/// while an application is gone once it is no longer in the resources.
fn removed_clients(
    previous: &serde_json::Map<String, Value>,
    receipt: &[u8],
) -> Result<Vec<String>, ToolingError> {
    let receipt: Value =
        serde_json::from_slice(receipt).map_err(|_malformed_generated_receipt| {
            ToolingError::Filesystem {
                reason: "the generated identity receipt could not be read back",
            }
        })?;
    Ok(previous
        .iter()
        .filter(|(client, entry)| {
            entry["kind"] == "machine" && receipt["clients"][client.as_str()]["kind"] != "machine"
        })
        .map(|(client, _)| {
            format!(
                "Client {client} is no longer in the files. ThunderID keeps it without permissions until you delete it."
            )
        })
        .collect())
}

/// Write the files into a private sibling directory (0700 directories, 0600
/// files), then create `output` exclusively and move the finished entries
/// into it. The exclusive create refuses atomically if anything, even an empty
/// directory, took the output's place meanwhile; the output is private from
/// the moment it exists.
fn write_private_tree(
    output: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    private_files: &functions::PrivateFiles,
) -> Result<(), ToolingError> {
    write_private_tree_with(output, files, private_files, || {})
}

/// The order top-level entries move into the output: by name, with the
/// receipt last, so the receipt's presence marks a complete output.
fn in_publication_order(mut names: Vec<std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    names.sort_by_key(|name| (name == RECEIPT_FILE, name.clone()));
    names
}

/// `write_private_tree`, calling `before_publish` once the staging directory
/// is complete and just before the output is created.
fn write_private_tree_with(
    output: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    private_files: &functions::PrivateFiles,
    before_publish: impl FnOnce(),
) -> Result<(), ToolingError> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let name = output
        .file_name()
        .ok_or(ToolingError::Filesystem {
            reason: "the output path must name a new directory",
        })?
        .to_string_lossy();
    let staging = output.with_file_name(format!(
        ".{name}.staging-{}",
        crate::container::random_urlsafe(12).map_err(|_| ToolingError::Filesystem {
            reason: "a staging directory name could not be generated",
        })?
    ));
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&staging)
        .map_err(|_| ToolingError::Filesystem {
            reason: "the output directory could not be created; its parent must exist",
        })?;
    // Best effort on every failure below: the staging directory is this
    // call's own and holds only generated output. The refusal is what reports.
    let discard_staging = || {
        let _ = fs::remove_dir_all(&staging);
    };
    let written = (|| -> std::io::Result<()> {
        builder.recursive(true);
        for (relative, bytes) in files
            .iter()
            .map(|(path, bytes)| (path, bytes.as_slice()))
            .chain(
                private_files
                    .iter()
                    .map(|(path, bytes)| (path, bytes.as_slice())),
            )
        {
            let target = staging.join(relative);
            if let Some(parent) = target.parent() {
                builder.create(parent)?;
            }
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&target)?
                .write_all(bytes)?;
        }
        Ok(())
    })();
    if written.is_err() {
        discard_staging();
        return Err(ToolingError::Filesystem {
            reason: "the output could not be written; the output directory was not created",
        });
    }
    before_publish();
    builder.recursive(false);
    if let Err(error) = builder.create(output) {
        discard_staging();
        return Err(if error.kind() == std::io::ErrorKind::AlreadyExists {
            ToolingError::OutputExists
        } else {
            ToolingError::Filesystem {
                reason: "the output directory could not be created; check its parent's permissions",
            }
        });
    }
    let moved = (|| -> std::io::Result<()> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&staging)? {
            names.push(entry?.file_name());
        }
        for name in in_publication_order(names) {
            fs::rename(staging.join(&name), output.join(&name))?;
        }
        fs::remove_dir(&staging)
    })();
    if moved.is_err() {
        // The output was created by this call a moment ago, so it holds only
        // this run's entries.
        let _ = fs::remove_dir_all(output);
        discard_staging();
        return Err(ToolingError::Filesystem {
            reason: "the output could not be written; the output directory was removed",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    include!("identity_generate_tests.rs");
}
