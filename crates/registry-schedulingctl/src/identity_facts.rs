// SPDX-License-Identifier: Apache-2.0

//! The identity facts Scheduling states about one issuer: the issuer and
//! audience it trusts, the clients that entry admits, any common actor kind
//! the entry guarantees, and the access profiles this deployment serves.
//! `generate identity-facts` writes them from the deployment's own runtime
//! configuration.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::Path;

use anyhow::Result;
use registry_platform_config::{
    sha256_uri, AllowedClients, CallerIssuerEntry, DeclaredActorKind, DeclaredPosture,
    SecretResolver, RESERVED_SCOPE_CLAIMS,
};
use registry_scheduling::config::{IssuerConfig, RuntimeConfig};
use registry_thunderid_tooling::identity_facts::{
    self, AccessProfile as FactsProfile, ActorKind as FactsActorKind, Admission, ClaimType,
    IdentityFacts, ACTOR_KIND_CLAIM,
};
use serde_json::{json, Value};

/// The product name the facts carry.
const PRODUCT: &str = "scheduling";
/// The claim the runtime reads scopes from when the configuration names none.
const DEFAULT_SCOPE_CLAIM: &str = "scope";
/// Maximum length of a `LocalId` in `PlatformIdentityFacts`.
const MAX_LOCAL_ID_BYTES: usize = 64;
/// Hex tag length appended when a prefixed profile id exceeds 64 bytes.
const HASH_TAG_BYTES: usize = 8;

/// The code of the refusal for two or more issuer entries and no `--issuer`.
pub(crate) const ISSUER_REQUIRED_CODE: &str = "identity.facts.issuer-required";
/// The code of the refusal for an `--issuer` that names no entry.
pub(crate) const UNKNOWN_ISSUER_CODE: &str = "identity.facts.unknown-issuer";
/// The code of the refusal when an existing output file would be overwritten.
pub(crate) const OUTPUT_EXISTS_CODE: &str = "output.exists";
/// The code of the refusal when the runtime cannot be expressed as facts.
pub(crate) const UNSTATABLE_CODE: &str = "identity.facts.unstatable";
/// The code of the operational failure when writing the output file fails.
pub(crate) const OUTPUT_FAILED_CODE: &str = "output.failed";

#[derive(Debug)]
pub(crate) enum FactsError {
    /// The output path already exists.
    OutputExists,
    /// A configuration setting cannot be stated as facts.
    Unstatable(String),
    /// The assembled document failed the shared facts reader.
    Invalid(String),
    /// The runtime declares several issuer entries and none was named.
    IssuerRequired(String),
    /// The named issuer is not an entry of the runtime.
    UnknownIssuer(String),
    Encode,
    Write(io::Error),
}

impl FactsError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::OutputExists => OUTPUT_EXISTS_CODE,
            Self::IssuerRequired(_) => ISSUER_REQUIRED_CODE,
            Self::UnknownIssuer(_) => UNKNOWN_ISSUER_CODE,
            Self::Unstatable(_) | Self::Invalid(_) | Self::Encode => UNSTATABLE_CODE,
            Self::Write(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                OUTPUT_EXISTS_CODE
            }
            Self::Write(_) => OUTPUT_FAILED_CODE,
        }
    }

    pub(crate) fn path(&self) -> &'static str {
        match self {
            Self::OutputExists | Self::Write(_) => "--output",
            Self::IssuerRequired(_) | Self::UnknownIssuer(_) => "--issuer",
            Self::Unstatable(_) | Self::Invalid(_) | Self::Encode => "/",
        }
    }

    pub(crate) fn artifact(&self) -> &'static str {
        match self {
            Self::OutputExists => "identity-facts",
            Self::Write(error) if error.kind() == io::ErrorKind::AlreadyExists => "identity-facts",
            Self::Write(_) => "filesystem",
            Self::IssuerRequired(_)
            | Self::UnknownIssuer(_)
            | Self::Unstatable(_)
            | Self::Invalid(_)
            | Self::Encode => "runtime-configuration",
        }
    }

    pub(crate) fn is_operational(&self) -> bool {
        matches!(self, Self::Write(error) if error.kind() != io::ErrorKind::AlreadyExists)
    }

    pub(crate) fn suggested_action(&self) -> &'static str {
        match self {
            Self::OutputExists => {
                "Choose a new --output path or remove the existing file before retrying."
            }
            Self::Write(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                "Choose a new --output path or remove the existing file before retrying."
            }
            Self::IssuerRequired(_) => {
                "Pass --issuer with one of the issuer ids under authentication.oidc.issuers."
            }
            Self::UnknownIssuer(_) => {
                "Pass --issuer naming an id declared under authentication.oidc.issuers."
            }
            Self::Unstatable(_) | Self::Invalid(_) | Self::Encode => {
                "Correct the runtime authentication configuration and retry."
            }
            Self::Write(_) => "Check the --output parent directory and permissions, then retry.",
        }
    }
}

impl fmt::Display for FactsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputExists => {
                formatter.write_str("the output file already exists; generate never overwrites")
            }
            Self::Unstatable(message)
            | Self::Invalid(message)
            | Self::IssuerRequired(message)
            | Self::UnknownIssuer(message) => formatter.write_str(message),
            Self::Encode => formatter.write_str("the identity facts could not be encoded"),
            Self::Write(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                formatter.write_str("the output file already exists; generate never overwrites")
            }
            Self::Write(error) => write!(
                formatter,
                "the output file could not be created or written: {error}"
            ),
        }
    }
}

impl std::error::Error for FactsError {}

/// Run `schedulingctl generate identity-facts`.
pub(crate) fn generate(
    runtime_config: &Path,
    issuer: Option<&str>,
    output: &Path,
    declared: DeclaredPosture,
) -> Result<Value> {
    if output.exists() {
        return Err(FactsError::OutputExists.into());
    }
    let absolute = std::path::absolute(runtime_config)?;
    let config = crate::project::load_runtime_config(&absolute, declared)?;
    let (issuer_id, facts) = facts(&config, issuer)?;
    write(&facts, output)?;
    Ok(json!({
        "ok": true,
        "command": "generate identity-facts",
        "output": output,
        "issuer": issuer_id,
        "accessProfiles": facts.access_profiles.len(),
        "claims": facts.claims.len(),
    }))
}

/// The issuer entry the facts describe: the one `issuer` names, or the only
/// entry when the runtime has one.
fn selected<'a>(
    config: &'a RuntimeConfig,
    issuer: Option<&str>,
) -> Result<(&'a str, &'a IssuerConfig), FactsError> {
    let listed: Vec<_> = config
        .authentication
        .oidc
        .issuers
        .iter()
        .map(|(id, entry)| (id.as_str(), entry))
        .collect();
    match (issuer, listed.as_slice()) {
        (Some(wanted), _) => listed
            .iter()
            .find(|(id, _)| *id == wanted)
            .copied()
            .ok_or_else(|| {
                FactsError::UnknownIssuer(
                    "authentication.oidc.issuers declares no issuer with the id given to --issuer; name one of the issuer ids under authentication.oidc.issuers".to_owned(),
                )
            }),
        (None, [only]) => Ok(*only),
        (None, _) => Err(FactsError::IssuerRequired(format!(
            "authentication.oidc.issuers declares {} issuers, and the facts describe one; pass --issuer with the id of the issuer to describe",
            listed.len()
        ))),
    }
}

/// Build the validated `PlatformIdentityFacts` for one issuer entry in `config`.
pub(crate) fn facts(
    config: &RuntimeConfig,
    issuer: Option<&str>,
) -> Result<(String, IdentityFacts), FactsError> {
    let (id, entry) = selected(config, issuer)?;
    let core = entry.core();
    let admitted = match &core.allowed_clients {
        AllowedClients::Listed(clients) if !clients.is_empty() => clients.clone(),
        _ => {
            return Err(FactsError::Unstatable(format!(
                "authentication.oidc.issuers.{id}.allowedClients must list at least one client"
            )));
        }
    };
    let actor_kind = common_actor_kind(core, &admitted);
    let mut facts = IdentityFacts::new(
        PRODUCT,
        core.provider.issuer.as_str(),
        &core.provider.audience,
        Admission::Clients(admitted),
    );

    let scope_claim = core.scope_claim.get().as_str();
    if scope_claim != DEFAULT_SCOPE_CLAIM {
        if RESERVED_SCOPE_CLAIMS.contains(&scope_claim) {
            return Err(FactsError::Unstatable(format!(
                "authentication.oidc.issuers.{id}.scopeClaim names a reserved token claim that grants no scope; name a dedicated scope claim"
            )));
        }
        facts
            .claims
            .insert(scope_claim.to_owned(), ClaimType::StringArray);
    }

    if actor_kind.is_some() {
        facts
            .claims
            .insert(ACTOR_KIND_CLAIM.to_owned(), ClaimType::String);
    }

    let oidc = &config.authentication.oidc;
    let build_profile = |profile_id: String, scope: &str| {
        let scopes = vec![scope.to_owned()];
        let selected_by = if scope_claim == DEFAULT_SCOPE_CLAIM {
            BTreeMap::new()
        } else {
            BTreeMap::from([(scope_claim.to_owned(), scopes.clone())])
        };
        FactsProfile {
            id: profile_id,
            scopes,
            purposes: Vec::new(),
            requester_clients: None,
            exchange: None,
            selected_by,
            actor_kind,
            required_claims: Vec::new(),
            admitted_actor_kinds: Vec::new(),
            refused_claims: Vec::new(),
        }
    };

    facts
        .access_profiles
        .push(build_profile("reads".to_owned(), &oidc.reads_scope));
    facts
        .access_profiles
        .push(build_profile("explain".to_owned(), &oidc.explain_scope));
    if let Some(scope) = &oidc.availability_scope {
        facts
            .access_profiles
            .push(build_profile("availability".to_owned(), scope));
    }
    for (profile_id, profile) in &oidc.appointment_read_profiles {
        facts.access_profiles.push(build_profile(
            bounded_profile_id("appointment-read-", profile_id),
            &profile.scope,
        ));
    }
    for (profile_id, profile) in &oidc.busy_import_profiles {
        facts.access_profiles.push(build_profile(
            bounded_profile_id("busy-import-", profile_id),
            &profile.scope,
        ));
    }
    facts.access_profiles.sort_by(|a, b| a.id.cmp(&b.id));
    // A resolver that cannot be built leaves the call context key set not
    // compared; the facts never refuse over it.
    facts.call_context = registry_platform_oidc::call_context_facts(
        config
            .authentication
            .call_context
            .as_ref()
            .map(|context| context.document_ref()),
        oidc.issuers
            .iter()
            .map(|(id, entry)| (id.as_str(), &entry.core().provider.jwks_source)),
        &registry_scheduling::runtime::secret_resolver(config)
            .unwrap_or_else(|_| SecretResolver::disabled()),
    );

    let yaml = facts.to_yaml().map_err(|_| FactsError::Encode)?;
    let validated = identity_facts::read("identity-facts", yaml.as_bytes()).map_err(|error| {
        FactsError::Invalid(format!(
            "the facts derived from the configuration are not valid: {error}"
        ))
    })?;
    Ok((id.to_owned(), validated))
}

/// Derive a deterministic `LocalId` within the 64-byte bound when a prefix plus
/// a configured Scheduling profile id would otherwise exceed it.
fn bounded_profile_id(prefix: &str, raw_id: &str) -> String {
    let candidate = format!("{prefix}{raw_id}");
    if candidate.len() <= MAX_LOCAL_ID_BYTES {
        return candidate;
    }
    let digest = sha256_uri(candidate.as_bytes());
    let hex = digest
        .strip_prefix("sha256:")
        .expect("sha256_uri carries the sha256 prefix");
    let tag = &hex[..HASH_TAG_BYTES];
    let keep = MAX_LOCAL_ID_BYTES - prefix.len() - 1 - HASH_TAG_BYTES;
    format!("{prefix}{}-{tag}", &raw_id[..keep])
}

/// The actor kind every client admitted by this issuer entry shares, when the
/// configuration guarantees one.
///
/// An issuer-level `actorKind` applies to every token from the entry. A
/// `clientActorKinds` map establishes a common guarantee only when it covers
/// every client in `allowedClients` and assigns all of them the same kind.
/// Heterogeneous maps (different kinds for different clients) and partial maps
/// (some admitted clients undeclared) carry per-client rules that cannot be
/// stated as an issuer-wide profile guarantee, so they return `None`.
fn common_actor_kind(
    core: &registry_platform_config::CallerIssuerCore<AllowedClients>,
    admitted: &[String],
) -> Option<FactsActorKind> {
    if let Some(kind) = &core.actor_kind {
        return Some(facts_actor_kind(kind.get().0));
    }
    let clients = &core.client_actor_kinds.as_ref()?.get().0;
    let by_name: BTreeMap<&str, DeclaredActorKind> = clients
        .iter()
        .map(|(client, kind)| (client.as_str(), *kind))
        .collect();
    let mut common: Option<DeclaredActorKind> = None;
    for client in admitted {
        let kind = *by_name.get(client.as_str())?;
        match common {
            None => common = Some(kind),
            Some(existing) if existing == kind => {}
            Some(_) => return None,
        }
    }
    common.map(facts_actor_kind)
}

fn facts_actor_kind(kind: DeclaredActorKind) -> FactsActorKind {
    match kind {
        DeclaredActorKind::Human => FactsActorKind::Human,
        DeclaredActorKind::Agent => FactsActorKind::Agent,
        DeclaredActorKind::Service => FactsActorKind::Service,
    }
}

/// Write `facts` to a new file. An existing file is never replaced.
pub(crate) fn write(facts: &IdentityFacts, output: &Path) -> Result<(), FactsError> {
    let yaml = facts.to_yaml().map_err(|_| FactsError::Encode)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(FactsError::Write)?;
    file.write_all(yaml.as_bytes()).map_err(FactsError::Write)
}
