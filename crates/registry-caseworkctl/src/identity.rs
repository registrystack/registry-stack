// SPDX-License-Identifier: Apache-2.0
//! Casework's identity facts: what this product expects of its token issuer,
//! stated once from its own configuration.
//!
//! `caseworkctl generate identity-facts` derives them from the authored
//! project and the runtime configuration, so the issuer is configured to admit
//! the clients, the task authority and the exchange clients the deployment uses.
//!
//! The facts name no path and no secret. The runtime file is read for its
//! `authentication.oidc`, `authentication.callContext` and `taskAuthority`
//! members only. No secret is resolved: only public key sets this machine
//! holds are read, to compare their keys.
use crate::project::ProjectRefusal;
use anyhow::{bail, Context, Result};
use registry_casework::{CaseworkIssuer, RuntimeConfig};
use registry_casework_core::{AccessProfile as ProjectProfile, CaseworkActsAs, CaseworkProject};
use registry_platform_config::{
    CallContextVerifierConfig, DeclaredActorKind, DeclaredPosture, SecretResolver,
};
use registry_platform_oidc::call_context_facts;
use registry_thunderid_tooling::identity_facts::{
    self, AccessProfile, ActorKind, Admission, AssertionIssuer, AssertionMapping, ClaimType,
    ExchangeBinding, IdentityFacts,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write as _,
    path::Path,
};

/// The product name in the facts document.
pub(crate) const PRODUCT: &str = "casework";
/// The code of the refusal for two or more issuer entries and no `--issuer`.
pub(crate) const ISSUER_REQUIRED_CODE: &str = "identity.facts.issuer-required";
/// The code of the refusal for an `--issuer` that names no entry.
pub(crate) const UNKNOWN_ISSUER_CODE: &str = "identity.facts.unknown-issuer";
/// The claim hosted tokens carry their scopes in.
const HOSTED_SCOPE_CLAIM: &str = "scope";
/// The claim a hosted issuer writes each caller's actor kind in.
const HOSTED_HUMAN_CLAIM: &str = "registry_actor_kind";
/// The assertion issuer id for `issuer`: its host and path as a local
/// identifier. Every product that names this authority derives the same id,
/// so the products' facts state it identically when they are merged.
pub(crate) fn assertion_issuer_id(issuer: &str) -> String {
    let rest = issuer
        .strip_prefix("https://")
        .or_else(|| issuer.strip_prefix("http://"))
        .unwrap_or(issuer);
    let mut id = String::new();
    for character in rest.chars().flat_map(char::to_lowercase) {
        let kept = if character.is_ascii_alphanumeric() {
            character
        } else {
            '-'
        };
        if kept != '-' || !id.is_empty() && !id.ends_with('-') {
            id.push(kept);
        }
    }
    id.truncate(64);
    id.trim_end_matches('-').to_owned()
}
/// The one scope a client holds to present a task authority assertion.
pub(crate) const ASSERT_SCOPE: &str = "casework:grants:assert";
/// The one scope a client holds to read the status of a task grant.
pub(crate) const STATUS_SCOPE: &str = "casework:grants:status";
const ASSERT_PROFILE: &str = "task-assert";
const STATUS_PROFILE: &str = "task-status";
/// The token subject; every token carries it, so it is not a declared claim.
const SUBJECT_CLAIM: &str = "sub";

/// The task authority as the facts see it.
pub(crate) struct Authority {
    /// The logical issuer assertions carry.
    pub issuer: String,
    /// Where the authority's public keys are published.
    pub jwks_url: String,
    /// Whether this issuer entry admits task-grant status callers.
    pub include_status: bool,
    /// Clients that may read task grant status.
    pub status_clients: BTreeSet<String>,
    /// Whether this issuer entry admits task-grant exchange callers.
    pub include_assert: bool,
    /// Clients that present the authority's assertion to exchange it.
    pub exchange_clients: BTreeSet<String>,
}

/// Everything the facts are derived from.
pub(crate) struct Inputs<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub allowed_clients: Admission,
    /// The claim that marks a human actor.
    pub human_claim: &'a str,
    pub profiles: &'a [ProjectProfile],
    /// Requester profiles a trusted producer names as its initiator.
    pub initiator_profiles: BTreeSet<String>,
    /// When a finite `allowed_clients` list excludes some clients from being
    /// human via `clientActorKinds`, the narrowed sorted list of clients that
    /// could still be human. `None` when every admitted client can be human or
    /// when `allowed_clients` is `Admission::Unrestricted`.
    pub human_clients: Option<Vec<String>>,
    pub authority: Option<Authority>,
    pub delegating_clients: BTreeSet<String>,
}

/// The profiles trusted producers name as their initiator. The runtime admits
/// a token for one of them, like a staff profile, only from a person.
pub(crate) fn initiator_profiles(project: &CaseworkProject) -> BTreeSet<String> {
    project
        .trusted_producers
        .iter()
        .filter_map(|producer| producer.initiator_profile.clone())
        .collect()
}

/// The facts document for `inputs`.
pub(crate) fn facts(inputs: &Inputs<'_>) -> IdentityFacts {
    let mut facts = IdentityFacts::new(
        PRODUCT,
        inputs.issuer,
        inputs.audience,
        unique(inputs.allowed_clients.clone()),
    );
    facts.delegating_clients = inputs.delegating_clients.iter().cloned().collect();
    facts
        .claims
        .insert(inputs.human_claim.to_owned(), ClaimType::String);
    for profile in inputs.profiles {
        if profile.principal_claim != SUBJECT_CLAIM {
            facts
                .claims
                .insert(profile.principal_claim.clone(), ClaimType::String);
        }
        // The runtime refuses a token for these profiles unless its human
        // identity claim marks a person, so only a person may be granted them.
        let requires_person = profile.acts_as != CaseworkActsAs::Requester
            || inputs.initiator_profiles.contains(&profile.id);
        facts.access_profiles.push(AccessProfile {
            id: profile.id.clone(),
            scopes: profile.required_scopes.clone(),
            purposes: Vec::new(),
            requester_clients: requires_person
                .then(|| inputs.human_clients.clone())
                .flatten(),
            exchange: None,
            selected_by: BTreeMap::new(),
            actor_kind: requires_person.then_some(ActorKind::Human),
            // The runtime refuses a token whose principal claim is missing or
            // empty (`authenticate` in `registry-casework` `auth.rs`), so a
            // named principal claim is required. The subject is always there.
            required_claims: (profile.principal_claim != SUBJECT_CLAIM)
                .then(|| profile.principal_claim.clone())
                .into_iter()
                .collect(),
            admitted_actor_kinds: Vec::new(),
            refused_claims: Vec::new(),
        });
    }
    if let Some(authority) = &inputs.authority {
        let authority_id = assertion_issuer_id(&authority.issuer);
        let narrowed = |clients: &BTreeSet<String>| {
            (!clients.is_empty()).then(|| clients.iter().cloned().collect::<Vec<_>>())
        };
        if authority.include_assert {
            facts.assertion_issuers.push(AssertionIssuer {
                id: authority_id.clone(),
                issuer: authority.issuer.clone(),
                jwks_url: authority.jwks_url.clone(),
                mapping: AssertionMapping::InstitutionalGrant,
                projected_claims: BTreeMap::new(),
            });
        }
        if authority.include_status {
            facts.access_profiles.push(AccessProfile {
                id: STATUS_PROFILE.to_owned(),
                scopes: vec![STATUS_SCOPE.to_owned()],
                purposes: Vec::new(),
                requester_clients: narrowed(&authority.status_clients),
                exchange: None,
                selected_by: BTreeMap::new(),
                // `task_status` in `registry-casework` `http.rs` admits only a
                // service's token (`authenticate_task_client`).
                actor_kind: Some(ActorKind::Service),
                required_claims: Vec::new(),
                admitted_actor_kinds: Vec::new(),
                refused_claims: Vec::new(),
            });
        }
        if authority.include_assert {
            facts.access_profiles.push(AccessProfile {
                id: ASSERT_PROFILE.to_owned(),
                scopes: vec![ASSERT_SCOPE.to_owned()],
                purposes: Vec::new(),
                requester_clients: narrowed(&authority.exchange_clients),
                exchange: Some(ExchangeBinding {
                    assertion_issuer_id: authority_id,
                    bootstrap_audience: inputs.audience.to_owned(),
                    bootstrap_scope: ASSERT_SCOPE.to_owned(),
                }),
                selected_by: BTreeMap::new(),
                // `task_assertion` admits only an agent's own token, the one the
                // client bootstraps with before it exchanges the assertion.
                actor_kind: Some(ActorKind::Agent),
                required_claims: Vec::new(),
                admitted_actor_kinds: Vec::new(),
                refused_claims: Vec::new(),
            });
        }
    }
    facts
}

/// The admission with each client listed once, in first-seen order; the facts
/// refuse a client listed twice.
fn unique(admission: Admission) -> Admission {
    match admission {
        Admission::Clients(clients) => {
            let mut seen = std::collections::BTreeSet::new();
            Admission::Clients(
                clients
                    .into_iter()
                    .filter(|client| seen.insert(client.clone()))
                    .collect(),
            )
        }
        other => other,
    }
}

/// The issuer entry the facts describe: the one `issuer` names, or the only
/// entry when the runtime has one.
fn selected<'a>(runtime: &'a RuntimeConfig, issuer: Option<&str>) -> Result<&'a CaseworkIssuer> {
    let issuers = &runtime.authentication.oidc.issuers;
    match issuer {
        Some(wanted) => issuers
            .iter()
            .find(|(id, _)| id.as_str() == wanted)
            .map(|(_, entry)| entry)
            .ok_or_else(|| ProjectRefusal::UnknownIssuer.into()),
        None if issuers.len() == 1 => Ok(issuers
            .iter()
            .next()
            .map(|(_, entry)| entry)
            .expect("single issuer entry exists")),
        None => bail!(ProjectRefusal::IssuerRequired(issuers.len())),
    }
}

fn declared_kind_for_client(entry: &CaseworkIssuer, client: &str) -> Option<DeclaredActorKind> {
    if let Some(fixed) = entry.core.actor_kind.as_ref().map(|stated| stated.get().0) {
        return Some(fixed);
    }
    entry.core.client_actor_kinds.as_ref().and_then(|kinds| {
        kinds
            .get()
            .0
            .iter()
            .find(|(id, _)| id.as_str() == client)
            .map(|(_, kind)| *kind)
    })
}

fn client_can_be_kind(entry: &CaseworkIssuer, client: &str, required: DeclaredActorKind) -> bool {
    declared_kind_for_client(entry, client).is_none_or(|kind| kind == required)
}

fn entry_can_be_kind(entry: &CaseworkIssuer, required: DeclaredActorKind) -> bool {
    if let Some(fixed) = entry.core.actor_kind.as_ref().map(|stated| stated.get().0) {
        return fixed == required;
    }
    match entry.listed_clients() {
        Some(clients) => clients
            .iter()
            .any(|client| client_can_be_kind(entry, client, required)),
        // An unrestricted entry can admit unlisted clients whose actor kind
        // comes from the token claim, so never flatten clientActorKinds.
        None => true,
    }
}

/// The inputs a deployment's runtime file and project state. Reads the
/// selected entry of `authentication.oidc.issuers` and `taskAuthority`, and
/// opens no secret.
fn deployed(
    runtime: &RuntimeConfig,
    entry: &CaseworkIssuer,
    project: &CaseworkProject,
) -> IdentityFacts {
    let allowed_clients = match entry.listed_clients() {
        Some(clients) => Admission::Clients(clients.to_vec()),
        None => Admission::Unrestricted,
    };
    let selected_issuer = entry.core.provider.issuer.as_str();
    let entry_can_be_human = entry_can_be_kind(entry, DeclaredActorKind::Human);
    let human_clients = entry.listed_clients().and_then(|clients| {
        let unique_listed: BTreeSet<&str> = clients.iter().map(String::as_str).collect();
        let human_capable: Vec<String> = unique_listed
            .iter()
            .copied()
            .filter(|client| client_can_be_kind(entry, client, DeclaredActorKind::Human))
            .map(str::to_owned)
            .collect();
        (!human_capable.is_empty() && human_capable.len() < unique_listed.len())
            .then_some(human_capable)
    });
    let initiators = initiator_profiles(project);
    let profiles: Vec<ProjectProfile> = project
        .access_profiles
        .iter()
        .filter(|profile| {
            if !entry.reaches_profile(&profile.id) {
                return false;
            }
            let requires_person =
                profile.acts_as != CaseworkActsAs::Requester || initiators.contains(&profile.id);
            !requires_person || entry_can_be_human
        })
        .cloned()
        .collect();
    let authority = runtime.task_authority.as_ref().and_then(|authority| {
        let issuer = authority.issuer.clone();
        let mut raw_exchange_clients: BTreeSet<String> = project
            .task_templates
            .iter()
            .filter(|template| template.agent.issuer == selected_issuer)
            .map(|template| template.client.clone())
            .collect();
        raw_exchange_clients.extend(
            entry
                .assertion_issuers
                .iter()
                .filter(|(_, issuers)| issuers.contains(&issuer))
                .map(|(client, _)| client.clone()),
        );
        let status_clients: BTreeSet<String> = authority
            .status_clients
            .keys()
            .filter(|client| {
                allowed_clients.admits(client)
                    && client_can_be_kind(entry, client, DeclaredActorKind::Service)
            })
            .cloned()
            .collect();
        let exchange_clients: BTreeSet<String> = raw_exchange_clients
            .iter()
            .filter(|client| {
                allowed_clients.admits(client)
                    && client_can_be_kind(entry, client, DeclaredActorKind::Agent)
            })
            .cloned()
            .collect();
        let include_status = !status_clients.is_empty();
        let include_assert = !exchange_clients.is_empty();
        (include_status || include_assert).then(|| Authority {
            jwks_url: format!("{}/.well-known/jwks.json", issuer.trim_end_matches('/')),
            issuer,
            include_status,
            status_clients,
            include_assert,
            exchange_clients,
        })
    });
    let delegating_clients = runtime
        .authentication
        .oidc
        .delegated_staff_readers
        .iter()
        .flat_map(|readers| readers.values())
        .filter(|reader| allowed_clients.admits(&reader.client))
        .map(|reader| reader.client.clone())
        .collect();
    let inputs = Inputs {
        issuer: selected_issuer,
        audience: &entry.core.provider.audience,
        allowed_clients,
        human_claim: HOSTED_HUMAN_CLAIM,
        profiles: &profiles,
        initiator_profiles: initiators,
        human_clients,
        authority,
        delegating_clients,
    };
    facts(&inputs)
}

/// What `generate identity-facts` reports: the output and counts, nothing
/// the facts say.
pub(crate) fn generate(
    project: &Path,
    runtime_config: &Path,
    output: &Path,
    issuer: Option<&str>,
    declared: DeclaredPosture,
) -> Result<Value> {
    let policy = crate::project::load_and_check_policy(project)?;
    let absolute = std::path::absolute(runtime_config).context("resolving the runtime file")?;
    let loaded = RuntimeConfig::load_file(&absolute, declared)?;
    let runtime = loaded.config;
    if let Some(finding) = runtime.findings(Some(&policy)).into_iter().next() {
        return Err(finding.into());
    }
    let entry = selected(&runtime, issuer)?;
    if entry.core.scope_claim.get().as_str() != HOSTED_SCOPE_CLAIM {
        bail!(ProjectRefusal::ScopeClaimUnsupported);
    }
    let mut facts = deployed(&runtime, entry, &policy);
    // A key set this machine cannot read is not compared, never refused.
    let resolver = registry_casework::secret_resolver(&runtime, loaded.development.as_ref())
        .unwrap_or_else(|_| SecretResolver::disabled());
    facts.call_context = call_context_facts(
        runtime
            .authentication
            .call_context()
            .map(CallContextVerifierConfig::document_ref),
        runtime
            .authentication
            .oidc
            .issuers
            .iter()
            .map(|(id, entry)| (id.as_str(), &entry.core.provider.jwks_source)),
        &resolver,
    );
    let yaml = facts.to_yaml()?;
    // The facts must read back, so a document the generator would refuse is
    // never written.
    identity_facts::read("identity-facts", yaml.as_bytes())?;
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!(ProjectRefusal::OutputExists)
        }
        Err(error) => return Err(error).context("creating the identity facts file"),
    };
    file.write_all(yaml.as_bytes())
        .context("writing the identity facts file")?;
    file.sync_all().context("writing the identity facts file")?;
    Ok(json!({
        "ok": true,
        "command": "generate-identity-facts",
        "output": output,
        "product": PRODUCT,
        "claims": facts.claims.len(),
        "accessProfiles": facts.access_profiles.len(),
        "assertionIssuers": facts.assertion_issuers.len(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = "../../products/casework/examples/canonical-review";

    fn manifest(path: &str) -> std::path::PathBuf {
        fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
    }

    fn run(runtime: &str) -> (String, Value) {
        let directory = crate::canonical_tempdir();
        let output = directory.path().join("facts.yaml");
        let trusted_runtime = directory.path().join("runtime.yaml");
        fs::copy(manifest(runtime), &trusted_runtime).unwrap();
        let report = generate(
            &manifest(EXAMPLE),
            &trusted_runtime,
            &output,
            None,
            DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .unwrap();
        (fs::read_to_string(output).unwrap(), report)
    }

    fn golden(name: &str, actual: &str) {
        let path = manifest("tests/fixtures/identity").join(name);
        if std::env::var_os("REGISTRY_UPDATE_GOLDEN").is_some() {
            fs::write(&path, actual).unwrap();
        }
        assert_eq!(fs::read_to_string(path).unwrap(), actual);
    }

    #[test]
    fn the_canonical_review_example_states_its_oidc_settings_and_profiles() {
        let (facts, report) =
            run("../../products/casework/examples/canonical-review/runtime.example.yaml");
        golden("facts-canonical-review.yaml", &facts);
        assert_eq!(
            report,
            json!({
                "ok": true,
                "command": "generate-identity-facts",
                "output": report["output"],
                "product": "casework",
                "claims": 2,
                "accessProfiles": 4,
                "assertionIssuers": 0,
            })
        );
    }

    #[test]
    fn the_task_authority_and_its_exchange_clients_are_stated() {
        let (facts, _) = run("tests/fixtures/identity/runtime-task-authority.yaml");
        golden("facts-task-authority.yaml", &facts);
        let read = identity_facts::read("facts", facts.as_bytes()).unwrap();
        let profile = read
            .access_profiles
            .iter()
            .find(|profile| profile.exchange.is_some())
            .unwrap();
        let binding = profile.exchange.as_ref().unwrap();
        let issuer = read
            .assertion_issuers
            .iter()
            .find(|issuer| issuer.id == binding.assertion_issuer_id)
            .unwrap();
        assert_eq!(issuer.id, "casework-example-test");
        assert_eq!(
            assertion_issuer_id("https://Casework.example.test/a/b/"),
            "casework-example-test-a-b"
        );
        assert_eq!(issuer.mapping, AssertionMapping::InstitutionalGrant);
        assert_eq!(binding.bootstrap_scope, "casework:grants:assert");
        assert_eq!(
            profile.requester_clients,
            Some(vec!["task-agent".to_owned()])
        );
    }

    #[test]
    fn the_facts_name_no_path_and_no_secret() {
        let (facts, report) = run("tests/fixtures/identity/runtime-task-authority.yaml");
        for forbidden in ["secret:", "/srv/", "/run/", "/var/", "signing", "Ref"] {
            assert!(!facts.contains(forbidden), "{forbidden}");
        }
        let report = report.to_string();
        assert!(!report.contains("task-agent"));
        assert!(!report.contains("casework.example.test"));
    }

    #[test]
    fn a_runtime_without_a_call_context_verifier_states_no_call_context() {
        let (facts, _) = run("tests/fixtures/identity/runtime-task-authority.yaml");
        let read = identity_facts::read("facts", facts.as_bytes()).unwrap();
        assert_eq!(read.call_context, None);
        assert!(!facts.contains("callContext"), "{facts}");
    }

    /// The verifier's key set is not mounted and the issuer fetches its keys
    /// at run time: the facts state the verifier as not compared, never a
    /// refusal.
    #[test]
    fn a_call_context_verifier_whose_keys_are_unavailable_is_not_compared() {
        let directory = crate::canonical_tempdir();
        let runtime = directory.path().join("runtime.yaml");
        let source = fs::read_to_string(manifest(
            "tests/fixtures/identity/runtime-task-authority.yaml",
        ))
        .unwrap();
        let anchor = "\naudit:\n";
        assert_eq!(source.matches(anchor).count(), 1);
        fs::write(
            &runtime,
            source.replace(
                anchor,
                "\n  callContext:\n    trustDomain: https://session.example.test\n    jwksSource:\n      type: static\n      documentRef: secret:file/session-call-context-jwks\naudit:\n",
            ),
        )
        .unwrap();
        let output = directory.path().join("facts.yaml");
        generate(
            &manifest(EXAMPLE),
            &runtime,
            &output,
            None,
            DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .unwrap();
        let facts = fs::read_to_string(output).unwrap();
        assert!(
            facts.ends_with("callContext:\n  issuerKeys: not-compared\n"),
            "{facts}"
        );
        for forbidden in ["secret:", "session-call-context", "/run/"] {
            assert!(!facts.contains(forbidden), "{forbidden}: {facts}");
        }
    }

    #[test]
    fn an_existing_output_is_refused_and_left_alone() {
        let directory = crate::canonical_tempdir();
        let output = directory.path().join("facts.yaml");
        fs::write(&output, "kept").unwrap();
        let runtime = directory.path().join("runtime.yaml");
        fs::copy(
            manifest("tests/fixtures/identity/runtime-task-authority.yaml"),
            &runtime,
        )
        .unwrap();
        let error = generate(
            &manifest(EXAMPLE),
            &runtime,
            &output,
            None,
            DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .unwrap_err();
        assert!(error.chain().any(|cause| cause.is::<ProjectRefusal>()));
        assert_eq!(fs::read_to_string(output).unwrap(), "kept");
    }

    #[test]
    fn profiles_the_runtime_admits_only_for_a_person_require_a_human_actor() {
        let (facts, _) =
            run("../../products/casework/examples/canonical-review/runtime.example.yaml");
        let read = identity_facts::read("facts", facts.as_bytes()).unwrap();
        let kinds: BTreeMap<_, _> = read
            .access_profiles
            .iter()
            .map(|profile| (profile.id.as_str(), profile.actor_kind))
            .collect();
        assert_eq!(
            kinds,
            BTreeMap::from([
                ("administrator", Some(ActorKind::Human)),
                ("requester", None),
                ("staff", Some(ActorKind::Human)),
                ("supervisor", Some(ActorKind::Human)),
            ])
        );
    }

    /// `task_status` and `task_assertion` in `registry-casework` `http.rs`
    /// admit a token through `authenticate_task_client`, which refuses any
    /// actor kind but the one each pins.
    #[test]
    fn the_task_profiles_require_the_actor_kind_their_endpoints_pin() {
        let (facts, _) = run("tests/fixtures/identity/runtime-task-authority.yaml");
        let read = identity_facts::read("facts", facts.as_bytes()).unwrap();
        let kinds: BTreeMap<_, _> = read
            .access_profiles
            .iter()
            .map(|profile| (profile.id.as_str(), profile.actor_kind))
            .collect();
        assert_eq!(kinds["task-status"], Some(ActorKind::Service));
        assert_eq!(kinds["task-assert"], Some(ActorKind::Agent));
    }

    #[test]
    fn a_requester_profile_that_initiates_reviews_requires_a_human_actor() {
        let mut project = crate::project::load_and_check_policy(&manifest(EXAMPLE)).unwrap();
        project.trusted_producers[1].initiator_profile = Some("requester".to_owned());
        let facts = facts(&Inputs {
            issuer: "https://identity.example.test",
            audience: "urn:example:casework",
            allowed_clients: Admission::Unrestricted,
            human_claim: "registry_actor_kind",
            profiles: &project.access_profiles,
            initiator_profiles: initiator_profiles(&project),
            human_clients: None,
            authority: None,
            delegating_clients: BTreeSet::new(),
        });
        let requester = facts
            .access_profiles
            .iter()
            .find(|profile| profile.id == "requester")
            .unwrap();
        assert_eq!(requester.actor_kind, Some(ActorKind::Human));
    }

    #[test]
    fn a_profile_whose_principal_is_a_named_claim_requires_it_on_every_token() {
        let mut project = crate::project::load_and_check_policy(&manifest(EXAMPLE)).unwrap();
        // Every profile names the same claim, as the project check requires of
        // people profiles.
        for profile in &mut project.access_profiles {
            profile.principal_claim = "casework_officer".to_owned();
        }
        let facts = facts(&Inputs {
            issuer: "https://identity.example.test",
            audience: "urn:example:casework",
            allowed_clients: Admission::Unrestricted,
            human_claim: "registry_actor_kind",
            profiles: &project.access_profiles,
            initiator_profiles: initiator_profiles(&project),
            human_clients: None,
            authority: None,
            delegating_clients: BTreeSet::new(),
        });
        let required: BTreeMap<_, _> = facts
            .access_profiles
            .iter()
            .map(|profile| (profile.id.as_str(), profile.required_claims.clone()))
            .collect();
        assert_eq!(required["staff"], ["casework_officer"]);
        assert_eq!(required["supervisor"], ["casework_officer"]);
        let yaml = facts.to_yaml().unwrap();
        identity_facts::read("facts", yaml.as_bytes()).unwrap();
    }

    #[test]
    fn production_identity_facts_refuse_unrestricted_clients() {
        let directory = crate::canonical_tempdir();
        let runtime = directory.path().join("runtime.yaml");
        let source = fs::read_to_string(manifest(
            "tests/fixtures/identity/runtime-task-authority.yaml",
        ))
        .unwrap();
        let listed = "        allowedClients:\n          - casework-staff\n          - task-agent\n          - task-status";
        assert!(source.contains(listed));
        fs::write(
            &runtime,
            source.replace(listed, "        allowedClients: unrestricted"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&runtime, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let output = directory.path().join("facts.yaml");
        let error = generate(
            &manifest(EXAMPLE),
            &runtime,
            &output,
            None,
            DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .unwrap_err();
        let refusal = error
            .downcast_ref::<registry_casework::RuntimeConfigError>()
            .unwrap();
        assert_eq!(refusal.code(), "casework.posture.unrestricted-clients");
        assert!(!output.exists());
    }

    #[test]
    fn a_runtime_file_with_two_issuer_entries_is_refused_without_issuer_and_writes_nothing() {
        let directory = crate::canonical_tempdir();
        let runtime = directory.path().join("runtime.yaml");
        let source = fs::read_to_string(manifest(
            "tests/fixtures/identity/runtime-task-authority.yaml",
        ))
        .unwrap();
        let anchor = "    issuers:\n";
        assert!(source.contains(anchor));
        fs::write(
            &runtime,
            source.replace(
                anchor,
                "    issuers:\n      partners:\n        issuer: https://partners.example.test\n        audience: urn:example:casework\n        allowedClients: [partner-batch]\n",
            ),
        )
        .unwrap();
        let output = directory.path().join("facts.yaml");
        let error = generate(
            &manifest(EXAMPLE),
            &runtime,
            &output,
            None,
            DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("--issuer"), "{error}");
        assert!(!output.exists());
    }

    #[test]
    fn a_customized_scope_claim_is_refused_because_hosted_tokens_carry_scope() {
        let directory = crate::canonical_tempdir();
        let runtime = directory.path().join("runtime.yaml");
        let source = fs::read_to_string(manifest(
            "tests/fixtures/identity/runtime-task-authority.yaml",
        ))
        .unwrap();
        let anchor = "        audience: urn:example:casework\n";
        assert!(source.contains(anchor));
        for claim in ["custom_scopes", "registry_scopes"] {
            fs::write(
                &runtime,
                source.replace(anchor, &format!("{anchor}        scopeClaim: {claim}\n")),
            )
            .unwrap();
            let output = directory.path().join(format!("{claim}.yaml"));
            let error = generate(
                &manifest(EXAMPLE),
                &runtime,
                &output,
                None,
                DeclaredPosture {
                    posture: registry_platform_config::Posture::Development,
                    source: registry_platform_config::PostureSource::Flag,
                },
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("hosted generation does not support"),
                "{error}"
            );
            assert!(!output.exists());
        }
    }

    #[test]
    fn task_template_exchange_clients_are_filtered_by_selected_issuer() {
        use registry_casework_core::{
            IssuerPrincipal, TaskAuthorizationMode, TaskGrantBounds, TaskPermission, TaskTemplate,
        };

        let mut project = crate::project::load_and_check_policy(&manifest(EXAMPLE)).unwrap();
        project.task_templates.push(TaskTemplate {
            id: "address-summary".to_owned(),
            version: "1".to_owned(),
            label: "Prepare summary".to_owned(),
            eligible_teams: vec!["reviewers".to_owned()],
            eligible_profiles: vec!["staff".to_owned()],
            source: "facility-registry".to_owned(),
            review_policies: vec!["facility-address-review".to_owned()],
            agent: IssuerPrincipal {
                issuer: "https://issuer-a.example.test/realms/registry".to_owned(),
                subject: "summary-agent".to_owned(),
            },
            client: "shared-agent".to_owned(),
            resource: "urn:breg:facility-registry".to_owned(),
            scopes: vec!["registry:facility:read".to_owned()],
            purpose: "prepare-summary".to_owned(),
            bounds: TaskGrantBounds::Breg {
                permissions: vec![TaskPermission {
                    collection: "facilities".to_owned(),
                    operations: vec!["get".to_owned()],
                }],
            },
            evidence_context: None,
            subjects: BTreeMap::new(),
            authorization_mode: TaskAuthorizationMode::Immediate,
            lifetime_seconds: 900,
        });

        let base = fs::read_to_string(manifest(
            "tests/fixtures/identity/runtime-task-authority.yaml",
        ))
        .unwrap();
        let main_block = "      main:\n        issuer: https://identity.example.test/realms/registry\n        audience: urn:example:casework\n        allowedClients:\n          - casework-staff\n          - task-agent\n          - task-status\n        assertionIssuers:\n          task-agent:\n            - https://casework.example.test\n";
        assert!(base.contains(main_block));
        let runtime_yaml = base.replace(
            main_block,
            "      issuer-a:\n        issuer: https://issuer-a.example.test/realms/registry\n        audience: urn:example:casework\n        allowedClients:\n          - casework-staff\n          - shared-agent\n      issuer-b:\n        issuer: https://issuer-b.example.test/realms/registry\n        audience: urn:example:casework\n        allowedClients:\n          - casework-staff\n          - shared-agent\n",
        );
        let runtime = RuntimeConfig::loader(DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        })
        .parse_str::<RuntimeConfig>(&runtime_yaml, |_| None)
        .expect("runtime parses")
        .config;

        let entry_a = selected(&runtime, Some("issuer-a")).expect("issuer-a");
        let entry_b = selected(&runtime, Some("issuer-b")).expect("issuer-b");

        let facts_a = deployed(&runtime, entry_a, &project);
        let facts_b = deployed(&runtime, entry_b, &project);

        let a_assert = facts_a
            .access_profiles
            .iter()
            .find(|profile| profile.id == ASSERT_PROFILE);
        assert!(
            a_assert.is_some(),
            "issuer-a owns the task template and must emit task-assert"
        );
        assert_eq!(
            a_assert.unwrap().requester_clients,
            Some(vec!["shared-agent".to_owned()])
        );
        assert_eq!(facts_a.assertion_issuers.len(), 1);

        assert!(
            facts_b
                .access_profiles
                .iter()
                .all(|profile| profile.id != ASSERT_PROFILE),
            "issuer-b does not own the task template and must not emit task-assert, got {:?}",
            facts_b.access_profiles
        );
        assert!(
            facts_b.assertion_issuers.is_empty(),
            "issuer-b must not emit assertionIssuers when no template or assertionIssuers entry belongs to it"
        );
    }

    #[test]
    fn delegating_clients_reflect_admitted_delegated_staff_readers() {
        let project = crate::project::load_and_check_policy(&manifest(EXAMPLE)).unwrap();
        let base = fs::read_to_string(manifest(
            "tests/fixtures/identity/runtime-task-authority.yaml",
        ))
        .unwrap();
        let load = |yaml: &str| {
            RuntimeConfig::loader(DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            })
            .parse_str::<RuntimeConfig>(yaml, |_| None)
            .expect("runtime parses")
            .config
        };

        let plain_runtime = load(&base);
        let plain_entry = selected(&plain_runtime, None).expect("single issuer");
        assert!(
            deployed(&plain_runtime, plain_entry, &project)
                .delegating_clients
                .is_empty(),
            "casework without delegatedStaffReaders must not declare delegation"
        );

        let reader = "        profile: staff\n        client: registry-mcp\n        actorSubject: registry-mcp\n        representedHuman:\n          claim: registry_subject_actor_kind\n          value: human\n        assertionIssuer: https://people.example.test\n        requiredScope: casework:staff:delegated-read\n        maximumTokenLifetimeSeconds: 300\n";
        let with_reader_yaml = base.replace(
            "        assertionIssuers:\n          task-agent:\n            - https://casework.example.test\n",
            &format!(
                "          - registry-mcp\n        assertionIssuers:\n          task-agent:\n            - https://casework.example.test\n          registry-mcp:\n            - https://people.example.test\n    delegatedStaffReaders:\n      assistant-reader:\n{reader}      second-reader:\n{reader}"
            ),
        );
        let with_reader_runtime = load(&with_reader_yaml);
        let with_reader_entry = selected(&with_reader_runtime, None).expect("single issuer");
        assert_eq!(
            deployed(&with_reader_runtime, with_reader_entry, &project).delegating_clients,
            ["registry-mcp"]
        );
    }
}
