// SPDX-License-Identifier: Apache-2.0

//! Contract tests for `schedulingctl generate identity-facts`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use registry_scheduling_core::{SCHEDULING_CTL_REPORT_API_VERSION, SCHEDULING_CTL_REPORT_KIND};
use registry_thunderid_tooling::identity_facts::{self, ActorKind, Admission, ClaimType};
use registry_thunderid_tooling::identity_generate::{self, Generated, Inputs, Source};
use serde_json::Value;

/// Public-only P-256 JWK set used to test generated facts against the hosted
/// identity generator without carrying any private key material.
const TEST_PUBLIC_JWKS: &[u8] = br#"{
  "keys": [
    {
      "kty": "EC",
      "crv": "P-256",
      "alg": "ES256",
      "kid": "test-client-key-1",
      "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
      "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
    }
  ]
}"#;

fn generate_deployment_with_facts(
    facts_sources: &[(&str, &[u8])],
    deployment_yaml: &str,
    service_yaml: &[u8],
    client_ids: &[&str],
) -> Generated {
    let public_jwks: BTreeMap<String, Vec<u8>> = client_ids
        .iter()
        .map(|client| {
            (
                format!("keys/{client}.jwks.json"),
                TEST_PUBLIC_JWKS.to_vec(),
            )
        })
        .collect();
    let facts: Vec<Source<'_>> = facts_sources
        .iter()
        .map(|(label, bytes)| Source { label, bytes })
        .collect();
    identity_generate::generate(&Inputs {
        deployment: Source {
            label: "deployment.yaml",
            bytes: deployment_yaml.as_bytes(),
        },
        service: Source {
            label: "service.yaml",
            bytes: service_yaml,
        },
        facts: &facts,
        public_jwks: &public_jwks,
    })
    .expect("hosted identity generation must accept the generated scheduling facts")
}

fn generate_deployment(
    facts_bytes: &[u8],
    deployment_yaml: &str,
    service_yaml: &[u8],
    client_ids: &[&str],
) -> Generated {
    generate_deployment_with_facts(
        &[("scheduling-facts.yaml", facts_bytes)],
        deployment_yaml,
        service_yaml,
        client_ids,
    )
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

fn ctl(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_schedulingctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(arguments)
        .output()
        .unwrap()
}

fn setup_runtime(directory: &Path, oidc_yaml: &str) -> PathBuf {
    let secrets = directory.join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, value) in [
        (
            "migration-database-url",
            "postgresql://scheduling_migration:pw@db.invalid:5432/scheduling",
        ),
        (
            "runtime-database-url",
            "postgresql://scheduling_runtime:pw@db.invalid:5432/scheduling",
        ),
        ("audit-key", &"5a".repeat(16)),
        (
            "jwks.json",
            r#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"}]}"#,
        ),
    ] {
        let path = secrets.join(name);
        std::fs::write(&path, value).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let project = directory.join("project");
    let package = directory.join("package");
    for arguments in [
        vec![
            "init",
            project.to_str().unwrap(),
            "--template",
            "standalone-exact-time",
        ],
        vec![
            "package",
            project.to_str().unwrap(),
            "--output",
            package.to_str().unwrap(),
        ],
    ] {
        let output = ctl(&arguments);
        assert_eq!(output.status.code(), Some(0), "{arguments:?}: {output:?}");
    }
    let runtime = directory.join("runtime.yaml");
    std::fs::write(
        &runtime,
        format!(
            "\
apiVersion: id.registrystack.org/formats/scheduling/runtime/v1alpha1
kind: SchedulingRuntimeConfig
package:
  root: {package}
identity:
  databaseId: registry-scheduling-facts-test
listener:
  bind: 127.0.0.1:0
  tlsTermination: loopback-plaintext
secretProviders:
  file:
    root: {secrets}
authentication:
  oidc:
{oidc_yaml}
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
taskGrantStatus: unchecked-final-fifteen-minutes
audit:
  path: {audit}
  retentionDays: 90
  hashKeyRef: secret:file/audit-key
retention:
  receiptRetentionDays: 2
",
            package = package.display(),
            secrets = secrets.display(),
            audit = directory.join("audit.ndjson").display(),
        ),
    )
    .unwrap();
    runtime
}

const TWO_ISSUER_OIDC: &str = "    readsScope: scheduling:read
    explainScope: scheduling:explain
    appointmentReadProfiles:
      desk:
        scope: scheduling:appointments:desk
        maximumPastDays: 7
        maximumFutureDays: 31
        maximumSpanDays: 7
        permissions:
          - service: registry-update
            location: north-counter
            resources:
              type: unrestricted
        projection:
          fields:
            - resource
    busyImportProfiles:
      calendar-a:
        scope: scheduling:busy:calendar-a
        sourceId: calendar-a
        resources:
          - station-1
        maximumPastDays: 2
        maximumFutureDays: 60
        maximumSpanDays: 7
        maximumFreshnessMinutes: 120
    issuers:
      staff:
        issuer: https://staff-idp.example.test
        audience: urn:example:scheduling:staff
        allowedClients: [staff-portal, staff-cli]
        scopeClaim: registry_scopes
        actorKind: service
        jwksSource:
          type: static
          documentRef: secret:file/jwks.json
      partners:
        issuer: https://partner-idp.example.test
        audience: urn:example:scheduling:partners
        allowedClients: [partner-agent, partner-worker]
        clientActorKinds:
          partner-agent: agent
          partner-worker: service
        jwksSource:
          type: static
          documentRef: secret:file/jwks.json";

#[test]
fn public_availability_identity_facts_take_only_the_configured_scope() {
    let dir = scratch();
    let runtime = setup_runtime(
        dir.path(),
        &format!("    availabilityScope: calendars:availability\n{TWO_ISSUER_OIDC}"),
    );
    let facts_file = dir.path().join("availability-facts.yaml");
    let output = ctl(&[
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--issuer",
        "staff",
        "--output",
        facts_file.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let bytes = std::fs::read(&facts_file).unwrap();
    let facts = identity_facts::read("availability-facts.yaml", &bytes).unwrap();
    let profile = facts
        .access_profiles
        .iter()
        .find(|profile| profile.id == "availability")
        .unwrap();
    assert_eq!(profile.scopes, ["calendars:availability"]);
    assert_eq!(profile.selected_by["registry_scopes"], profile.scopes);
    assert!(facts
        .access_profiles
        .iter()
        .any(|profile| profile.id == "reads"));
}

#[test]
fn generate_identity_facts_writes_the_selected_entry() {
    let dir = scratch();
    let runtime = setup_runtime(dir.path(), TWO_ISSUER_OIDC);

    let staff_out = dir.path().join("staff-facts.yaml");
    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--issuer",
        "staff",
        "--output",
        staff_out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "generate identity-facts");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["issuer"], "staff");
    assert_eq!(report["accessProfiles"], 4);

    let staff_bytes = std::fs::read(&staff_out).unwrap();
    let staff = identity_facts::read("staff-facts.yaml", &staff_bytes)
        .expect("written staff facts parse cleanly through the shared reader");
    assert_eq!(staff.product, "scheduling");
    assert_eq!(staff.issuer, "https://staff-idp.example.test");
    assert_eq!(staff.audience, "urn:example:scheduling:staff");
    assert_eq!(
        staff.allowed_clients,
        Admission::Clients(vec!["staff-portal".into(), "staff-cli".into()])
    );
    assert_eq!(
        staff.claims.get("registry_scopes"),
        Some(&ClaimType::StringArray)
    );
    assert_eq!(
        staff.claims.get(identity_facts::ACTOR_KIND_CLAIM),
        Some(&ClaimType::String)
    );
    let ids: Vec<&str> = staff
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec![
            "appointment-read-desk",
            "busy-import-calendar-a",
            "explain",
            "reads",
        ]
    );
    for profile in &staff.access_profiles {
        assert_eq!(profile.actor_kind, Some(ActorKind::Service));
        assert!(profile.admitted_actor_kinds.is_empty());
        assert_eq!(
            profile.selected_by.get("registry_scopes"),
            Some(&profile.scopes)
        );
    }

    let partner_out = dir.path().join("partner-facts.yaml");
    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--issuer",
        "partners",
        "--output",
        partner_out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let partner_bytes = std::fs::read(&partner_out).unwrap();
    let partners = identity_facts::read("partner-facts.yaml", &partner_bytes)
        .expect("written partner facts parse cleanly through the shared reader");
    assert_eq!(partners.issuer, "https://partner-idp.example.test");
    assert_eq!(partners.audience, "urn:example:scheduling:partners");
    assert_eq!(
        partners.allowed_clients,
        Admission::Clients(vec!["partner-agent".into(), "partner-worker".into()])
    );
    assert!(!partners.claims.contains_key("registry_scopes"));
    assert!(
        !partners.claims.contains_key(identity_facts::ACTOR_KIND_CLAIM),
        "heterogeneous clientActorKinds must not advertise an issuer-wide registry_actor_kind claim"
    );
    for profile in &partners.access_profiles {
        assert_eq!(profile.actor_kind, None);
        assert!(
            profile.admitted_actor_kinds.is_empty(),
            "heterogeneous clientActorKinds must not be flattened into admittedActorKinds"
        );
        assert!(profile.selected_by.is_empty());
    }

    // Feed the heterogeneous entry's facts into the hosted identity generator:
    // neither partner-agent nor partner-worker gets a synthesized conflicting
    // registry_actor_kind claim.
    let deployment = "\
apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit:
  handle: registry
  name: Registry
  description: Scheduling partner deployment
clients:
  - id: partner-agent
    publicJwksFile: keys/partner-agent.jwks.json
    roles: [agent-reader]
  - id: partner-worker
    publicJwksFile: keys/partner-worker.jwks.json
    roles: [service-reader]
";
    let generated = generate_deployment(
        &partner_bytes,
        deployment,
        b"\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  agent-reader:
    actorKind: agent
    accessProfiles:
      scheduling: [reads]
  service-reader:
    actorKind: service
    accessProfiles:
      scheduling: [reads]
",
        &["partner-agent", "partner-worker"],
    );
    let agent_files: Vec<&str> = generated
        .files
        .keys()
        .filter(|path| path.starts_with("registry-schema/agents/"))
        .map(String::as_str)
        .collect();
    assert_eq!(agent_files.len(), 2);
    for path in agent_files {
        let content = std::str::from_utf8(&generated.files[path]).unwrap();
        assert!(
            !content.contains(identity_facts::ACTOR_KIND_CLAIM),
            "{path} must not inject a guessed registry_actor_kind for mixed clientActorKinds:\n{content}"
        );
    }
}

#[test]
fn generate_identity_facts_omits_actor_kind_for_partial_client_actor_kinds() {
    let dir = scratch();
    let oidc = "    issuers:
      partial:
        issuer: https://partial-idp.example.test
        audience: urn:example:scheduling:partial
        allowedClients: [portal-app, sync-worker]
        clientActorKinds:
          sync-worker: service
        jwksSource:
          type: static
          documentRef: secret:file/jwks.json
      service-only:
        issuer: https://service-idp.example.test
        audience: urn:example:scheduling:service
        allowedClients: [batch-worker]
        actorKind: service
        jwksSource:
          type: static
          documentRef: secret:file/jwks.json";
    let runtime = setup_runtime(dir.path(), oidc);

    let partial_out = dir.path().join("partial-facts.yaml");
    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--issuer",
        "partial",
        "--output",
        partial_out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let partial_bytes = std::fs::read(&partial_out).unwrap();
    let partial = identity_facts::read("partial-facts.yaml", &partial_bytes)
        .expect("partial clientActorKinds facts parse cleanly");
    assert_eq!(partial.issuer, "https://partial-idp.example.test");
    assert_eq!(
        partial.allowed_clients,
        Admission::Clients(vec!["portal-app".into(), "sync-worker".into()])
    );
    assert!(
        !partial
            .claims
            .contains_key(identity_facts::ACTOR_KIND_CLAIM),
        "partial clientActorKinds must not advertise an issuer-wide actor kind claim"
    );
    for profile in &partial.access_profiles {
        assert_eq!(
            profile.actor_kind, None,
            "partial clientActorKinds must not stamp actorKind onto profile {}",
            profile.id
        );
        assert!(profile.admitted_actor_kinds.is_empty());
    }

    // A human user reaching Scheduling through the undeclared browser client
    // portal-app is accepted by the hosted identity generator alongside the
    // service machine client sync-worker, even when a co-deployed product
    // declares registry_actor_kind so check_required_actor_kind runs.
    let companion_facts = b"\
apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: companion
issuer: https://partial-idp.example.test
audience: urn:example:companion:partial
allowedClients: [portal-app]
claims:
  registry_actor_kind: string
accessProfiles:
  - id: companion-read
    scopes: [companion:read]
";
    let deployment = "\
apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit:
  handle: registry
  name: Registry
  description: Scheduling partial mapping deployment
clients:
  - id: sync-worker
    publicJwksFile: keys/sync-worker.jwks.json
    roles: [service-reader]
browserApps:
  - id: portal-app
    clientSecretRef: secret:env/PORTAL_APP_CLIENT_SECRET
    origin: https://portal.example.test
    redirectUris: [https://portal.example.test/auth/callback]
    product: scheduling
    tokenAttributes: [registry_actor_kind]
    roles: [human-reader]
users:
  - id: desk-user
    username: desk-user
    email: desk.user@agency.example.test
    passwordRef: secret:env/DESK_USER_PASSWORD
    roles: [human-reader]
";
    let generated = generate_deployment_with_facts(
        &[
            ("scheduling-facts.yaml", &partial_bytes),
            ("companion-facts.yaml", companion_facts),
        ],
        deployment,
        b"\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  service-reader:
    actorKind: service
    accessProfiles:
      scheduling: [reads]
  human-reader:
    actorKind: human
    accessProfiles:
      scheduling: [reads]
",
        &["sync-worker"],
    );
    assert_eq!(generated.summary.users, 1);
    assert_eq!(generated.summary.browser_apps, 1);
    assert_eq!(generated.summary.machine_clients, 1);

    // Selecting the other issuer entry from the same runtime file still emits
    // its own issuer-level actorKind guarantee without leaking across entries.
    let service_out = dir.path().join("service-only-facts.yaml");
    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--issuer",
        "service-only",
        "--output",
        service_out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let service_bytes = std::fs::read(&service_out).unwrap();
    let service = identity_facts::read("service-only-facts.yaml", &service_bytes)
        .expect("service-only facts parse cleanly");
    assert_eq!(service.issuer, "https://service-idp.example.test");
    assert_eq!(
        service.claims.get(identity_facts::ACTOR_KIND_CLAIM),
        Some(&ClaimType::String)
    );
    for profile in &service.access_profiles {
        assert_eq!(profile.actor_kind, Some(ActorKind::Service));
        assert!(profile.admitted_actor_kinds.is_empty());
    }
}

#[test]
fn generate_identity_facts_emits_actor_kind_for_complete_homogeneous_client_actor_kinds() {
    let dir = scratch();
    let oidc = "    issuers:
      agents:
        issuer: https://agents-idp.example.test
        audience: urn:example:scheduling:agents
        allowedClients: [agent-a, agent-b]
        clientActorKinds:
          agent-a: agent
          agent-b: agent
        jwksSource:
          type: static
          documentRef: secret:file/jwks.json";
    let runtime = setup_runtime(dir.path(), oidc);

    let out = dir.path().join("agents-facts.yaml");
    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let bytes = std::fs::read(&out).unwrap();
    let facts = identity_facts::read("agents-facts.yaml", &bytes)
        .expect("complete homogeneous clientActorKinds facts parse cleanly");
    assert_eq!(
        facts.claims.get(identity_facts::ACTOR_KIND_CLAIM),
        Some(&ClaimType::String)
    );
    for profile in &facts.access_profiles {
        assert_eq!(profile.actor_kind, Some(ActorKind::Agent));
        assert!(profile.admitted_actor_kinds.is_empty());
    }

    let deployment = "\
apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit:
  handle: registry
  name: Registry
  description: Scheduling homogeneous agents deployment
clients:
  - id: agent-a
    publicJwksFile: keys/agent-a.jwks.json
    roles: [agent-reader]
";
    let generated = generate_deployment(
        &bytes,
        deployment,
        b"\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  agent-reader:
    actorKind: agent
    accessProfiles:
      scheduling: [reads]
",
        &["agent-a"],
    );
    let agent_file = generated
        .files
        .iter()
        .find(|(path, _)| path.starts_with("registry-schema/agents/"))
        .map(|(_, content)| std::str::from_utf8(content).unwrap())
        .expect("one generated agent file");
    assert!(
        agent_file.contains("registry_actor_kind: agent")
            || agent_file.contains("\"registry_actor_kind\": \"agent\""),
        "expected derived agent actor kind in:\n{agent_file}"
    );
}

/// The runtime of `setup_runtime` with Session's call context verifier
/// reading `session-public.json` under the secrets root.
fn with_call_context(runtime: &Path) {
    let text = std::fs::read_to_string(runtime).unwrap();
    let marker = "authentication:\n  oidc:\n";
    assert!(text.contains(marker));
    std::fs::write(
        runtime,
        text.replace(
            marker,
            "authentication:\n  callContext:\n    trustDomain: https://session.example.test\n    jwksSource:\n      type: static\n      documentRef: secret:file/session-public.json\n  oidc:\n",
        ),
    )
    .unwrap();
}

fn staff_facts(directory: &Path, runtime: &Path) -> identity_facts::IdentityFacts {
    let out = directory.join("staff-facts.yaml");
    let output = ctl(&[
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--issuer",
        "staff",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    identity_facts::read("staff-facts.yaml", &std::fs::read(out).unwrap()).unwrap()
}

#[test]
fn generate_identity_facts_omits_call_context_without_a_verifier() {
    let dir = scratch();
    let runtime = setup_runtime(dir.path(), TWO_ISSUER_OIDC);
    assert_eq!(staff_facts(dir.path(), &runtime).call_context, None);
}

#[test]
fn generate_identity_facts_states_an_unavailable_call_context_set_as_not_compared() {
    let dir = scratch();
    let runtime = setup_runtime(dir.path(), TWO_ISSUER_OIDC);
    with_call_context(&runtime);
    assert_eq!(
        staff_facts(dir.path(), &runtime).call_context,
        Some(identity_facts::CallContextFacts::NotCompared {})
    );
}

#[test]
fn generate_identity_facts_compares_the_call_context_set_with_every_issuer_entry() {
    let dir = scratch();
    let (head, tail) = TWO_ISSUER_OIDC
        .rsplit_once("secret:file/jwks.json")
        .unwrap();
    let runtime = setup_runtime(
        dir.path(),
        &format!("{head}secret:file/partner.jwks.json{tail}"),
    );
    with_call_context(&runtime);
    let session = std::str::from_utf8(TEST_PUBLIC_JWKS)
        .unwrap()
        .replace("test-client-key-1", "session-key-1");
    for (name, bytes) in [
        ("partner.jwks.json", TEST_PUBLIC_JWKS),
        ("session-public.json", session.as_bytes()),
    ] {
        let path = dir.path().join("secrets").join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(
        staff_facts(dir.path(), &runtime).call_context,
        Some(identity_facts::CallContextFacts::Reused {
            issuer_id: "partners".to_owned(),
            kid: Some("test-client-key-1".to_owned()),
        })
    );
}

#[test]
fn generate_identity_facts_requires_issuer_with_two_entries() {
    let dir = scratch();
    let runtime = setup_runtime(dir.path(), TWO_ISSUER_OIDC);
    let out = dir.path().join("missing-issuer.yaml");

    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!out.exists(), "refused run must not create output file");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "generate identity-facts");
    assert_eq!(report["status"], "domain-refusal");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "identity.facts.issuer-required");
    assert!(
        diagnostic["message"]
            .as_str()
            .unwrap_or_default()
            .contains("--issuer"),
        "{report}"
    );
}

#[test]
fn generate_identity_facts_refuses_an_unknown_issuer() {
    let dir = scratch();
    let runtime = setup_runtime(dir.path(), TWO_ISSUER_OIDC);
    let out = dir.path().join("unknown-issuer.yaml");

    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--issuer",
        "secret-unknown-canary",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!out.exists(), "refused run must not create output file");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "generate identity-facts");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "identity.facts.unknown-issuer");
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("secret-unknown-canary"),
        "unknown issuer refusal must not echo caller input"
    );
}

#[test]
fn generate_identity_facts_handles_maximum_length_profile_ids() {
    let dir = scratch();
    let max_op_a = format!("{}a", "o".repeat(63));
    let max_op_b = format!("{}b", "o".repeat(63));
    let max_busy_a = format!("{}a", "b".repeat(63));
    let max_busy_b = format!("{}b", "b".repeat(63));
    assert_eq!(max_op_a.len(), 64);
    assert_eq!(max_busy_a.len(), 64);

    let oidc = format!(
        "    appointmentReadProfiles:
      {max_op_a}:
        scope: scheduling:appointments:max-a
        maximumPastDays: 7
        maximumFutureDays: 31
        maximumSpanDays: 7
        permissions:
          - service: registry-update
            location: north-counter
            resources:
              type: unrestricted
        projection:
          fields:
            - resource
      {max_op_b}:
        scope: scheduling:appointments:max-b
        maximumPastDays: 7
        maximumFutureDays: 31
        maximumSpanDays: 7
        permissions:
          - service: registry-update
            location: north-counter
            resources:
              type: unrestricted
        projection:
          fields:
            - resource
    busyImportProfiles:
      {max_busy_a}:
        scope: scheduling:busy:max-a
        sourceId: source-max-a
        resources:
          - station-1
        maximumPastDays: 2
        maximumFutureDays: 60
        maximumSpanDays: 7
        maximumFreshnessMinutes: 120
      {max_busy_b}:
        scope: scheduling:busy:max-b
        sourceId: source-max-b
        resources:
          - station-1
        maximumPastDays: 2
        maximumFutureDays: 60
        maximumSpanDays: 7
        maximumFreshnessMinutes: 120
    issuers:
      main:
        issuer: https://identity.example.test
        audience: urn:example:scheduling
        allowedClients: [scheduling-client]
        jwksSource:
          type: static
          documentRef: secret:file/jwks.json"
    );
    let runtime = setup_runtime(dir.path(), &oidc);
    let out = dir.path().join("max-len-facts.yaml");

    // With one issuer entry, --issuer is optional.
    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let bytes = std::fs::read(&out).unwrap();
    let facts = identity_facts::read("max-len-facts.yaml", &bytes)
        .expect("maximum-length profile IDs must produce valid identity facts");
    assert_eq!(facts.access_profiles.len(), 6);
    for profile in &facts.access_profiles {
        assert!(
            profile.id.len() <= 64,
            "profile id exceeds 64-byte LocalId bound: {}",
            profile.id
        );
    }
    assert!(
        facts.claims.is_empty(),
        "default scope claim and undeclared kinds emit no claims"
    );
    for profile in &facts.access_profiles {
        assert_eq!(profile.actor_kind, None);
        assert!(profile.admitted_actor_kinds.is_empty());
    }
}

#[test]
fn generate_identity_facts_cli_contract() {
    let dir = scratch();
    let single_oidc = "    issuers:
      main:
        issuer: https://identity.example.test
        audience: urn:example:scheduling
        allowedClients: [scheduling-client]
        jwksSource:
          type: static
          documentRef: secret:file/jwks.json";
    let runtime = setup_runtime(dir.path(), single_oidc);

    // 1. Refuses to overwrite an existing file without touching it.
    let existing = dir.path().join("existing.yaml");
    std::fs::write(&existing, "keep-me\n").unwrap();
    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--output",
        existing.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(std::fs::read_to_string(&existing).unwrap(), "keep-me\n");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "generate identity-facts");
    assert_eq!(report["apiVersion"], SCHEDULING_CTL_REPORT_API_VERSION);
    assert_eq!(report["kind"], SCHEDULING_CTL_REPORT_KIND);
    assert_eq!(report["diagnostics"][0]["code"], "output.exists");
    assert!(report["diagnostics"][0]["suggestedAction"]
        .as_str()
        .is_some_and(|text| !text.is_empty()));

    // 2. JSON envelope key ordering on success.
    let json_out = dir.path().join("ok-json.yaml");
    let output = ctl(&[
        "--format",
        "json",
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--output",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    let head: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("  \""))
        .filter_map(|line| line.split_once('"').map(|(key, _)| key))
        .take(5)
        .collect();
    assert_eq!(head, ["ok", "command", "status", "apiVersion", "kind"]);

    // 3. Human output succeeds and writes the facts file.
    let human_out = dir.path().join("ok-human.yaml");
    let output = ctl(&[
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--output",
        human_out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(human_out.exists());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Identity facts written."), "{stdout}");
}
