// SPDX-License-Identifier: Apache-2.0
//! Exercise the installed host using a fresh loopback Flow ledger.

use super::*;
use registry_flow::{Action, Api, Command, Permission, Principal, Standalone};
use serde_json::json;
use std::{fs, time::Duration};
use tokio::time::{sleep, timeout};

#[test]
fn installed_posture_uses_the_declared_policy_for_operator_endpoints() {
    let path = Path::new("installation.yaml");
    let example = include_str!("../../../../products/flow/examples/installation/installation.yaml");
    for flag in [None, Some("production"), Some("development")] {
        let posture = registry_platform_posture::declared_from(flag, None).unwrap();
        let check = |endpoint, environment| {
            let text = example.replace("http://127.0.0.1:8809", endpoint);
            crate::installation::read_bytes(path, text.as_bytes(), posture, environment)
        };
        for endpoint in [
            "https://office.example.org/",
            "http://127.0.0.1:8809/",
            "http://[::1]:8809/",
        ] {
            let (offline, _) = check(endpoint, false).unwrap();
            let site = Site::from_config(path, posture, check(endpoint, true), &mut None).unwrap();
            assert_eq!(site.revision, offline.effective_digest);
            assert_eq!(site.endpoint("receiver").unwrap().as_str(), endpoint);
        }
        for endpoint in [
            "http://office.example.org",
            "http://localhost:8809",
            "http://10.1.1.1:8809",
            "https://office.example.org?item=private",
        ] {
            let (error, offline) = check(endpoint, false).unwrap_err();
            assert_eq!(error, Error::Denied);
            let mut diagnostic = None;
            let result = Site::from_config(path, posture, check(endpoint, true), &mut diagnostic);
            assert!(matches!(result, Err(Error::Denied)));
            assert_eq!(
                diagnostic.as_ref(),
                cfg::deciding_diagnostic(offline.diagnostics())
            );
            let problem = diagnostic.unwrap();
            assert_eq!(problem.code, "flow.runtime.insecure-url");
            assert_eq!(problem.path, "/providers/receiver/endpoint");
            assert!(problem.suggested_action.contains("HTTPS"));
            assert!(!problem.message.contains(endpoint));
        }
    }
}

#[test]
#[cfg(unix)]
fn installed_posture_enforces_production_file_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = fixture();
    let root = dir.path().canonicalize().unwrap();
    let (_, installation) = deployment(&root, "1", false);
    let key = root.join("hook");
    let production = registry_platform_posture::declared_from(None, None).unwrap();
    fs::set_permissions(&installation, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(matches!(
        Site::load(&installation, production, &mut None),
        Err(Error::Invalid)
    ));
    fs::set_permissions(&installation, fs::Permissions::from_mode(0o600)).unwrap();
    let other = root.join("other");
    fs::create_dir(&other).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o770)).unwrap();
    let unsafe_root = change(
        &installation,
        "/secretProviders/file/root",
        other.to_str().unwrap(),
    );
    let mut diagnostic = None;
    assert!(matches!(
        Site::load(&unsafe_root, production, &mut diagnostic),
        Err(Error::Invalid)
    ));
    assert_eq!(diagnostic.unwrap().path, "/secretProviders/file/root");
    let site = Site::load(&installation, production, &mut None).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        site.providers(Arc::new(Standalone), &mut None),
        Err(Error::Unavailable)
    ));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    site.providers(Arc::new(Standalone), &mut None).unwrap();
    dir.close().unwrap();
}

#[cfg(unix)]
fn production_deployment(root: &Path, version: &str) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    for name in ["audit", "hook", "reader"] {
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (runtime, installation) = deployment(root, version, false);
    let mut document: Value = serde_json::from_slice(&fs::read(&runtime).unwrap()).unwrap();
    document["listener"]["tlsTermination"] = json!("operator-controlled-upstream");
    document["database"]["migrationUrlRef"] = json!("secret:env/FLOW_TEST_MIGRATION_URL");
    fs::write(&runtime, document.to_string()).unwrap();
    (runtime, installation)
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "fresh split-role FLOW_TEST_DATABASE_URL and FLOW_TEST_MIGRATION_URL"]
async fn installed_activation_uses_separate_authority_and_keeps_its_posture() {
    let dir = register_fixture().await;
    let root = dir.path().canonicalize().unwrap();
    let paths = production_deployment(&root, "1");
    let execute = |command| {
        run(
            Cli {
                posture: Some("production".into()),
                runtime: paths.0.clone(),
                command,
            },
            &paths.1,
        )
    };
    execute(Operation::Migrate).await.unwrap();
    let report = execute(plan(&[])).await.unwrap();
    assert_eq!(report["posture"], "production");
    let activated = execute(apply(&report, &[])).await.unwrap();
    assert!(matches!(
        execute(apply(&report, &[])).await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        host(&paths, plan(&[])).await,
        Err(Error::Incompatible)
    ));
    let current = execute(plan(&[])).await.unwrap();
    assert_eq!(current["inventory"]["active"], activated["activation"]);
    dir.close().unwrap();
}

#[test]
#[cfg(unix)]
fn installed_posture_carries_only_the_approved_production_route() {
    let dir = fixture();
    let root = dir.path().canonicalize().unwrap();
    let production = registry_platform_posture::declared_from(Some("production"), None).unwrap();
    let load = |version, mode| {
        let (runtime, installation) = production_deployment(&root, version);
        let site = Site::load(&installation, production, &mut None).unwrap();
        let runtime = Runtime::load(
            &runtime,
            Some("production"),
            site.providers(Arc::new(Standalone), &mut None).unwrap(),
        )
        .unwrap();
        site.bind(&runtime, None, mode, &mut None).unwrap();
        (site, runtime)
    };
    let (active, current) = load("2", Deployment::Proposed);
    let (old, prior) = load("1", Deployment::Prior);
    check_prior(&active, &old, &current, &prior, &mut None).unwrap();
    let renamed = change(
        &active.path,
        "/providers/receiver/operations/notify/tokenRef",
        "secret:file/another",
    );
    let renamed = Site::load(&renamed, production, &mut None).unwrap();
    assert_eq!(
        check_prior(&renamed, &old, &current, &prior, &mut None),
        Err(Error::Denied)
    );
    let refusal = renamed.refusal.get().unwrap();
    assert_eq!(
        refusal.path,
        "/providers/receiver/operations/notify/tokenRef"
    );
    assert!(refusal
        .suggested_action
        .contains("let the open requests finish first"));
    let changed = change(
        &active.path,
        "/providers/receiver/endpoint",
        "https://other.example.org",
    );
    let active = Site::load(&changed, production, &mut None).unwrap();
    assert_eq!(
        check_prior(&active, &old, &current, &prior, &mut None),
        Err(Error::Denied)
    );
    dir.close().unwrap();
}

/// Load a deployment after a change of its provider `receiver`.
pub(super) fn changed(
    (runtime, installation): &(PathBuf, PathBuf),
    change: impl FnOnce(&mut Value),
) -> (Site, Runtime) {
    let mut document: Value = serde_json::from_slice(&fs::read(installation).unwrap()).unwrap();
    change(&mut document["providers"]["receiver"]);
    fs::write(installation, document.to_string()).unwrap();
    let posture = registry_platform_posture::declared_from(Some("development"), None).unwrap();
    let site = Site::load(installation, posture, &mut None).unwrap();
    let runtime = Runtime::load(
        runtime,
        Some("development"),
        site.providers(Arc::new(Standalone), &mut None).unwrap(),
    )
    .unwrap();
    (site, runtime)
}

/// Install the one operation with a client of the host instead of a token.
fn with_client(
    paths: &(PathBuf, PathBuf),
    client: &str,
    key: &str,
    mode: Deployment,
) -> (Site, Runtime) {
    let (site, runtime) = changed(paths, |receiver| {
        let grant = &mut receiver["operations"]["notify"];
        grant.as_object_mut().unwrap().remove("tokenRef");
        grant["privateKeyJwt"] = json!({"tokenEndpoint":"https://issuer.example.org/token",
            "clientIdRef":client,"clientAssertionKeyRef":key,
            "clientAssertionAudience":"https://issuer.example.org"});
    });
    site.bind(&runtime, None, mode, &mut None).unwrap();
    (site, runtime)
}

#[test]
fn an_earlier_installation_signs_in_with_the_present_key_of_the_same_client() {
    let dir = fixture();
    let root = dir.path().canonicalize().unwrap();
    let first = deployment(&root, "1", false);
    let second = deployment(&root, "2", false);
    let (mut old, prior) = with_client(
        &first,
        "secret:file/client",
        "secret:file/key",
        Deployment::Prior,
    );
    let (active, current) = with_client(
        &second,
        "secret:file/client",
        "secret:file/next-key",
        Deployment::Proposed,
    );
    check_prior(&active, &old, &current, &prior, &mut None).unwrap();
    old.adopt_credentials(&active);
    let key = |site: &Site| {
        let grant = site.grant("receiver.notify").unwrap();
        let client = grant.private_key_jwt.as_ref().unwrap();
        client.client_assertion_key_ref.as_str().to_owned()
    };
    assert_eq!(key(&old), key(&active));
    let (another, current) = with_client(
        &second,
        "secret:file/another",
        "secret:file/next-key",
        Deployment::Proposed,
    );
    assert_eq!(
        check_prior(&another, &old, &current, &prior, &mut None),
        Err(Error::Denied)
    );
    assert_eq!(
        another.refusal.get().unwrap().path,
        "/providers/receiver/operations/notify/privateKeyJwt"
    );
    dir.close().unwrap();
}

#[test]
fn startup_keeps_the_checked_installation_and_its_diagnostics() {
    let path = Path::new("installation.yaml");
    let posture = registry_platform_posture::declared_from(Some("development"), None).unwrap();
    let check = |text: &str, environment| {
        crate::installation::read_bytes(path, text.as_bytes(), posture, environment)
    };
    let current =
        include_str!("../../../../products/flow/examples/installation-v2/installation.yaml");
    let address = include_str!("../../../../products/flow/examples/installation/installation.yaml");
    for text in [address, current] {
        let (offline, _) = check(text, false).unwrap();
        let site = Site::from_config(path, posture, check(text, true), &mut None).unwrap();
        assert_eq!(site.revision, offline.effective_digest);
        assert_eq!(
            site.config.providers.keys().collect::<Vec<_>>(),
            offline.config.providers.keys().collect::<Vec<_>>()
        );
    }

    let invalid = format!("{current}capabilityVersion: 2\n");
    let (_, offline) = check(&invalid, false).unwrap_err();
    let mut diagnostic = None;
    let startup = Site::from_config(path, posture, check(&invalid, true), &mut diagnostic);
    assert!(matches!(startup, Err(Error::Invalid)));
    assert_eq!(
        diagnostic.as_ref(),
        cfg::deciding_diagnostic(offline.diagnostics())
    );
    assert_eq!(diagnostic.unwrap().code, "config.removed-key");
}

#[test]
fn a_signed_event_selects_the_installed_register_read() {
    let dir = fixture();
    let root = dir.path().canonicalize().unwrap();
    let (_, installation) = deployment(&root, "1", false);
    let site: Value = serde_json::from_slice(&fs::read(installation).unwrap()).unwrap();
    assert_eq!(
        site["apiVersion"],
        crate::installation::ENVELOPE.api_version
    );
    let grant = &site["providers"]["receiver"]["operations"]["notify"];
    assert_eq!(grant["variants"][0]["settings"]["projection"], "receipt");
    assert!(grant["variants"][0]["register"].is_object());
}

pub(super) fn deployment(root: &Path, version: &str, extra: bool) -> (PathBuf, PathBuf) {
    let flow = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow");
    let project = registry_flow_core::load(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/address-change"),
    )
    .unwrap();
    let mut files = project.sources().clone();
    let mut manifest = String::from_utf8(files.remove("flow.yaml").unwrap())
        .unwrap()
        .replace("version: \"1\"", &format!("version: \"{version}\""));
    if extra {
        let addition =
            registry_flow_core::load(flow.join("installed/conditional-submission")).unwrap();
        for (name, bytes) in addition.sources() {
            if name != "flow.yaml" {
                files.insert(
                    name.clone(),
                    String::from_utf8(bytes.clone())
                        .unwrap()
                        .replace("source.submitted", "intake.submitted")
                        .into_bytes(),
                );
            }
        }
        manifest = manifest.replace(
            "connections:",
            "  conditional_submit:\n    file: processes/submit.bpmn\nconnections:\n  intake: breg.conditional-documents",
        );
    }
    files.insert("flow.yaml".into(), manifest.into_bytes());
    let project = registry_flow_core::load_sources(files).unwrap();
    let package = root.join(format!("package-{version}"));
    let digest = project.build(&package).unwrap();

    let mut providers = json!({});
    for (alias, contract) in &project.plan.contracts {
        let name = format!("{}.json", contract.provider);
        fs::write(
            root.join(&name),
            &project.sources()[&format!("contracts/providers/{name}")],
        )
        .unwrap();
        providers[alias] = json!({"provider":contract.provider, "contractRef":format!("secret:file/{name}"),
            "expectedDigest":project.plan.provider_digests[alias]});
    }
    providers["receiver"]["audience"] = json!("urn:office");
    let endpoint = fs::read_to_string(root.join("register-url")).unwrap_or_else(|e| {
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        "http://127.0.0.1:8809".into()
    });
    providers["receiver"]["endpoint"] = json!(endpoint);
    providers["receiver"]["operations"] = json!({"notify":{"role":"address-notifier",
        "profile":"notify","tokenRef":"secret:file/reader","attemptTimeoutMilliseconds":2000,
        "variants":[{"settings":{"projection":"receipt"},"register":{
            "source":"local_office","registryRevision":format!("sha256:{}","a".repeat(64)),
            "read":{"recordType":"receipt","route":"receipts","dataset":"receipts","recordId":"record",
                "status":"current","fields":{"received":"received"}}}}]}});

    let mut hooks = json!({"notify":{"provider":"source", "source":"residents",
        "eventType":"address_changed","schema":"urn:change","replaySeconds":3600,
        "objectType":"resident","hmacSha256KeyRef":"secret:file/hook",
        "projection":{"recordRef":"reference","eventId":"id"}}});
    if extra {
        hooks["conditional_submit"] = json!({"provider":"intake", "source":"applications",
            "eventType":"submitted","schema":"urn:submission","replaySeconds":3600,
            "objectType":"application","hmacSha256KeyRef":"secret:file/hook",
            "projection":{"proposalId":"reference","revision":"revision","submissionVersion":"data.version"}});
    }
    let installation = root.join(format!("installation-{version}.yaml"));
    fs::write(
        &installation,
        json!({"apiVersion":ENVELOPE.api_version, "kind":ENVELOPE.kind,
        "secretProviders":{"file":{"root":root}},"providers":providers,"hooks":hooks})
        .to_string(),
    )
    .unwrap();
    let runtime = machine_runtime(
        root,
        version,
        &package,
        &digest,
        json!({"counter":{"role":"counter","scopes":{"inspect":"read-all"}}}),
    );
    (runtime, installation)
}

fn machine_runtime(
    root: &Path,
    version: &str,
    package: &Path,
    digest: &str,
    clients: Value,
) -> PathBuf {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let runtime = root.join(format!("runtime-{version}.yaml"));
    fs::write(&runtime, json!({
        "apiVersion":registry_flow::runtime::ENVELOPE.api_version,"kind":"FlowRuntimeConfig",
        "secretProviders":{"environment":{},"file":{"root":root}},
        "database":{"runtimeUrlRef":"secret:env/FLOW_TEST_DATABASE_URL","migrationUrlRef":"secret:env/FLOW_TEST_DATABASE_URL","transport":"loopback-plaintext"},
        "databaseId":"address","institution":"town","package":{"root":package,"expectedDigest":digest},
        "service":root.join("service.yaml"),"listener":{"bind":listener.local_addr().unwrap().to_string(),"tlsTermination":"development-loopback"},
        "authentication":{"issuer":"https://issuer.example/flow","audience":"flow","jwksSource":{"type":"static","documentRef":"secret:file/jwks.json"}},
        "clients":clients,
        "audit":{"hashKeyRef":"secret:file/audit"},"auditFile":root.join(format!("journal-{version}")),
        "sweepSeconds":1,"maximumDelaySeconds":10,
        "retention":{"payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400}
    }).to_string()).unwrap();
    runtime
}

async fn host(paths: &(PathBuf, PathBuf), command: Operation) -> Result<Value> {
    run(
        Cli {
            posture: Some("development".into()),
            runtime: paths.0.clone(),
            command,
        },
        &paths.1,
    )
    .await
}

/// Plan a version with the installations of the earlier ones, or apply it with
/// the digest of its plan.
pub(super) async fn upgrade(
    paths: &(PathBuf, PathBuf),
    prior: &[&(PathBuf, PathBuf)],
    approved: Option<&str>,
) -> Result<Value> {
    let (runtimes, installations): (Vec<_>, Vec<_>) =
        prior.iter().map(|paths| (*paths).clone()).unzip();
    let command = match approved {
        Some(digest) => apply(&json!({ "planDigest": digest }), &runtimes),
        None => plan(&runtimes),
    };
    let cli = Cli {
        posture: Some("development".into()),
        runtime: paths.0.clone(),
        command,
    };
    run_with_prior(cli, &paths.1, &installations).await
}

/// Let the installation read its secrets from another directory.
pub(super) fn secrets_in(installation: &Path, root: &Path) {
    let mut document: Value = serde_json::from_slice(&fs::read(installation).unwrap()).unwrap();
    document["secretProviders"]["file"]["root"] = json!(root);
    fs::write(installation, document.to_string()).unwrap();
}

fn plan(prior: &[PathBuf]) -> Operation {
    Operation::Plan {
        prior: prior.to_vec(),
    }
}

fn apply(plan: &Value, prior: &[PathBuf]) -> Operation {
    Operation::Apply {
        prior: prior.to_vec(),
        approved_plan: plan["planDigest"].as_str().unwrap().into(),
        operator: "operator".into(),
    }
}

fn load(runtime: &Path, installation: &Path) -> Result<Runtime> {
    let site = Site::load(
        installation,
        declared(Some("development")).unwrap(),
        &mut None,
    )?;
    let runtime = Runtime::load(
        runtime,
        Some("development"),
        site.providers(Arc::new(Standalone), &mut None)?,
    )?;
    site.bind(&runtime, None, Deployment::Current, &mut None)?;
    Ok(runtime)
}

pub(super) fn register_metadata() -> Value {
    json!({
        "id":"local_office","version":"1","revision":format!("sha256:{}","a".repeat(64)),
        "metadataVersion":"2",
        "recordTypes":[{"id":"receipt","datasetIdentifier":"receipts","route":"receipts",
            "operations":[{"operation":"get","accessProfile":"notify"}],
            "readableFields":["received"],"schema":"/v1/schemas/receipt"}],
        "operations":[{"id":"records.receipt.get","method":"GET","path":"/v1/records/receipts/{record_id}",
            "operation":"get","sourceRecordType":"receipt","responseRecordType":"receipt",
            "accessProfile":"notify","requiredCapabilities":[],"recordTypeLabel":"Receipts",
            "identifier":{"apiName":"id","location":"envelope"},"titleFields":[],
            "fields":[{"id":"received","apiName":"received","label":"Received",
                "schema":{"type":"string","enum":["yes","no"]},
                "required":true,"nullable":false,"readOnly":true,"removable":false}],
            "readableFields":["received"],"readableRequestFields":[],"createWritableFields":[],
            "patchWritableFields":[],"selectors":[],"query":null,
            "request":{"queryParameters":["accessProfile","$select"]}}],
        "actions":[]
    })
}

/// A live register description for the checks before activation. Each test
/// keeps the same endpoints for all versions of its installation.
pub(super) async fn register_fixture() -> tempfile::TempDir {
    let dir = fixture();
    let metadata = register_metadata();
    for file in ["register-url", "other-url"] {
        let peer = account::tests::Peer::start(200, metadata.clone()).await;
        fs::write(dir.path().join(file), peer.origin).unwrap();
    }
    dir
}

pub(super) fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("audit"), [b'a'; 32]).unwrap();
    fs::write(root.join("hook"), [b'b'; 32]).unwrap();
    fs::write(root.join("reader"), crate::caller::tokens::FLOW).unwrap();
    fs::write(
        root.join("jwks.json"),
        include_bytes!(
            "../../../../products/platform/examples/identity/keys/case-portal.jwks.json"
        ),
    )
    .unwrap();
    fs::write(
        root.join("service.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter: {actorKind: service, accessProfiles: {flow: [inspect]}}
  address-notifier: {actorKind: service, accessProfiles: {breg: [notify]}}
",
    )
    .unwrap();
    dir
}

fn change(input: &Path, pointer: &str, value: &str) -> PathBuf {
    let mut doc: Value = serde_json::from_slice(&fs::read(input).unwrap()).unwrap();
    *doc.pointer_mut(pointer).unwrap() = json!(value);
    let path = input.with_file_name("changed.yaml");
    fs::write(&path, doc.to_string()).unwrap();
    path
}

#[test]
fn rebuilding_a_prior_plan_requires_current_grants_and_pins_the_route() {
    let dir = fixture();
    let root = dir.path();
    let (runtime, installation) = deployment(root, "1", false);
    let original = load(&runtime, &installation).unwrap();
    let revision = original.plan.package().binding_revision().unwrap();
    for (field, value) in [
        ("/providers/receiver/endpoint", "http://127.0.0.1:8810"),
        ("/hooks/notify/projection/recordRef", "data.another"),
    ] {
        let changed = load(&runtime, &change(&installation, field, value)).unwrap();
        assert_ne!(revision, changed.plan.package().binding_revision().unwrap());
    }
    let service = root.join("service.yaml");
    let roles = fs::read_to_string(&service)
        .unwrap()
        .replace("[notify]", "[inspect]");
    fs::write(service, roles).unwrap();
    assert!(matches!(load(&runtime, &installation), Err(Error::Denied)));
    dir.close().unwrap();
}

pub(super) async fn activate_original(
    original: &(PathBuf, PathBuf),
) -> (Database, Arc<Api>, Principal) {
    host(original, Operation::Migrate).await.unwrap();
    let first = host(original, plan(&[])).await.unwrap();
    host(original, apply(&first, &[])).await.unwrap();
    let runtime = load(&original.0, &original.1).unwrap();
    let db = runtime.database(false).await.unwrap();
    let api = runtime.api(db.clone(), vec![]).await.unwrap();
    let user = Principal {
        subject: "source".into(),
        role: "source:residents".into(),
        permissions: vec![Permission::Start, Permission::ReadOwn, Permission::Withdraw],
    };
    (db, api, user)
}

pub(super) async fn admit(api: &Api, user: &Principal) -> uuid::Uuid {
    api.flow
        .admit(
            user,
            "notify",
            "one",
            json!({"eventId":"test:event","recordRef":"test:record"}),
            None,
        )
        .await
        .unwrap()
        .run
}

async fn request_withdrawal(api: &Api, user: &Principal, run: uuid::Uuid) {
    // Keep a pending withdrawal open until a worker can finish it.
    let waiting = api
        .flow
        .command(
            user,
            run,
            &Command {
                action: Action::Withdraw,
                command_id: uuid::Uuid::new_v4(),
                expected_revision: api.flow.status(user, run).await.unwrap().revision,
                reason_code: "requested".into(),
                report: None,
                send_again: false,
                even_if_changed: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(waiting.state, "waiting");
}

async fn race_admission_and_activation(
    db: &Database,
    api: &Api,
    user: &Principal,
    same: &(PathBuf, PathBuf),
    prior: &[PathBuf],
) -> uuid::Uuid {
    // Stop admission after its package share lock but before it commits.
    // Apply must wait for that admission, then recheck the newly visible run.
    let raced = (
        same.0.clone(),
        change(
            &same.1,
            "/providers/receiver/endpoint",
            &fs::read_to_string(same.1.with_file_name("other-url")).unwrap(),
        ),
    );
    let empty = host(&raced, plan(prior)).await.unwrap();
    assert_eq!(empty["inventory"]["open"], json!([]));
    // With no open runs the only difference is the approved set of prior revisions.
    assert!(matches!(
        host(&raced, apply(&empty, &[])).await,
        Err(Error::Conflict)
    ));
    let mut session = db.protected_session().await.unwrap();
    let gate = session.transaction().await.unwrap();
    gate.batch_execute("LOCK TABLE flow_outbox IN SHARE MODE")
        .await
        .unwrap();
    let race = async {
        let admission = admit(api, user);
        let activate = async {
            let blocked = "SELECT EXISTS (SELECT 1 FROM pg_locks
                WHERE relation='flow_outbox'::regclass AND NOT granted
                AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))";
            while !gate
                .query_one(blocked, &[])
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                sleep(Duration::from_millis(10)).await;
            }
            let release = async {
                let fenced = "SELECT EXISTS (SELECT 1 FROM pg_locks a JOIN pg_locks r
                    ON r.pid=ANY(pg_blocking_pids(a.pid))
                    WHERE a.relation='flow_activations'::regclass AND a.mode='ExclusiveLock'
                    AND a.granted AND r.relation='flow_outbox'::regclass AND NOT r.granted)";
                while !gate.query_one(fenced, &[]).await.unwrap().get::<_, bool>(0) {
                    sleep(Duration::from_millis(10)).await;
                }
                gate.commit().await.unwrap();
            };
            tokio::join!(host(&raced, apply(&empty, prior)), release).0
        };
        tokio::join!(admission, activate)
    };
    let (run, result) = timeout(Duration::from_secs(30), race).await.unwrap();
    assert!(matches!(result, Err(Error::Incompatible)));
    let inventory = db.inspect().await.unwrap();
    assert_eq!(json!(inventory.active), empty["inventory"]["active"]);
    assert_eq!(inventory.open, vec![run]);
    run
}

#[tokio::test]
#[ignore = "requires a fresh loopback FLOW_TEST_DATABASE_URL with repeatable read isolation"]
async fn activation_rechecks_admission_under_repeatable_read() {
    let dir = register_fixture().await;
    let root = dir.path();
    let original = deployment(root, "1", false);
    let same = deployment(root, "2", false);
    let (db, api, user) = activate_original(&original).await;

    // Check the fixture separately so Apply takes its own snapshot after the lock.
    let mut session = db.protected_session().await.unwrap();
    let tx = session.transaction().await.unwrap();
    let isolation = tx
        .query_one("SHOW transaction_isolation", &[])
        .await
        .unwrap();
    assert_eq!(isolation.get::<_, String>(0), "repeatable read");
    tx.commit().await.unwrap();

    race_admission_and_activation(&db, &api, &user, &same, &[original.0]).await;
    dir.close().unwrap();
}

#[tokio::test]
#[ignore = "requires a fresh loopback FLOW_TEST_DATABASE_URL"]
async fn open_runs_require_the_original_installation() {
    let dir = register_fixture().await;
    let root = dir.path();
    let original = deployment(root, "1", false);
    let same = deployment(root, "2", false);
    let added = deployment(root, "3", true);
    let (db, api, user) = activate_original(&original).await;
    let prior = std::slice::from_ref(&original.0);
    let run = race_admission_and_activation(&db, &api, &user, &same, prior).await;

    request_withdrawal(&api, &user, run).await;
    assert_eq!(
        host(&original, plan(&[])).await.unwrap()["inventory"]["incompatible"],
        json!([])
    );
    let blocked = host(&added, plan(&[])).await.unwrap();
    assert_eq!(blocked["inventory"]["open"], json!([run]));
    assert_eq!(blocked["inventory"]["incompatible"], json!([run]));
    assert_eq!(blocked["openRunConflict"], "prior-installation-mismatch");
    assert!(matches!(
        host(&added, apply(&blocked, &[])).await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        host(&added, plan(prior)).await,
        Err(Error::Incompatible)
    ));

    for (field, value) in [
        ("/providers/receiver/audience", "urn:another-office"),
        ("/hooks/notify/source", "other-residents"),
    ] {
        let changed = (same.0.clone(), change(&same.1, field, value));
        let report = host(&changed, plan(prior)).await.unwrap();
        assert_eq!(report["inventory"]["incompatible"], json!([run]));
        assert!(matches!(
            host(&changed, apply(&report, prior)).await,
            Err(Error::Conflict)
        ));
    }

    // A version-only replacement can still recover the exact prior bytes.
    let missing = host(&same, plan(&[])).await.unwrap();
    assert_eq!(missing["inventory"]["incompatible"], json!([run]));
    let compatible = host(&same, plan(prior)).await.unwrap();
    assert_eq!(compatible["inventory"]["incompatible"], json!([]));
    assert_eq!(
        compatible["priorBindingRevisions"],
        json!([api.flow.package().binding_revision().unwrap()])
    );
    assert!(matches!(
        host(&same, apply(&compatible, &[])).await,
        Err(Error::Conflict)
    ));
    // A grant removed from the candidate's service cannot be borrowed from v1.
    let service = root.join("restricted.yaml");
    let roles = fs::read_to_string(root.join("service.yaml")).unwrap();
    fs::write(&service, roles.replace("[notify]", "[inspect]")).unwrap();
    let restricted = (
        change(&same.0, "/service", service.to_str().unwrap()),
        same.1.clone(),
    );
    assert!(matches!(
        host(&restricted, apply(&compatible, prior)).await,
        Err(Error::Denied)
    ));
    host(&same, apply(&compatible, prior)).await.unwrap();
    assert_eq!(
        load(&original.0, &same.1).unwrap().plan.package().bytes,
        api.flow.package().bytes
    );
    let redirect = change(
        &same.1,
        "/providers/receiver/endpoint",
        &fs::read_to_string(same.1.with_file_name("other-url")).unwrap(),
    );
    let redirected = load(&original.0, &redirect).unwrap();
    assert!(matches!(
        load(&same.0, &same.1)
            .unwrap()
            .api(db.clone(), vec![redirected.plan])
            .await,
        Err(Error::Incompatible)
    ));
    assert_eq!(
        host(&added, plan(&[])).await.unwrap()["inventory"]["incompatible"],
        json!([run])
    );

    let finish = async {
        loop {
            let status = api.flow.status(&user, run).await.unwrap();
            if status.receipt.is_some() {
                assert_eq!(status.version, "1");
                assert_eq!(status.outcome.as_deref(), Some("withdrawn"));
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::select! {
        result = host(&same, Operation::Serve { prior: vec![original.0] }) => panic!("prior worker exited: {result:?}"),
        result = timeout(Duration::from_secs(30), finish) => result.unwrap(),
    }
    let closed = host(&added, plan(&[])).await.unwrap();
    assert_eq!(closed["inventory"]["open"], json!([]));
    host(&added, apply(&closed, &[])).await.unwrap();
    dir.close().unwrap();
}

// A new version may change runtime inputs while keeping the installation.
// Compare it with the same upgrade after changing just one installation field.
async fn check_prior_reconstruction(field: &str, value: &str) {
    let dir = register_fixture().await;
    let root = dir.path();
    let other = fs::read_to_string(root.join("other-url")).unwrap();
    let value = if field.ends_with("/endpoint") {
        &other
    } else {
        value
    };
    let original = deployment(root, "1", false);
    let next = deployment(root, "2", false);
    let (db, api, user) = activate_original(&original).await;
    let run = admit(&api, &user).await;
    request_withdrawal(&api, &user, run).await;
    let prior = api.flow.package();
    let inputs = std::slice::from_ref(&original.0);
    let control = host(&next, plan(inputs)).await.unwrap();
    assert_eq!(control["inventory"]["incompatible"], json!([]));
    let rebuild = |installation: &Path| load(&original.0, installation).unwrap().plan;
    assert!(rebuild(&next.1).package() == prior);

    let changed = (next.0, change(&next.1, field, value));
    let rebuilt = rebuild(&changed.1);
    assert!(rebuilt.package().bindings == prior.bindings);
    assert_ne!(
        rebuilt.package().binding_revision().unwrap(),
        prior.binding_revision().unwrap()
    );
    let report = host(&changed, plan(inputs)).await.unwrap();
    assert_eq!(report["inventory"]["open"], json!([run]));
    assert_ne!(report["planDigest"], control["planDigest"]);
    assert_eq!(report["inventory"]["incompatible"], json!([run]));
    assert_eq!(report["openRunConflict"], "prior-installation-mismatch");
    assert!(report["openRunRecovery"]
        .as_str()
        .unwrap()
        .contains("--prior"));
    assert!(matches!(
        host(&changed, apply(&report, inputs)).await,
        Err(Error::Conflict)
    ));
    assert_eq!(
        json!(db.inspect().await.unwrap().active),
        control["inventory"]["active"]
    );
    dir.close().unwrap();
}

#[tokio::test]
#[ignore = "run alone with a fresh loopback FLOW_TEST_DATABASE_URL"]
async fn changed_endpoint_must_not_strand_a_prior_run() {
    check_prior_reconstruction("/providers/receiver/endpoint", "http://127.0.0.1:8810").await;
}

#[tokio::test]
#[ignore = "run alone with a fresh loopback FLOW_TEST_DATABASE_URL"]
async fn changed_projection_must_not_strand_a_prior_run() {
    check_prior_reconstruction("/hooks/notify/projection/recordRef", "data.another").await;
}

#[test]
fn signed_event_projection_can_select_one_explicit_filing_value() {
    for selector in [
        "data.values.first-submitted-at",
        "data.values.a.other",
        "data.values.*",
        "data.other.x",
    ] {
        let hook: Hook = serde_json::from_value(json!({
            "provider":"source", "source":"residents",
            "eventType":"address_changed", "schema":"urn:change", "replaySeconds":3600,
            "objectType":"resident","hmacSha256KeyRef":"secret:file/hook",
            "projection":{"filedAt":selector}
        }))
        .unwrap();
        assert_eq!(
            hook.fields().is_ok(),
            selector == "data.values.first-submitted-at",
            "{selector}"
        );
    }
}

// The peer listens only on this private interface. The effect ledger and the
// peer's request count are independent observations of the dispatch budget.
#[tokio::test]
#[ignore = "requires fresh loopback FLOW_TEST_DATABASE_URL and isolated private FLOW_TEST_EXTERNAL_IP"]
async fn installed_external_read_uses_the_approved_budget() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ip: std::net::IpAddr = std::env::var("FLOW_TEST_EXTERNAL_IP")
        .unwrap()
        .parse()
        .unwrap();
    assert!(registry_platform_httputil::loopback::private_address_eligible(ip));
    let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
    let dir = fixture();
    let root = dir.path();
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/examples");
    let project = registry_flow_core::load(examples.join("district-hours")).unwrap();
    let package = root.join("directory");
    let digest = project.build(&package).unwrap();
    let runtime = machine_runtime(
        root,
        "1",
        &package,
        &digest,
        json!({"enquirer":{"role":"enquirer","scopes":{"intake":"start","inspect":"read-own"}}}),
    );
    let paths = (runtime, root.join("installation.yaml"));
    fs::copy(
        examples.join("installation-v2/service.yaml"),
        root.join("service.yaml"),
    )
    .unwrap();
    let provider = "contracts/providers/partner.hours.json";
    fs::write(root.join("hours.json"), &project.sources()[provider]).unwrap();
    let config = json!({
        "apiVersion":ENVELOPE.api_version, "kind":ENVELOPE.kind,
        "secretProviders":{"file":{"root":root}},
        "providers":{"directory":{"provider":"partner.hours","contractRef":"secret:file/hours.json",
            "expectedDigest":project.plan.provider_digests["directory"],
            "endpoint":format!("http://{}",listener.local_addr().unwrap()),"audience":"partner",
            "operations":{"hours":{"role":"hours-reader","profile":"hours","attemptTimeoutMilliseconds":3000,
            "variants":[{"settings":{"version":"1"},"external":{"allowedPrivateCidrs":[format!("{ip}/{}",if ip.is_ipv4(){32}else{128})],"maximumResponseBytes":4096}}]}}}},
        "hooks":{}});
    fs::write(&paths.1, config.to_string()).unwrap();
    let old = change(
        &paths.1,
        "/apiVersion",
        "id.registrystack.org/formats/flow/installation/v1alpha1",
    );
    assert!(load(&paths.0, &old).is_err());
    let missing = change(
        &paths.1,
        "/providers/directory/operations/hours/profile",
        "missing",
    );
    assert!(matches!(load(&paths.0, &missing), Err(Error::Denied)));
    host(&paths, Operation::Migrate).await.unwrap();
    let check = host(&paths, plan(&[])).await.unwrap();
    host(&paths, apply(&check, &[])).await.unwrap();
    let deployment = load(&paths.0, &paths.1).unwrap();
    let db = deployment.database(false).await.unwrap();
    let api = deployment.api(db.clone(), vec![]).await.unwrap();
    let caller = Principal {
        subject: "resident".into(),
        role: "enquirer".into(),
        permissions: vec![Permission::Start, Permission::ReadOwn],
    };
    let scenarios = [
        (
            "north",
            "listed",
            "200 OK",
            r#"{"available":true,"private":"omit"}"#,
            1,
        ),
        (
            "central",
            "unlisted",
            "404 Not Found",
            r#"{"code":"district-unknown"}"#,
            1,
        ),
        ("east", "follow_up", "503 Service Unavailable", "", 2),
    ];
    let mut starts = BTreeMap::new();
    for (district, ..) in scenarios {
        let input = json!({"district":district,"period":"am"});
        let start = api
            .flow
            .admit(&caller, "opening", district, input.clone(), None)
            .await
            .unwrap();
        assert_eq!(
            api.flow
                .admit(&caller, "opening", district, input, None)
                .await
                .unwrap()
                .run,
            start.run
        );
        starts.insert(district, start.run);
    }
    // A worker is the sole writer to its audit journal. Leave starts
    // pending for the installed host to recover after admission stops.
    drop(api);
    let run = async {
        let session = db.protected_session().await.unwrap();
        let mut observed = BTreeMap::new();
        for _ in 0..scenarios.iter().map(|(_, _, _, _, n)| n).sum::<i16>() {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut wire = Vec::new();
            while !wire.ends_with(b"\r\n\r\n") {
                assert!(wire.len() < 8192);
                wire.push(socket.read_u8().await.unwrap());
            }
            let message = std::str::from_utf8(&wire).unwrap();
            let (district, _, code, body, _) = scenarios
                .into_iter()
                .find(|(district, ..)| {
                    message.starts_with(&format!(
                        "GET /availability/{district}?period=am HTTP/1.1\r\n"
                    ))
                })
                .unwrap();
            *observed.entry(district).or_insert(0i16) += 1;
            assert!(message.lines().skip(1).all(|s| s.is_empty()
                || matches!(
                    s.split_once(':').unwrap().0.to_ascii_lowercase().as_str(),
                    "accept" | "host"
                )));
            socket.write_all(format!("HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        }
        for (district, end, _, _, count) in scenarios {
            assert_eq!(observed[district], count);
            let id = starts[district];
            loop {
                let row=session.query_one("SELECT outcome,state,terminal_receipt IS NOT NULL FROM flow_runs WHERE run_id=$1",&[&id]).await.unwrap();
                if row.get::<_, bool>(2) {
                    assert_eq!(row.get::<_, &str>(1), "completed");
                    assert_eq!(row.get::<_, &str>(0), end);
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
            let effect = session
                .query_one(
                    "SELECT attempts,disposition,output,evidence FROM flow_effects WHERE run_id=$1",
                    &[&id],
                )
                .await
                .unwrap();
            assert_eq!(effect.get::<_, i16>(0), count);
            assert_eq!(
                effect.get::<_, &str>(1),
                if count == 2 {
                    "not-checked"
                } else {
                    "committed"
                }
            );
            assert!(!effect.get::<_, Value>(2).to_string().contains("private"));
            assert!(!effect.get::<_, Value>(3).to_string().contains("omit"));
            println!(
                "Approved directory path {end} had {count} GET attempts and one terminal receipt."
            );
        }
        assert!(timeout(Duration::from_millis(150), listener.accept())
            .await
            .is_err());
    };
    tokio::select! {
        result = host(&paths,Operation::Serve{prior:vec![]})=>panic!("host exited early: {result:?}"),
        result = timeout(Duration::from_secs(60),run)=>result.unwrap(),
    }
    fs::remove_dir_all(root).unwrap();
}

/// The same version with its package and service file copied elsewhere.
fn copied(root: &Path, original: &(PathBuf, PathBuf)) -> (PathBuf, PathBuf) {
    let elsewhere = root.join("elsewhere");
    let package = elsewhere.join("package");
    copy_directory(&root.join("package-1"), &package);
    let service = elsewhere.join("service.yaml");
    fs::copy(root.join("service.yaml"), &service).unwrap();
    let runtime = elsewhere.join("runtime.yaml");
    fs::copy(&original.0, &runtime).unwrap();
    let runtime = change(&runtime, "/package/root", package.to_str().unwrap());
    let runtime = change(&runtime, "/service", service.to_str().unwrap());
    let kept = elsewhere.join("moved.yaml");
    fs::rename(runtime, &kept).unwrap();
    (kept, original.1.clone())
}

fn copy_directory(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_directory(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn an_identical_copy_in_another_folder_is_the_same_installation() {
    let dir = fixture();
    let root = dir.path();
    let original = deployment(root, "1", false);
    let revision = |paths: &(PathBuf, PathBuf)| {
        load(&paths.0, &paths.1)
            .unwrap()
            .plan
            .package()
            .binding_revision()
            .unwrap()
    };
    let approved = revision(&original);
    let moved = copied(root, &original);
    assert_eq!(revision(&moved), approved);

    // Every other member of the runtime file still counts.
    let audit = root.join("another-journal");
    for (field, value) in [
        ("/auditFile", audit.to_str().unwrap()),
        ("/databaseId", "another"),
        ("/authentication/audience", "another"),
    ] {
        let changed = (change(&moved.0, field, value), moved.1.clone());
        assert_ne!(revision(&changed), approved, "{field}");
    }

    // So does what the two files hold, wherever they lie.
    let service = root.join("elsewhere/service.yaml");
    let roles = fs::read_to_string(&service).unwrap();
    let wider = roles.replace("{breg: [notify]}", "{breg: [notify, inspect]}");
    assert_ne!(wider, roles);
    fs::write(&service, wider).unwrap();
    assert_ne!(revision(&moved), approved);
    fs::write(&service, roles).unwrap();
    assert_eq!(revision(&moved), approved);
    let manifest = root.join("elsewhere/package/flow.yaml");
    let mut text = fs::read_to_string(&manifest).unwrap();
    text.push_str("# changed\n");
    fs::write(&manifest, text).unwrap();
    assert!(load(&moved.0, &moved.1).is_err());
    dir.close().unwrap();
}

#[tokio::test]
#[ignore = "requires a fresh loopback FLOW_TEST_DATABASE_URL"]
async fn an_open_run_goes_on_with_an_identical_copy_in_another_folder() {
    let dir = register_fixture().await;
    let root = dir.path();
    let original = deployment(root, "1", false);
    let next = deployment(root, "2", false);
    let (_db, api, user) = activate_original(&original).await;
    let run = admit(&api, &user).await;
    request_withdrawal(&api, &user, run).await;
    // The copy writes to the same journal, which has one writer at a time.
    drop(api);

    let moved = copied(root, &original);
    let alone = host(&moved, plan(&[])).await.unwrap();
    assert_eq!(alone["inventory"]["open"], json!([run]));
    assert_eq!(alone["inventory"]["incompatible"], json!([]));
    // Naming the original as an earlier version changes nothing.
    let named = host(&moved, plan(std::slice::from_ref(&original.0)))
        .await
        .unwrap();
    assert_eq!(named["planDigest"], alone["planDigest"]);
    host(&moved, apply(&alone, &[])).await.unwrap();

    // Another audit file is another installation, and the worker says so.
    let audit = root.join("another-journal");
    let audited = (
        change(&moved.0, "/auditFile", audit.to_str().unwrap()),
        moved.1.clone(),
    );
    let refused = host(&audited, plan(&[])).await.unwrap();
    assert_eq!(refused["inventory"]["incompatible"], json!([run]));
    let mut diagnostic = None;
    let served = run_with_prior_diagnostic(
        Cli {
            posture: Some("development".into()),
            runtime: audited.0.clone(),
            command: Operation::Serve { prior: vec![] },
        },
        &audited.1,
        &[],
        &mut diagnostic,
    )
    .await;
    assert!(matches!(served, Err(Error::Incompatible)));
    let fix = diagnostic.unwrap().suggested_action;
    assert!(fix.contains("Let open runs end or cancel them"), "{fix}");
    assert!(fix.contains("run plan and apply"), "{fix}");

    // The next version takes the open run over from the copy.
    let prior = std::slice::from_ref(&moved.0);
    let report = host(&next, plan(prior)).await.unwrap();
    assert_eq!(report["inventory"]["open"], json!([run]));
    assert_eq!(report["inventory"]["incompatible"], json!([]));
    host(&next, apply(&report, prior)).await.unwrap();
    let finish = async {
        while host(&next, plan(prior)).await.unwrap()["inventory"]["open"] != json!([]) {
            sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::select! {
        result = host(&next, Operation::Serve { prior: prior.to_vec() }) => panic!("worker exited: {result:?}"),
        result = timeout(Duration::from_secs(30), finish) => result.unwrap(),
    }
    dir.close().unwrap();
}
mod connections;
mod direct_http;
mod key_change;
mod refused_sign_in;
mod size_limits;

#[test]
fn a_plan_lists_the_actions_that_no_office_decides() {
    let listed = |name: &str| {
        let project = format!("../../products/flow/{name}");
        undecided(&registry_flow_core::load(&project).unwrap().plan).unwrap()
    };
    assert_eq!(listed("examples/renewal"), None);
    let notice = listed("starters/notify").unwrap();
    let action = &notice["actions"][0];
    assert_eq!(notice["actions"].as_array().unwrap().len(), 1, "{notice}");
    for key in ["process", "step", "operation", "recipient", "purpose"] {
        assert!(action[key].as_str().is_some_and(|v| !v.is_empty()), "{key}");
    }
}
