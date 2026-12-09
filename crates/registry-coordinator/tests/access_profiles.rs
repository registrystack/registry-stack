// SPDX-License-Identifier: Apache-2.0
use registry_coordinator::{
    access::{Action, ActsAs},
    problem::ProblemCode,
    runtime::RuntimeConfig,
};
use registry_platform_authcommon::FailedCheck;
use registry_platform_testing::{Binding, ClaimValue, TokenCorpus, TokenFixture, TokenSigner};
use serde_json::{json, Value};
use std::{fs, io::Write, os::unix::fs::PermissionsExt};

const AUTH: &str = "/deployment/authentication";
const PROFILES: &str = "/deployment/authentication/accessProfiles";
const ISSUERS: &str = "/deployment/authentication/issuers";

fn document() -> Value {
    let mut document = registry_platform_yaml::Reader::new("runtime.yaml")
        .scan(include_bytes!(
            "../../../products/coordinator/examples/single-flow-runtime.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let deployment = document["deployment"].as_object_mut().unwrap();
    deployment.remove("packages");
    deployment.insert("operatorProfiles".into(), json!([]));
    deployment.insert("recoveryProfiles".into(), json!([]));
    deployment.insert(
        "workflows".into(),
        json!({
            "delayed-follow-up": {
                "package": {
                    "root": "/opt/registry-coordinator/package",
                    "expectedDigest": format!("sha256:{}", "0".repeat(64))
                },
                "startingProfiles": ["producer"],
                "operatorProfiles": [],
                "recoveryProfiles": []
            }
        }),
    );
    let access = document.pointer_mut(AUTH).unwrap();
    access["issuers"]["main"]["allowedClients"] = json!("from-access-profiles");
    access["accessProfiles"] = json!({
        "producer": {
            "actsAs": "requester",
            "requesterClients": ["Client.v1/producer"],
            "subjects": ["producer-subject"],
            "requiredScopes": ["coordinator:start"]
        }
    });
    document
}

fn write(text: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(text.as_bytes()).unwrap();
    file
}

fn load(document: &Value) -> registry_coordinator::Result<RuntimeConfig> {
    RuntimeConfig::load(write(&serde_norway::to_string(document).unwrap()).path())
}

#[test]
fn authored_order_and_each_concrete_list_item_determine_the_duplicate_positions() {
    let marker = "repeated-client";
    let source = serde_norway::to_string(&document()).unwrap().replace(
        "\n      producer:\n",
        "\n      z-first:\n        actsAs: requester\n        requesterClients:\n        - repeated-client\n        subjects: [\"${DEFERRED_SUBJECT}\"]\n        requiredScopes: [coordinator:start]\n      producer:\n",
    ).replace(
        "\n        - Client.v1/producer\n",
        "\n        - ${DEFERRED_REQUESTER}\n        - repeated-client\n        - repeated-client\n",
    );
    let positions: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(line, text)| text.find(marker).map(|column| (line + 1, column + 1)))
        .collect();
    assert_eq!(positions.len(), 3, "{source}");
    let check = RuntimeConfig::check_file(write(&source).path(), false);
    assert!(check.loaded.is_some(), "{:?}", check.diagnostics);
    let duplicates: Vec<_> = check
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == "config.duplicate-item")
        .collect();
    assert_eq!(duplicates.len(), 2, "{:?}", check.diagnostics);
    for (index, duplicate) in duplicates.into_iter().enumerate() {
        assert_eq!(
            duplicate.path,
            format!("{PROFILES}/producer/requesterClients/{}", index + 1)
        );
        let source = duplicate.source.as_ref().unwrap();
        assert_eq!(
            (source.line.unwrap(), source.column.unwrap()),
            positions[index + 1]
        );
        assert_eq!(duplicate.related.len(), 1);
        let first = &duplicate.related[0];
        assert_eq!(first.path, format!("{PROFILES}/z-first/requesterClients/0"));
        assert_eq!((first.line.unwrap(), first.column.unwrap()), positions[0]);
    }
}

#[test]
fn profile_client_bounds_and_local_ids_match_the_schema_and_runtime() {
    let original = document();
    assert!(load(&original).is_ok());
    #[cfg(feature = "schema")]
    let schema =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    #[cfg(feature = "schema")]
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    #[cfg(feature = "schema")]
    assert!(validator.is_valid(&original));
    for value in [
        json!([]),
        json!([""]),
        json!(["a".repeat(129)]),
        json!(["same", "same"]),
    ] {
        let mut invalid = original.clone();
        invalid.pointer_mut(PROFILES).unwrap()["producer"]["requesterClients"] = value;
        assert!(load(&invalid).is_err(), "{invalid}");
        #[cfg(feature = "schema")]
        assert!(!validator.is_valid(&invalid), "{invalid}");
    }

    let mut invalid = original.clone();
    let access = invalid.pointer_mut(AUTH).unwrap();
    access["policies"] = access
        .as_object_mut()
        .unwrap()
        .remove("accessProfiles")
        .unwrap();
    let error = load(&invalid).err().unwrap();
    assert!(error
        .diagnostics
        .iter()
        .any(|d| d.code == "config.unknown-key" && d.path == format!("{AUTH}/policies")));
    #[cfg(feature = "schema")]
    assert!(!validator.is_valid(&invalid));

    for bad_rule in [json!("from-policies"), json!([])] {
        let mut invalid = original.clone();
        invalid.pointer_mut(ISSUERS).unwrap()["main"]["allowedClients"] = bad_rule;
        let error = load(&invalid).err().unwrap();
        let diagnostic = error
            .diagnostics
            .iter()
            .find(|d| d.path == format!("{ISSUERS}/main/allowedClients"))
            .unwrap();
        assert_eq!(diagnostic.code, "config.invalid-value");
        assert!(diagnostic.suggested_action.contains("from-access-profiles"));
        assert!(diagnostic.source.as_ref().unwrap().line.is_some());
        #[cfg(feature = "schema")]
        assert!(!validator.is_valid(&invalid));
    }

    let mut invalid = original.clone();
    let profiles = invalid
        .pointer_mut(PROFILES)
        .unwrap()
        .as_object_mut()
        .unwrap();
    let profile = profiles.remove("producer").unwrap();
    profiles.insert("Client.v1/producer".into(), profile);
    assert!(load(&invalid).is_err());
    #[cfg(feature = "schema")]
    assert!(!validator.is_valid(&invalid));
}

#[test]
fn each_profile_is_bound_to_one_issuer_and_the_total_client_bound_is_enforced() {
    let mut explicit = document();
    let issuers = explicit.pointer_mut(ISSUERS).unwrap();
    let mut partner = issuers["main"].clone();
    partner["issuer"] = json!("https://partner.example.test");
    partner["allowedClients"] = json!(["partner-client"]);
    issuers["main"]["allowedClients"] = json!(["Client.v1/producer"]);
    issuers["partner"] = partner;
    let profile = &mut explicit.pointer_mut(PROFILES).unwrap()["producer"];
    profile["requesterClients"] = json!(["Client.v1/producer", "partner-client"]);
    let error = load(&explicit).err().unwrap();
    assert!(error
        .diagnostics
        .iter()
        .any(|d| d.code == "coordinator.access.profile-spans-issuers"
            && d.path == format!("{PROFILES}/producer/requesterClients/1")));
    explicit.pointer_mut(PROFILES).unwrap()["producer"]["requesterClients"][1] =
        json!("${DEFERRED_REQUESTER}");
    let check = RuntimeConfig::check_file(
        write(&serde_norway::to_string(&explicit).unwrap()).path(),
        false,
    );
    assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);

    let mut bounded = document();
    let profiles = bounded.pointer_mut(PROFILES).unwrap();
    profiles["producer"]["requesterClients"] =
        json!((0..64).map(|i| format!("client-{i}")).collect::<Vec<_>>());
    assert!(load(&bounded).is_ok());
    let profiles = bounded.pointer_mut(PROFILES).unwrap();
    profiles["extra"] = profiles["producer"].clone();
    profiles["extra"]["requesterClients"] = json!(["client-64"]);
    let error = load(&bounded).err().unwrap();
    assert_eq!(error.field.as_deref(), Some(PROFILES));
}

#[test]
fn offline_admission_defers_only_the_checks_that_need_the_unresolved_requester() {
    let mut runtime = document();
    let client = "Client.v1/producer";
    let entry = &mut runtime.pointer_mut(ISSUERS).unwrap()["main"];
    entry["clientActorKinds"] = json!({(client): "service"});
    entry["assertionIssuers"] = json!({(client): ["https://authority.example.test"]});
    let mut deferred = runtime.clone();
    deferred.pointer_mut(PROFILES).unwrap()["producer"]["requesterClients"] =
        json!(["${UNSET_REQUESTER_CLIENT}"]);
    let text = serde_norway::to_string(&deferred).unwrap();
    let check = RuntimeConfig::check_file(write(&text).path(), false);
    assert!(check.loaded.is_some());
    assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);

    runtime.pointer_mut(PROFILES).unwrap()["producer"]["requesterClients"] =
        json!(["different-client"]);
    let check = RuntimeConfig::check_file(
        write(&serde_norway::to_string(&runtime).unwrap()).path(),
        false,
    );
    for (code, path) in [
        (
            "platform.oidc.actor-kind-for-unadmitted-client",
            format!("{ISSUERS}/main/clientActorKinds/Client.v1~1producer"),
        ),
        (
            "coordinator.access.configuration",
            format!("{ISSUERS}/main/assertionIssuers"),
        ),
    ] {
        let diagnostic = check
            .diagnostics
            .iter()
            .find(|d| d.code == code && d.path == path)
            .unwrap();
        assert!(
            diagnostic.source.as_ref().unwrap().line.is_some(),
            "{diagnostic:?}"
        );
    }
}

#[test]
fn direct_typed_config_and_authenticator_refuse_duplicate_requesters() {
    use registry_coordinator::access::Authenticator;
    use registry_platform_yaml::LocalId;

    let config = load(&document()).unwrap();
    let mut access = config.deployment.unwrap().authentication;
    let id = LocalId::new("producer").unwrap();
    access.access_profiles.insert(
        LocalId::new("second").unwrap(),
        access.access_profiles[&id].clone(),
    );
    let pointer = format!("{PROFILES}/second/requesterClients/0");
    for error in [
        access.validate(&config.secret_providers).err().unwrap(),
        Authenticator::new(
            Vec::new(),
            access.access_profiles,
            std::collections::BTreeMap::new(),
        )
        .err()
        .unwrap(),
    ] {
        assert_eq!(error.code, "config.duplicate-item");
        assert_eq!(error.field.as_deref(), Some(pointer.as_str()));
    }
}

#[test]
fn separator_lookalike_profiles_point_to_both_keys() {
    let mut runtime = document();
    let profiles = runtime
        .pointer_mut(PROFILES)
        .unwrap()
        .as_object_mut()
        .unwrap();
    let producer = profiles.remove("producer").unwrap();
    profiles.insert("backend-api".into(), producer);
    let mut other = profiles["backend-api"].clone();
    other["requesterClients"] = json!(["other-client"]);
    profiles.insert("backend_api".into(), other);
    runtime["deployment"]["workflows"]["delayed-follow-up"]["startingProfiles"] =
        json!(["backend-api", "backend_api"]);
    let error = load(&runtime).err().unwrap();
    let diagnostic = error
        .diagnostics
        .iter()
        .find(|d| d.code == "coordinator.access.profile-id-collision")
        .unwrap();
    assert_eq!(diagnostic.path, format!("{PROFILES}/backend_api"));
    assert_eq!(
        diagnostic.related[0].path,
        format!("{PROFILES}/backend-api")
    );
    assert!(diagnostic.source.as_ref().unwrap().line.is_some());
    assert!(diagnostic.related[0].line.is_some());
}

fn sign_token(signer: &TokenSigner, client: &str, subject: &str, scope: &str) -> String {
    let corpus = TokenCorpus::load().unwrap();
    let mut fixture: TokenFixture = corpus
        .fixture("keycloak-client-credentials")
        .unwrap()
        .clone();
    fixture.header.as_mut().unwrap().typ = Some("at+jwt".into());
    for (claim, value) in [
        ("client_id", client),
        ("azp", client),
        ("sub", subject),
        ("scope", scope),
    ] {
        fixture
            .claims
            .insert(claim.into(), ClaimValue::Literal(json!(value)));
    }
    signer
        .sign(
            &fixture,
            &Binding {
                issuer: "https://issuer.example.test".into(),
                audience: "urn:coordinator:test".into(),
            },
        )
        .unwrap()
        .expose()
        .into()
}

fn assert_denied(result: registry_coordinator::Result<()>, context: &str) {
    let error = result.unwrap_err();
    assert_eq!(error.code, "access.denied", "{context}");
    assert_eq!(error.check, Some(FailedCheck::Operation), "{context}");
    assert_eq!(ProblemCode::OperationNotAuthorized.http_status(), 403);
}

fn setup_static_auth_runtime(document: &mut Value) -> (tempfile::TempDir, TokenSigner) {
    let root = tempfile::tempdir().unwrap();
    let signer = TokenSigner::new();
    let mut keys = signer.public_key_set();
    keys["keys"]
        .as_array_mut()
        .unwrap()
        .retain(|key| key["kty"] != "OKP");
    let key_file = root.path().join("jwks.json");
    fs::write(&key_file, keys.to_string()).unwrap();
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    document["secretProviders"]["file"]["root"] = json!(root.path());
    document["deployment"]["authentication"]["issuers"]["main"] = json!({
        "issuer": "https://issuer.example.test",
        "audience": "urn:coordinator:test",
        "jwksSource": {"type": "static", "documentRef": "secret:file/jwks.json"},
        "allowedClients": "from-access-profiles"
    });
    (root, signer)
}

#[tokio::test]
async fn acts_as_and_profile_lists_enforce_every_workflow_and_deployment_boundary() {
    let mut runtime = document();
    let (root, signer) = setup_static_auth_runtime(&mut runtime);

    runtime["deployment"]["operatorProfiles"] = json!(["recoverer-a", "deployment-admin"]);
    runtime["deployment"]["recoveryProfiles"] = json!(["deployment-admin"]);
    runtime["deployment"]["workflows"] = json!({
        "flow-a": {
            "package": {
                "root": "/opt/registry-coordinator/package/flow-a",
                "expectedDigest": format!("sha256:{}", "a".repeat(64))
            },
            "startingProfiles": ["starter-a"],
            "operatorProfiles": ["viewer-a", "recoverer-a"],
            "recoveryProfiles": ["recoverer-a"]
        },
        "flow-b": {
            "package": {
                "root": "/opt/registry-coordinator/package/flow-b",
                "expectedDigest": format!("sha256:{}", "b".repeat(64))
            },
            "startingProfiles": [],
            "operatorProfiles": [],
            "recoveryProfiles": []
        }
    });
    runtime["deployment"]["authentication"]["accessProfiles"] = json!({
        "starter-a": {
            "actsAs": "requester",
            "requesterClients": ["starter-a-client"],
            "subjects": ["starter-a-sub"],
            "requiredScopes": ["coordinator:start"]
        },
        "starter-none": {
            "actsAs": "requester",
            "requesterClients": ["starter-none-client"],
            "subjects": ["starter-none-sub"],
            "requiredScopes": ["coordinator:start"]
        },
        "viewer-a": {
            "actsAs": "operator",
            "requesterClients": ["viewer-a-client"],
            "subjects": ["viewer-a-sub"],
            "requiredScopes": ["coordinator:operate"]
        },
        "recoverer-a": {
            "actsAs": "operator",
            "requesterClients": ["recoverer-a-client"],
            "subjects": ["recoverer-a-sub"],
            "requiredScopes": ["coordinator:operate"]
        },
        "deployment-admin": {
            "actsAs": "operator",
            "requesterClients": ["admin-client"],
            "subjects": ["admin-sub"],
            "requiredScopes": ["coordinator:operate"]
        }
    });

    let path = root.path().join("runtime.yaml");
    fs::write(&path, serde_norway::to_string(&runtime).unwrap()).unwrap();
    let config = RuntimeConfig::load(&path).unwrap();
    let auth = config
        .deployment
        .unwrap()
        .authenticator(&config.secret_providers, config.development.as_ref())
        .await
        .unwrap();

    let deployment_recovery_actions = [
        Action::RestoreHold,
        Action::ReleaseRestoreHold,
        Action::ReleaseAdmissionHold,
        Action::CompleteExecutionRecovery,
        Action::Retain,
    ];
    let run_recovery_actions = [Action::RetrySame, Action::Cancel, Action::Reconcile];

    // 1. Requester listed in flow-a.startingProfiles only.
    let starter_a = auth
        .authenticate(&sign_token(
            &signer,
            "starter-a-client",
            "starter-a-sub",
            "coordinator:start",
        ))
        .await
        .unwrap();
    assert_eq!(starter_a.acts_as(), ActsAs::Requester);
    assert!(!starter_a.actor.operator);
    starter_a.authorize(Action::Start, Some("flow-a")).unwrap();
    assert_eq!(
        starter_a.authorized_workflows(Action::Start).unwrap(),
        ["flow-a"]
    );
    assert_eq!(
        starter_a.authorized_workflows(Action::Status).unwrap(),
        ["flow-a"]
    );
    assert_denied(
        starter_a.authorize(Action::Start, Some("flow-b")),
        "starter-a cannot start flow-b",
    );
    assert_denied(
        starter_a.authorize(Action::Status, Some("flow-b")),
        "starter-a cannot read flow-b",
    );
    for action in [
        Action::Inspect,
        Action::RetrySame,
        Action::Cancel,
        Action::Reconcile,
    ] {
        assert_denied(
            starter_a.authorize(action, Some("flow-a")),
            "requester cannot take operator or recovery action",
        );
    }
    assert_denied(
        starter_a.authorize_deployment(Action::Doctor),
        "requester cannot call doctor",
    );
    for action in deployment_recovery_actions {
        assert_denied(
            starter_a.authorize_deployment(action),
            "requester cannot call deployment recovery action",
        );
    }

    // 2. Requester not in any workflow's startingProfiles is refused start and workflow contract.
    let starter_none = auth
        .authenticate(&sign_token(
            &signer,
            "starter-none-client",
            "starter-none-sub",
            "coordinator:start",
        ))
        .await
        .unwrap();
    assert_eq!(starter_none.acts_as(), ActsAs::Requester);
    assert_denied(
        starter_none.authorized_workflows(Action::Start).map(|_| ()),
        "starter-none has no starting workflows",
    );
    assert_denied(
        starter_none.authorize(Action::Start, Some("flow-a")),
        "starter-none cannot start flow-a or fetch its workflow contract",
    );
    assert!(starter_none
        .authorized_workflows(Action::Status)
        .unwrap()
        .is_empty());

    // 3. Operator in flow-a.operatorProfiles only: can read/inspect/check-now flow-a,
    //    refused 403 on flow-a recovery, concealed from flow-b, refused doctor & deployment recovery.
    let viewer_a = auth
        .authenticate(&sign_token(
            &signer,
            "viewer-a-client",
            "viewer-a-sub",
            "coordinator:operate",
        ))
        .await
        .unwrap();
    assert_eq!(viewer_a.acts_as(), ActsAs::Operator);
    assert!(viewer_a.actor.operator);
    assert_eq!(
        viewer_a.authorized_workflows(Action::Status).unwrap(),
        ["flow-a"]
    );
    assert_eq!(
        viewer_a.authorized_workflows(Action::Inspect).unwrap(),
        ["flow-a"]
    );
    viewer_a.authorize(Action::Status, Some("flow-a")).unwrap();
    viewer_a.authorize(Action::Inspect, Some("flow-a")).unwrap();
    assert_denied(
        viewer_a.authorize(Action::Start, Some("flow-a")),
        "operator cannot start",
    );
    assert_denied(
        viewer_a.authorized_workflows(Action::Start).map(|_| ()),
        "operator has no start workflows",
    );
    assert_denied(
        viewer_a.authorize(Action::Status, Some("flow-b")),
        "viewer-a does not see flow-b",
    );
    assert_denied(
        viewer_a.authorize(Action::Inspect, Some("flow-b")),
        "viewer-a cannot inspect flow-b",
    );
    for action in run_recovery_actions {
        assert_denied(
            viewer_a.authorize(action, Some("flow-a")),
            "viewer-a in operatorProfiles but not recoveryProfiles is refused 403",
        );
    }
    assert_denied(
        viewer_a.authorize_deployment(Action::Doctor),
        "viewer-a not in deployment.operatorProfiles is refused 403 on doctor",
    );
    for action in deployment_recovery_actions {
        assert_denied(
            viewer_a.authorize_deployment(action),
            "viewer-a not in deployment.recoveryProfiles is refused 403",
        );
    }

    // 4. Operator in flow-a.recoveryProfiles and deployment.operatorProfiles,
    //    NOT in deployment.recoveryProfiles: can recover flow-a and call doctor,
    //    refused 403 on all 5 deployment recovery actions and concealed from flow-b.
    let recoverer_a = auth
        .authenticate(&sign_token(
            &signer,
            "recoverer-a-client",
            "recoverer-a-sub",
            "coordinator:operate",
        ))
        .await
        .unwrap();
    assert_eq!(recoverer_a.acts_as(), ActsAs::Operator);
    recoverer_a
        .authorize(Action::Inspect, Some("flow-a"))
        .unwrap();
    for action in run_recovery_actions {
        recoverer_a.authorize(action, Some("flow-a")).unwrap();
        assert_denied(
            recoverer_a.authorize(action, Some("flow-b")),
            "recoverer-a cannot recover flow-b",
        );
    }
    recoverer_a.authorize_deployment(Action::Doctor).unwrap();
    for action in deployment_recovery_actions {
        assert_denied(
            recoverer_a.authorize_deployment(action),
            "workflow recoveryProfiles never grant deployment recovery actions",
        );
    }

    // 5. Deployment admin in deployment.operatorProfiles and deployment.recoveryProfiles,
    //    NOT in any workflow's operatorProfiles: allowed doctor and all 5 deployment recovery
    //    actions, but sees zero workflows (all runs hidden as run.not-visible / omitted from list).
    let admin = auth
        .authenticate(&sign_token(
            &signer,
            "admin-client",
            "admin-sub",
            "coordinator:operate",
        ))
        .await
        .unwrap();
    admin.authorize_deployment(Action::Doctor).unwrap();
    for action in deployment_recovery_actions {
        admin.authorize_deployment(action).unwrap();
    }
    assert!(admin
        .authorized_workflows(Action::Status)
        .unwrap()
        .is_empty());
    assert!(admin
        .authorized_workflows(Action::Inspect)
        .unwrap()
        .is_empty());
    for action in run_recovery_actions {
        assert!(admin.authorized_workflows(action).unwrap().is_empty());
        assert_denied(
            admin.authorize(action, Some("flow-a")),
            "deployment admin cannot recover flow-a without workflow recoveryProfiles",
        );
    }
}

#[tokio::test]
async fn operator_not_in_workflow_operator_profiles_sees_nothing_even_in_single_workflow_deployment(
) {
    let mut runtime = document();
    let (root, signer) = setup_static_auth_runtime(&mut runtime);

    runtime["deployment"]["operatorProfiles"] = json!(["deployment-only-operator"]);
    runtime["deployment"]["recoveryProfiles"] = json!(["deployment-only-operator"]);
    runtime["deployment"]["workflows"]["delayed-follow-up"]["operatorProfiles"] = json!([]);
    runtime["deployment"]["workflows"]["delayed-follow-up"]["recoveryProfiles"] = json!([]);
    runtime["deployment"]["authentication"]["accessProfiles"]["deployment-only-operator"] = json!({
        "actsAs": "operator",
        "requesterClients": ["deploy-op-client"],
        "subjects": ["deploy-op-sub"],
        "requiredScopes": ["coordinator:operate"]
    });

    let path = root.path().join("runtime.yaml");
    fs::write(&path, serde_norway::to_string(&runtime).unwrap()).unwrap();
    let config = RuntimeConfig::load(&path).unwrap();
    assert_eq!(config.deployment.as_ref().unwrap().workflows.len(), 1);
    let auth = config
        .deployment
        .unwrap()
        .authenticator(&config.secret_providers, config.development.as_ref())
        .await
        .unwrap();

    let operator = auth
        .authenticate(&sign_token(
            &signer,
            "deploy-op-client",
            "deploy-op-sub",
            "coordinator:operate",
        ))
        .await
        .unwrap();
    assert_eq!(operator.acts_as(), ActsAs::Operator);
    operator.authorize_deployment(Action::Doctor).unwrap();
    // Even in a 1-workflow deployment, omitting the profile from the workflow's
    // operatorProfiles yields an empty visible workflow set (runs are hidden as
    // 404 run.not-visible and omitted from list).
    assert!(operator
        .authorized_workflows(Action::Status)
        .unwrap()
        .is_empty());
    assert!(operator
        .authorized_workflows(Action::Inspect)
        .unwrap()
        .is_empty());
    assert_denied(
        operator.authorize(Action::Status, Some("delayed-follow-up")),
        "unlisted operator has no visibility on the single workflow",
    );
    assert_denied(
        operator.authorize(Action::Inspect, Some("delayed-follow-up")),
        "unlisted operator cannot inspect the single workflow",
    );
}
