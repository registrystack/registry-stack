// SPDX-License-Identifier: Apache-2.0
use registry_coordinator::{
    definition::Definition,
    project,
    runtime::{RuntimeConfig, API_VERSION, KIND},
};
use serde_json::{json, Value};
use std::fs;
#[cfg(unix)]
use std::path::{Path, PathBuf};

const RUNTIME: &str =
    include_str!("../../../products/coordinator/examples/delayed-follow-up/runtime.yaml");
const CANARY: &str = "secret-config-value-never-print";
const SCHEDULING_RUNTIME: &str =
    include_str!("../../../products/coordinator/examples/deferred-appointment/runtime.yaml");
const APPROVED_CHECK_RUNTIME: &str =
    include_str!("../../../products/coordinator/examples/approved-record-check/runtime.yaml");
const REVIEW_RUNTIME: &str =
    include_str!("../../../products/coordinator/examples/reviewed-notice/runtime.yaml");

fn yaml_value(text: &str) -> std::result::Result<Value, registry_platform_yaml::Report> {
    document_value(text, API_VERSION, KIND)
}
fn document_value(
    text: &str,
    api_version: &str,
    kind: &str,
) -> std::result::Result<Value, registry_platform_yaml::Report> {
    use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
    let versions = [ApiVersion::current(api_version)];
    let format = FormatSpec {
        kind,
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &versions,
            retired_api_versions: &[],
        },
        removed_keys: &[],
    };
    Reader::new("fixture.yaml")
        .read(text.as_bytes(), &Expect::one(&format))
        .map(|document| document.to_json_value())
}

fn load(text: &str) -> registry_coordinator::Result<RuntimeConfig> {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("runtime.yaml");
    fs::write(&path, text).unwrap();
    RuntimeConfig::load(&path)
}
fn refused(text: &str) -> registry_coordinator::CoordinatorError {
    match load(text) {
        Ok(_) => panic!("configuration must refuse"),
        Err(error) => error,
    }
}

#[test]
fn runtime_load_accepts_v1_and_names_the_retired_runtime_header() {
    let current = "id.registrystack.org/formats/coordinator/runtime/v1";
    let retired = "id.registrystack.org/formats/coordinator/runtime/v1alpha1";
    assert_eq!(
        load(RUNTIME).unwrap().document().unwrap()["apiVersion"],
        current
    );

    let error = refused(&RUNTIME.replacen(
        &format!("apiVersion: {current}\n"),
        &format!("apiVersion: {retired}\n"),
        1,
    ));
    let finding = &error.diagnostics[0];
    assert_eq!(finding.code, "config.retired-api-version");
    assert_eq!(finding.path, "/apiVersion");
    assert!(finding.message.contains(&format!("`{retired}`")));
    assert!(finding.message.contains(&format!("`{current}`")));
}

#[cfg(unix)]
fn write_ownership_test_runtime(directory: &Path) -> PathBuf {
    let path = directory.join("runtime.yaml");
    fs::write(&path, RUNTIME).unwrap();
    path
}

#[cfg(unix)]
fn assert_unsafe_runtime(error: registry_coordinator::CoordinatorError) {
    let diagnostic = error
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "platform.runtime-config.unsafe-file")
        .expect("the ownership refusal is reported");
    assert!(diagnostic.message.contains("is writable by its group"));
    assert!(diagnostic.suggested_action.contains("chmod g-w "));
}

#[cfg(unix)]
#[test]
fn runtime_loader_ownership_accepts_an_owner_writable_file_in_a_private_directory() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let path = write_ownership_test_runtime(directory.path());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    RuntimeConfig::load(&path).expect("an owner-writable runtime in a private directory loads");
}

#[cfg(unix)]
#[test]
fn runtime_loader_ownership_refuses_a_group_writable_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let path = write_ownership_test_runtime(directory.path());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
    let result = RuntimeConfig::load(&path);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let error = match result {
        Ok(_) => panic!("a group-writable runtime is refused"),
        Err(error) => error,
    };
    assert_unsafe_runtime(error);
}

#[cfg(unix)]
#[test]
fn runtime_loader_ownership_refuses_a_group_writable_ancestor() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let writable = directory.path().join("writable");
    fs::create_dir(&writable).unwrap();
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o770)).unwrap();
    let path = write_ownership_test_runtime(&writable);
    let result = RuntimeConfig::load(&path);
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o700)).unwrap();

    let error = match result {
        Ok(_) => panic!("a runtime below a group-writable directory is refused"),
        Err(error) => error,
    };
    assert_unsafe_runtime(error);
}

fn state_key_versions(active: u32, versions: &[&str]) -> Value {
    let mut document: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
    document["deployment"]["activeStateKey"] = json!(active);
    document["deployment"]["stateKeys"] = Value::Object(
        versions
            .iter()
            .map(|version| {
                (
                    (*version).to_owned(),
                    json!({"keyRef":"secret:file/state-key"}),
                )
            })
            .collect(),
    );
    document
}

#[test]
fn removed_jwks_tag_names_the_shared_type_replacement_without_values() {
    let mut document = yaml_value(SCHEDULING_RUNTIME).unwrap();
    document["deployment"]["authentication"]["jwksSource"] = json!({"kind": CANARY});
    let error = refused(&document.to_string());
    let removed = error
        .diagnostics
        .iter()
        .find(|diagnostic| {
            diagnostic.code == "config.removed-key"
                && diagnostic.path == "/deployment/authentication/jwksSource/kind"
        })
        .expect("the removed member names its replacement beside the missing type");
    assert_eq!(removed.path, "/deployment/authentication/jwksSource/kind");
    assert!(removed
        .suggested_action
        .contains("deployment.authentication.issuers.ISSUER_ID.jwksSource.type"));
    assert!(!error.to_string().contains(CANARY));
    assert!(removed.source.as_ref().unwrap().line.is_some());
}

fn runtime_with_call_context() -> Value {
    let mut document = yaml_value(RUNTIME).unwrap();
    document["deployment"]["authentication"]["callContext"] = json!({
        "trustDomain": "https://session.example.test",
        "jwksSource": {"type": "static", "documentRef": "secret:file/session-public.json"}
    });
    document
}

#[test]
fn call_context_round_trips_offline_without_the_public_document() {
    let mut document = runtime_with_call_context();
    let keys = tempfile::tempdir().unwrap();
    document["secretProviders"]["file"]["root"] = json!(keys.path());
    let config = load(&serde_norway::to_string(&document).unwrap()).unwrap();
    assert_eq!(
        config.document().unwrap()["deployment"]["authentication"]["callContext"],
        document["deployment"]["authentication"]["callContext"]
    );
}

#[test]
fn call_context_stays_omitted_from_existing_runtime_documents() {
    let document = load(RUNTIME).unwrap().document().unwrap();
    assert!(document["deployment"]["authentication"]
        .get("callContext")
        .is_none());
}

#[test]
fn call_context_refuses_explicit_null_at_the_block() {
    let mut document = yaml_value(RUNTIME).unwrap();
    document["deployment"]["authentication"]["callContext"] = Value::Null;
    let error = refused(&serde_norway::to_string(&document).unwrap());
    assert!(error.diagnostics.iter().any(|d| {
        d.code == "config.null-value" && d.path == "/deployment/authentication/callContext"
    }));
}

#[test]
fn call_context_requires_an_enabled_file_provider_at_the_document_reference() {
    let mut document = runtime_with_call_context();
    document["secretProviders"] = json!({"environment": {}});
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("runtime.yaml");
    let text = serde_norway::to_string(&document).unwrap();
    fs::write(&path, &text).unwrap();
    let checked = RuntimeConfig::check_file(&path, false);
    let diagnostic = checked
        .diagnostics
        .iter()
        .find(|d| {
            d.severity == registry_platform_yaml::Severity::Error
                && d.path == "/deployment/authentication/callContext/jwksSource/documentRef"
        })
        .expect("missing file provider for the call context public document");
    let source = diagnostic.source.as_ref().unwrap();
    let line = text.lines().nth(source.line.unwrap() - 1).unwrap();
    assert_eq!(
        &line[source.column.unwrap() - 1..],
        "secret:file/session-public.json"
    );
    assert!(!diagnostic.suggested_action.is_empty());
}

#[test]
fn call_context_refuses_an_environment_document_reference() {
    let mut document = runtime_with_call_context();
    document["deployment"]["authentication"]["callContext"]["jwksSource"]["documentRef"] =
        json!("secret:env/SESSION_PUBLIC");
    let error = refused(&serde_norway::to_string(&document).unwrap());
    assert_eq!(
        error.field.as_deref(),
        Some("/deployment/authentication/callContext/jwksSource/documentRef")
    );
}

#[test]
fn call_context_refuses_a_non_static_source() {
    let mut document = runtime_with_call_context();
    document["deployment"]["authentication"]["callContext"]["jwksSource"]["type"] =
        json!("test-issuer");
    let error = refused(&serde_norway::to_string(&document).unwrap());
    assert_eq!(
        error.field.as_deref(),
        Some("/deployment/authentication/callContext/jwksSource/type")
    );
}

#[test]
fn access_profiles_and_the_issuer_client_rule_are_separate_members() {
    let original = yaml_value(SCHEDULING_RUNTIME).unwrap();
    let config = load(&original.to_string()).unwrap();
    let access = &config.deployment.as_ref().unwrap().authentication;
    assert!(access
        .access_profiles
        .contains_key(&registry_platform_yaml::LocalId::new("institution-producer").unwrap()));
    assert!(access
        .access_profiles
        .contains_key(&registry_platform_yaml::LocalId::new("institution-operator").unwrap()));
    let roundtrip = config.document().unwrap();
    assert!(roundtrip["deployment"]["authentication"]
        .get("allowedClients")
        .is_none());
    #[cfg(feature = "schema")]
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    #[cfg(feature = "schema")]
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    for value in [json!({}), json!([]), json!("unrestricted"), Value::Null] {
        let mut document = original.clone();
        document["deployment"]["authentication"]["accessProfiles"] = value;
        assert!(load(&document.to_string()).is_err());
        #[cfg(feature = "schema")]
        assert!(!validator.is_valid(&document));
    }
    let mut legacy = original.clone();
    legacy["deployment"]["authentication"]["allowedClients"] = json!(["institution-producer"]);
    let error = refused(&legacy.to_string());
    assert_eq!(
        error.field.as_deref(),
        Some("/deployment/authentication/allowedClients")
    );
    #[cfg(feature = "schema")]
    assert!(!validator.is_valid(&legacy));
    let mut duplicated = original;
    duplicated["deployment"]["authentication"]["accessProfiles"]["institution-producer"]
        ["clientId"] = json!(CANARY);
    let error = refused(&duplicated.to_string());
    assert_eq!(
        error.field.as_deref(),
        Some("/deployment/authentication/accessProfiles/institution-producer/clientId")
    );
    assert!(!error.to_string().contains(CANARY));
}

#[test]
fn requester_clients_keep_external_identity_grammar_and_profiles_use_local_ids() {
    let mut document = yaml_value(SCHEDULING_RUNTIME).unwrap();
    let client = "urn:client:institution.v1/producer~primary";
    let profile =
        &mut document["deployment"]["authentication"]["accessProfiles"]["institution-producer"];
    profile["requesterClients"] = json!([client]);
    let config = load(&document.to_string()).unwrap();
    let id = registry_platform_yaml::LocalId::new("institution-producer").unwrap();
    assert_eq!(
        config
            .deployment
            .as_ref()
            .unwrap()
            .authentication
            .access_profiles[&id]
            .requester_clients,
        [client]
    );
    let workflow_entry = document["deployment"]["workflows"]["deferred-appointment"].clone();
    document["deployment"]["workflows"]
        .as_object_mut()
        .unwrap()
        .insert("invalid.workflow".into(), workflow_entry);
    let error = refused(&document.to_string());
    let pointer = "/deployment/workflows/invalid.workflow";
    assert_eq!(error.field.as_deref(), Some(pointer));
    let diagnostic = error
        .diagnostics
        .iter()
        .find(|d| d.path == pointer)
        .unwrap();
    assert!(diagnostic.source.as_ref().unwrap().line.is_some());
    let duplicate = SCHEDULING_RUNTIME.replace(
        "      institution-producer:",
        "      institution-producer:\n        actsAs: requester\n        requesterClients: [institution-producer]\n        subjects: [institution-producer-service-account]\n        requiredScopes: [coordinator:start]\n      institution-producer:",
    );
    assert_eq!(refused(&duplicate).code, "yaml.duplicate-key");
}

#[test]
fn state_key_versions_refuse_zero_before_resolving_secrets() {
    for (active, versions) in [(0, vec!["0"]), (1, vec!["0", "1"])] {
        let error = refused(&state_key_versions(active, &versions).to_string());
        if active == 0 {
            assert_eq!(error.code, "config.out-of-range");
            assert_eq!(error.field.as_deref(), Some("/deployment/activeStateKey"));
        } else {
            assert_eq!(error.code, "coordinator.deployment.configuration");
            assert!(error
                .suggested_action
                .as_deref()
                .unwrap()
                .contains("nonzero"));
        }
    }
    for (active, versions) in [(1, vec!["1"]), (u32::MAX, vec!["1", "4294967295"])] {
        load(&state_key_versions(active, &versions).to_string()).unwrap();
    }
}

#[test]
fn state_keys_keep_nested_reference_shape_and_internal_versions() {
    let document = state_key_versions(1, &["1"]);
    let config = load(&document.to_string()).unwrap();
    assert_eq!(
        config.deployment.as_ref().unwrap().state_keys["1"].as_str(),
        "secret:file/state-key"
    );
    assert_eq!(
        config.document().unwrap()["deployment"]["stateKeys"],
        document["deployment"]["stateKeys"]
    );
    for value in [
        json!({"1":"secret:file/state-key"}),
        json!({"1":{"keyRef":null}}),
        json!({"1":{"keyRef":"secret:file/state-key","ignored":true}}),
    ] {
        let mut wrong = document.clone();
        wrong["deployment"]["stateKeys"] = value;
        assert!(load(&wrong.to_string()).is_err());
    }
}

#[cfg(feature = "schema")]
#[test]
fn state_key_versions_schema_refuses_active_and_retained_zero() {
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    for (active, versions) in [(0, vec!["0"]), (1, vec!["0", "1"])] {
        assert!(!validator.is_valid(&state_key_versions(active, &versions)));
    }
    for (active, versions) in [(1, vec!["1"]), (u32::MAX, vec!["1", "4294967295"])] {
        assert!(validator.is_valid(&state_key_versions(active, &versions)));
    }
}

#[test]
fn scope_lists_match_the_provider_constructor_offline() {
    for observation in [false, true] {
        let original: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
        let member = if observation {
            "observationAuthorization"
        } else {
            "authorization"
        };
        let field = if observation {
            "/connections/bookings/observationAuthorization/scopes"
        } else {
            "/connections/bookings/authorization/scopes"
        };
        for (scopes, reason) in [
            (
                vec![CANARY.to_owned(), CANARY.to_owned()],
                "must not repeat a value",
            ),
            (
                (0..33).map(|i| format!("scope:{i}")).collect(),
                "at most 32 values",
            ),
            (vec!["a".repeat(257)], "1..=256 byte RFC 6749 scope-tokens"),
        ] {
            let mut document = original.clone();
            document["connections"]["bookings"][member]["scopes"] = json!(scopes);
            let error = refused(&document.to_string());
            if reason == "must not repeat a value" {
                assert_eq!(error.code, "config.duplicate-item");
                assert!(error.field.as_deref().unwrap().starts_with(field));
                assert!(!error.suggested_action.as_deref().unwrap().is_empty());
            } else {
                assert_eq!(error.code, "coordinator.runtime-config.refused");
                assert_eq!(error.field.as_deref(), Some(field));
                assert!(error.suggested_action.as_deref().unwrap().contains(reason));
            }
            assert!(!error.to_string().contains(CANARY));
        }
        for scopes in [
            (0..32).map(|i| format!("scope:{i}")).collect::<Vec<_>>(),
            vec!["a".repeat(256)],
            // Sixteen distinct tokens plus separators exactly fill the wire bound.
            (0..16)
                .map(|i| format!("{i:x}{}", "a".repeat(if i == 15 { 255 } else { 254 })))
                .collect(),
        ] {
            let mut document = original.clone();
            document["connections"]["bookings"][member]["scopes"] = json!(scopes);
            assert!(load(&document.to_string()).is_ok());
        }
    }
}

#[test]
fn breg_profiles_match_the_record_options_constructor_offline() {
    let original: Value = yaml_value(RUNTIME).unwrap();
    for profile in [
        CANARY.to_uppercase(),
        "a".repeat(129),
        "9reader".into(),
        "reader/control".into(),
    ] {
        let mut document = original.clone();
        document["connections"]["applications"]["profile"] = json!(profile);
        let error = refused(&document.to_string());
        assert_eq!(
            error.field.as_deref(),
            Some("/connections/applications/profile")
        );
        assert!(!error.to_string().contains(CANARY));
    }
    for profile in ["a".repeat(128), "_reader-1.2".into()] {
        let mut document = original.clone();
        document["connections"]["applications"]["profile"] = json!(profile);
        assert!(load(&document.to_string()).is_ok());
    }
}

#[test]
fn service_base_paths_match_clients_without_restricting_token_endpoints() {
    let original: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
    for task in [false, true] {
        let mut document = original.clone();
        let binding = &mut document["connections"]["bookings"];
        let base = if task {
            &mut binding["authorization"]["taskAuthority"]["baseUrl"]
        } else {
            &mut binding["baseUrl"]
        };
        *base = json!("https://example.invalid/api//v1");
        let error = refused(&document.to_string());
        assert_eq!(
            error.field.as_deref(),
            Some(if task {
                "/connections/bookings/authorization/taskAuthority/baseUrl"
            } else {
                "/connections/bookings/baseUrl"
            })
        );
        let binding = &mut document["connections"]["bookings"];
        let base = if task {
            &mut binding["authorization"]["taskAuthority"]["baseUrl"]
        } else {
            &mut binding["baseUrl"]
        };
        *base = json!("https://example.invalid/api/v1/");
        binding["authorization"]["tokenEndpoint"] = json!("https://example.invalid/api//token");
        binding["observationAuthorization"]["tokenEndpoint"] =
            json!("https://example.invalid/api//token");
        assert!(load(&document.to_string()).is_ok());
    }
}

#[test]
fn runtime_secret_references_refuse_environment_substitution() {
    let error = refused(&RUNTIME.replace("secret:file/client-key", &format!("${{{CANARY}}}")));
    assert_eq!(error.code, "config.substitution-not-allowed");
    assert!(error.field.as_deref().unwrap().ends_with("signingKeyRef"));
    assert!(!error.to_string().contains(CANARY));
}

#[test]
fn runtime_loader_checks_envelope_unknown_duplicate_and_tagged_fields() {
    for (index, text) in [
        RUNTIME.replace(API_VERSION, "wrong"),
        RUNTIME.replace(KIND, "wrong"),
        RUNTIME.replace(
            "namespace: coordinator_demo",
            "namespace: coordinator_demo\nnamespace: coordinator_other",
        ),
        RUNTIME.replace(
            "namespace: coordinator_demo",
            "namespace: !tag coordinator_demo",
        ),
        RUNTIME.replace(
            "namespace: coordinator_demo",
            "namespace: coordinator_demo\nunknown: true",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(load(&text).is_err(), "refusal case {index}");
    }
}

#[test]
fn runtime_fields_and_binding_errors_name_the_fix_without_values() {
    let error =
        refused(&RUNTIME.replace("http://127.0.0.1:8100", &format!("http://{CANARY}.invalid")));
    assert_eq!(
        error.field.as_deref(),
        Some("/connections/applications/baseUrl")
    );
    assert!(!error.to_string().contains(CANARY));
    assert!(error
        .suggested_action
        .as_deref()
        .unwrap()
        .contains("loopback"));
    let config = load(&RUNTIME.replace("  applications:\n", "  wrong-name:\n")).unwrap();
    let root = tempfile::tempdir().unwrap();
    project::init(&root.path().join("flow"), None).unwrap();
    let definition = Definition::load(&root.path().join("flow")).unwrap();
    let error = config.validate_workflow(&definition.workflow).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("/connections/applications"));
}

#[test]
fn runtime_authorization_syntax_is_checked_offline_without_values() {
    let original: Value = yaml_value(RUNTIME).unwrap();
    for (member, value, field) in [
        ("resource", json!(format!("invalid {CANARY}")), "resource"),
        ("scopes", json!([]), "scopes"),
        ("scopes", json!([format!("invalid {CANARY}")]), "scopes[0]"),
        ("clientId", json!("  "), "clientId"),
        (
            "clientAssertionAudience",
            json!("  "),
            "clientAssertionAudience",
        ),
        (
            "clientAssertionAudience",
            json!(format!("urn:example:audience#{CANARY}")),
            "clientAssertionAudience",
        ),
        (
            "taskAuthority",
            json!({"baseUrl":"http://127.0.0.1:8200","issuer":"https://casework.local.example",
            "subject":"synthetic-agent","exchangeAudience":"urn:example:applications", "bootstrapResource":format!("invalid {CANARY}")}),
            "taskAuthority.bootstrapResource",
        ),
    ] {
        let mut document = original.clone();
        document["connections"]["applications"]["authorization"][member] = value;
        let error = refused(&serde_norway::to_string(&document).unwrap());
        assert_eq!(
            error.field.as_deref(),
            Some(
                format!(
                    "/connections/applications/authorization/{}",
                    field.replace(['.', '['], "/").replace(']', "")
                )
                .as_str()
            )
        );
        assert!(!error.to_string().contains(CANARY));
        assert!(error.suggested_action.is_some());
    }
}

#[test]
fn task_authority_control_characters_are_refused_offline_without_values() {
    let scheduling: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
    for (runtime, connection) in [(RUNTIME, "applications"), (SCHEDULING_RUNTIME, "bookings")] {
        let mut original: Value = yaml_value(runtime).unwrap();
        original["connections"][connection]["authorization"]["taskAuthority"] =
            scheduling["connections"]["bookings"]["authorization"]["taskAuthority"].clone();
        for control in ['\n', '\0', '\u{7f}', '\u{85}', '\u{9f}'] {
            let mut document = original.clone();
            document["connections"][connection]["authorization"]["taskAuthority"]["subject"] =
                json!(format!("agent{control}{CANARY}"));
            let error = refused(&serde_norway::to_string(&document).unwrap());
            assert!(matches!(
                error.code.as_str(),
                "config.invalid-value" | "yaml.control-character"
            ));
            if error.code == "config.invalid-value" {
                assert_eq!(
                    error.field.as_deref(),
                    Some(
                        format!("/connections/{connection}/authorization/taskAuthority/subject")
                            .as_str()
                    )
                );
            } else {
                let source = error.diagnostics[0].source.as_ref().unwrap();
                assert!(source.line.is_some() && source.column.is_some());
            }
            assert!(!error.to_string().contains(CANARY));
            assert!(error.suggested_action.is_some());
        }
        // Shared exchange context permits non-control Unicode identity text.
        original["connections"][connection]["authorization"]["taskAuthority"]["subject"] =
            json!("agent-日本語");
        load(&serde_norway::to_string(&original).unwrap()).unwrap();
    }
}

#[test]
fn task_bound_scheduling_requires_non_task_observation_authorization_offline() {
    let original: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
    load(SCHEDULING_RUNTIME).unwrap();
    let mut missing = original.clone();
    missing["connections"]["bookings"]
        .as_object_mut()
        .unwrap()
        .remove("observationAuthorization");
    let error = refused(&serde_norway::to_string(&missing).unwrap());
    assert_eq!(
        error.field.as_deref(),
        Some("/connections/bookings/observationAuthorization")
    );
    assert!(error
        .suggested_action
        .as_deref()
        .unwrap()
        .contains("original grant expires"));
    for (member, value) in [
        (
            "taskAuthority",
            original["connections"]["bookings"]["authorization"]["taskAuthority"].clone(),
        ),
        ("clientId", json!(CANARY)),
        ("resource", json!("urn:example:different-resource")),
        ("tokenEndpoint", json!("https://other-issuer.example/token")),
        (
            "clientAssertionAudience",
            json!("https://other-issuer.example"),
        ),
        ("scopes", json!([])),
    ] {
        let mut document = original.clone();
        document["connections"]["bookings"]["observationAuthorization"][member] = value;
        let error = refused(&serde_norway::to_string(&document).unwrap());
        assert_eq!(
            error.field.as_deref(),
            Some(if member == "scopes" {
                "/connections/bookings/observationAuthorization/scopes"
            } else {
                "/connections/bookings/observationAuthorization"
            })
        );
        assert!(!error.to_string().contains(CANARY));
    }
    // Catalogue reads remain valid without any task or observation authority.
    missing["connections"]["bookings"]["authorization"]
        .as_object_mut()
        .unwrap()
        .remove("taskAuthority");
    load(&serde_norway::to_string(&missing).unwrap()).unwrap();
}

#[test]
fn ignored_observation_authority_is_refused_for_other_connection_modes() {
    let scheduling: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
    let mut ordinary_scheduling = scheduling.clone();
    ordinary_scheduling["connections"]["bookings"]["authorization"]
        .as_object_mut()
        .unwrap()
        .remove("taskAuthority");
    let mut cases = vec![(ordinary_scheduling, "bookings".to_string())];
    let ordinary: Value = yaml_value(RUNTIME).unwrap();
    for name in ["applications", "notices"] {
        let mut doc = ordinary.clone();
        // Even a matching ordinary credential would be ignored by these adapters.
        doc["connections"][name]["observationAuthorization"] =
            doc["connections"][name]["authorization"].clone();
        doc["connections"][name]["observationAuthorization"]["clientId"] = json!(CANARY);
        cases.push((doc, name.into()));
    }
    let mut task_breg = ordinary.clone();
    task_breg["connections"]["applications"]["authorization"]["taskAuthority"] =
        scheduling["connections"]["bookings"]["authorization"]["taskAuthority"].clone();
    task_breg["connections"]["applications"]["observationAuthorization"] =
        ordinary["connections"]["applications"]["authorization"].clone();
    cases.push((task_breg, "applications".into()));
    for (doc, name) in cases {
        let error = refused(&serde_norway::to_string(&doc).unwrap());
        assert_eq!(
            error.field.as_deref(),
            Some(format!("/connections/{name}/observationAuthorization").as_str())
        );
        assert!(
            error.code == "config.unknown-key"
                || error
                    .suggested_action
                    .as_deref()
                    .unwrap()
                    .contains("remove observationAuthorization")
        );
        assert!(!error.to_string().contains(CANARY));
    }
    load(SCHEDULING_RUNTIME).unwrap();
    load(RUNTIME).unwrap();
}

/// RFC 10070 section 4: a client assertion names the authorization server's
/// issuer identifier as its audience. Every connection credential states that
/// identifier, and a credential without one is refused when the configuration
/// is read.
#[test]
fn every_connection_credential_states_its_client_assertion_audience() {
    #[cfg(feature = "schema")]
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    #[cfg(feature = "schema")]
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    for (text, connection, member) in [
        (RUNTIME, "applications", "authorization"),
        (RUNTIME, "notices", "authorization"),
        (SCHEDULING_RUNTIME, "bookings", "authorization"),
        (SCHEDULING_RUNTIME, "bookings", "observationAuthorization"),
    ] {
        let field = format!("/connections/{connection}/{member}");
        let mut document: Value = yaml_value(text).unwrap();
        #[cfg(feature = "schema")]
        assert!(validator.is_valid(&document), "{field}");
        document["connections"][connection][member]
            .as_object_mut()
            .unwrap()
            .remove("clientAssertionAudience")
            .expect("the example states the audience");
        let error = refused(&serde_norway::to_string(&document).unwrap());
        assert_eq!(error.code, "config.missing-key", "{field}");
        assert_eq!(error.field.as_deref(), Some(field.as_str()));
        assert!(
            error.message.contains("clientAssertionAudience"),
            "{}",
            error.message
        );
        #[cfg(feature = "schema")]
        assert!(!validator.is_valid(&document), "{field}");
    }
}

#[test]
fn binding_identity_never_resolves_secrets_and_pins_audience_and_task_authority() {
    let mut config = load(RUNTIME).unwrap();
    let document = config.document().unwrap();
    assert_eq!(document["apiVersion"], API_VERSION);
    assert_eq!(document["kind"], KIND);
    let restored = load(&serde_norway::to_string(&document).unwrap()).unwrap();
    assert_eq!(
        config.binding_digest().unwrap(),
        restored.binding_digest().unwrap()
    );
    let digest = config.binding_digest().unwrap();
    config
        .connections
        .get_mut("applications")
        .unwrap()
        .authorization_mut()
        .unwrap()
        .signing_key_ref =
        registry_platform_config::SecretReference::parse("secret:file/another-unavailable-key")
            .unwrap();
    assert_eq!(digest, config.binding_digest().unwrap());
    let audience = config.connections["applications"]
        .authorization()
        .unwrap()
        .client_assertion_audience
        .clone();
    config
        .connections
        .get_mut("applications")
        .unwrap()
        .authorization_mut()
        .unwrap()
        .client_assertion_audience = "https://another-issuer.example.org".into();
    assert_ne!(digest, config.binding_digest().unwrap());
    config
        .connections
        .get_mut("applications")
        .unwrap()
        .authorization_mut()
        .unwrap()
        .client_assertion_audience = audience;
    assert_eq!(digest, config.binding_digest().unwrap());
    config
        .connections
        .get_mut("applications")
        .unwrap()
        .authorization_mut()
        .unwrap()
        .task_authority = Some(registry_coordinator::runtime::TaskAuthorityConfig {
        base_url: "http://127.0.0.1:8200".parse().unwrap(),
        issuer: "urn:example:casework".into(),
        subject: "synthetic-agent".into(),
        exchange_audience: "urn:example:exchange".into(),
        bootstrap_resource: "urn:example:casework".into(),
    });
    let task = config.binding_digest().unwrap();
    assert_ne!(digest, task);
    config
        .connections
        .get_mut("applications")
        .unwrap()
        .authorization_mut()
        .unwrap()
        .task_authority
        .as_mut()
        .unwrap()
        .subject = "another-agent".into();
    assert_ne!(task, config.binding_digest().unwrap());
    config
        .connections
        .get_mut("notices")
        .unwrap()
        .authorization_mut()
        .unwrap()
        .task_authority = config.connections["applications"]
        .authorization()
        .unwrap()
        .task_authority
        .clone();
    assert!(config.binding_digest().is_err());
}

#[test]
fn init_writes_an_offline_checkable_project_and_never_overwrites() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("flow");
    project::init(&path, None).unwrap();
    let mut names = fs::read_dir(&path)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        [
            ".gitignore",
            "dev-journeys.yaml",
            "dev.yaml",
            "fixtures",
            "functions.rhai",
            "procedure.bpmn",
            "runtime.yaml",
            "service.yaml",
            "workflow.yaml"
        ]
    );
    let config = RuntimeConfig::load(&path.canonicalize().unwrap().join("runtime.yaml")).unwrap();
    let definition = Definition::load(&path).unwrap();
    config.validate_workflow(&definition.workflow).unwrap();
    let explanation = definition.explain().unwrap();
    assert_eq!(explanation["workflowRevision"], definition.digest);
    assert!(explanation["operations"].is_object());
    assert!(explanation["transforms"].is_object());
    assert_eq!(explanation["steps"].as_array().unwrap().len(), 6);
    assert_eq!(explanation["limits"]["operations"], 100000);
    fs::write(path.join("functions.rhai"), CANARY).unwrap();
    assert!(project::init(&path, None).is_err());
    assert_eq!(
        fs::read_to_string(path.join("functions.rhai")).unwrap(),
        CANARY
    );
}

#[cfg(feature = "schema")]
#[test]
fn generated_runtime_schema_matches_examples_and_shared_blocks() {
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    let config: Value = yaml_value(RUNTIME).unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    assert!(validator.is_valid(&config));
    let single_flow: Value = yaml_value(include_str!(
        "../../../products/coordinator/examples/single-flow-runtime.yaml"
    ))
    .unwrap();
    assert!(validator.is_valid(&single_flow));
    assert!(validator.is_valid(&yaml_value(REVIEW_RUNTIME).unwrap()));
    let mut scheduling: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
    assert!(validator.is_valid(&scheduling));
    scheduling["connections"]["bookings"]
        .as_object_mut()
        .unwrap()
        .remove("observationAuthorization");
    assert!(!validator.is_valid(&scheduling));
    scheduling["connections"]["bookings"]["observationAuthorization"] = Value::Null;
    assert!(!validator.is_valid(&scheduling));
    scheduling["connections"]["bookings"]["authorization"]
        .as_object_mut()
        .unwrap()
        .remove("taskAuthority");
    scheduling["connections"]["bookings"]
        .as_object_mut()
        .unwrap()
        .remove("observationAuthorization");
    assert!(validator.is_valid(&scheduling));
    let original_scheduling: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
    scheduling["connections"]["bookings"]["observationAuthorization"] =
        original_scheduling["connections"]["bookings"]["observationAuthorization"].clone();
    assert!(
        !validator.is_valid(&scheduling),
        "ordinary Scheduling must not accept ignored observation authority"
    );
    for name in ["applications", "notices"] {
        let mut invalid = config.clone();
        invalid["connections"][name]["observationAuthorization"] =
            original_scheduling["connections"]["bookings"]["observationAuthorization"].clone();
        assert!(!validator.is_valid(&invalid));
    }
    let canonical: Value =
        serde_json::from_str(&registry_platform_config::schema::shared_blocks_document().unwrap())
            .unwrap();
    for block in [
        "SecretProvidersConfig",
        "FileSecretProviderConfig",
        "EnvironmentSecretProviderConfig",
    ] {
        assert_eq!(schema["$defs"][block], canonical["$defs"][block]);
    }
    let mut wrong = config;
    wrong["kind"] = json!("wrong");
    assert!(!validator.is_valid(&wrong));
}

#[test]
fn appointment_workflow_refuses_ordinary_authority_before_admission_or_activation() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("workflow.yaml"),
        include_str!("../../../products/coordinator/examples/deferred-appointment/workflow.yaml"),
    )
    .unwrap();
    fs::write(
        root.path().join("procedure.bpmn"),
        include_str!("../../../products/coordinator/examples/deferred-appointment/procedure.bpmn"),
    )
    .unwrap();
    fs::write(
        root.path().join("functions.rhai"),
        include_str!("../../../products/coordinator/examples/deferred-appointment/functions.rhai"),
    )
    .unwrap();
    let definition = Definition::load(root.path()).unwrap();
    let mut config = load(SCHEDULING_RUNTIME).unwrap();
    config.validate_workflow(&definition.workflow).unwrap();
    config
        .connections
        .get_mut("bookings")
        .unwrap()
        .authorization_mut()
        .unwrap()
        .task_authority = None;
    let registry_coordinator::runtime::ConnectionConfig::Scheduling(binding) =
        config.connections.get_mut("bookings").unwrap()
    else {
        panic!("scheduling connection")
    };
    binding.observation_authorization = None;
    config.validate().unwrap();
    let error = config.validate_workflow(&definition.workflow).unwrap_err();
    assert_eq!(error.code, "workflow-binding");
    assert_eq!(error.file.as_deref().unwrap().as_os_str(), "runtime.yaml");
    assert_eq!(
        error.field.as_deref(),
        Some("/connections/bookings/authorization/taskAuthority")
    );
    assert!(error
        .suggested_action
        .as_deref()
        .unwrap()
        .contains("connections.bookings.authorization.taskAuthority"));
    assert!(config.binding_digest_for(&definition.workflow).is_err());
    let mut read_only: Value = document_value(
        include_str!("../../../products/coordinator/examples/deferred-appointment/workflow.yaml"),
        registry_coordinator::authoring::API_VERSION,
        registry_coordinator::authoring::KIND,
    )
    .unwrap();
    read_only.as_object_mut().unwrap().remove("transforms");
    read_only["operations"]
        .as_object_mut()
        .unwrap()
        .retain(|name, _| name == "catalogue-read-scheduling");
    read_only["workflow"]["bindings"]
        .as_object_mut()
        .unwrap()
        .retain(|name, _| matches!(name.as_str(), "metadata" | "skipped"));
    read_only["workflow"]["outcomes"]
        .as_object_mut()
        .unwrap()
        .retain(|name, _| name == "no-current-eligibility");
    fs::write(
        root.path().join("workflow.yaml"),
        serde_norway::to_string(&read_only).unwrap(),
    )
    .unwrap();
    fs::write(
        root.path().join("procedure.bpmn"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="https://id.registrystack.org/formats/coordinator/procedure/v1">
  <bpmn:process id="deferred-appointment" isExecutable="true">
    <bpmn:startEvent id="Start"><bpmn:outgoing>Flow_1</bpmn:outgoing></bpmn:startEvent>
    <bpmn:serviceTask id="metadata"><bpmn:incoming>Flow_1</bpmn:incoming><bpmn:outgoing>Flow_2</bpmn:outgoing></bpmn:serviceTask>
    <bpmn:endEvent id="skipped"><bpmn:incoming>Flow_2</bpmn:incoming></bpmn:endEvent>
    <bpmn:sequenceFlow id="Flow_1" sourceRef="Start" targetRef="metadata"/>
    <bpmn:sequenceFlow id="Flow_2" sourceRef="metadata" targetRef="skipped"/>
  </bpmn:process>
</bpmn:definitions>
"#,
    )
    .unwrap();
    let read_only = Definition::load(root.path()).unwrap();
    config.validate_workflow(&read_only.workflow).unwrap();
}

#[test]
fn party_read_refuses_task_authority() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("procedure.bpmn"),
        include_str!("../../../products/coordinator/examples/approved-record-check/procedure.bpmn"),
    )
    .unwrap();
    let config = load(APPROVED_CHECK_RUNTIME).unwrap();
    let mut project = document_value(
        include_str!("../../../products/coordinator/examples/approved-record-check/workflow.yaml"),
        registry_coordinator::authoring::API_VERSION,
        registry_coordinator::authoring::KIND,
    )
    .unwrap();
    let read = |project: &mut Value, call_as: &str| {
        project["workflow"]["bindings"]["read"]["as"] = json!(call_as);
        fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
        Definition::load(root.path()).unwrap()
    };
    let service = read(&mut project, "service");
    config.validate_workflow(&service.workflow).unwrap();
    config.binding_digest_for(&service.workflow).unwrap();

    project["workflow"]["actingFor"] = json!({"type":"starter","party":{"input":"/recordId"}});
    let party = read(&mut project, "party");
    let error = config.validate_workflow(&party.workflow).unwrap_err();
    assert_eq!(error.code, "coordinator.acting-for.unsupported-operation");
    assert_eq!(error.file.as_deref().unwrap().as_os_str(), "workflow.yaml");
    assert_eq!(error.field.as_deref(), Some("/workflow/bindings/read/as"));
    let related = &error.diagnostics[0].related[0];
    assert_eq!(related.file, "runtime.yaml");
    assert_eq!(
        related.path,
        "/connections/source/authorization/taskAuthority"
    );
    assert!(error
        .suggested_action
        .as_deref()
        .unwrap()
        .contains("BReg service connection without taskAuthority"));
    assert_eq!(
        config.binding_digest_for(&party.workflow).unwrap_err().code,
        error.code
    );
}

#[test]
fn party_lookup_refuses_task_authority_before_the_service_profile_check() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("procedure.bpmn"),
        include_str!("../../../products/coordinator/examples/record-lookup/procedure.bpmn"),
    )
    .unwrap();
    let mut project = document_value(
        include_str!("../../../products/coordinator/examples/record-lookup/workflow.yaml"),
        registry_coordinator::authoring::API_VERSION,
        registry_coordinator::authoring::KIND,
    )
    .unwrap();
    project["workflow"]["actingFor"] = json!({"type":"context"});
    project["workflow"]["bindings"]["lookup"]["as"] = json!("party");
    fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
    let definition = Definition::load(root.path()).unwrap();
    let mut runtime = yaml_value(include_str!(
        "../../../products/coordinator/examples/record-lookup/runtime.yaml"
    ))
    .unwrap();
    load(&runtime.to_string())
        .unwrap()
        .validate_workflow(&definition.workflow)
        .unwrap();

    runtime["connections"]["register"]["authorization"]["taskAuthority"] =
        yaml_value(APPROVED_CHECK_RUNTIME).unwrap()["connections"]["source"]["authorization"]
            ["taskAuthority"]
            .clone();
    let config = load(&runtime.to_string()).unwrap();
    let error = config.validate_workflow(&definition.workflow).unwrap_err();
    assert_eq!(error.code, "coordinator.acting-for.unsupported-operation");
    assert_eq!(error.field.as_deref(), Some("/workflow/bindings/lookup/as"));
}

#[test]
fn breg_actions_refuse_task_grant_only_bindings_before_admission() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/governed-action-follow-up");
    let definition = Definition::load(&root).unwrap();
    let mut config = load(include_str!(
        "../../../products/coordinator/examples/governed-action-follow-up/runtime.yaml"
    ))
    .unwrap();
    let task_config = load(SCHEDULING_RUNTIME).unwrap();
    let authority = task_config.connections["bookings"]
        .authorization()
        .unwrap()
        .task_authority
        .clone();
    config.validate_workflow(&definition.workflow).unwrap();
    config
        .connections
        .get_mut("applications")
        .unwrap()
        .authorization_mut()
        .unwrap()
        .task_authority = authority;
    let error = config.validate_workflow(&definition.workflow).unwrap_err();
    assert_eq!(error.code, "workflow-binding");
    assert_eq!(
        error.field.as_deref(),
        Some("/connections/applications/authorization/taskAuthority")
    );
    assert!(config.binding_digest_for(&definition.workflow).is_err());
}

#[test]
fn deployment_workflow_keys_use_the_local_id_grammar() {
    let original: Value = yaml_value(include_str!(
        "../../../products/coordinator/examples/single-flow-runtime.yaml"
    ))
    .unwrap();
    let entry = original["deployment"]["workflows"]["delayed-follow-up"].clone();
    for invalid in [
        format!("flow.{CANARY}"),
        format!("flow\n{CANARY}"),
        format!("flow\0{CANARY}"),
        "日本語".into(),
        "Upper_flow".into(),
        "a".repeat(65),
    ] {
        let mut document = original.clone();
        document["deployment"]["workflows"] = json!({ invalid.clone(): entry.clone() });
        let error = refused(&serde_norway::to_string(&document).unwrap());
        assert!(
            matches!(
                error.code.as_str(),
                "config.invalid-value" | "yaml.control-character"
            ),
            "{invalid:?}: {}",
            error.code
        );
        // Map keys appear in the JSON Pointer path; message and suggested action stay value-free.
        assert!(!error.message.contains(CANARY));
        assert!(!error
            .suggested_action
            .as_deref()
            .unwrap_or("")
            .contains(CANARY));
    }
    let mut document = original;
    document["deployment"]["workflows"] = json!({
        "a".repeat(64): entry.clone(),
        "retained_flow-1": {
            "package": {
                "root": "/opt/registry-coordinator/retained",
                "expectedDigest": format!("sha256:{}", "1".repeat(64))
            },
            "startingProfiles": ["institution-producer"],
            "operatorProfiles": ["institution-operator"],
            "recoveryProfiles": ["institution-operator"]
        }
    });
    load(&serde_norway::to_string(&document).unwrap()).unwrap();
}

/// Every caller policy lists the exact token subjects it admits. Subjects are
/// compared as the issuer writes them, so UUIDs and email addresses stay
/// valid, and the list has no unrestricted form.
#[test]
fn caller_policies_list_the_exact_subjects_they_admit() {
    let original: Value = yaml_value(SINGLE_FLOW).unwrap();
    #[cfg(feature = "schema")]
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    #[cfg(feature = "schema")]
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let with_subjects = |policy: &str, subjects: Option<Value>| {
        let mut document = original.clone();
        let entry = &mut document["deployment"]["authentication"]["accessProfiles"][policy];
        match subjects {
            Some(subjects) => entry["subjects"] = subjects,
            None => {
                entry.as_object_mut().unwrap().remove("subjects");
            }
        }
        document
    };

    let listed = json!([
        "5f0c8d2e-3b1a-4c7d-9e6f-1a2b3c4d5e6f",
        "producer-service@issuer.example.org",
        "é".repeat(256),
    ]);
    for policy in ["institution-producer", "institution-operator"] {
        let accepted = with_subjects(policy, Some(listed.clone()));
        let config = load(&serde_norway::to_string(&accepted).unwrap()).unwrap();
        assert_eq!(
            config.document().unwrap()["deployment"]["authentication"]["accessProfiles"][policy]
                ["subjects"],
            listed,
            "{policy}"
        );
        #[cfg(feature = "schema")]
        assert!(validator.is_valid(&accepted), "{policy}");
    }

    for policy in ["institution-producer", "institution-operator"] {
        let field = format!("/deployment/authentication/accessProfiles/{policy}");

        // Omitting the list fails closed.
        let missing = with_subjects(policy, None);
        let error = refused(&serde_norway::to_string(&missing).unwrap());
        assert_eq!(error.code, "config.missing-key", "{policy}");
        assert_eq!(error.field.as_deref(), Some(field.as_str()), "{policy}");
        #[cfg(feature = "schema")]
        assert!(!validator.is_valid(&missing), "{policy}");

        // An empty or oversized list is refused, and the advice says why no
        // unrestricted form exists.
        for subjects in [
            json!([]),
            json!((0..65).map(|i| format!("subject-{i}")).collect::<Vec<_>>()),
        ] {
            let document = with_subjects(policy, Some(subjects.clone()));
            let error = refused(&serde_norway::to_string(&document).unwrap());
            assert_eq!(error.code, "coordinator.access.configuration", "{subjects}");
            assert_eq!(
                error.field.as_deref(),
                Some(format!("{field}/subjects").as_str()),
                "{subjects}"
            );
            let advice = error.suggested_action.as_deref().unwrap();
            assert!(advice.contains("one to sixty-four"), "{advice}");
            assert!(advice.contains("no unrestricted form"), "{advice}");
            #[cfg(feature = "schema")]
            assert!(!validator.is_valid(&document), "{subjects}");
        }

        // A repeated subject is a duplicate set item.
        let duplicate = with_subjects(policy, Some(json!([CANARY, CANARY])));
        let error = refused(&serde_norway::to_string(&duplicate).unwrap());
        assert_eq!(error.code, "config.duplicate-item", "{policy}");
        assert!(error
            .field
            .as_deref()
            .unwrap()
            .starts_with(&format!("{field}/subjects")));
        assert!(!error.to_string().contains(CANARY));
        #[cfg(feature = "schema")]
        assert!(!validator.is_valid(&duplicate), "{policy}");

        // A subject longer than 512 bytes could never match an admitted token.
        for overlong in ["a".repeat(513), format!("{CANARY}{}", "é".repeat(250))] {
            let document = with_subjects(policy, Some(json!(["listed", overlong])));
            let error = refused(&serde_norway::to_string(&document).unwrap());
            assert!(
                matches!(
                    error.code.as_str(),
                    "config.invalid-value" | "coordinator.access.configuration"
                ),
                "{}",
                error.code
            );
            assert_eq!(
                error.field.as_deref(),
                Some(format!("{field}/subjects/1").as_str())
            );
            if error.code == "coordinator.access.configuration" {
                let advice = error.suggested_action.as_deref().unwrap();
                assert!(advice.contains("512 bytes"), "{advice}");
            }
            assert!(!error.to_string().contains(CANARY));
        }

        // Control characters are refused before admission sees them.
        for control in ['\t', '\n', '\0', '\u{7f}', '\u{85}'] {
            let document = with_subjects(policy, Some(json!([format!("a{control}{CANARY}")])));
            let error = refused(&serde_norway::to_string(&document).unwrap());
            assert!(
                matches!(
                    error.code.as_str(),
                    "config.invalid-value" | "yaml.control-character"
                ),
                "{}",
                error.code
            );
            if error.code == "config.invalid-value" {
                assert_eq!(
                    error.field.as_deref(),
                    Some(format!("{field}/subjects/0").as_str())
                );
            } else {
                let source = error.diagnostics[0].source.as_ref().unwrap();
                assert!(source.line.is_some() && source.column.is_some());
            }
            assert!(!error.to_string().contains(CANARY));
        }
    }
}

#[test]
fn removed_access_profile_and_package_keys_report_their_replacements() {
    let original: Value = yaml_value(SINGLE_FLOW).unwrap();
    for (mutate, pointer, replacement_hint) in [
        (
            Box::new(|doc: &mut Value| {
                doc["deployment"]["authentication"]["accessProfiles"]["institution-producer"]
                    ["workflows"] = json!(["delayed-follow-up"]);
            }) as Box<dyn Fn(&mut Value)>,
            "/deployment/authentication/accessProfiles/institution-producer/workflows",
            "startingProfiles",
        ),
        (
            Box::new(|doc: &mut Value| {
                doc["deployment"]["authentication"]["accessProfiles"]["institution-producer"]
                    ["actions"] = json!(["start", "status"]);
            }),
            "/deployment/authentication/accessProfiles/institution-producer/actions",
            "actsAs",
        ),
        (
            Box::new(|doc: &mut Value| {
                doc["deployment"]["authentication"]["accessProfiles"]["institution-operator"]
                    ["operator"] = json!(true);
            }),
            "/deployment/authentication/accessProfiles/institution-operator/operator",
            "actsAs: operator",
        ),
        (
            Box::new(|doc: &mut Value| {
                doc["deployment"]["packages"] = json!([{
                    "root": "/opt/registry-coordinator/package",
                    "expectedDigest": ZERO_DIGEST
                }]);
            }),
            "/deployment/packages",
            "deployment.workflows.WORKFLOW_ID.package",
        ),
    ] {
        let mut document = original.clone();
        mutate(&mut document);
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("runtime.yaml");
        fs::write(&path, serde_norway::to_string(&document).unwrap()).unwrap();
        let checked = RuntimeConfig::check_file(&path, false);
        let removed = checked
            .diagnostics
            .iter()
            .find(|d| d.code == "config.removed-key" && d.path == pointer)
            .unwrap_or_else(|| {
                panic!(
                    "expected config.removed-key at {pointer}: {:?}",
                    checked.diagnostics
                )
            });
        assert!(
            removed.suggested_action.contains(replacement_hint),
            "{pointer}: {}",
            removed.suggested_action
        );
        assert!(removed.source.as_ref().unwrap().line.is_some());
    }
}

#[test]
fn empty_profile_lists_are_accepted_on_workflows_and_deployment() {
    let mut document: Value = yaml_value(SINGLE_FLOW).unwrap();
    #[cfg(feature = "schema")]
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    #[cfg(feature = "schema")]
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();

    document["deployment"]["operatorProfiles"] = json!([]);
    document["deployment"]["recoveryProfiles"] = json!([]);
    document["deployment"]["workflows"]["delayed-follow-up"]["startingProfiles"] = json!([]);
    document["deployment"]["workflows"]["delayed-follow-up"]["operatorProfiles"] = json!([]);
    document["deployment"]["workflows"]["delayed-follow-up"]["recoveryProfiles"] = json!([]);

    load(&serde_norway::to_string(&document).unwrap()).unwrap();
    #[cfg(feature = "schema")]
    assert!(validator.is_valid(&document));

    // Deployment-only operator: named in deployment lists, omitted from workflow lists.
    document["deployment"]["operatorProfiles"] = json!(["institution-operator"]);
    document["deployment"]["recoveryProfiles"] = json!(["institution-operator"]);
    load(&serde_norway::to_string(&document).unwrap()).unwrap();
    #[cfg(feature = "schema")]
    assert!(validator.is_valid(&document));
}

#[test]
fn workflow_and_deployment_profile_lists_refuse_unknown_profiles_role_mismatches_and_unscoped_recovery(
) {
    let original: Value = yaml_value(SINGLE_FLOW).unwrap();

    // Unknown profiles in both deployment and workflow lists.
    for (pointer, mutate) in [
        (
            "/deployment/operatorProfiles/0",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["operatorProfiles"] = json!(["no-such-profile"]);
                doc["deployment"]["recoveryProfiles"] = json!([]);
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "/deployment/recoveryProfiles/0",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["recoveryProfiles"] = json!(["no-such-profile"]);
            }),
        ),
        (
            "/deployment/workflows/delayed-follow-up/startingProfiles/0",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["startingProfiles"] =
                    json!(["no-such-profile"]);
            }),
        ),
        (
            "/deployment/workflows/delayed-follow-up/operatorProfiles/0",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["operatorProfiles"] =
                    json!(["no-such-profile"]);
                doc["deployment"]["workflows"]["delayed-follow-up"]["recoveryProfiles"] = json!([]);
            }),
        ),
        (
            "/deployment/workflows/delayed-follow-up/recoveryProfiles/0",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["recoveryProfiles"] =
                    json!(["no-such-profile"]);
            }),
        ),
    ] {
        let mut document = original.clone();
        mutate(&mut document);
        let error = refused(&serde_norway::to_string(&document).unwrap());
        let found = error
            .diagnostics
            .iter()
            .find(|d| d.code == "coordinator.access.unknown-profile" && d.path == pointer)
            .unwrap_or_else(|| {
                panic!(
                    "expected unknown-profile at {pointer}: {:?}",
                    error.diagnostics
                )
            });
        assert!(found.source.as_ref().unwrap().line.is_some());
    }

    // Role mismatches with related pointer to /actsAs.
    for (pointer, related_acts_as, mutate) in [
        (
            "/deployment/operatorProfiles/0",
            "/deployment/authentication/accessProfiles/institution-producer/actsAs",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["operatorProfiles"] = json!(["institution-producer"]);
                doc["deployment"]["recoveryProfiles"] = json!([]);
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "/deployment/recoveryProfiles/0",
            "/deployment/authentication/accessProfiles/institution-producer/actsAs",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["recoveryProfiles"] = json!(["institution-producer"]);
            }),
        ),
        (
            "/deployment/workflows/delayed-follow-up/operatorProfiles/0",
            "/deployment/authentication/accessProfiles/institution-producer/actsAs",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["operatorProfiles"] =
                    json!(["institution-producer"]);
                doc["deployment"]["workflows"]["delayed-follow-up"]["recoveryProfiles"] = json!([]);
            }),
        ),
        (
            "/deployment/workflows/delayed-follow-up/recoveryProfiles/0",
            "/deployment/authentication/accessProfiles/institution-producer/actsAs",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["recoveryProfiles"] =
                    json!(["institution-producer"]);
            }),
        ),
        (
            "/deployment/workflows/delayed-follow-up/startingProfiles/0",
            "/deployment/authentication/accessProfiles/institution-operator/actsAs",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["startingProfiles"] =
                    json!(["institution-operator"]);
            }),
        ),
    ] {
        let mut document = original.clone();
        mutate(&mut document);
        let error = refused(&serde_norway::to_string(&document).unwrap());
        let found = error
            .diagnostics
            .iter()
            .find(|d| d.code == "coordinator.access.profile-role-mismatch" && d.path == pointer)
            .unwrap_or_else(|| {
                panic!(
                    "expected profile-role-mismatch at {pointer}: {:?}",
                    error.diagnostics
                )
            });
        assert!(found.source.as_ref().unwrap().line.is_some());
        assert_eq!(found.related.len(), 1, "{found:?}");
        assert_eq!(found.related[0].path, related_acts_as);
        assert!(found.related[0].line.is_some());
    }

    // Recovery profile not listed in matching operatorProfiles, with related pointer.
    for (pointer, related_operators, mutate) in [
        (
            "/deployment/recoveryProfiles/0",
            "/deployment/operatorProfiles",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["operatorProfiles"] = json!([]);
                doc["deployment"]["recoveryProfiles"] = json!(["institution-operator"]);
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "/deployment/workflows/delayed-follow-up/recoveryProfiles/0",
            "/deployment/workflows/delayed-follow-up/operatorProfiles",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["operatorProfiles"] = json!([]);
                doc["deployment"]["workflows"]["delayed-follow-up"]["recoveryProfiles"] =
                    json!(["institution-operator"]);
            }),
        ),
    ] {
        let mut document = original.clone();
        mutate(&mut document);
        let error = refused(&serde_norway::to_string(&document).unwrap());
        let found = error
            .diagnostics
            .iter()
            .find(|d| {
                d.code == "coordinator.access.recovery-profile-not-operator" && d.path == pointer
            })
            .unwrap_or_else(|| {
                panic!(
                    "expected recovery-profile-not-operator at {pointer}: {:?}",
                    error.diagnostics
                )
            });
        assert!(found.source.as_ref().unwrap().line.is_some());
        assert_eq!(found.related.len(), 1, "{found:?}");
        assert_eq!(found.related[0].path, related_operators);
        assert!(found.related[0].line.is_some());
    }
}

#[test]
fn access_profile_check_accumulates_multiple_errors_and_emits_unused_profile_warning() {
    use registry_platform_yaml::Severity;

    let mut document: Value = yaml_value(SINGLE_FLOW).unwrap();
    document["deployment"]["authentication"]["accessProfiles"]["unused-helper"] = json!({
        "actsAs": "requester",
        "requesterClients": ["unused-helper-client"],
        "subjects": ["unused-helper-sub"],
        "requiredScopes": ["coordinator:start"]
    });

    // Warning alone does not fail check_file or load.
    let root = tempfile::tempdir().unwrap();
    let warn_path = root.path().canonicalize().unwrap().join("warn.yaml");
    fs::write(&warn_path, serde_norway::to_string(&document).unwrap()).unwrap();
    let checked = RuntimeConfig::check_file(&warn_path, false);
    assert!(checked.loaded.is_some());
    let warning = checked
        .diagnostics
        .iter()
        .find(|d| d.code == "coordinator.access.unused-profile")
        .unwrap_or_else(|| panic!("expected unused-profile warning: {:?}", checked.diagnostics));
    assert_eq!(warning.severity, Severity::Warning);
    assert_eq!(
        warning.path,
        "/deployment/authentication/accessProfiles/unused-helper"
    );
    assert!(warning.source.as_ref().unwrap().line.is_some());
    RuntimeConfig::load(&warn_path).expect("unused-profile warning does not block load");

    // Combine unknown-profile, profile-role-mismatch, recovery-profile-not-operator,
    // and unused-profile in one file: all are accumulated in a single check run.
    document["deployment"]["operatorProfiles"] = json!(["missing-op"]);
    document["deployment"]["recoveryProfiles"] = json!(["institution-operator"]);
    document["deployment"]["workflows"]["delayed-follow-up"]["startingProfiles"] =
        json!(["institution-operator"]);
    let multi_path = root.path().canonicalize().unwrap().join("multi.yaml");
    fs::write(&multi_path, serde_norway::to_string(&document).unwrap()).unwrap();
    let checked = RuntimeConfig::check_file(&multi_path, false);
    for (code, severity, pointer) in [
        (
            "coordinator.access.unknown-profile",
            Severity::Error,
            "/deployment/operatorProfiles/0",
        ),
        (
            "coordinator.access.recovery-profile-not-operator",
            Severity::Error,
            "/deployment/recoveryProfiles/0",
        ),
        (
            "coordinator.access.profile-role-mismatch",
            Severity::Error,
            "/deployment/workflows/delayed-follow-up/startingProfiles/0",
        ),
        (
            "coordinator.access.unused-profile",
            Severity::Warning,
            "/deployment/authentication/accessProfiles/unused-helper",
        ),
        (
            "coordinator.access.unused-profile",
            Severity::Warning,
            "/deployment/authentication/accessProfiles/institution-producer",
        ),
    ] {
        assert!(
            checked
                .diagnostics
                .iter()
                .any(|d| d.code == code && d.severity == severity && d.path == pointer),
            "missing {code} ({severity:?}) at {pointer} in {:?}",
            checked.diagnostics
        );
    }
}

#[test]
fn duplicate_profile_ids_in_workflow_and_deployment_lists_are_refused() {
    let original: Value = yaml_value(SINGLE_FLOW).unwrap();
    for (pointer, mutate) in [
        (
            "/deployment/operatorProfiles/1",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["operatorProfiles"] =
                    json!(["institution-operator", "institution-operator"]);
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "/deployment/recoveryProfiles/1",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["recoveryProfiles"] =
                    json!(["institution-operator", "institution-operator"]);
            }),
        ),
        (
            "/deployment/workflows/delayed-follow-up/startingProfiles/1",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["startingProfiles"] =
                    json!(["institution-producer", "institution-producer"]);
            }),
        ),
        (
            "/deployment/workflows/delayed-follow-up/operatorProfiles/1",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["operatorProfiles"] =
                    json!(["institution-operator", "institution-operator"]);
            }),
        ),
        (
            "/deployment/workflows/delayed-follow-up/recoveryProfiles/1",
            Box::new(|doc: &mut Value| {
                doc["deployment"]["workflows"]["delayed-follow-up"]["recoveryProfiles"] =
                    json!(["institution-operator", "institution-operator"]);
            }),
        ),
    ] {
        let mut document = original.clone();
        mutate(&mut document);
        let error = refused(&serde_norway::to_string(&document).unwrap());
        assert_eq!(error.code, "config.duplicate-item", "{pointer}: {error:?}");
        assert!(
            error
                .diagnostics
                .iter()
                .any(|d| d.code == "config.duplicate-item" && d.path == pointer),
            "{pointer}: {:?}",
            error.diagnostics
        );
    }
}

#[test]
fn workflow_package_mismatch_refuses_wrong_key_and_non_local_id_package() {
    use registry_coordinator::deployment::{load_package, load_workflows, package};
    use registry_platform_config::package::{write_package, PackageLimits};
    use std::collections::BTreeMap;

    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/delayed-follow-up");
    let pkg_dir = root_path.join("delayed-pkg");
    let digest = package(&project, &pkg_dir).unwrap();

    // 1. Package workflow id (`delayed-follow-up`) != map key (`other-workflow`).
    let mut document: Value = yaml_value(SINGLE_FLOW).unwrap();
    document["deployment"]["workflows"] = json!({
        "other-workflow": {
            "package": {
                "root": pkg_dir,
                "expectedDigest": digest
            },
            "startingProfiles": ["institution-producer"],
            "operatorProfiles": ["institution-operator"],
            "recoveryProfiles": ["institution-operator"]
        }
    });
    let config = load(&serde_norway::to_string(&document).unwrap()).unwrap();
    let error = load_workflows(config.deployment.as_ref().unwrap())
        .err()
        .expect("package id mismatch must be refused");
    assert_eq!(error.code, "coordinator.workflow.package-mismatch");
    assert_eq!(
        error.field.as_deref(),
        Some("/deployment/workflows/other-workflow/package")
    );
    assert!(
        error.message.contains("delayed-follow-up"),
        "{}",
        error.message
    );

    // 2. Package workflow id (`Upper_Flow`) is not a valid LocalId.
    let definition = Definition::load(&project).unwrap();
    let mut snapshot: Value = serde_json::from_str(&definition.snapshot().unwrap()).unwrap();
    snapshot["workflow"]["id"] = json!("Upper_Flow");
    let bytes = serde_json::to_vec(&snapshot).unwrap();
    let non_local_dir = root_path.join("non-local-pkg");
    let non_local_digest = write_package(
        &non_local_dir,
        &BTreeMap::from([("definition.json".into(), bytes)]),
        None,
        &PackageLimits {
            max_files: 3,
            max_file_bytes: 393_216,
            max_total_bytes: 393_216,
            max_depth: 1,
            max_path_bytes: 64,
        },
        "coordinatorctl package",
    )
    .unwrap()
    .digest()
    .to_owned();
    document["deployment"]["workflows"] = json!({
        "delayed-follow-up": {
            "package": {
                "root": non_local_dir,
                "expectedDigest": non_local_digest
            },
            "startingProfiles": ["institution-producer"],
            "operatorProfiles": ["institution-operator"],
            "recoveryProfiles": ["institution-operator"]
        }
    });
    let config = load(&serde_norway::to_string(&document).unwrap()).unwrap();
    let deployment = config.deployment.as_ref().unwrap();
    let package_error = match load_package(&deployment.workflows.values().next().unwrap().package) {
        Ok(loaded) => panic!(
            "load_package must refuse non-LocalId workflow id `{}`",
            loaded.definition.workflow.id
        ),
        Err(error) => error,
    };
    assert_eq!(package_error.code, "definition.shape", "{package_error:?}");
    for part in [
        non_local_digest.as_str(),
        "Upper_Flow",
        "(definition.shape)",
    ] {
        assert!(package_error.message.contains(part), "{package_error:?}");
    }
    let error = load_workflows(deployment)
        .err()
        .expect("non-LocalId package workflow id must be refused");
    assert_eq!(error.code, "definition.shape", "{error:?}");
    assert_eq!(
        error.file.as_deref().map(std::path::PathBuf::as_path),
        Some(std::path::Path::new("runtime.yaml"))
    );
    assert_eq!(
        error.field.as_deref(),
        Some("/deployment/workflows/delayed-follow-up/package")
    );
    for part in [
        non_local_digest.as_str(),
        "Upper_Flow",
        "(definition.shape)",
    ] {
        assert!(error.message.contains(part), "{error:?}");
    }
    assert!(
        error
            .suggested_action
            .as_deref()
            .is_some_and(
                |advice| advice.contains("coordinatorctl check") && advice.contains("package")
            ),
        "{error:?}"
    );
}

#[test]
fn deployment_workflows_refuse_separator_lookalike_keys() {
    let mut document: Value = yaml_value(SINGLE_FLOW).unwrap();
    let other_digest = format!("sha256:{}", "1".repeat(64));
    document["deployment"]["workflows"] = json!({
        "follow-up": {
            "package": {"root": "/opt/registry-coordinator/a", "expectedDigest": ZERO_DIGEST},
            "startingProfiles": ["institution-producer"],
            "operatorProfiles": ["institution-operator"],
            "recoveryProfiles": ["institution-operator"]
        },
        "follow_up": {
            "package": {"root": "/opt/registry-coordinator/b", "expectedDigest": other_digest},
            "startingProfiles": ["institution-producer"],
            "operatorProfiles": ["institution-operator"],
            "recoveryProfiles": ["institution-operator"]
        }
    });
    let error = refused(&serde_norway::to_string(&document).unwrap());
    let collision = error
        .diagnostics
        .iter()
        .find(|d| d.code == "coordinator.deployment.workflow-id-collision")
        .unwrap_or_else(|| panic!("expected workflow-id-collision: {:?}", error.diagnostics));
    assert_eq!(collision.path, "/deployment/workflows/follow_up");
    assert_eq!(collision.related[0].path, "/deployment/workflows/follow-up");
    assert!(collision.source.as_ref().unwrap().line.is_some());
    assert!(collision.related[0].line.is_some());
}

#[test]
fn the_metrics_listener_is_optional_private_and_apart_from_the_listener() {
    let original: Value = yaml_value(include_str!(
        "../../../products/coordinator/examples/single-flow-runtime.yaml"
    ))
    .unwrap();
    assert!(load(&serde_norway::to_string(&original).unwrap())
        .unwrap()
        .deployment
        .expect("deployment")
        .metrics_listener
        .is_none());
    #[cfg(feature = "schema")]
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    #[cfg(feature = "schema")]
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let with_metrics = |metrics: Value| {
        let mut document = original.clone();
        document["deployment"]["metricsListener"] = metrics;
        document
    };
    // Each refusal names its own cause and remedy. Only the wildcard names
    // `container-private`.
    for (bind, remedy) in [
        ("127.0.0.1:8108", "its own port"),
        (
            "0.0.0.0:9090",
            "deployment.metricsListener.networkExposure: container-private",
        ),
        (
            "[::]:9090",
            "deployment.metricsListener.networkExposure: container-private",
        ),
        ("203.0.113.4:9090", "keep metrics off public addresses"),
        ("127.0.0.1:0", "non-zero port"),
        ("[2001:db8::1]:9090", "keep metrics off public addresses"),
    ] {
        let error =
            refused(&serde_norway::to_string(&with_metrics(json!({"bind": bind}))).unwrap());
        assert_eq!(error.code, "coordinator.deployment.configuration", "{bind}");
        assert_eq!(
            error.field.as_deref(),
            Some("/deployment/metricsListener/bind"),
            "{bind}"
        );
        let action = error.suggested_action.as_deref().unwrap();
        assert!(action.contains(remedy), "{bind}: {action}");
        assert_eq!(
            action.contains("container-private"),
            remedy.contains("container-private"),
            "{bind}: {action}"
        );
        assert!(!format!("{error}").contains(bind), "{bind}");
        assert!(!format!("{error:?}").contains(bind), "{bind}");
    }
    // `container-private` permits the wildcard and nothing else.
    let container = json!({"bind": "0.0.0.0:9108", "networkExposure": "container-private"});
    let wildcard = with_metrics(container);
    let deployment = load(&serde_norway::to_string(&wildcard).unwrap())
        .expect("container-private permits the wildcard")
        .deployment
        .expect("deployment");
    assert!(deployment.metrics_listener.is_some());
    for bind in [
        "203.0.113.4:9108",
        "169.254.1.1:9108",
        "0.0.0.0:0",
        "0.0.0.0:8108",
    ] {
        let error = refused(
            &serde_norway::to_string(&with_metrics(
                json!({"bind": bind, "networkExposure": "container-private"}),
            ))
            .unwrap(),
        );
        assert_eq!(
            error.field.as_deref(),
            Some("/deployment/metricsListener/bind"),
            "{bind}"
        );
    }
    #[cfg(feature = "schema")]
    assert!(validator.is_valid(&wildcard));
    let private = with_metrics(json!({"bind": "127.0.0.1:9108"}));
    let deployment = load(&serde_norway::to_string(&private).unwrap())
        .unwrap()
        .deployment
        .expect("deployment");
    assert_eq!(
        deployment
            .metrics_listener
            .expect("metrics listener")
            .bind
            .socket_addr(),
        "127.0.0.1:9108".parse().unwrap()
    );
    #[cfg(feature = "schema")]
    {
        assert!(validator.is_valid(&private));
        assert!(!validator.is_valid(&with_metrics(
            json!({"bind": "127.0.0.1:9108", "tlsTermination": "operator-controlled-upstream"})
        )));
        assert!(!validator.is_valid(&with_metrics(json!({}))));
    }
}

#[test]
fn database_reference_requires_an_enabled_provider_without_resolving_values() {
    const REFERENCE_CANARY: &str = "UNDECLARED_DATABASE_REFERENCE_CANARY";
    let mut document: Value = yaml_value(include_str!(
        "../../../products/coordinator/examples/single-flow-runtime.yaml"
    ))
    .unwrap();
    // Keep every migration/deployment reference on the enabled file provider.
    // Only the runtime URL uses the disabled environment provider.
    document["database"]["migrationUrlRef"] = json!("secret:file/migration-url");
    document["secretProviders"]
        .as_object_mut()
        .unwrap()
        .remove("environment");
    document["database"]["runtimeUrlRef"] = json!(format!("secret:env/{REFERENCE_CANARY}"));
    let error = refused(&serde_norway::to_string(&document).unwrap());
    assert_eq!(error.code, "coordinator.runtime-config.refused");
    assert_eq!(error.field.as_deref(), Some("/database/runtimeUrlRef"));
    assert!(!error.to_string().contains(REFERENCE_CANARY));
    assert!(error.suggested_action.is_some());
    // Enabling the provider is sufficient for offline validation even though
    // the referenced value has not been provisioned. Apply retains its separate
    // migration reference and must not read runtime credentials here.
    document["secretProviders"]["environment"] = json!({});
    load(&serde_norway::to_string(&document).unwrap()).unwrap();
    document["secretProviders"]
        .as_object_mut()
        .unwrap()
        .remove("environment");
    document["database"]["runtimeUrlRef"] = json!("secret:file/unprovisioned-runtime-url");
    load(&serde_norway::to_string(&document).unwrap()).unwrap();
}

#[test]
fn primary_signing_references_require_the_enabled_file_provider_offline() {
    let task_runtime: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
    for (runtime, connection, task_bound) in [
        (RUNTIME, "applications", false),
        (RUNTIME, "applications", true),
        (RUNTIME, "notices", false),
        (SCHEDULING_RUNTIME, "bookings", false),
    ] {
        let mut document: Value = yaml_value(runtime).unwrap();
        let mut binding = document["connections"][connection].clone();
        if task_bound {
            binding["authorization"]["taskAuthority"] =
                task_runtime["connections"]["bookings"]["authorization"]["taskAuthority"].clone();
        } else {
            binding["authorization"]
                .as_object_mut()
                .unwrap()
                .remove("taskAuthority");
        }
        binding
            .as_object_mut()
            .unwrap()
            .remove("observationAuthorization");
        binding["authorization"]["signingKeyRef"] = json!(format!("secret:file/{CANARY}"));
        document["connections"] = json!({connection:binding});
        document.as_object_mut().unwrap().remove("deployment");
        document["secretProviders"] = json!({"environment":{}});
        document["database"]
            .as_object_mut()
            .unwrap()
            .remove("caBundleRef");
        let error = refused(&serde_norway::to_string(&document).unwrap());
        assert_eq!(error.code, "coordinator.runtime-config.refused");
        assert_eq!(
            error.field.as_deref(),
            Some(format!("/connections/{connection}/authorization/signingKeyRef").as_str())
        );
        assert!(!error.to_string().contains(CANARY));
        assert!(error
            .suggested_action
            .as_deref()
            .unwrap()
            .contains("secretProviders.file"));
        // No file exists: enabling its provider still permits offline checking,
        // including the primary identity used for task bootstrap and exchange.
        let keys = tempfile::tempdir().unwrap();
        assert!(!keys.path().join(CANARY).exists());
        document["secretProviders"]["file"] = json!({"root":keys.path()});
        load(&serde_norway::to_string(&document).unwrap()).unwrap();
    }
}

#[test]
fn observation_signing_reference_requires_the_enabled_file_provider_offline() {
    let mut document: Value = yaml_value(SCHEDULING_RUNTIME).unwrap();
    let mut binding = document["connections"]["bookings"].clone();
    binding["observationAuthorization"]["signingKeyRef"] = json!(format!("secret:file/{CANARY}"));
    document["connections"] = json!({"bookings":binding});
    document.as_object_mut().unwrap().remove("deployment");
    document["secretProviders"] = json!({"environment":{}});
    document["database"]
        .as_object_mut()
        .unwrap()
        .remove("caBundleRef");
    let error = refused(&serde_norway::to_string(&document).unwrap());
    assert_eq!(error.code, "coordinator.runtime-config.refused");
    assert_eq!(
        error.field.as_deref(),
        Some("/connections/bookings/authorization/signingKeyRef")
    );
    let signing_key_paths = error
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.path.ends_with("/signingKeyRef"))
        .map(|diagnostic| diagnostic.path.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        signing_key_paths,
        [
            "/connections/bookings/authorization/signingKeyRef",
            "/connections/bookings/observationAuthorization/signingKeyRef",
        ]
    );
    assert!(!error.to_string().contains(CANARY));
    assert!(error
        .suggested_action
        .as_deref()
        .unwrap()
        .contains("secretProviders.file"));
    // The observation key may differ from the primary key. Offline validation
    // checks both references structurally and must not try to read either key.
    let keys = tempfile::tempdir().unwrap();
    assert!(!keys.path().join(CANARY).exists());
    document["secretProviders"]["file"] = json!({"root":keys.path()});
    load(&serde_norway::to_string(&document).unwrap()).unwrap();
}

#[test]
fn shared_runtime_check_retains_all_independent_positions_without_secret_io() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("runtime.yaml");
    let mut document = yaml_value(RUNTIME).unwrap();
    document["namespace"] = json!("invalid");
    document["connections"]["applications"]["baseUrl"] = json!("http://public.invalid");
    document["connections"]["notices"]["authorization"]["resource"] = json!("invalid resource");
    fs::write(&path, serde_norway::to_string(&document).unwrap()).unwrap();
    let checked = RuntimeConfig::check_file(&path, false);
    let errors = checked
        .diagnostics
        .iter()
        .filter(|d| d.severity == registry_platform_yaml::Severity::Error)
        .collect::<Vec<_>>();
    for pointer in [
        "/namespace",
        "/connections/applications/baseUrl",
        "/connections/notices/authorization/resource",
    ] {
        let diagnostic = errors
            .iter()
            .find(|d| d.path == pointer)
            .expect("independent positioned error");
        assert!(diagnostic.source.as_ref().unwrap().line.is_some());
        assert!(diagnostic.source.as_ref().unwrap().column.is_some());
        assert!(!diagnostic.suggested_action.is_empty());
    }
    assert!(root.path().read_dir().unwrap().all(|entry| entry
        .unwrap()
        .path()
        .canonicalize()
        .unwrap()
        == path));
}

#[test]
fn runtime_definition_maps_refuse_separator_lookalikes_at_both_keys() {
    fn key_position(text: &str, key: &str) -> (usize, usize) {
        text.lines()
            .enumerate()
            .find_map(|(line, text)| {
                (text.trim_start() == format!("{key}:")).then(|| {
                    (
                        line + 1,
                        text.find(key).expect("key starts on its source line") + 1,
                    )
                })
            })
            .expect("authored key exists")
    }

    let mut document = yaml_value(RUNTIME).unwrap();
    let connection = document["connections"]["applications"].clone();
    document["connections"]["casework-main"] = connection.clone();
    document["connections"]["casework_main"] = connection;
    document["eventSources"] = json!({
        "event-source": {
            "source": "urn:example:coordinator:event-source:one",
            "triggers": {}
        },
        "event_source": {
            "source": "urn:example:coordinator:event-source:two",
            "triggers": {}
        }
    });
    let text = serde_norway::to_string(&document).unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("runtime.yaml");
    fs::write(&path, &text).unwrap();
    let checked = RuntimeConfig::check_file(&path, false);
    assert!(
        checked
            .loaded
            .as_ref()
            .expect("integrity findings retain the decoded runtime")
            .config
            .validate()
            .is_err(),
        "programmatic validation rejects the same collision"
    );

    for (code, primary, related, first_id, second_id) in [
        (
            "coordinator.runtime.connection-id-collision",
            "/connections/casework_main",
            "/connections/casework-main",
            "casework-main",
            "casework_main",
        ),
        (
            "coordinator.runtime.event-source-id-collision",
            "/eventSources/event_source",
            "/eventSources/event-source",
            "event-source",
            "event_source",
        ),
    ] {
        let diagnostic = checked
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == code)
            .expect("the namespace collision is reported");
        assert_eq!(diagnostic.path, primary);
        assert!(diagnostic.message.contains(first_id));
        assert!(diagnostic.message.contains(second_id));
        let expected = key_position(&text, second_id);
        let source = diagnostic.source.as_ref().expect("primary source");
        assert_eq!(source.file, path.display().to_string());
        assert_eq!((source.line.unwrap(), source.column.unwrap()), expected);
        assert_eq!(diagnostic.related.len(), 1);
        assert_eq!(diagnostic.related[0].path, related);
        let expected = key_position(&text, first_id);
        assert_eq!(
            (
                diagnostic.related[0].line.unwrap(),
                diagnostic.related[0].column.unwrap()
            ),
            expected
        );
    }
}

#[test]
fn runtime_connection_and_event_source_namespaces_remain_distinct() {
    let mut document = yaml_value(RUNTIME).unwrap();
    let connection = document["connections"]["applications"].clone();
    document["connections"]["shared-name"] = connection;
    document["eventSources"] = json!({
        "shared_name": {
            "source": "urn:example:coordinator:event-source:one",
            "triggers": {}
        }
    });
    load(&serde_norway::to_string(&document).unwrap())
        .expect("typed runtime namespaces do not collide across kinds");
}

#[test]
fn shared_runtime_check_defers_environment_without_reading_secret_references() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("runtime.yaml");
    let text = RUNTIME.replace(
        "http://127.0.0.1:8100",
        "${COORDINATOR_CONFIG_OFFLINE_ENDPOINT}",
    );
    fs::write(&path, text).unwrap();
    let checked = RuntimeConfig::check_file(&path, false);
    assert!(checked.loaded.is_some());
    assert!(checked.defers("/connections/applications/baseUrl"));
    assert!(checked
        .diagnostics
        .iter()
        .all(|d| d.severity != registry_platform_yaml::Severity::Error));
}

#[test]
fn shared_runtime_reports_all_unknown_members_and_refuses_null_and_duplicate_sets() {
    let mut document = yaml_value(RUNTIME).unwrap();
    document["unknownOne"] = json!(true);
    document["connections"]["applications"]["unknownTwo"] = json!(false);
    let error = refused(&serde_norway::to_string(&document).unwrap());
    for pointer in ["/unknownOne", "/connections/applications/unknownTwo"] {
        assert!(error.diagnostics.iter().any(|d| d.path == pointer));
    }
    let mut document = yaml_value(RUNTIME).unwrap();
    document["connections"]["applications"]["profile"] = Value::Null;
    assert_eq!(
        refused(&document.to_string()).field.as_deref(),
        Some("/connections/applications/profile")
    );
    let mut document = yaml_value(SCHEDULING_RUNTIME).unwrap();
    document["deployment"]["workflows"]["deferred-appointment"]["startingProfiles"] =
        json!(["institution-producer", "institution-producer"]);
    let error = refused(&document.to_string());
    assert_eq!(error.code, "config.duplicate-item");
    assert!(error
        .field
        .as_deref()
        .unwrap()
        .starts_with("/deployment/workflows/deferred-appointment/startingProfiles"));
}

const SINGLE_FLOW: &str =
    include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml");
const ZERO_DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn deployment_workflows_pin_one_package_per_workflow() {
    let original: Value = yaml_value(SINGLE_FLOW).unwrap();
    #[cfg(feature = "schema")]
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    #[cfg(feature = "schema")]
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let workflow_entry = |package: Value| {
        json!({
            "package": package,
            "startingProfiles": ["institution-producer"],
            "operatorProfiles": ["institution-operator"],
            "recoveryProfiles": ["institution-operator"]
        })
    };
    let pin = |root: &str, digest: &str| json!({"root": root, "expectedDigest": digest});
    let other = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let mut seventeen = serde_json::Map::new();
    for i in 0..17 {
        seventeen.insert(
            format!("flow-{i}"),
            workflow_entry(pin(
                &format!("/opt/registry-coordinator/flow-{i}"),
                &format!("sha256:{i:064x}"),
            )),
        );
    }
    // JSON Schema does not compare roots or digests across workflow entries, so
    // duplicate roots or digests pass the schema and are refused at load.
    for (workflows, pointer, advice, schema_refuses) in [
        (json!({}), "/deployment/workflows", "one to sixteen", true),
        (
            Value::Object(seventeen),
            "/deployment/workflows",
            "one to sixteen",
            true,
        ),
        (
            json!({
                "flow-a": workflow_entry(pin("/opt/a", ZERO_DIGEST)),
                "flow-b": workflow_entry(pin("/opt/a", other))
            }),
            "/deployment/workflows/flow-b/package/root",
            "once",
            false,
        ),
        (
            json!({
                "flow-a": workflow_entry(pin("/opt/a", ZERO_DIGEST)),
                "flow-b": workflow_entry(pin("/opt/b", ZERO_DIGEST))
            }),
            "/deployment/workflows/flow-b/package/expectedDigest",
            "once",
            false,
        ),
        (
            json!({
                "flow-a": workflow_entry(pin("/opt/a", ZERO_DIGEST)),
                "flow-b": workflow_entry(json!({"root": "/opt/b"}))
            }),
            "/deployment/workflows/flow-b/package/expectedDigest",
            "pin the immutable package digest",
            true,
        ),
        (
            json!({
                "flow-a": workflow_entry(pin("/opt/a", ZERO_DIGEST)),
                "flow-b": workflow_entry(pin("relative/b", other))
            }),
            "/deployment/workflows/flow-b/package/root",
            "absolute package root",
            true,
        ),
    ] {
        let mut document = original.clone();
        document["deployment"]["workflows"] = workflows;
        let error = refused(&serde_norway::to_string(&document).unwrap());
        let diagnostic = error
            .diagnostics
            .iter()
            .find(|d| d.path == pointer)
            .unwrap_or_else(|| panic!("{pointer} names the refused pin: {error:?}"));
        assert!(
            diagnostic.suggested_action.contains(advice),
            "{pointer}: {}",
            diagnostic.suggested_action
        );
        #[cfg(feature = "schema")]
        assert_eq!(!validator.is_valid(&document), schema_refuses, "{pointer}");
        #[cfg(not(feature = "schema"))]
        let _ = schema_refuses;
    }
    let mut document = original.clone();
    let deployment = document["deployment"].as_object_mut().unwrap();
    let workflows = deployment.remove("workflows").unwrap();
    deployment.insert(
        "package".into(),
        workflows["delayed-follow-up"]["package"].clone(),
    );
    let error = refused(&serde_norway::to_string(&document).unwrap());
    assert!(error
        .diagnostics
        .iter()
        .any(|d| d.path == "/deployment/package"));
    #[cfg(feature = "schema")]
    assert!(!validator.is_valid(&document));
    let mut document = original;
    document["deployment"]["workflows"] = json!({
        "flow-a": workflow_entry(pin("/opt/registry-coordinator/a", ZERO_DIGEST)),
        "flow-b": workflow_entry(pin("/opt/registry-coordinator/b", other))
    });
    load(&serde_norway::to_string(&document).unwrap()).unwrap();
    #[cfg(feature = "schema")]
    assert!(validator.is_valid(&document));
}

#[test]
fn two_flow_example_serves_two_example_projects() {
    let text = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/coordinator/examples/two-flow-runtime.yaml"
    ))
    .unwrap();
    let config = load(&text).unwrap();
    let deployment = config.deployment.as_ref().unwrap();
    assert_eq!(deployment.workflows.len(), 2);
    #[cfg(feature = "schema")]
    {
        let schema: Value =
            serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap())
                .unwrap();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        assert!(validator.is_valid(&yaml_value(&text).unwrap()));
    }
    let mut flows = Vec::new();
    for project in ["delayed-follow-up", "governed-action-follow-up"] {
        let definition = Definition::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples")
                .join(project),
        )
        .unwrap();
        config.validate_workflow(&definition.workflow).unwrap();
        flows.push(definition.workflow.id.clone());
    }
    let parsed = yaml_value(&text).unwrap();
    let workflows = parsed["deployment"]["workflows"].as_object().unwrap();
    let profiles = parsed["deployment"]["authentication"]["accessProfiles"]
        .as_object()
        .unwrap();
    for flow in &flows {
        let starters = workflows[flow]["startingProfiles"].as_array().unwrap();
        assert_eq!(
            starters.len(),
            1,
            "{flow} has one dedicated starter profile"
        );
        let starter = starters[0].as_str().unwrap();
        assert_eq!(profiles[starter]["actsAs"], "requester");
    }
    assert_ne!(
        workflows["delayed-follow-up"]["startingProfiles"],
        workflows["governed-action-follow-up"]["startingProfiles"]
    );
    assert_eq!(
        parsed["deployment"]["operatorProfiles"],
        json!(["deployment-operator"])
    );
    assert_eq!(
        parsed["deployment"]["recoveryProfiles"],
        json!(["deployment-operator"])
    );
    assert_eq!(profiles["deployment-operator"]["actsAs"], "operator");
    assert!(workflows.values().all(|wf| {
        !wf["operatorProfiles"]
            .as_array()
            .unwrap()
            .contains(&json!("deployment-operator"))
    }));
}

fn with_review_connection() -> Value {
    let mut document: Value = yaml_value(RUNTIME).unwrap();
    document["connections"]["review"] = json!({
        "type": "casework-review-producer",
        "baseUrl": "http://127.0.0.1:8102",
        "profile": "coordinator-producer",
        "producer": "coordinator",
        "authorization": {
            "tokenEndpoint": "http://127.0.0.1:8090/token",
            "clientAssertionAudience": "http://127.0.0.1:8090",
            "clientId": "coordinator-producer",
            "signingKeyRef": "secret:file/client-key",
            "resource": "urn:example:casework",
            "scopes": ["casework:review"]
        },
        "completion": {
            "recipientBinding": "coordinator-v1",
            "hmacSha256KeyRef": "secret:file/reviewed-notice-completion-key"
        },
        "resultCheckSeconds": 900
    });
    document
}

fn finding_at(error: &registry_coordinator::CoordinatorError, pointer: &str) -> String {
    let found = error
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.path == pointer)
        .unwrap_or_else(|| {
            panic!(
                "expected a finding at {pointer}, got {:?}",
                error
                    .diagnostics
                    .iter()
                    .map(|diagnostic| diagnostic.path.clone())
                    .collect::<Vec<_>>()
            )
        });
    format!(
        "{} {} {}",
        found.code, found.message, found.suggested_action
    )
}

#[test]
fn reviewed_notice_runtime_receives_completions_for_its_review_connection_on_the_main_listener() {
    let config = load(REVIEW_RUNTIME).unwrap();
    let definition = Definition::load(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/reviewed-notice"),
    )
    .unwrap();
    config.validate_workflow(&definition.workflow).unwrap();
    let review = config.connections["review"].product_binding().unwrap();
    assert!(matches!(
        review.product,
        registry_coordinator::runtime::Product::Casework
    ));
    assert_eq!(
        review.profile.map(String::as_str),
        Some("coordinator-producer")
    );
    assert_eq!(review.producer.map(String::as_str), Some("coordinator"));
    assert_eq!(config.connections["review"].result_check_seconds(), 900);
    let completion = review.completion.as_ref().unwrap();
    assert_eq!(completion.recipient_binding, "coordinator-v1");
    assert_eq!(
        completion.hmac_sha256_key_ref.as_str(),
        "secret:file/reviewed-notice-completion-key"
    );
    assert!(config.connections["notices"]
        .product_binding()
        .unwrap()
        .completion
        .is_none());
    let document = yaml_value(REVIEW_RUNTIME).unwrap();
    assert!(document["deployment"]["listener"]["bind"].is_string());
    let workflows = document["deployment"]["workflows"].as_object().unwrap();
    assert_eq!(
        workflows.keys().collect::<Vec<_>>(),
        vec!["reviewed-notice"]
    );
    assert_eq!(
        workflows["reviewed-notice"]["startingProfiles"],
        json!(["institution-producer"])
    );
    assert_eq!(
        workflows["reviewed-notice"]["operatorProfiles"],
        json!(["institution-operator"])
    );
    assert_eq!(
        workflows["reviewed-notice"]["recoveryProfiles"],
        json!(["institution-operator"])
    );
    let policies = document["deployment"]["authentication"]["accessProfiles"]
        .as_object()
        .unwrap();
    assert_eq!(policies["institution-producer"]["actsAs"], "requester");
    assert_eq!(policies["institution-operator"]["actsAs"], "operator");
}

#[test]
fn casework_connections_name_a_producer_profile_and_bounded_result_checks_offline() {
    let original = with_review_connection();
    let config = load(&original.to_string()).unwrap();
    let review = config.connections["review"].product_binding().unwrap();
    assert!(matches!(
        review.product,
        registry_coordinator::runtime::Product::Casework
    ));
    assert_eq!(review.producer.map(String::as_str), Some("coordinator"));
    assert_eq!(config.connections["review"].result_check_seconds(), 900);
    let mut defaulted = original.clone();
    defaulted["connections"]["review"]
        .as_object_mut()
        .unwrap()
        .remove("resultCheckSeconds");
    assert_eq!(
        load(&defaulted.to_string()).unwrap().connections["review"].result_check_seconds(),
        900
    );
    let mut polling_only = original.clone();
    polling_only["connections"]["review"]
        .as_object_mut()
        .unwrap()
        .remove("completion");
    load(&polling_only.to_string()).unwrap();

    for member in ["producer", "profile"] {
        let mut document = original.clone();
        document["connections"]["review"]
            .as_object_mut()
            .unwrap()
            .remove(member);
        let error = refused(&document.to_string());
        finding_at(&error, "/connections/review");
        assert!(error
            .suggested_action
            .as_deref()
            .unwrap_or("")
            .contains(member));
    }
    for (member, value) in [
        ("producer", json!(format!("Not {CANARY}"))),
        ("profile", json!(format!("{CANARY}/control"))),
    ] {
        let mut document = original.clone();
        document["connections"]["review"][member] = value;
        let error = refused(&document.to_string());
        finding_at(&error, &format!("/connections/review/{member}"));
        assert!(!error.to_string().contains(CANARY));
        assert!(!format!("{:?}", error.diagnostics).contains(CANARY));
    }
    for seconds in [59, 86_401] {
        let mut document = original.clone();
        document["connections"]["review"]["resultCheckSeconds"] = json!(seconds);
        let error = refused(&document.to_string());
        assert!(finding_at(&error, "/connections/review/resultCheckSeconds")
            .starts_with("config.out-of-range"));
    }
    for binding in [
        json!(""),
        json!(format!("{CANARY} with space")),
        json!("x".repeat(257)),
    ] {
        let mut document = original.clone();
        document["connections"]["review"]["completion"]["recipientBinding"] = binding;
        let error = refused(&document.to_string());
        finding_at(&error, "/connections/review/completion/recipientBinding");
        assert!(!format!("{:?}", error.diagnostics).contains(CANARY));
    }
    let mut unknown = original.clone();
    unknown["connections"]["review"]["completion"]["header"] = json!("x-completion");
    refused(&unknown.to_string());

    let mut disabled = original.clone();
    disabled["secretProviders"]
        .as_object_mut()
        .unwrap()
        .remove("file");
    let error = refused(&disabled.to_string());
    assert!(
        finding_at(&error, "/connections/review/completion/hmacSha256KeyRef")
            .contains("secretProviders")
    );

    let mut task = original.clone();
    task["connections"]["review"]["authorization"]["taskAuthority"] =
        yaml_value(SCHEDULING_RUNTIME).unwrap()["connections"]["bookings"]["authorization"]
            ["taskAuthority"]
            .clone();
    let error = refused(&task.to_string());
    finding_at(&error, "/connections/review/authorization/taskAuthority");

    for (connection, member, value) in [
        ("notices", "producer", json!("coordinator")),
        ("applications", "producer", json!("coordinator")),
        (
            "notices",
            "completion",
            original["connections"]["review"]["completion"].clone(),
        ),
        ("notices", "resultCheckSeconds", json!(900)),
        (
            "notices",
            "requestLink",
            json!("https://staff.example.test/{requestId}"),
        ),
    ] {
        let mut document = original.clone();
        document["connections"][connection][member] = value;
        let error = refused(&document.to_string());
        assert!(
            finding_at(&error, &format!("/connections/{connection}/{member}"))
                .starts_with("config.unknown-key")
        );
    }

    let mut twice = original.clone();
    twice["connections"]["second-review"] = original["connections"]["review"].clone();
    twice["connections"]["second-review"]["producer"] = json!("second-producer");
    let error = refused(&twice.to_string());
    finding_at(
        &error,
        "/connections/second-review/completion/recipientBinding",
    );
    twice["connections"]["second-review"]["completion"]["recipientBinding"] =
        json!("coordinator-v2");
    load(&twice.to_string()).unwrap();
}

#[test]
fn casework_binding_identity_pins_the_producer_but_not_delivery_settings() {
    let plain = load(RUNTIME).unwrap();
    let mut without_review = with_review_connection();
    without_review["connections"]
        .as_object_mut()
        .unwrap()
        .remove("review");
    assert_eq!(
        plain.binding_digest().unwrap(),
        load(&without_review.to_string())
            .unwrap()
            .binding_digest()
            .unwrap(),
        "adding Casework support leaves existing binding identities unchanged"
    );
    let original = with_review_connection();
    let digest = load(&original.to_string())
        .unwrap()
        .binding_digest()
        .unwrap();
    let mut producer = original.clone();
    producer["connections"]["review"]["producer"] = json!("another-producer");
    assert_ne!(
        digest,
        load(&producer.to_string())
            .unwrap()
            .binding_digest()
            .unwrap(),
        "the producer is part of every submission digest"
    );
    // How a waiting run is woken is not command identity: an operator can
    // rotate the token, rename the recipient or tune result checks without
    // stranding runs admitted under the earlier settings.
    let mut delivery = original.clone();
    delivery["connections"]["review"]["completion"]["hmacSha256KeyRef"] =
        json!("secret:file/another-completion-key");
    delivery["connections"]["review"]["completion"]["recipientBinding"] = json!("coordinator-v2");
    delivery["connections"]["review"]["resultCheckSeconds"] = json!(60);
    assert_eq!(
        digest,
        load(&delivery.to_string())
            .unwrap()
            .binding_digest()
            .unwrap()
    );
}

#[cfg(feature = "schema")]
#[test]
fn generated_runtime_schema_describes_casework_connections() {
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let original = with_review_connection();
    assert!(validator.is_valid(&original));
    let connection = &schema["$defs"]["ConnectionConfig"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variant| variant["properties"]["type"]["const"] == "casework-review-producer")
        .unwrap()["properties"];
    assert_eq!(connection["resultCheckSeconds"]["default"], json!(900));
    assert_eq!(connection["resultCheckSeconds"]["minimum"], json!(60));
    assert_eq!(connection["resultCheckSeconds"]["maximum"], json!(86_400));
    for (link, valid) in [
        (
            "https://staff.example.test/casework/tasks#requestId={requestId}",
            true,
        ),
        ("https://staff.example.test?requestId={requestId}", true),
        (
            "https://staff.example.test/review%20tasks/{requestId}",
            true,
        ),
        ("https://staff.example.test/review tasks/{requestId}", false),
        ("https://staff.example.test/{requestId}#a b", false),
        ("http://[::ffff:127.0.0.1]/reviews/{requestId}", true),
        ("https://staff.example.test/reviews", false),
        ("https://staff.example.test/{proposalId}", false),
        ("https://staff.example.test/{requestId}/{requestId}", false),
        ("https://{requestId}.example.test/reviews", false),
        ("http://staff.example.test/reviews/{requestId}", false),
    ] {
        let mut document = original.clone();
        document["connections"]["review"]["requestLink"] = json!(link);
        assert_eq!(validator.is_valid(&document), valid, "{link}");
    }
    for member in ["producer", "profile"] {
        let mut missing = original.clone();
        missing["connections"]["review"]
            .as_object_mut()
            .unwrap()
            .remove(member);
        assert!(!validator.is_valid(&missing), "{member}");
    }
    for (connection, member, value) in [
        ("notices", "producer", json!("coordinator")),
        (
            "applications",
            "completion",
            original["connections"]["review"]["completion"].clone(),
        ),
        ("notices", "resultCheckSeconds", json!(900)),
    ] {
        let mut document = original.clone();
        document["connections"][connection][member] = value;
        assert!(!validator.is_valid(&document), "{connection}.{member}");
    }
    let mut spaced = original;
    spaced["connections"]["review"]["completion"]["recipientBinding"] = json!("two words");
    assert!(!validator.is_valid(&spaced));
}

#[test]
fn tagged_connections_share_one_namespace_and_preserve_variant_checks() {
    let mut document = yaml_value(SCHEDULING_RUNTIME).unwrap();
    let external = yaml_value(include_str!(
        "../../../products/coordinator/examples/external-directory/runtime.yaml"
    ))
    .unwrap();
    let evaluation = yaml_value(include_str!(
        "../../../products/coordinator/examples/decision-follow-up/runtime.yaml"
    ))
    .unwrap();
    document["connections"]["directory"] = external["connections"]["directory"].clone();
    document["connections"]["assessor"] = evaluation["connections"]["assessor"].clone();
    document["connections"]["review"] = with_review_connection()["connections"]["review"].clone();
    let config = load(&document.to_string()).unwrap();
    assert!(config.connections["directory"].external_http().is_some());
    assert!(config.connections["assessor"].decision().is_some());
    assert!(config.connections["review"].product_binding().is_some());
    let restored = load(&config.document().unwrap().to_string()).unwrap();
    assert_eq!(
        config.binding_digest().unwrap(),
        restored.binding_digest().unwrap()
    );
    #[cfg(feature = "schema")]
    {
        let schema: Value =
            serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap())
                .unwrap();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        assert!(validator.is_valid(&document));
    }
    for (connection, member, value) in [
        ("directory", "maximumResponseBytes", json!(1_048_577)),
        ("assessor", "attemptTimeoutMilliseconds", json!(8001)),
        ("notices", "producer", json!("coordinator")),
        ("directory", "type", json!("messaging")),
    ] {
        let mut invalid = document.clone();
        invalid["connections"][connection][member] = value;
        let error = refused(&invalid.to_string());
        assert!(error
            .diagnostics
            .iter()
            .any(|d| d.path.starts_with(&format!("/connections/{connection}"))));
        assert!(error.diagnostics.iter().all(|d| d
            .source
            .as_ref()
            .is_some_and(|source| source.line.is_some() && source.column.is_some())));
    }
    for legacy in ["externalHttpConnections", "decisionConnections"] {
        let mut invalid = document.clone();
        invalid[legacy] = json!({});
        let error = refused(&invalid.to_string());
        assert_eq!(error.field.as_deref(), Some(format!("/{legacy}").as_str()));
    }
    let mut too_many = document;
    let binding = too_many["connections"]["directory"].clone();
    let connections = too_many["connections"].as_object_mut().unwrap();
    for index in 0..17 {
        connections.insert(format!("directory-{index}"), binding.clone());
    }
    assert_eq!(
        refused(&too_many.to_string()).field.as_deref(),
        Some("/connections")
    );
}

#[test]
fn external_and_evaluation_identity_permits_rotation_but_pins_authority_and_destination() {
    for (runtime, name, credential, authority) in [
        (
            include_str!("../../../products/coordinator/examples/decision-follow-up/runtime.yaml"),
            "assessor",
            vec!["authorization", "bearer", "tokenRef"],
            vec!["authorization", "bearer", "principal"],
        ),
        (
            include_str!("../../../products/coordinator/examples/external-directory/runtime.yaml"),
            "directory",
            vec!["authorization", "signingKeyRef"],
            vec!["authorization", "clientId"],
        ),
    ] {
        let mut document = yaml_value(runtime).unwrap();
        if name == "directory" {
            document["secretProviders"]["file"] =
                json!({"root":"/run/registry-coordinator/secrets"});
            document["connections"][name]["authorization"] = yaml_value(RUNTIME).unwrap()
                ["connections"]["applications"]["authorization"]
                .clone();
        }
        let original = load(&document.to_string())
            .unwrap()
            .binding_digest()
            .unwrap();
        let mut rotate = document.clone();
        let mut slot = &mut rotate["connections"][name];
        for part in &credential {
            slot = &mut slot[*part];
        }
        *slot = json!("secret:file/rotated-credential");
        assert_eq!(
            original,
            load(&rotate.to_string()).unwrap().binding_digest().unwrap()
        );
        let mut change = document.clone();
        let mut slot = &mut change["connections"][name];
        for part in &authority {
            slot = &mut slot[*part];
        }
        *slot = json!("different-principal");
        assert_ne!(
            original,
            load(&change.to_string()).unwrap().binding_digest().unwrap()
        );
        let mut redirect = document;
        redirect["connections"][name]["baseUrl"] = json!("https://different-service.example");
        assert_ne!(
            original,
            load(&redirect.to_string())
                .unwrap()
                .binding_digest()
                .unwrap()
        );
    }
}

/// A live run is held to the identity its connections had when it started.
/// The values are what `coordinatorctl` 0.61.0 reports for these connections.
#[test]
fn outside_connections_keep_the_identity_of_released_versions() {
    let directory = json!({
        "type":"external-http", "baseUrl":"https://directory.example.test/tenant/v2",
        "paths":["offices"], "queryParameters":["district"],
        "responseSchema":{"type":"object"}
    });
    let notices = json!({
        "type":"service-function", "baseUrl":"http://127.0.0.1:9020/",
        "function":"draft-notice",
        "authorization":{
            "tokenEndpoint":"http://127.0.0.1:8090/token",
            "clientAssertionAudience":"http://127.0.0.1:8090",
            "clientId":"coordinator-functions",
            "signingKeyRef":"secret:file/function-client-key",
            "resource":"urn:example:notice-functions", "scopes":["functions:invoke"]
        },
        "responseSchema":{"type":"object"}
    });
    for (name, connection, released, short, small) in [
        (
            "directory",
            directory,
            "sha256:e1fbe29cd4644a24d75732220c01279834448f4fa7bc1f61e8dcb766d0387903",
            "sha256:36df9e23db10e1b922a7c295d029a05f8e096db3d28b54e366a5a0809898dde2",
            "sha256:3b0f6819c7fa19f15e664b9cae3b8bb41bb910f76832a00515028d3504dd1f84",
        ),
        (
            "notices",
            notices,
            "sha256:064220bd11ff33549ecfb36b9364093625912a4eb20a6f56cbec76c2f4d15aa1",
            "sha256:784d25476f3fcc30e4eb8f00e64f571677b404156dcb86e2018d9715aee2b0da",
            "sha256:57aad520e1858741d0b4db2538c1140e3a9c94cd1ec4a85cc2ae8aa3b05ee473",
        ),
    ] {
        for (limits, expected) in [
            (json!({}), released),
            (
                json!({"attemptTimeoutMilliseconds":2000, "maximumResponseBytes":65536}),
                released,
            ),
            // An open run goes on after the time of its service was raised.
            (json!({"attemptTimeoutMilliseconds":120_000}), released),
            (json!({"attemptTimeoutMilliseconds":500}), short),
            (json!({"maximumResponseBytes":8192}), small),
        ] {
            let mut document = yaml_value(RUNTIME).unwrap();
            let mut binding = connection.clone();
            binding
                .as_object_mut()
                .unwrap()
                .extend(limits.as_object().unwrap().clone());
            document["connections"] = json!({name:binding});
            assert_eq!(
                load(&document.to_string())
                    .unwrap()
                    .binding_digest()
                    .unwrap(),
                expected,
                "{name} {limits}"
            );
        }
    }
}

#[test]
fn stricter_observation_spacing_is_bounded_and_part_of_the_binding() {
    let original = yaml_value(SCHEDULING_RUNTIME).unwrap();
    let default = load(&original.to_string()).unwrap();
    assert_eq!(default.minimum_observation_interval_seconds.get(), 30);
    let digest = default.binding_digest().unwrap();
    let mut strict = original.clone();
    strict["minimumObservationIntervalSeconds"] = json!(900);
    let strict = load(&strict.to_string()).unwrap();
    assert_eq!(strict.minimum_observation_interval_seconds.get(), 900);
    assert_ne!(digest, strict.binding_digest().unwrap());
    for seconds in [29, 86_401] {
        let mut invalid = original.clone();
        invalid["minimumObservationIntervalSeconds"] = json!(seconds);
        let error = refused(&invalid.to_string());
        assert_eq!(
            error.field.as_deref(),
            Some("/minimumObservationIntervalSeconds")
        );
        assert_eq!(error.code, "config.out-of-range");
    }
}

#[cfg(feature = "schema")]
#[test]
fn generated_runtime_schema_keeps_event_source_identifier_bounds() {
    let schema: Value =
        serde_json::from_str(&registry_coordinator::runtime::runtime_schema().unwrap()).unwrap();
    let mut fragment = json!({"$defs":schema["$defs"],"$ref":"#/$defs/EventSourcesUnderTest"});
    fragment["$defs"]["EventSourcesUnderTest"] = schema["properties"]["eventSources"].clone();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&fragment)
        .unwrap();
    let source = json!({"source":"urn:test:producer", "triggers":{}});
    assert!(validator.is_valid(&json!({"registry":source})));
    for key in ["Invalid", "../registry", "", "123"] {
        let invalid = json!({(key):source});
        assert!(!validator.is_valid(&invalid), "invalid source key {key:?}");
    }
    let too_many = (0..17)
        .map(|i| (format!("source-{i}"), source.clone()))
        .collect::<serde_json::Map<_, _>>();
    assert!(!validator.is_valid(&Value::Object(too_many)));
}

#[test]
fn breg_proposal_follow_settings_are_bounded_and_outside_the_binding_digest() {
    let original: Value = yaml_value(RUNTIME).unwrap();
    let base = load(&original.to_string()).unwrap();
    let digest = base.binding_digest().unwrap();
    assert_eq!(base.connections["applications"].result_check_seconds(), 900);
    assert_eq!(
        base.connections["applications"].request_link(VALID_ID),
        None
    );

    let mut document = original.clone();
    document["connections"]["applications"]["resultCheckSeconds"] = json!(60);
    document["connections"]["applications"]["requestLink"] =
        json!("https://breg.example.test/staff/proposals/{proposalId}?tab=review");
    let changed = load(&document.to_string()).unwrap();
    assert_eq!(
        changed.connections["applications"].result_check_seconds(),
        60
    );
    assert_eq!(
        changed.connections["applications"]
            .request_link(VALID_ID)
            .as_deref(),
        Some("https://breg.example.test/staff/proposals/018f2f9e-5d7a-7c3b-9a1e-2b3c4d5e6f70?tab=review")
    );
    // Both only change how a waiting run is read and shown, so a live run's
    // binding stays the same.
    assert_eq!(changed.binding_digest().unwrap(), digest);
    document["connections"]["applications"]["resultCheckSeconds"] = json!(86_400);
    assert!(load(&document.to_string()).is_ok());

    // A staff app on the operator's own machine may use plain http, as a
    // loopback endpoint may.
    for link in [
        "http://127.0.0.1:18090/proposals/{proposalId}",
        "http://[::1]/proposals/{proposalId}",
    ] {
        let mut document = original.clone();
        document["connections"]["applications"]["requestLink"] = json!(link);
        let loaded = load(&document.to_string()).unwrap();
        assert_eq!(
            loaded.connections["applications"]
                .request_link(VALID_ID)
                .as_deref(),
            Some(link.replace("{proposalId}", VALID_ID).as_str())
        );
    }

    for (member, value) in [
        ("resultCheckSeconds", json!(59)),
        ("resultCheckSeconds", json!(86_401)),
        (
            "requestLink",
            json!("http://breg.example.test/{proposalId}"),
        ),
        ("requestLink", json!("http://localhost:18090/{proposalId}")),
        ("requestLink", json!("http://10.0.0.5/{proposalId}")),
        ("requestLink", json!("ftp://127.0.0.1/{proposalId}")),
        ("requestLink", json!("https://breg.example.test/proposals")),
        (
            "requestLink",
            json!("https://breg.example.test/{proposalId}/{proposalId}"),
        ),
        ("requestLink", json!("https://{proposalId}.example.test/")),
        ("requestLink", json!("not a url {proposalId}")),
    ] {
        let mut document = original.clone();
        document["connections"]["applications"][member] = value.clone();
        let error = refused(&document.to_string());
        assert_eq!(
            error.field.as_deref(),
            Some(format!("/connections/applications/{member}").as_str()),
            "{value}"
        );
    }
}

const VALID_ID: &str = "018f2f9e-5d7a-7c3b-9a1e-2b3c4d5e6f70";

#[test]
fn casework_request_links_report_insecure_transport_at_the_template() {
    let mut document = with_review_connection();
    for link in [
        "http://localhost/reviews/{requestId}",
        "http://staff.example.test/reviews/{requestId}",
        "ftp://127.0.0.1/reviews/{requestId}",
    ] {
        document["connections"]["review"]["requestLink"] = json!(link);
        let error = refused(&document.to_string());
        assert_eq!(error.code, "coordinator.runtime.insecure-url");
        assert_eq!(
            error.field.as_deref(),
            Some("/connections/review/requestLink")
        );
        assert!(finding_at(&error, "/connections/review/requestLink").contains("HTTPS"));
    }
}

#[test]
fn casework_request_links_use_an_exact_request_placeholder_outside_the_binding_digest() {
    let mut document = with_review_connection();
    let binding = load(&document.to_string())
        .unwrap()
        .binding_digest()
        .unwrap();
    for link in [
        "https://staff.example.test/casework/tasks#requestId={requestId}",
        "https://staff.example.test/reviews?requestId={requestId}",
        "https://staff.example.test?requestId={requestId}",
        "https://staff.example.test/review%20tasks/{requestId}",
        "http://127.0.0.1:18090/reviews/{requestId}",
        "http://[::1]/reviews/{requestId}",
        "http://[::ffff:127.0.0.1]/reviews/{requestId}",
    ] {
        document["connections"]["review"]["requestLink"] = json!(link);
        let config = load(&document.to_string()).unwrap();
        assert_eq!(
            config.document().unwrap()["connections"]["review"]["requestLink"],
            link
        );
        assert_eq!(config.binding_digest().unwrap(), binding);
    }

    for link in [
        "https://staff.example.test/reviews",
        "https://staff.example.test/{requestId}?requestId={requestId}",
        "https://staff.example.test/{proposalId}",
        "https://staff.example.test/{requestId}/{proposalId}",
        "https://{requestId}.example.test/reviews",
        "https:///reviews/{requestId}",
        "https://user@staff.example.test/reviews/{requestId}",
        "http://staff.example.test/reviews/{proposalId}",
        "https://staff.example.test/review tasks/{requestId}",
        "https://staff.example.test/{requestId}#a b",
    ] {
        document["connections"]["review"]["requestLink"] = json!(link);
        let error = refused(&document.to_string());
        assert_eq!(error.code, "config.invalid-value");
        assert!(finding_at(&error, "/connections/review/requestLink").contains("{requestId}"));
    }

    let mut document = with_review_connection();
    document["connections"]["applications"]["requestLink"] =
        json!("https://staff.example.test/reviews/{requestId}");
    let error = refused(&document.to_string());
    assert_eq!(
        error.field.as_deref(),
        Some("/connections/applications/requestLink")
    );
}

#[test]
fn an_event_source_signing_key_names_its_replacement() {
    let mut document = yaml_value(RUNTIME).unwrap();
    document["eventSources"] = json!({
        "registry": {
            "source": "urn:example:coordinator:registry",
            "signingKeyRef": "secret:file/event-key"
        }
    });
    let error = refused(&document.to_string());
    let removed = error
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "config.removed-key")
        .expect("the obsolete event source key must be refused");
    assert_eq!(removed.path, "/eventSources/registry/signingKeyRef");
    assert!(removed
        .suggested_action
        .contains("eventSources.<alias>.triggers.<workflow>.<trigger>.hmacSha256KeyRef"));
}

#[test]
fn a_completion_bearer_token_names_its_replacement() {
    let mut document = with_review_connection();
    let completion = document["connections"]["review"]["completion"]
        .as_object_mut()
        .unwrap();
    let reference = completion.remove("hmacSha256KeyRef").unwrap();
    completion.insert("bearerTokenRef".into(), reference);
    let error = refused(&document.to_string());
    let diagnostic = finding_at(&error, "/connections/review/completion/bearerTokenRef");
    assert!(diagnostic.contains("config.removed-key"));
    assert!(diagnostic.contains("hmacSha256KeyRef"));
}

fn event_source() -> Value {
    json!({"source":"urn:example:registry","triggers":{
        "delayed-follow-up":{
            "saved":{"hmacSha256KeyRef":"secret:file/event-key"}
        }
    }})
}

#[test]
fn an_explicit_null_previous_key_is_refused() {
    let mut document = with_review_connection();
    document["eventSources"] = json!({"registry":event_source()});
    for (route, path) in [
        (
            "/eventSources/registry/triggers/delayed-follow-up/saved",
            "/eventSources/registry/triggers/delayed-follow-up/saved/previousHmacSha256KeyRef",
        ),
        (
            "/connections/review/completion",
            "/connections/review/completion/previousHmacSha256KeyRef",
        ),
    ] {
        let mut invalid = document.clone();
        invalid.pointer_mut(route).unwrap()["previousHmacSha256KeyRef"] = Value::Null;
        finding_at(&refused(&invalid.to_string()), path);
    }
}

#[test]
fn a_trigger_without_a_key_is_refused_with_its_path() {
    let mut document = yaml_value(RUNTIME).unwrap();
    document["eventSources"] = json!({"registry":event_source()});
    let config = load(&document.to_string()).unwrap();
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/delayed-follow-up");
    let mut workflow = Definition::load(&project).unwrap().workflow.clone();
    workflow.event_triggers.insert(
        "missing".into(),
        serde_json::from_value(json!({
            "source":"registry", "eventType":"record.created", "dataSchema":"urn:example:event",
            "event":{"type":"object"}, "input":{"type":"literal","value":{}}
        }))
        .unwrap(),
    );
    let error = config.validate_workflow(&workflow).unwrap_err();
    assert_eq!(
        error.field.as_deref(),
        Some(
            format!(
                "/eventSources/registry/triggers/{}/missing/hmacSha256KeyRef",
                workflow.id
            )
            .as_str()
        )
    );
}

#[test]
fn a_key_for_an_undeployed_trigger_is_refused() {
    use registry_coordinator::deployment::{load_workflows, package};
    let root = tempfile::tempdir().unwrap();
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/delayed-follow-up");
    let package_root = root.path().canonicalize().unwrap().join("package");
    let digest = package(&project, &package_root).unwrap();
    let mut document = yaml_value(SINGLE_FLOW).unwrap();
    document["deployment"]["workflows"]["delayed-follow-up"]["package"] =
        json!({"root":package_root,"expectedDigest":digest});
    document["eventSources"] = json!({"registry":event_source()});
    let config = load(&document.to_string()).unwrap();
    let workflows = load_workflows(config.deployment.as_ref().unwrap()).unwrap();
    let error = workflows.validate(&config).unwrap_err();
    assert_eq!(
        error.field.as_deref(),
        Some("/eventSources/registry/triggers/delayed-follow-up/saved/hmacSha256KeyRef")
    );
}

fn with_ingress_keys(document: &mut Value, root: &std::path::Path, key: &[u8]) {
    use registry_platform_testing::fixtures::ED25519_PRIVATE_JWK;
    let root = root.canonicalize().unwrap();
    document["secretProviders"]["file"]["root"] = json!(root);
    document["eventSources"] = json!({"registry":event_source()});
    write_ingress_secret(&root, "event-key", key);
    write_ingress_secret(&root, "client-key", ED25519_PRIVATE_JWK.as_bytes());
}

fn write_ingress_secret(root: &std::path::Path, name: &str, bytes: &[u8]) {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let path = root.join(name);
    fs::write(&path, bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn startup_error(document: &Value) -> registry_coordinator::CoordinatorError {
    let config = load(&document.to_string()).unwrap();
    match registry_coordinator::adapters::HttpAdapters::new(&config) {
        Ok(_) => panic!("startup must refuse the ingress keys"),
        Err(error) => error,
    }
}

const TRIGGER_KEY_PATH: &str =
    "eventSources.registry.triggers.delayed-follow-up.saved.hmacSha256KeyRef";

const COMPLETION_KEY_PATH: &str = "connections.review.completion.hmacSha256KeyRef";
const OTHER_TRIGGER_PATH: &str = "eventSources.registry.triggers.delayed-follow-up.other";

fn shared_key_message(first: &str, second: &str) -> String {
    format!("{first} and {second} resolve to the same key bytes. Give {second} its own key by writing 32 new random bytes to another secret and referencing it there.")
}

#[test]
fn two_triggers_sharing_key_bytes_are_refused_naming_both_paths() {
    let root = tempfile::tempdir().unwrap();
    let mut document = yaml_value(RUNTIME).unwrap();
    with_ingress_keys(&mut document, root.path(), &[0x78; 32]);
    write_ingress_secret(root.path(), "other-key", &[0x78; 32]);
    document["eventSources"]["registry"]["triggers"]["delayed-follow-up"]["other"] =
        json!({"hmacSha256KeyRef":"secret:file/other-key"});
    assert_eq!(
        startup_error(&document).message,
        shared_key_message(
            &format!("{OTHER_TRIGGER_PATH}.hmacSha256KeyRef"),
            TRIGGER_KEY_PATH
        ),
    );
}

#[test]
fn a_triggers_previous_key_equal_to_another_triggers_current_key_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let mut document = yaml_value(RUNTIME).unwrap();
    with_ingress_keys(&mut document, root.path(), &[0x78; 32]);
    write_ingress_secret(root.path(), "other-key", &[0x79; 32]);
    write_ingress_secret(root.path(), "old-key", &[0x78; 32]);
    document["eventSources"]["registry"]["triggers"]["delayed-follow-up"]["other"] = json!({"hmacSha256KeyRef":"secret:file/other-key","previousHmacSha256KeyRef":"secret:file/old-key"});
    assert_eq!(
        startup_error(&document).message,
        shared_key_message(
            &format!("{OTHER_TRIGGER_PATH}.previousHmacSha256KeyRef"),
            TRIGGER_KEY_PATH
        ),
    );
}

#[test]
fn a_trigger_key_equal_to_a_completion_key_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let mut document = with_review_connection();
    with_ingress_keys(&mut document, root.path(), &[0x78; 32]);
    write_ingress_secret(root.path(), "completion-key", &[0x78; 32]);
    document["connections"]["review"]["completion"]["hmacSha256KeyRef"] =
        json!("secret:file/completion-key");
    assert_eq!(
        startup_error(&document).message,
        shared_key_message(TRIGGER_KEY_PATH, COMPLETION_KEY_PATH)
    );
}

fn ingress_binding(document: &mut Value, completion: bool) -> &mut Value {
    if completion {
        &mut document["connections"]["review"]["completion"]
    } else {
        &mut document["eventSources"]["registry"]["triggers"]["delayed-follow-up"]["saved"]
    }
}

#[test]
fn a_previous_key_equal_to_its_current_key_names_the_rotation_steps() {
    for completion in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut document = if completion {
            with_review_connection()
        } else {
            yaml_value(RUNTIME).unwrap()
        };
        with_ingress_keys(&mut document, root.path(), &[0x78; 32]);
        write_ingress_secret(root.path(), "current-key", &[0x79; 32]);
        write_ingress_secret(root.path(), "old-key", &[0x79; 32]);
        let binding = ingress_binding(&mut document, completion);
        binding["hmacSha256KeyRef"] = json!("secret:file/current-key");
        binding["previousHmacSha256KeyRef"] = json!("secret:file/old-key");
        let current = if completion {
            COMPLETION_KEY_PATH
        } else {
            TRIGGER_KEY_PATH
        };
        let previous = current.replace(".hmacSha256KeyRef", ".previousHmacSha256KeyRef");
        let error = startup_error(&document);
        assert_eq!(error.suggested_action.as_deref(), Some(format!(
            "{previous} holds the same bytes as {current}. To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}."
        ).as_str()));
    }
}

#[test]
fn missing_ingress_keys_explain_how_to_restore_them() {
    assert_ingress_resolution_failure(
        "the referenced secret is unavailable",
        "Create the secret under the configured provider, or correct the name.",
        |_| {},
    );
}

#[cfg(unix)]
#[test]
fn group_readable_ingress_keys_explain_how_to_secure_them() {
    use registry_platform_config::SecretError;
    use std::os::unix::fs::PermissionsExt;
    assert_ingress_resolution_failure(
        "the referenced secret file is unsafe",
        SecretError::UnsafeFile(registry_platform_config::SecretFileCheck::GroupAccess)
            .suggested_action(),
        |root| {
            write_ingress_secret(root, "refused-key", &[0x79; 32]);
            fs::set_permissions(root.join("refused-key"), fs::Permissions::from_mode(0o640))
                .unwrap();
        },
    );
}

fn assert_ingress_resolution_failure(
    reason: &str,
    action: &str,
    prepare: impl Fn(&std::path::Path),
) {
    for completion in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut document = if completion {
            with_review_connection()
        } else {
            yaml_value(RUNTIME).unwrap()
        };
        with_ingress_keys(&mut document, root.path(), &[0x78; 32]);
        prepare(root.path());
        ingress_binding(&mut document, completion)["hmacSha256KeyRef"] =
            json!("secret:file/refused-key");
        let path = if completion {
            COMPLETION_KEY_PATH
        } else {
            TRIGGER_KEY_PATH
        };
        let error = startup_error(&document);
        assert_eq!(
            error.suggested_action.as_deref(),
            Some(format!("{path} could not be resolved: {reason}. {action}").as_str())
        );
    }
}

#[test]
fn a_65_byte_completion_key_is_refused_as_connection_configuration() {
    let root = tempfile::tempdir().unwrap();
    let mut document = with_review_connection();
    with_ingress_keys(&mut document, root.path(), &[0x78; 32]);
    write_ingress_secret(root.path(), "completion-key", &[0x79; 65]);
    ingress_binding(&mut document, true)["hmacSha256KeyRef"] = json!("secret:file/completion-key");
    let error = startup_error(&document);
    assert_eq!(error.code, "adapter.configuration");
    assert_eq!(
        error.field.as_deref(),
        Some("/connections/review/completion/hmacSha256KeyRef")
    );
    assert_eq!(
        error.suggested_action.as_deref(),
        Some(
            format!("{COMPLETION_KEY_PATH} resolved to 65 bytes. Supply 32 to 64 exact key bytes.")
                .as_str()
        )
    );
}

#[test]
fn a_65_byte_key_ending_in_a_newline_names_its_length_and_the_newline() {
    let root = tempfile::tempdir().unwrap();
    let mut document = yaml_value(RUNTIME).unwrap();
    let mut key = vec![b'x'; 64];
    key.push(b'\n');
    with_ingress_keys(&mut document, root.path(), &key);
    let error = startup_error(&document);
    let advice = error.suggested_action.as_deref().unwrap();
    assert!(advice.contains(TRIGGER_KEY_PATH));
    assert!(advice.contains("65 bytes"));
    assert!(advice.contains("newline"));
    assert!(!advice.contains(&"x".repeat(64)));
}

#[test]
fn a_verification_key_the_receiver_cannot_use_is_refused_at_startup() {
    let root = tempfile::tempdir().unwrap();
    let mut document = yaml_value(RUNTIME).unwrap();
    with_ingress_keys(&mut document, root.path(), b"short");
    let error = startup_error(&document);
    let advice = error.suggested_action.as_deref().unwrap();
    assert!(advice.contains(TRIGGER_KEY_PATH));
    assert!(advice.contains("5 bytes"));
}

/// How many steps may call a connection at once is a setting of the worker.
/// A live run does not hold it.
#[test]
fn the_calls_at_once_are_bounded_and_stay_outside_the_identity() {
    let example = |text: &str, name: &'static str| {
        let document = yaml_value(text).unwrap();
        let connection = document["connections"][name].clone();
        assert!(!connection.is_null(), "{name}");
        (document, name, connection)
    };
    let decision =
        include_str!("../../../products/coordinator/examples/decision-follow-up/runtime.yaml");
    let directory =
        include_str!("../../../products/coordinator/examples/external-directory/runtime.yaml");
    let function = json!({
        "type":"service-function", "baseUrl":"http://127.0.0.1:9020/",
        "function":"draft-notice",
        "authorization":{
            "tokenEndpoint":"http://127.0.0.1:8090/token",
            "clientAssertionAudience":"http://127.0.0.1:8090",
            "clientId":"coordinator-functions",
            "signingKeyRef":"secret:file/function-client-key",
            "resource":"urn:example:notice-functions", "scopes":["functions:invoke"]
        },
        "responseSchema":{"type":"object"}
    });
    for ((document, name, connection), maximum) in [
        (example(RUNTIME, "applications"), 7),
        (example(RUNTIME, "notices"), 7),
        (example(REVIEW_RUNTIME, "review"), 7),
        (example(SCHEDULING_RUNTIME, "bookings"), 7),
        (example(directory, "directory"), 5),
        (example(decision, "assessor"), 5),
        ((yaml_value(RUNTIME).unwrap(), "functions", function), 5),
    ] {
        let with = |calls: Option<Value>| {
            let mut document = document.clone();
            document["connections"][name] = connection.clone();
            if let Some(calls) = calls {
                document["connections"][name]["maximumConcurrentCalls"] = calls;
            }
            document.to_string()
        };
        let identity = load(&with(None)).unwrap().binding_digest().unwrap();
        for calls in [1, maximum] {
            assert_eq!(
                load(&with(Some(json!(calls))))
                    .unwrap()
                    .binding_digest()
                    .unwrap(),
                identity,
                "{name} {calls}"
            );
        }
        for calls in [json!(0), json!(maximum + 1), json!("2")] {
            let error = refused(&with(Some(calls.clone())));
            assert!(
                error
                    .diagnostics
                    .iter()
                    .any(|finding| finding.path
                        == format!("/connections/{name}/maximumConcurrentCalls")),
                "{name} {calls}: {error:?}"
            );
        }
    }
}

#[test]
fn check_warns_when_the_pool_leaves_too_few_lanes() {
    let warnings = |pool: Option<u32>, calls: Option<u32>| {
        let mut document = yaml_value(RUNTIME).unwrap();
        if let Some(pool) = pool {
            document["database"]["pool"] = json!({"maximumConnections":pool});
        }
        if let Some(calls) = calls {
            document["connections"]["applications"]["maximumConcurrentCalls"] = json!(calls);
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("runtime.yaml");
        fs::write(&path, document.to_string()).unwrap();
        RuntimeConfig::check_file(&path, false)
            .diagnostics
            .into_iter()
            .filter(|finding| finding.code == "coordinator.runtime.lanes")
            .inspect(|finding| {
                assert_eq!(finding.severity, registry_platform_yaml::Severity::Warning);
            })
            .map(|finding| (finding.path, finding.message, finding.suggested_action))
            .collect::<Vec<_>>()
    };
    assert!(warnings(None, None).is_empty());
    assert!(warnings(Some(10), Some(7)).is_empty());

    let pool = "/database/pool/maximumConnections";
    let small = warnings(Some(9), None);
    assert_eq!(small.len(), 1);
    assert_eq!(small[0].0, pool);
    assert!(small[0].1.contains("at most 7 steps"), "{small:?}");
    // With two lanes one outside call can hold every step that calls a product.
    let smallest = warnings(Some(4), None);
    assert!(smallest[0].1.contains("at most 2 steps"), "{smallest:?}");
    assert_ne!(small[0].2, smallest[0].2);

    let written = warnings(Some(6), Some(5));
    assert_eq!(written.len(), 2);
    assert_eq!(
        written[0].0,
        "/connections/applications/maximumConcurrentCalls"
    );
    assert!(written[0].1.contains("at most 3 steps"), "{written:?}");
}
