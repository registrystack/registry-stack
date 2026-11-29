// SPDX-License-Identifier: Apache-2.0
use registry_coordinator::runtime::RuntimeConfig;
use serde_json::{json, Value};
use std::io::Write;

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
    let access = document.pointer_mut(AUTH).unwrap();
    access["issuers"]["main"]["allowedClients"] = json!("from-access-profiles");
    access["accessProfiles"] = json!({
        "producer": {
            "requesterClients": ["Client.v1/producer"],
            "subjects": ["producer-subject"],
            "requiredScopes": ["coordinator:start"],
            "workflows": ["delayed-follow-up"],
            "actions": ["start", "status"]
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
        "\n      z-first:\n        requesterClients:\n        - repeated-client\n        subjects: [\"${DEFERRED_SUBJECT}\"]\n        requiredScopes: [coordinator:start]\n        actions: [status]\n        workflows: [delayed-follow-up]\n      producer:\n",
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
        Authenticator::new(Vec::new(), access.access_profiles)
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
