use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::*;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/identity");

fn fixture(name: &str) -> String {
    fs::read_to_string(Path::new(DIR).join(name)).expect("fixture")
}

#[derive(Clone)]
struct Case {
    deployment: String,
    facts: Vec<(String, String)>,
    jwks: BTreeMap<String, Vec<u8>>,
}

fn case() -> Case {
    Case {
        deployment: fixture("legacy-test-template.txt"),
        facts: vec![
            ("breg".into(), fixture("facts-breg.yaml")),
            ("evidence".into(), fixture("facts-evidence.yaml")),
        ],
        jwks: ["case-portal", "field-agent", "task-agent"]
            .into_iter()
            .map(|name| {
                (
                    format!("keys/{name}.jwks.json"),
                    fixture(&format!("keys/{name}.jwks.json")).into_bytes(),
                )
            })
            .collect(),
    }
}

const SESSION_EXCHANGE_RUNTIME: &str = r#"
apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
issuer:
  id: https://id.registry.example
personAudience: urn:breg:example
modules:
  - audience: person
  - audience: urn:casework:review
    signIns: [citizen]
    sourceReads:
      sourceAudience: urn:breg:source
  - audience: urn:excluded
    signIns: [staff]
signIns:
  citizen:
    clientId: citizen-external
    identityProvider:
      id: https://upstream.example/issuer
      authorization: https://upstream.example/authorize
      token: https://upstream.example/token
      jwks: https://upstream.example/keys
    productTokens:
      clientId: citizen-product-exchange
      signingKeyRef: secret:file/citizen-exchange.jwk
      scopes: []
  staff:
    clientId: staff-portal
session:
  absoluteLifetimeSeconds: 900
"#;

fn session_exchange_case() -> Case {
    let mut case = case();
    case.facts[0].1 = case.facts[0].1.replace(
        "  - staff-portal\n",
        "  - staff-portal\n  - citizen-product-exchange\n",
    );
    case.facts[1].1 = case.facts[1].1.replace(
        "allowedClients: unrestricted",
        "allowedClients:\n  - field-agent\n  - task-agent",
    );
    case.facts.push((
        "casework".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: casework
issuer: https://id.registry.example
audience: urn:casework:review
allowedClients:
  - citizen-product-exchange
claims:
  registry_actor_kind: string
accessProfiles:
  - id: resident-applications
    scopes: [casework:apply]
    requesterClients: [citizen-product-exchange]
"#
        .to_owned(),
    ));
    case.facts.push((
        "documents".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: documents
issuer: https://id.registry.example
audience: urn:breg:source
allowedClients:
  - citizen-product-exchange
claims:
  registry_actor_kind: string
accessProfiles:
  - id: resident-documents
    scopes: [documents:read]
    requesterClients: [citizen-product-exchange]
"#
        .to_owned(),
    ));
    case.jwks.insert(
        "keys/citizen-product-exchange.jwks.json".to_owned(),
        fixture("keys/case-portal.jwks.json").into_bytes(),
    );
    case
}

fn merge_service_roles(service: Vec<u8>, extra_roles: &Value) -> Vec<u8> {
    let Some(extra) = extra_roles.as_object() else {
        return service;
    };
    if extra.is_empty() {
        return service;
    }
    let mut document: Value = serde_json::from_slice(&service).expect("service JSON");
    let roles = document["roles"].as_object_mut().expect("roles map");
    for (name, definition) in extra {
        roles.insert(name.clone(), definition.clone());
    }
    serde_json::to_vec_pretty(&document).expect("service serializes")
}

const DEFAULT_EXCHANGE_CLIENT_ENTRY: &str = "\nsessionExchangeClients:\n  - id: citizen-product-exchange\n    identityProvider: https://upstream.example/issuer\n    products: [breg, casework, documents]\n    roles: []\n";

fn run_session_projection_with(
    runtime: &str,
    exchange_section: &str,
    extra_service_roles: &Value,
    enforces_exchange_grants: bool,
) -> Result<Generated, ToolingError> {
    project_session_case(
        &session_exchange_case(),
        runtime,
        exchange_section,
        extra_service_roles,
        enforces_exchange_grants,
    )
}

fn project_session_case(
    case: &Case,
    runtime: &str,
    exchange_section: &str,
    extra_service_roles: &Value,
    enforces_exchange_grants: bool,
) -> Result<Generated, ToolingError> {
    let facts: Vec<_> = case
        .facts
        .iter()
        .map(|(label, value)| Source {
            label,
            bytes: value.as_bytes(),
        })
        .collect();
    let deployment_template = format!("{}{exchange_section}", case.deployment);
    let (deployment, service) = role_documents(&deployment_template, &facts);
    let service = merge_service_roles(service, extra_service_roles);
    generate_with_session_runtime_enforcement(
        &Inputs {
            deployment: Source {
                label: "deployment.yaml",
                bytes: &deployment,
            },
            service: Source {
                label: "service.yaml",
                bytes: &service,
            },
            facts: &facts,
            public_jwks: &case.jwks,
        },
        Some(Source {
            label: "session.yaml",
            bytes: runtime.as_bytes(),
        }),
        enforces_exchange_grants,
    )
}

fn run_session_projection(runtime: &str) -> Result<Generated, ToolingError> {
    run_session_projection_with(
        runtime,
        DEFAULT_EXCHANGE_CLIENT_ENTRY,
        &json!({}),
        session_exchange::PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS,
    )
}

fn refusal_codes(result: Result<Generated, ToolingError>) -> Vec<String> {
    match result {
        Ok(_) => Vec::new(),
        Err(ToolingError::FileRefused { report, .. }) => report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.clone())
            .collect(),
        Err(ToolingError::IdentityRefused { code, .. }) => vec![code.to_owned()],
        Err(other) => panic!("unexpected error: {other}"),
    }
}

struct Registers {
    deployment: String,
    service: String,
    runtime: String,
    facts: BTreeMap<&'static str, String>,
    enforce_exchange_grants: bool,
}

fn registers() -> Registers {
    Registers {
        deployment: fixture("registers/deployment.yaml"),
        service: fixture("registers/service.yaml"),
        runtime: fixture("registers/session-runtime.yaml"),
        facts: ["farmers", "land", "vehicles"]
            .map(|name| (name, fixture(&format!("registers/facts-{name}.yaml"))))
            .into(),
        enforce_exchange_grants: false,
    }
}

impl Registers {
    fn run(&self) -> Result<Generated, ToolingError> {
        self.run_with_runtime(Some(&self.runtime))
    }

    fn run_with_runtime(&self, runtime: Option<&str>) -> Result<Generated, ToolingError> {
        let facts: Vec<_> = self
            .facts
            .iter()
            .map(|(&label, contents)| Source {
                label,
                bytes: contents.as_bytes(),
            })
            .collect();
        let public_jwks = ["farm-office", "portal-exchange"]
            .map(|client| {
                let path = format!("keys/{client}.jwks.json");
                let bytes = fixture(&format!("registers/{path}")).into_bytes();
                (path, bytes)
            })
            .into();
        let inputs = Inputs {
            deployment: Source {
                label: "deployment.yaml",
                bytes: self.deployment.as_bytes(),
            },
            service: Source {
                label: "service.yaml",
                bytes: self.service.as_bytes(),
            },
            facts: &facts,
            public_jwks: &public_jwks,
        };
        let runtime = runtime.map(|runtime| Source {
            label: "session-runtime.yaml",
            bytes: runtime.as_bytes(),
        });
        if self.enforce_exchange_grants {
            generate_with_session_runtime_enforcement(&inputs, runtime, true)
        } else {
            generate_with_session_runtime(&inputs, runtime)
        }
    }
}

#[test]
fn three_registers_and_one_session_exchange_client_generate_every_resource() {
    let case = registers();
    let generated = case.run().unwrap();

    assert_eq!(generated.summary.resource_servers, 3);
    let documents = resources(&generated);
    let servers = of_type(&documents, "resource_server");
    assert_eq!(servers.len(), 3);
    let office = agent_for(&generated, "farm-office");
    assert_eq!(
        grants_for(&documents, &office["id"]),
        BTreeMap::from([("urn:breg:farmers", json!(["records:get"]))])
    );
    let portal = agent_for(&generated, "portal-exchange");
    assert_eq!(
        portal["inboundAuthConfig"][0]["config"]["grantTypes"],
        json!(["urn:ietf:params:oauth:grant-type:token-exchange"])
    );

    let receipt: Value = serde_json::from_slice(&generated.files[RECEIPT_FILE]).unwrap();
    let inputs = &receipt["inputs"]["facts"];
    let exchange = &receipt["sessionExchangeClients"]["portal-exchange"];
    assert_eq!(inputs.as_object().unwrap().len(), 3);
    assert_eq!(exchange["products"].as_object().unwrap().len(), 3);
    assert_eq!(
        exchange["audiences"],
        json!(["urn:breg:farmers", "urn:breg:land", "urn:breg:vehicles"])
    );
    let mut ids = BTreeSet::new();
    let mut digests = BTreeSet::new();
    for (name, audience, expected_actions) in [
        ("farmers", "urn:breg:farmers", &["get"][..]),
        ("land", "urn:breg:land", &["get", "search"][..]),
        ("vehicles", "urn:breg:vehicles", &["lookup"][..]),
    ] {
        let server = servers
            .iter()
            .find(|server| server["identifier"] == audience)
            .expect("register resource server");
        assert!(ids.insert(server["id"].as_str().unwrap()));
        let resources = server["resources"].as_array().unwrap();
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0]["handle"], "records");
        let actions: Vec<_> = resources[0]["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|action| action["handle"].as_str().unwrap())
            .collect();
        assert_eq!(actions, expected_actions, "{audience}");

        let digest = inputs[name]["digest"].as_str().unwrap();
        assert!(digests.insert(digest));
        assert_eq!(digest, digest_of(case.facts[name].as_bytes()));
        let product = &exchange["products"][name];
        assert_eq!(product["kind"], "breg");
        assert_eq!(product["audience"], audience);
        assert_eq!(product["accessProfiles"], json!([]));
        assert_eq!(product["scopes"], json!([]));
        assert_eq!(exchange["scopes"][audience], json!([]));
    }
}

fn assert_farmers_only(generated: &Generated, client: &str) {
    let agent = agent_for(generated, client);
    assert_eq!(
        grants_for(&resources(generated), &agent["id"]),
        BTreeMap::from([("urn:breg:farmers", json!(["records:get"]))])
    );
}

#[test]
fn each_register_keeps_its_own_grants_when_profiles_share_a_name() {
    let mut office = registers();
    assert_farmers_only(&office.run().unwrap(), "farm-office");

    let land = office.facts.get_mut("land").unwrap();
    *land = land.replace("[portal-exchange]", "[portal-exchange, farm-office]");
    office.service.push_str("      land: [reader]\n");
    let generated = office.run().unwrap();
    let agent = agent_for(&generated, "farm-office");
    assert_eq!(
        grants_for(&resources(&generated), &agent["id"]),
        BTreeMap::from([
            ("urn:breg:farmers", json!(["records:get"])),
            ("urn:breg:land", json!(["records:get", "records:search"])),
        ])
    );

    let mut portal = registers();
    portal.enforce_exchange_grants = true;
    portal.service.push_str(
        "  portal-reader:\n    actorKind: human\n    accessProfiles:\n      farmers: [reader]\n",
    );
    portal.deployment = portal
        .deployment
        .replace("roles: []", "roles: [portal-reader]");
    portal.runtime = portal
        .runtime
        .replace("urn:breg:farmers: []", "urn:breg:farmers: [records:get]");
    let generated = portal.run().unwrap();
    assert_farmers_only(&generated, "portal-exchange");
    let receipt: Value = serde_json::from_slice(&generated.files[RECEIPT_FILE]).unwrap();
    assert_eq!(
        receipt["sessionExchangeClients"]["portal-exchange"]["scopes"],
        json!({
            "urn:breg:farmers": ["records:get"],
            "urn:breg:land": [],
            "urn:breg:vehicles": []
        })
    );
}

#[test]
fn a_client_one_register_admits_is_refused_on_another() {
    let mut case = registers();
    assert_farmers_only(&case.run().unwrap(), "farm-office");

    case.service.push_str("      land: [reader]\n");
    assert_eq!(
        refusal_codes(case.run()),
        ["identity.deployment.client-not-admitted"]
    );
}

#[test]
fn the_bare_product_name_of_a_repeated_product_names_nothing() {
    let mut role = registers();
    role.service = role.service.replace("farmers: [reader]", "breg: [reader]");
    assert_eq!(
        refusal_codes(role.run()),
        ["identity.deployment.unknown-product"]
    );

    let mut exchange = registers();
    exchange.deployment = exchange
        .deployment
        .replace("[farmers, land, vehicles]", "[farmers, land, vehicles, breg]");
    assert_eq!(
        refusal_codes(exchange.run()),
        ["identity.deployment.unknown-product"]
    );
}

#[test]
fn an_unused_role_needs_an_instance_name_for_a_repeated_product() {
    let mut case = registers();
    case.service.push_str(
        "  unused:\n    actorKind: service\n    accessProfiles:\n      breg: [reader]\n",
    );
    let Err(ToolingError::FileRefused { report, .. }) = case.run() else {
        panic!("expected a service role refusal");
    };
    let [diagnostic] = report.diagnostics() else {
        panic!("expected one role reference diagnostic");
    };
    assert_eq!(diagnostic.code, "identity.deployment.unknown-product");
    assert_eq!(diagnostic.path, "/roles/unused/accessProfiles/breg");
    assert_eq!(diagnostic.source.as_ref().unwrap().file, "service.yaml");
    assert_eq!(
        diagnostic.suggested_action,
        "Use the instance name declared under audiences in the deployment file."
    );

    case.deployment = case
        .deployment
        .replace("vehicles: urn:breg:vehicles", "breg: urn:breg:vehicles")
        .replace("[farmers, land, vehicles]", "[farmers, land, breg]");
    case.run().unwrap();
}

#[test]
fn a_session_exchange_client_lists_exactly_the_registers_it_reaches() {
    let mut case = registers();
    let vehicles = case.facts.get_mut("vehicles").unwrap();
    *vehicles = vehicles.replace("[portal-exchange]", "[vehicle-office]");
    assert_eq!(
        refusal_codes(case.run()),
        ["identity.deployment.client-not-admitted"]
    );

    case.deployment = case
        .deployment
        .replace("[farmers, land, vehicles]", "[farmers, land]");
    assert_eq!(
        refusal_codes(case.run()),
        ["identity.session.exchange-grant-audience"]
    );

    // Align Session with the two listed registers before restoring admission on the third.
    let mut runtime = parse(&case.runtime);
    runtime["modules"]
        .as_array_mut()
        .unwrap()
        .retain(|module| module["id"] != "vehicles");
    runtime["signIns"]["citizen"]["productTokens"]["scopes"]
        .as_object_mut()
        .unwrap()
        .remove("urn:breg:vehicles")
        .unwrap();
    case.runtime = runtime.to_string();
    case.run().unwrap();
    case.facts
        .insert("vehicles", fixture("registers/facts-vehicles.yaml"));
    assert_eq!(
        refusal_codes(case.run()),
        ["identity.deployment.delegating-client-not-allowed"]
    );
}

#[test]
fn a_scope_free_exchange_audience_counts_toward_the_server_limit_without_a_runtime() {
    let case = registers();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("service.yaml"), case.service).unwrap();
    fs::create_dir(root.join("keys")).unwrap();
    let key = "keys/farm-office.jwks.json";
    fs::write(root.join(key), fixture(&format!("registers/{key}"))).unwrap();

    // Only land admits the exchange client, and it has no access profiles.
    let mut land = parse(&case.facts["land"]);
    land["accessProfiles"] = json!([]);
    let mut facts = vec![root.join("land.yaml")];
    fs::write(&facts[0], land.to_string()).unwrap();
    let mut runtime = parse(&case.runtime);
    runtime["modules"]
        .as_array_mut()
        .unwrap()
        .retain(|module| module["id"] == "land");
    runtime["signIns"]["citizen"]["productTokens"]["scopes"] = json!([]);
    let session = root.join("session-runtime.yaml");
    fs::write(&session, runtime.to_string()).unwrap();

    let mut deployment = parse(&case.deployment);
    deployment["sessionExchangeClients"][0]["products"] = json!(["land"]);
    deployment["audiences"] = json!({"land": land["audience"]});
    let path = root.join("deployment.yaml");
    let mut scoped = parse(&case.facts["farmers"]);
    scoped["allowedClients"] = json!(["farm-office"]);
    for name in ["farmers", "a", "b", "c", "d", "e", "f", "g"] {
        scoped["audience"] = json!(format!("urn:breg:{name}"));
        deployment["audiences"][name] = scoped["audience"].clone();
        let file = root.join(format!("{name}.yaml"));
        fs::write(&file, scoped.to_string()).unwrap();
        facts.push(file);
        if facts.len() < 8 {
            continue;
        }
        fs::write(&path, deployment.to_string()).unwrap();
        for runtime in [Some(session.as_path()), None] {
            let checked =
                crate::identity_check::check_file_with_session_runtime(&path, &facts, runtime);
            let report = checked.report;
            assert_eq!(report.warning_count(), usize::from(runtime.is_none()));
            if runtime.is_none() {
                let warning = &report.diagnostics()[0];
                assert_eq!(warning.code, "identity.session.runtime-not-checked");
                assert_eq!(warning.path, "/sessionExchangeClients");
            }
            assert_eq!(report.error_count(), usize::from(facts.len() == 9));
            if facts.len() == 9 {
                let error = report.diagnostics().last().unwrap();
                assert_eq!(error.code, "platform.check.refused");
                assert!(error.message.contains("1..=8 resource servers"));
            }
        }
    }
}

/// The runtime's functions, keyed by id as Session writes them: `signed` as
/// `apply`, then a public function `lookup` that reaches vehicles.
fn with_functions(case: &mut Registers, signed: Value) {
    let mut runtime = parse(&case.runtime);
    runtime["functions"] = json!({"entries": {
        "apply": signed,
        "lookup": {
            "callers": {"public": {}},
            "asService": {
                "role": "lookup",
                "products": [{"product": "vehicles", "module": "vehicles"}]
            }
        }
    }});
    case.runtime = runtime.to_string();
}

/// The check of `case` with its runtime, through files as an operator passes
/// them.
fn check_registers_with_runtime(case: &Registers) -> registry_platform_yaml::Report {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("keys")).unwrap();
    let key = "keys/farm-office.jwks.json";
    fs::write(root.join(key), fixture(&format!("registers/{key}"))).unwrap();
    let mut facts = Vec::new();
    for (name, text) in &case.facts {
        let path = root.join(format!("{name}.yaml"));
        fs::write(&path, text).unwrap();
        facts.push(path);
    }
    for (name, text) in [
        ("deployment.yaml", &case.deployment),
        ("service.yaml", &case.service),
        ("session-runtime.yaml", &case.runtime),
    ] {
        fs::write(root.join(name), text).unwrap();
    }
    crate::identity_check::check_file_with_session_runtime(
        &root.join("deployment.yaml"),
        &facts,
        Some(&root.join("session-runtime.yaml")),
    )
    .report
}

/// The code and path of each diagnostic, and whether it is placed in its file.
fn placed(report: &registry_platform_yaml::Report) -> Vec<(String, String, bool)> {
    report
        .diagnostics()
        .iter()
        .map(|diagnostic| {
            let source = diagnostic.source.as_ref();
            (
                diagnostic.code.clone(),
                diagnostic.path.clone(),
                source.is_some_and(|source| source.line.is_some() && source.column.is_some()),
            )
        })
        .collect()
}

fn with_call_context(case: &mut Registers, name: &'static str, member: Value) {
    let mut facts = parse(&case.facts[name]);
    facts["callContext"] = member;
    case.facts.insert(name, facts.to_string());
}

fn refusal_report(result: Result<Generated, ToolingError>) -> registry_platform_yaml::Report {
    match result {
        Err(ToolingError::FileRefused { report, .. }) => *report,
        Ok(_) => panic!("expected a refusal"),
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn every_product_a_signed_function_reaches_states_a_call_context_verifier() {
    let mut case = registers();
    with_functions(
        &mut case,
        json!({
            "callers": {"page": {"signIns": ["citizen"]}},
            "asCaller": [{"product": "farmers", "module": "farmers"}],
            "asService": {
                "role": "farm-reader",
                "products": [{"product": "land", "module": "land"}]
            }
        }),
    );
    // Only the public function reaches vehicles, whose facts state no verifier.
    with_call_context(&mut case, "farmers", json!({"type": "compared-clean"}));
    let report = refusal_report(case.run());
    let [missing] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(
        missing.code,
        "identity.session.call-context-verifier-missing"
    );
    assert_eq!(missing.path, "/functions/entries/apply/asService/products/0");
    assert!(missing.message.contains("land"), "{}", missing.message);
    assert_eq!(
        missing.source.as_ref().unwrap().file,
        "session-runtime.yaml"
    );
    // The check reads the same runtime and places the same finding.
    let expected = vec![(
        missing.code.clone(),
        missing.path.clone(),
        true,
    )];
    assert_eq!(placed(&report), expected);
    assert_eq!(placed(&check_registers_with_runtime(&case)), expected);

    // Keys fetched at run time, or unreadable where the facts were written,
    // were not compared. That is no finding.
    with_call_context(&mut case, "land", json!({"type": "not-compared"}));
    case.run().unwrap();

    // A product reached as the caller is judged the same way.
    case.facts
        .insert("farmers", fixture("registers/facts-farmers.yaml"));
    let report = refusal_report(case.run());
    let [missing] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(
        missing.code,
        "identity.session.call-context-verifier-missing"
    );
    assert_eq!(missing.path, "/functions/entries/apply/asCaller/0");
    assert!(missing.message.contains("farmers"), "{}", missing.message);
}

#[test]
fn a_reused_call_context_key_is_refused_once_with_its_product_issuer_entry_and_key() {
    let mut case = registers();
    with_functions(
        &mut case,
        json!({
            "callers": {"page": {"signIns": ["citizen"]}},
            "asCaller": [{"product": "vehicles", "module": "vehicles"}],
            "asService": {
                "role": "farm-reader",
                "products": [{"product": "vehicles", "module": "vehicles"}]
            }
        }),
    );
    with_call_context(
        &mut case,
        "vehicles",
        json!({"type": "reused", "issuerId": "vehicle-office", "kid": "context-2026"}),
    );
    let report = refusal_report(case.run());
    let [reused] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(reused.code, "identity.session.call-context-key-reused");
    assert_eq!(reused.path, "/functions/entries/apply/asCaller/0");
    let expected = vec![(reused.code.clone(), reused.path.clone(), true)];
    assert_eq!(placed(&report), expected);
    assert_eq!(placed(&check_registers_with_runtime(&case)), expected);
    for named in ["vehicles", "vehicle-office", "context-2026"] {
        assert!(reused.message.contains(named), "{}", reused.message);
    }
    assert!(
        reused
            .suggested_action
            .contains("call context key of its own"),
        "{}",
        reused.suggested_action
    );

    with_call_context(
        &mut case,
        "vehicles",
        json!({"type": "reused", "issuerId": "vehicle-office"}),
    );
    let report = refusal_report(case.run());
    let [reused] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(reused.code, "identity.session.call-context-key-reused");
    assert!(reused.message.contains("vehicle-office"), "{}", reused.message);
}

#[test]
fn a_destination_in_the_shared_person_audience_resolves_to_its_own_product() {
    let person = "urn:registry:person";
    let mut case = registers();
    let mut deployment = parse(&case.deployment);
    deployment
        .as_object_mut()
        .unwrap()
        .remove("sessionExchangeClients");
    deployment["personAudience"] = json!(person);
    deployment["audiences"]["farmers"] = json!(person);
    case.deployment = deployment.to_string();
    let mut runtime = parse(&case.runtime);
    runtime["signIns"] = json!({"staff": {"clientId": "staff-portal"}});
    runtime["personAudience"] = json!(person);
    runtime["modules"][0]["audience"] = json!("person");
    runtime["modules"].as_array_mut().unwrap().push(json!({
        "id": "records",
        "product": "documents",
        "prefix": "/api/records/",
        "audience": "person"
    }));
    case.runtime = runtime.to_string();
    with_functions(
        &mut case,
        json!({
            "callers": {"page": {"signIns": ["staff"]}},
            "asCaller": [{"product": "records", "module": "records"}]
        }),
    );
    let mut farmers = parse(&case.facts["farmers"]);
    farmers["audience"] = json!(person);
    case.facts.insert("farmers", farmers.to_string());
    let mut documents = parse(&case.facts["land"]);
    documents["product"] = json!("documents");
    documents["audience"] = json!(person);
    documents["allowedClients"] = json!(["farm-office"]);
    documents["accessProfiles"] = json!([{"id": "reader", "scopes": ["documents:read"]}]);
    case.facts.insert("documents", documents.to_string());

    // The register in the person audience states a verifier, the reached
    // documents instance does not.
    with_call_context(&mut case, "farmers", json!({"type": "compared-clean"}));
    let report = refusal_report(case.run());
    let [missing] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(
        missing.code,
        "identity.session.call-context-verifier-missing"
    );
    assert_eq!(missing.path, "/functions/entries/apply/asCaller/0");
    assert!(missing.message.contains("documents"), "{}", missing.message);

    case.facts.insert("farmers", farmers.to_string());
    with_call_context(&mut case, "documents", json!({"type": "compared-clean"}));
    case.run().unwrap();
}

/// A native staff page function reaches the documents module `records` as the
/// caller. No facts document states documents in that module's audience.
fn a_reach_no_facts_describe() -> Registers {
    let mut case = registers();
    let mut deployment = parse(&case.deployment);
    deployment
        .as_object_mut()
        .unwrap()
        .remove("sessionExchangeClients");
    case.deployment = deployment.to_string();
    let mut service = parse(&case.service);
    service["functions"] = json!({"apply": {"callers": {"page": {}}, "asCaller": ["records"]}});
    case.service = service.to_string();
    let mut runtime = parse(&case.runtime);
    runtime["signIns"] = json!({"staff": {"clientId": "staff-portal"}});
    runtime["modules"].as_array_mut().unwrap().push(json!({
        "id": "records",
        "product": "documents",
        "prefix": "/api/records/",
        "audience": "urn:documents:records",
        "signIns": ["staff"]
    }));
    case.runtime = runtime.to_string();
    with_functions(
        &mut case,
        json!({
            "callers": {"page": {"signIns": ["staff"]}},
            "asCaller": [{"product": "records", "module": "records"}]
        }),
    );
    case
}

fn assert_missing_facts_named(report: &registry_platform_yaml::Report) {
    let [missing] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(missing.severity, Severity::Error);
    assert_eq!(
        missing.code,
        "identity.session.call-context-verifier-missing"
    );
    assert_eq!(missing.path, "/functions/entries/apply/asCaller/0");
    assert!(
        missing
            .source
            .as_ref()
            .is_some_and(|source| source.line.is_some() && source.column.is_some()),
        "{report}"
    );
    assert!(missing.message.contains("records"), "{}", missing.message);
    assert!(
        missing.suggested_action.contains("documents"),
        "{}",
        missing.suggested_action
    );
    assert!(
        missing.suggested_action.contains("identity facts"),
        "{}",
        missing.suggested_action
    );
}

#[test]
fn generation_names_the_module_of_a_reach_no_facts_describe() {
    assert_missing_facts_named(&refusal_report(a_reach_no_facts_describe().run()));
}

#[test]
fn the_check_names_the_module_of_a_reach_no_facts_describe() {
    assert_missing_facts_named(&check_registers_with_runtime(
        &a_reach_no_facts_describe(),
    ));
}

/// A webhook function is not public: Session signs its call context, and the
/// check and generation judge it as for any other signed function.
#[test]
fn a_webhook_function_is_judged_as_a_signed_function() {
    let mut case = registers();
    let mut service = parse(&case.service);
    service["functions"] = json!({"receive": {"callers": {"webhook": webhook_caller()}}});
    case.service = service.to_string();

    // Without the runtime, the check names the unchecked functions. The
    // exchange clients are left out so that warning stands alone.
    let mut deployment = parse(&case.deployment);
    deployment
        .as_object_mut()
        .unwrap()
        .remove("sessionExchangeClients");
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("keys")).unwrap();
    let key = "keys/farm-office.jwks.json";
    fs::write(root.join(key), fixture(&format!("registers/{key}"))).unwrap();
    let mut facts = Vec::new();
    for (name, text) in &case.facts {
        let path = root.join(format!("{name}.yaml"));
        fs::write(&path, text).unwrap();
        facts.push(path);
    }
    fs::write(root.join("deployment.yaml"), deployment.to_string()).unwrap();
    fs::write(root.join("service.yaml"), &case.service).unwrap();
    let report = crate::identity_check::check_file_with_session_runtime(
        &root.join("deployment.yaml"),
        &facts,
        None,
    )
    .report;
    let [warning] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(warning.severity, Severity::Warning);
    assert_eq!(warning.code, "identity.session.runtime-not-checked");
    assert_eq!(warning.path, "/functions");

    // Generation judges each product the webhook function reaches.
    with_functions(
        &mut case,
        json!({
            "callers": {"webhook": webhook_caller()},
            "asService": {
                "role": "farm-reader",
                "products": [{"product": "land", "module": "land"}]
            }
        }),
    );
    let report = refusal_report(case.run());
    let [missing] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(
        missing.code,
        "identity.session.call-context-verifier-missing"
    );
    assert_eq!(missing.path, "/functions/entries/apply/asService/products/0");
    with_call_context(&mut case, "land", json!({"type": "compared-clean"}));
    case.run().unwrap();
}

#[test]
fn generation_without_a_runtime_judges_no_call_context() {
    let mut case = registers();
    let mut service = parse(&case.service);
    service["functions"] = json!({"apply": {"callers": {"page": {}}, "asCaller": ["farmers"]}});
    case.service = service.to_string();
    // The existing refusal of an unpaired exchange client is the only finding.
    assert_eq!(
        refusal_codes(case.run_with_runtime(None)),
        ["identity.session.exchange-grant-unused"]
    );
    let mut deployment = parse(&case.deployment);
    deployment
        .as_object_mut()
        .unwrap()
        .remove("sessionExchangeClients");
    case.deployment = deployment.to_string();
    case.run_with_runtime(None).unwrap();
}

#[test]
fn the_check_names_the_unchecked_runtime_once_for_a_deployment_whose_functions_sign() {
    let case = registers();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("keys")).unwrap();
    let key = "keys/farm-office.jwks.json";
    fs::write(root.join(key), fixture(&format!("registers/{key}"))).unwrap();
    let facts: Vec<PathBuf> = case
        .facts
        .iter()
        .map(|(name, text)| {
            let path = root.join(format!("{name}.yaml"));
            fs::write(&path, text).unwrap();
            path
        })
        .collect();
    let path = root.join("deployment.yaml");
    let service_path = root.join("service.yaml");
    let check = |service: &Value, deployment: &Value, facts: &[PathBuf], runtime: Option<&Path>| {
        fs::write(&service_path, service.to_string()).unwrap();
        fs::write(&path, deployment.to_string()).unwrap();
        crate::identity_check::check_file_with_session_runtime(&path, facts, runtime).report
    };
    let with_exchange = parse(&case.deployment);
    let mut without_exchange = with_exchange.clone();
    without_exchange
        .as_object_mut()
        .unwrap()
        .remove("sessionExchangeClients");
    let mut service = parse(&case.service);

    // No function and no exchange client: nothing went unchecked.
    let report = check(&service, &without_exchange, &facts, None);
    assert!(report.is_empty(), "{report}");

    service["functions"] = json!({"apply": {"callers": {"page": {}}, "asCaller": ["farmers"]}});
    let report = check(&service, &without_exchange, &facts, None);
    let [warning] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(warning.severity, Severity::Warning);
    assert_eq!(warning.code, "identity.session.runtime-not-checked");
    assert_eq!(warning.path, "/functions");
    assert_eq!(
        warning.source.as_ref().unwrap().file,
        service_path.display().to_string()
    );
    assert_eq!(
        warning.suggested_action,
        "Pass --session-runtime-config FILE to check them."
    );

    // With exchange clients as well, the exchange warning stands alone.
    let report = check(&service, &with_exchange, &facts, None);
    let [warning] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(warning.code, "identity.session.runtime-not-checked");
    assert_eq!(warning.path, "/sessionExchangeClients");
    assert_eq!(
        warning.message,
        "the Session exchange clients were not checked against a Session runtime file"
    );

    // Without facts nothing would be checked against a runtime.
    let report = check(&service, &without_exchange, &[], None);
    assert_eq!(report.warning_count(), 0, "{report}");

    // With the runtime file, the check judges each reached product instead.
    let mut runtime = parse(&case.runtime);
    runtime["signIns"] = json!({"staff": {"clientId": "staff-portal"}});
    runtime["functions"] = json!({"entries": {"apply": {
        "callers": {"page": {"signIns": ["staff"]}},
        "asCaller": [{"product": "farmers", "module": "farmers"}]
    }}});
    let session = root.join("session-runtime.yaml");
    fs::write(&session, runtime.to_string()).unwrap();
    let report = check(&service, &without_exchange, &facts, Some(&session));
    assert_eq!(
        placed(&report),
        [(
            "identity.session.call-context-verifier-missing".to_owned(),
            "/functions/entries/apply/asCaller/0".to_owned(),
            true
        )],
        "{report}"
    );

    // Session keys its functions by id and refuses a list of them. So does
    // the check, on the runtime file itself.
    runtime["functions"] = json!({"entries": [{
        "id": "apply",
        "callers": {"page": {"signIns": ["staff"]}},
        "asCaller": [{"product": "farmers", "module": "farmers"}]
    }]});
    fs::write(&session, runtime.to_string()).unwrap();
    let report = check(&service, &without_exchange, &facts, Some(&session));
    let [refused] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(refused.code, "config.invalid-type");
    assert_eq!(refused.path, "/functions/entries");
    assert_eq!(
        refused.source.as_ref().unwrap().file,
        session.display().to_string()
    );

    // A deployment whose only function is public signs no call context.
    service["functions"] = json!({"lookup": {
        "callers": {"public": {}},
        "asService": {"role": "lookup", "products": ["vehicles"]}
    }});
    service["roles"]["lookup"] = json!({
        "actorKind": "service", "accessProfiles": {"breg": ["reader"]}
    });
    service["service"] = json!({"publicService": "registers"});
    service["products"] = json!({"breg": {"projects": {"vehicles": {"path": "registry"}}}});
    let report = check(&service, &without_exchange, &facts, None);
    // The binding passed: the one error is generation's own, for the
    // repeated register an asService role cannot select.
    assert_eq!(
        report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>(),
        ["identity.deployment.function-product-facts-required"],
        "{report}"
    );
}

#[test]
fn the_generated_external_sign_in_names_only_the_exchange_roles() {
    let generated = run_session_projection_with(
        SESSION_EXCHANGE_RUNTIME,
        &DEFAULT_EXCHANGE_CLIENT_ENTRY.replace("roles: []", "roles: [claimant]"),
        &json!({
            "claimant": {
                "actorKind": "human",
                "accessProfiles": {"casework": ["resident-applications"]}
            }
        }),
        session_exchange::PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS,
    )
    .expect("an explicitly scope-free exchange can identify the claimant for a page");
    let session = parse(&text(&generated, "session.yaml"));
    let receipt = parse(&text(&generated, "identity-receipt.json"));
    assert_eq!(session["signIns"]["citizen"]["roles"], json!(["claimant"]));
    assert_eq!(
        session["signIns"]["citizen"]["roles"],
        receipt["sessionExchangeClients"]["citizen-product-exchange"]["roles"]
    );
    let exchange = &receipt["sessionExchangeClients"]["citizen-product-exchange"];
    assert_eq!(exchange["products"]["casework"]["accessProfiles"], json!([]));
    assert_eq!(exchange["scopes"]["urn:casework:review"], json!([]));
    assert!(generated.summary.exchange_grants[0].contains("`claimant`"));
    assert!(session["signIns"]["staff"].get("roles").is_none());
    assert_eq!(
        session["signIns"]["citizen"]["productTokens"]["scopes"],
        json!([])
    );
    let invalid = SESSION_EXCHANGE_RUNTIME.replace(
        "    clientId: staff-portal",
        "    clientId: staff-portal\n    roles: [claimant]",
    );
    assert_eq!(
        refusal_codes(run_session_projection(&invalid)),
        ["identity.session.native-sign-in-roles"]
    );
}

#[test]
fn external_session_identity_projects_exchange_only() {
    let generated = run_session_projection(SESSION_EXCHANGE_RUNTIME).unwrap();
    let resources = resources(&generated);
    let connections = of_type(&resources, "connection");
    let connection = connections
        .iter()
        .find(|value| value["issuer"] == "https://upstream.example/issuer")
        .unwrap();
    assert_eq!(connection["type"], "oidc");
    assert_eq!(connection["jwksEndpoint"], "https://upstream.example/keys");
    assert_eq!(connection["tokenExchangeEnabled"], true);
    assert_eq!(connection["trustedTokenAudience"], "citizen-external");
    assert!(connection.get("clients").is_none());
    assert!(connection.get("attributeConfiguration").is_none());
    let agent = agent_for(&generated, "citizen-product-exchange");
    let config = &agent["inboundAuthConfig"][0]["config"];
    assert_eq!(
        config["grantTypes"],
        json!(["urn:ietf:params:oauth:grant-type:token-exchange"])
    );
    assert_eq!(config["tokenEndpointAuthMethod"], "private_key_jwt");
    assert_eq!(config["publicClient"], false);
    assert_eq!(
        config["token"]["accessToken"]["userConfig"],
        json!({
            "validityPeriod": 900, "attributes": []
        })
    );
    assert!(config["token"]["accessToken"].get("clientConfig").is_none());
    assert_eq!(agent["attributes"], json!({}));
    assert!(!of_type(&resources, "role")
        .iter()
        .any(|role| role["name"] == "Session exchange citizen-product-exchange"));
    let servers = of_type(&resources, "resource_server");
    for audience in ["urn:breg:example", "urn:casework:review", "urn:breg:source"] {
        assert!(
            servers.iter().any(|server| server["identifier"] == audience),
            "{audience}"
        );
    }
    assert!(!servers
        .iter()
        .any(|server| server["identifier"] == "urn:excluded"));
    let legacy = agent_for(&generated, "task-agent");
    assert_eq!(
        legacy["inboundAuthConfig"][0]["config"]["grantTypes"][0],
        "client_credentials"
    );
    let capped = run_session_projection(&SESSION_EXCHANGE_RUNTIME.replace("900", "7200")).unwrap();
    assert_eq!(
        agent_for(&capped, "citizen-product-exchange")["inboundAuthConfig"][0]["config"]["token"]
            ["accessToken"]["userConfig"]["validityPeriod"],
        3600
    );
    assert_eq!(
        generated.summary.exchange_grants,
        vec![
            "People who sign in through `citizen` at its identity provider reach breg, casework and documents without scopes."
        ]
    );
}

#[test]
fn external_session_identity_applies_the_product_scope_rule_to_every_audience() {
    // G10: scope-free entry with roles: [] renders byte-identical ThunderID output
    // for list and per-audience empty scopes.
    let empty = SESSION_EXCHANGE_RUNTIME.replace(
        "      scopes: []",
        "      scopes:\n        urn:breg:example: []\n        urn:casework:review: []\n        urn:breg:source: []",
    );
    let legacy = run_session_projection(SESSION_EXCHANGE_RUNTIME).unwrap();
    let mapped = run_session_projection(&empty).unwrap();
    assert_eq!(
        agent_for(&mapped, "citizen-product-exchange"),
        agent_for(&legacy, "citizen-product-exchange"),
    );
    assert_eq!(
        mapped.files["resources/resources.yaml"],
        legacy.files["resources/resources.yaml"],
    );
    for audience in ["urn:breg:example", "urn:casework:review", "urn:breg:source"] {
        let nonempty = empty.replace(&format!("{audience}: []"), &format!("{audience}: [review]"));
        assert_eq!(
            refusal_codes(run_session_projection(&nonempty)),
            vec!["identity.session.exchange-grant-scopes"]
        );
    }
}

#[test]
fn external_session_identity_refuses_ambiguous_or_reserved_registrations() {
    for (from, to) in [
        ("session:\n  absoluteLifetimeSeconds: 900", r#"functions:
  serviceIdentities:
    - role: registry-reader
      clientId: function-client
      signingKeyRef: secret:file/citizen-exchange.jwk
session:
  absoluteLifetimeSeconds: 900"#),
        ("clientId: citizen-external", "clientId: https://id.registry.example"),
        ("clientId: citizen-product-exchange", "clientId: task-agent"),
        ("https://upstream.example/issuer", "https://id.registry.example"),
        ("secret:file/citizen-exchange.jwk", "secret:env/WRONG_PROVIDER"),
        ("  staff:\n    clientId: staff-portal", r#"  staff:
    clientId: staff-external
    identityProvider:
      id: https://upstream.example/issuer
      authorization: https://upstream.example/authorize
      token: https://upstream.example/token
      jwks: https://upstream.example/keys
    productTokens:
      clientId: staff-product-exchange
      signingKeyRef: secret:file/staff-exchange.jwk
      scopes: []"#),
    ] {
        let runtime = SESSION_EXCHANGE_RUNTIME.replace(from, to);
        assert_ne!(runtime, SESSION_EXCHANGE_RUNTIME);
        assert!(matches!(run_session_projection(&runtime), Err(ToolingError::IdentityRefused { .. })));
    }
}

#[test]
fn external_session_exchange_grants_enforce_all_seven_agreement_checks_g1_through_g12() {
    let applicant_role = json!({
        "resident-applicant": {
            "actorKind": "human",
            "accessProfiles": {"casework": ["resident-applications"]}
        }
    });
    let two_product_role = json!({
        "resident-applicant": {
            "actorKind": "human",
            "accessProfiles": {
                "casework": ["resident-applications"],
                "documents": ["resident-documents"]
            }
        }
    });
    let two_product_runtime = SESSION_EXCHANGE_RUNTIME.replace(
        "      scopes: []",
        "      scopes:\n        urn:breg:example: []\n        urn:casework:review: [casework:apply]\n        urn:breg:source: []",
    );

    // G1: missing sessionExchangeClients entry.
    assert_eq!(
        refusal_codes(run_session_projection_with(
            SESSION_EXCHANGE_RUNTIME,
            "",
            &json!({}),
            false,
        )),
        vec!["identity.session.exchange-grant-missing"]
    );

    // G2: unused sessionExchangeClients entry (with and without Session runtime).
    let extra_entry = format!(
        "{DEFAULT_EXCHANGE_CLIENT_ENTRY}  - id: orphan-exchange\n    identityProvider: https://other.example/issuer\n    products: [breg]\n    roles: []\n"
    );
    assert_eq!(
        refusal_codes(run_session_projection_with(
            SESSION_EXCHANGE_RUNTIME,
            &extra_entry,
            &json!({}),
            false,
        )),
        vec!["identity.session.exchange-grant-unused"]
    );
    {
        let case = session_exchange_case();
        let facts: Vec<_> = case
            .facts
            .iter()
            .map(|(label, value)| Source {
                label,
                bytes: value.as_bytes(),
            })
            .collect();
        let template = format!("{}{DEFAULT_EXCHANGE_CLIENT_ENTRY}", case.deployment);
        let (deployment, service) = role_documents(&template, &facts);
        let without_session = generate(&Inputs {
            deployment: Source {
                label: "deployment.yaml",
                bytes: &deployment,
            },
            service: Source {
                label: "service.yaml",
                bytes: &service,
            },
            facts: &facts,
            public_jwks: &case.jwks,
        });
        assert_eq!(
            refusal_codes(without_session),
            vec!["identity.session.exchange-grant-unused"]
        );
    }

    // G3: provider mismatch.
    assert_eq!(
        refusal_codes(run_session_projection_with(
            SESSION_EXCHANGE_RUNTIME,
            &DEFAULT_EXCHANGE_CLIENT_ENTRY.replace(
                "https://upstream.example/issuer",
                "https://wrong-provider.example/issuer",
            ),
            &json!({}),
            false,
        )),
        vec!["identity.session.exchange-grant-provider"]
    );

    // G4: audience mismatch in both directions (missing product and extra product).
    // Omitting `documents` from `products` while `documents` still admits the
    // session exchange client also triggers `delegating-client-not-allowed`.
    assert_eq!(
        refusal_codes(run_session_projection_with(
            SESSION_EXCHANGE_RUNTIME,
            &DEFAULT_EXCHANGE_CLIENT_ENTRY.replace("[breg, casework, documents]", "[breg, casework]"),
            &json!({}),
            false,
        )),
        vec![
            "identity.session.exchange-grant-audience",
            "identity.deployment.delegating-client-not-allowed",
        ]
    );
    // Listing `evidence`, which neither appears in the session runtime nor
    // admits the session exchange client, reports both diagnostics.
    assert_eq!(
        refusal_codes(run_session_projection_with(
            SESSION_EXCHANGE_RUNTIME,
            &DEFAULT_EXCHANGE_CLIENT_ENTRY
                .replace("[breg, casework, documents]", "[breg, casework, documents, evidence]"),
            &json!({}),
            false,
        )),
        vec![
            "identity.deployment.client-not-admitted",
            "identity.session.exchange-grant-audience",
        ]
    );

    // G5: scope mismatch in both directions (extra requested scope and missing requested scope).
    let scoped_entry =
        DEFAULT_EXCHANGE_CLIENT_ENTRY.replace("roles: []", "roles: [resident-applicant]");
    assert_eq!(
        refusal_codes(run_session_projection_with(
            &two_product_runtime.replace(
                "urn:casework:review: [casework:apply]",
                "urn:casework:review: [casework:apply, casework:extra]",
            ),
            &scoped_entry,
            &applicant_role,
            true,
        )),
        vec!["identity.session.exchange-grant-scopes"]
    );
    assert_eq!(
        refusal_codes(run_session_projection_with(
            &two_product_runtime.replace(
                "urn:casework:review: [casework:apply]",
                "urn:casework:review: []",
            ),
            &scoped_entry,
            &applicant_role,
            true,
        )),
        vec!["identity.session.exchange-grant-scopes"]
    );

    // G6: role must be human and carry no issuer-set claims.
    let service_role = json!({
        "machine-applicant": {
            "actorKind": "service",
            "accessProfiles": {"casework": ["resident-applications"]}
        }
    });
    let claimed_role = json!({
        "claimed-applicant": {
            "actorKind": "human",
            "claims": ["registry_role"],
            "accessProfiles": {"casework": ["resident-applications"]}
        }
    });
    for (role_name, role_json) in [
        ("machine-applicant", &service_role),
        ("claimed-applicant", &claimed_role),
    ] {
        let codes = refusal_codes(run_session_projection_with(
            SESSION_EXCHANGE_RUNTIME,
            &DEFAULT_EXCHANGE_CLIENT_ENTRY.replace("roles: []", &format!("roles: [{role_name}]")),
            role_json,
            true,
        ));
        assert!(
            codes.contains(&"identity.session.exchange-role".to_owned()),
            "{role_name}: {codes:?}"
        );
    }

    // G7: capability hold refuses matched scoped grant on ThunderID 1.0.3.
    assert_eq!(
        refusal_codes(run_session_projection_with(
            &two_product_runtime,
            &scoped_entry,
            &applicant_role,
            false,
        )),
        vec!["identity.session.exchange-grant-unenforced"]
    );

    // G8: reused client-not-admitted when product or profile does not admit exchange client.
    {
        let mut case = session_exchange_case();
        case.facts[2].1 = case.facts[2].1.replace(
            "requesterClients: [citizen-product-exchange]",
            "requesterClients: [other-client]",
        );
        let facts: Vec<_> = case
            .facts
            .iter()
            .map(|(label, value)| Source {
                label,
                bytes: value.as_bytes(),
            })
            .collect();
        let template = format!("{}{scoped_entry}", case.deployment);
        let (deployment, service) = role_documents(&template, &facts);
        let service = merge_service_roles(service, &applicant_role);
        let codes = refusal_codes(generate_with_session_runtime_enforcement(
            &Inputs {
                deployment: Source {
                    label: "deployment.yaml",
                    bytes: &deployment,
                },
                service: Source {
                    label: "service.yaml",
                    bytes: &service,
                },
                facts: &facts,
                public_jwks: &case.jwks,
            },
            Some(Source {
                label: "session.yaml",
                bytes: two_product_runtime.as_bytes(),
            }),
            true,
        ));
        assert!(
            codes.contains(&"identity.deployment.client-not-admitted".to_owned()),
            "{codes:?}"
        );
    }

    // G9: reused grant-outside-products when role names a product not listed in products.
    let outside_role = json!({
        "outside-applicant": {
            "actorKind": "human",
            "accessProfiles": {"evidence": ["invoke"]}
        }
    });
    let codes = refusal_codes(run_session_projection_with(
        SESSION_EXCHANGE_RUNTIME,
        &DEFAULT_EXCHANGE_CLIENT_ENTRY.replace("roles: []", "roles: [outside-applicant]"),
        &outside_role,
        true,
    ));
    assert!(
        codes.contains(&"identity.deployment.grant-outside-products".to_owned()),
        "{codes:?}"
    );

    // D8 modification: role selecting an exchange profile is refused with exchange-not-interactive.
    let exchange_profile_role = json!({
        "delegated-applicant": {
            "actorKind": "human",
            "accessProfiles": {"evidence": ["task-invoke"]}
        }
    });
    let codes = {
        let mut c = session_exchange_case();
        c.facts[1].1 = c.facts[1].1.replace(
            "  - task-agent\n",
            "  - task-agent\n  - citizen-product-exchange\n",
        );
        let facts: Vec<_> = c
            .facts
            .iter()
            .map(|(label, value)| Source {
                label,
                bytes: value.as_bytes(),
            })
            .collect();
        let entry = DEFAULT_EXCHANGE_CLIENT_ENTRY
            .replace("[breg, casework, documents]", "[breg, casework, documents, evidence]")
            .replace("roles: []", "roles: [delegated-applicant]");
        let deployment_template = format!("{}{entry}", c.deployment);
        let (deployment, service) = role_documents(&deployment_template, &facts);
        let service = merge_service_roles(service, &exchange_profile_role);
        refusal_codes(generate_with_session_runtime_enforcement(
            &Inputs {
                deployment: Source {
                    label: "deployment.yaml",
                    bytes: &deployment,
                },
                service: Source {
                    label: "service.yaml",
                    bytes: &service,
                },
                facts: &facts,
                public_jwks: &c.jwks,
            },
            Some(Source {
                label: "session.yaml",
                bytes: SESSION_EXCHANGE_RUNTIME.as_bytes(),
            }),
            true,
        ))
    };
    assert!(
        codes.contains(&"identity.deployment.exchange-not-interactive".to_owned()),
        "{codes:?}"
    );

    // CFG-DIAG-5 / R11: multiple agreement failures are reported in one run.
    let multi_codes = refusal_codes(run_session_projection_with(
        &two_product_runtime,
        &DEFAULT_EXCHANGE_CLIENT_ENTRY
            .replace("https://upstream.example/issuer", "https://wrong.example/issuer")
            .replace("[breg, casework, documents]", "[breg, casework]")
            .replace("roles: []", "roles: [machine-applicant]"),
        &service_role,
        false,
    ));
    for expected in [
        "identity.session.exchange-grant-provider",
        "identity.session.exchange-grant-audience",
        "identity.session.exchange-role",
        "identity.session.exchange-grant-scopes",
    ] {
        assert!(
            multi_codes.contains(&expected.to_owned()),
            "missing {expected} in {multi_codes:?}"
        );
    }

    // Step 6: profile-without-own-scope extends to profiles reachable by an exchange client.
    {
        let mut case = session_exchange_case();
        case.facts[2].1.push_str(
            "  - id: broader-applications\n    scopes: [casework:apply, casework:review]\n    requesterClients: [citizen-product-exchange]\n",
        );
        let facts: Vec<_> = case
            .facts
            .iter()
            .map(|(label, value)| Source {
                label,
                bytes: value.as_bytes(),
            })
            .collect();
        let template = format!("{}{DEFAULT_EXCHANGE_CLIENT_ENTRY}", case.deployment);
        let (deployment, service) = role_documents(&template, &facts);
        let codes = refusal_codes(generate_with_session_runtime_enforcement(
            &Inputs {
                deployment: Source {
                    label: "deployment.yaml",
                    bytes: &deployment,
                },
                service: Source {
                    label: "service.yaml",
                    bytes: &service,
                },
                facts: &facts,
                public_jwks: &case.jwks,
            },
            Some(Source {
                label: "session.yaml",
                bytes: SESSION_EXCHANGE_RUNTIME.as_bytes(),
            }),
            false,
        ));
        assert!(
            codes.contains(&"identity.deployment.profile-without-own-scope".to_owned()),
            "{codes:?}"
        );
    }

    // G11: with enforcing capability enabled, a two-product grant renders per-audience
    // permissions, binds the connection to the exchange client, populates the receipt
    // reusing ServiceProductBinding, and writes the plain-word report line.
    let two_scoped_runtime = SESSION_EXCHANGE_RUNTIME.replace(
        "      scopes: []",
        "      scopes:\n        urn:breg:example: []\n        urn:casework:review: [casework:apply]\n        urn:breg:source: [documents:read]",
    );
    let generated = run_session_projection_with(
        &two_scoped_runtime,
        &scoped_entry,
        &two_product_role,
        true,
    )
    .expect("enforcing capability renders scoped external grant");
    let rendered = resources(&generated);
    let connection = of_type(&rendered, "connection")
        .into_iter()
        .find(|value| value["issuer"] == "https://upstream.example/issuer")
        .expect("exchange connection");
    assert_eq!(connection["clients"], json!(["citizen-product-exchange"]));
    let role = of_type(&rendered, "role")
        .into_iter()
        .find(|value| value["name"] == "Session exchange citizen-product-exchange")
        .expect("exchange client role");
    let agent = agent_for(&generated, "citizen-product-exchange");
    assert_eq!(role["assignments"], json!([{"id": agent["id"], "type": "agent"}]));
    let permissions = role["permissions"].as_array().expect("permissions");
    assert_eq!(permissions.len(), 2);
    let granted_scopes: BTreeSet<&str> = permissions
        .iter()
        .flat_map(|entry| entry["permissions"].as_array().unwrap())
        .map(|scope| scope.as_str().unwrap())
        .collect();
    assert_eq!(granted_scopes, BTreeSet::from(["casework:apply", "documents:read"]));
    assert_eq!(
        generated.summary.exchange_grants,
        vec![
            "People who sign in through `citizen` at its identity provider receive `resident-applicant` on casework and documents, and reach breg without scopes."
        ]
    );
    let receipt = session_receipt::read("receipt.json", &generated.files[RECEIPT_FILE])
        .expect("receipt parses")
        .value;
    let exchange_receipt = receipt
        .session_exchange_clients
        .get(&registry_platform_yaml::ExternalId::new("citizen-product-exchange").unwrap())
        .expect("receipt records sessionExchangeClients entry");
    assert_eq!(
        exchange_receipt
            .roles
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>(),
        vec!["resident-applicant"]
    );
    assert_eq!(
        exchange_receipt.products[&registry_platform_yaml::LocalId::new("casework").unwrap()]
            .scopes
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["casework:apply"]
    );
    assert!(
        exchange_receipt.products[&registry_platform_yaml::LocalId::new("breg").unwrap()]
            .scopes
            .is_empty()
    );
    assert_eq!(
        exchange_receipt.scopes
            [&registry_platform_yaml::ExternalId::new("urn:casework:review").unwrap()]
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>(),
        vec!["casework:apply"]
    );
    assert!(
        exchange_receipt.scopes
            [&registry_platform_yaml::ExternalId::new("urn:breg:example").unwrap()]
        .is_empty()
    );

    // G12: the maintained pin is 1.0.3 and the capability constant stays false.
    assert_eq!(ThunderIdPin::load().unwrap().version, "1.0.3");
    const {
        assert!(!session_exchange::PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS);
    }
}

#[test]
fn exchange_grant_hold_requires_observed_issuer_refusals() {
    // Decision 4 of #3210: the hold lifts on evidence, not on a version
    // number. No issuer observation is recorded yet, so the capability stays
    // false. The change that sets it to true replaces this test with one tied
    // to the five issuer observations in the token conformance corpus (one
    // exact admission and four refusals) and brings their record shape.
    const {
        assert!(!session_exchange::PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS);
    }
}

#[test]
fn exchange_grant_unenforced_names_the_function_path() {
    let applicant_role = json!({
        "resident-applicant": {
            "actorKind": "human",
            "accessProfiles": {"casework": ["resident-applications"]}
        }
    });
    let scoped_runtime = SESSION_EXCHANGE_RUNTIME.replace(
        "      scopes: []",
        "      scopes:\n        urn:breg:example: []\n        urn:casework:review: [casework:apply]\n        urn:breg:source: []",
    );
    let Err(ToolingError::FileRefused { report, .. }) = run_session_projection_with(
        &scoped_runtime,
        &DEFAULT_EXCHANGE_CLIENT_ENTRY.replace("roles: []", "roles: [resident-applicant]"),
        &applicant_role,
        session_exchange::PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS,
    ) else {
        panic!("the held scoped grant must be refused");
    };
    let [diagnostic] = report.diagnostics() else {
        panic!("one refusal expected: {:?}", report.diagnostics());
    };
    assert_eq!(diagnostic.code, "identity.session.exchange-grant-unenforced");
    assert_eq!(
        diagnostic.message,
        "the pinned ThunderID does not enforce scoped grants for external sign-ins"
    );
    assert_eq!(
        diagnostic.suggested_action,
        "Set roles to [] and every requested scope list to []. For an action that needs a scope, call it from a page function with an asService role. That function must then check which person may reach which record."
    );
    // The pinned version lives in the pin record, not in the wording.
    assert!(!diagnostic
        .message
        .contains(&ThunderIdPin::load().unwrap().version));
}

#[test]
fn the_host_keeps_the_exchange_key_in_owner_only_session_custody() {
    use std::os::unix::fs::PermissionsExt as _;
    let case = session_exchange_case();
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let facts: Vec<_> = case
        .facts
        .iter()
        .map(|(label, value)| Source {
            label,
            bytes: value.as_bytes(),
        })
        .collect();
    let template = format!("{}{DEFAULT_EXCHANGE_CLIENT_ENTRY}", case.deployment);
    let (deployment, service) = role_documents(&template, &facts);
    let deployment_path = root.join("identity-deployment.yaml");
    fs::write(&deployment_path, deployment).unwrap();
    fs::write(root.join("service.yaml"), service).unwrap();
    fs::create_dir(root.join("keys")).unwrap();
    for (name, bytes) in &case.jwks {
        if name != "keys/citizen-product-exchange.jwks.json" {
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    let facts: Vec<_> = case
        .facts
        .iter()
        .map(|(label, value)| {
            let path = root.join(format!("{label}.yaml"));
            fs::write(&path, value).unwrap();
            path
        })
        .collect();
    let runtime = root.join("session.yaml");
    fs::write(&runtime, SESSION_EXCHANGE_RUNTIME).unwrap();
    let initial = root.join("initial");
    let next = root.join("next");
    assert!(matches!(
        generate_to_directory_with_session_runtime(
            &deployment_path,
            &facts,
            &initial,
            None,
            Some(&runtime)
        ),
        Err(ToolingError::FunctionKeyHostRequired)
    ));
    assert!(!initial.exists());
    for (output, previous) in [(&initial, None), (&next, Some(initial.as_path()))] {
        generate_on_host_with_session_runtime(
            &deployment_path,
            &facts,
            output,
            None,
            FunctionKeyOptions {
                previous,
                change: None,
            },
            Some(&runtime),
        )
        .unwrap();
        let private_path = output.join("secrets/session/citizen-exchange.jwk");
        assert_eq!(
            fs::metadata(&private_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(private_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let private = zeroize::Zeroizing::new(fs::read_to_string(private_path).unwrap());
        let key = registry_platform_crypto::PrivateJwk::parse(&private).unwrap();
        let registered: Value = serde_json::from_slice(
            &fs::read(output.join("keys/citizen-product-exchange.jwks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(registered, json!({"keys": [key.public()]}));
        let receipt = session_receipt::read(
            "receipt.json",
            &fs::read(output.join(RECEIPT_FILE)).unwrap(),
        )
        .unwrap();
        assert!(receipt.value.inputs.session_runtime.is_some());
        assert!(!receipt
            .value
            .session_apps
            .keys()
            .any(|key| key.as_str() == "citizen-external"));
        assert!(receipt
            .value
            .session_exchange_clients
            .keys()
            .any(|key| key.as_str() == "citizen-product-exchange"));
    }
    let public = "keys/citizen-product-exchange.jwks.json";
    assert_eq!(
        fs::read(initial.join(public)).unwrap(),
        fs::read(next.join(public)).unwrap()
    );
}

impl Case {
    fn run(&self) -> Result<Generated, ToolingError> {
        let facts: Vec<Source<'_>> = self
            .facts
            .iter()
            .map(|(label, text)| Source {
                label,
                bytes: text.as_bytes(),
            })
            .collect();
        let (deployment, service) = role_documents(&self.deployment, &facts);
        generate(&Inputs {
            deployment: Source {
                label: "deployment.yaml",
                bytes: &deployment,
            },
            service: Source {
                label: "service.yaml",
                bytes: &service,
            },
            facts: &facts,
            public_jwks: &self.jwks,
        })
    }

    /// The diagnostic or refusal code the run ends with.
    fn refusal(&self) -> Vec<String> {
        match self.run() {
            Ok(_) => panic!("the run was accepted"),
            Err(ToolingError::IdentityRefused { code, .. }) => vec![code.to_owned()],
            Err(error) => error
                .report()
                .map(|report| {
                    report
                        .diagnostics()
                        .iter()
                        .map(|diagnostic| diagnostic.code.clone())
                        .collect()
                })
                .unwrap_or_else(|| panic!("unexpected error: {error}")),
        }
    }
}

// Existing generator tests edit separate principal profiles and claims. Render
// their synthetic inputs as two current authored documents before running them.
fn role_documents(template: &str, facts: &[Source<'_>]) -> (Vec<u8>, Vec<u8>) {
    let mut deployment = parse(template);
    let mut roles = BTreeMap::new();
    let facts: BTreeMap<_, _> = facts
        .iter()
        .filter_map(|source| {
            let facts = facts_file::read(source.label, source.bytes).ok()?;
            Some((facts.product.clone(), facts.access_profiles))
        })
        .collect();
    for group in ["clients", "browserApps", "sessionApps", "users"] {
        let Some(principals) = deployment.get_mut(group).and_then(Value::as_array_mut) else {
            continue;
        };
        for (index, principal) in principals.iter_mut().enumerate() {
            let principal = principal.as_object_mut().expect("principal fixture");
            let Some(grants) = principal.remove("grants") else {
                continue;
            };
            let mut profiles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for grant in grants.as_array().expect("profile fixture") {
                let product = grant["product"].as_str().expect("fixture product");
                profiles.entry(product.to_owned()).or_default().extend(
                    grant["accessProfiles"]
                        .as_array()
                        .expect("fixture profiles")
                        .iter()
                        .map(|profile| profile.as_str().expect("fixture profile").to_owned()),
                );
            }
            let claims = principal.get("claims").and_then(Value::as_object);
            let stated_kind = claims
                .and_then(|claims| claims.get(ACTOR_KIND))
                .and_then(Value::as_str)
                .and_then(ActorKind::parse);
            let actor_kind = if group == "clients" {
                let names: BTreeSet<_> = profiles
                    .iter()
                    .flat_map(|(product, ids)| {
                        facts
                            .get(product)
                            .into_iter()
                            .flatten()
                            .filter(|profile| ids.contains(&profile.id))
                            .flat_map(|profile| {
                                profile.actor_kind.map(ActorKind::as_str).into_iter().chain(
                                    profile
                                        .selected_by
                                        .get(ACTOR_KIND)
                                        .filter(|_| profile.exchange.is_none())
                                        .into_iter()
                                        .flatten()
                                        .map(String::as_str),
                                )
                            })
                    })
                    .collect();
                stated_kind.unwrap_or_else(|| {
                    if names == BTreeSet::from(["agent"]) {
                        ActorKind::Agent
                    } else {
                        ActorKind::Service
                    }
                })
            } else {
                ActorKind::Human
            };
            let claims: Vec<_> = claims
                .into_iter()
                .flat_map(|claims| claims.keys())
                .filter(|claim| {
                    !matches!(
                        claim.as_str(),
                        ACTOR_KIND | PURPOSE | UNIT_CLAIM | "registry_scopes"
                    )
                })
                .cloned()
                .collect();
            // Match the role for historical fixture cases that supplied the
            // expected kind. Leave conflicting or invalid input for refusals.
            if stated_kind == Some(actor_kind)
                && ((actor_kind == ActorKind::Human) != (group == "clients"))
            {
                if let Some(holder_claims) =
                    principal.get_mut("claims").and_then(Value::as_object_mut)
                {
                    holder_claims.remove(ACTOR_KIND);
                }
            }
            let role = format!("{}-{}", group.to_ascii_lowercase(), index + 1);
            roles.insert(
                role.clone(),
                json!({"actorKind": actor_kind, "claims": claims, "accessProfiles": profiles}),
            );
            principal.insert("roles".to_owned(), json!([role]));
        }
    }
    // JSON's flow form is YAML. Formatting puts one key on each line so a
    // failed positioned assertion still identifies the surrounding member.
    (
        serde_json::to_vec_pretty(&deployment).unwrap(),
        serde_json::to_vec_pretty(&json!({
            "apiVersion": registry_platform_config::service_roles::API_VERSION,
            "kind": registry_platform_config::service_roles::KIND,
            "roles": roles,
        }))
        .unwrap(),
    )
}

fn text(generated: &Generated, path: &str) -> String {
    String::from_utf8(generated.files[path].clone()).expect("utf-8")
}

fn machine_service_deployment(
    edit: impl FnOnce(&mut Value, &mut Value, &mut Case),
    inspect: impl FnOnce(&Path, &Value),
) -> Result<Summary, ToolingError> {
    machine_service_deployment_with_breg_access(edit, inspect, |_| None)
}

fn machine_service_deployment_with_breg_access(
    edit: impl FnOnce(&mut Value, &mut Value, &mut Case),
    inspect: impl FnOnce(&Path, &Value),
    explain_breg: impl FnOnce(&Path) -> Option<Value>,
) -> Result<Summary, ToolingError> {
    let mut fixture = case();
    fixture.facts[0].1 = fixture.facts[0].1.replace(
        "  - case-portal\n",
        "  - case-portal\n  - permits-functions-requester\n",
    );
    fixture.facts[1].1 = fixture.facts[1].1.replace(
        "assertionIssuers:",
        "  - id: other-product-read\n    scopes: [evidence:other-read]\nassertionIssuers:",
    );
    let facts: Vec<_> = fixture
        .facts
        .iter()
        .map(|(label, text)| Source {
            label,
            bytes: text.as_bytes(),
        })
        .collect();
    let (deployment, service) = role_documents(&fixture.deployment, &facts);
    let mut deployment: Value = serde_json::from_slice(&deployment).unwrap();
    let mut service: Value = serde_json::from_slice(&service).unwrap();
    deployment["publicOrigin"] = json!("https://portal.example.test");
    service["service"] = json!({"manifest": "manifest.yaml", "publicService": "permits"});
    service["functions"] = json!({
        "draft-notice": {"callers": {"machine": {"roles": ["clients-1"]}}},
        "daily-check": {"callers": {"machine": {}}}
    });
    edit(&mut deployment, &mut service, &mut fixture);
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path();
    fs::write(
        path.join("identity-deployment.yaml"),
        serde_json::to_vec_pretty(&deployment).unwrap(),
    )
    .unwrap();
    fs::write(
        path.join("service.yaml"),
        serde_json::to_vec_pretty(&service).unwrap(),
    )
    .unwrap();
    for (name, bytes) in &fixture.jwks {
        let key = path.join(name);
        fs::create_dir_all(key.parent().unwrap()).unwrap();
        fs::write(key, bytes).unwrap();
    }
    let facts: Vec<_> = fixture
        .facts
        .iter()
        .map(|(label, text)| {
            let file = path.join(format!("{label}.yaml"));
            fs::write(&file, text).unwrap();
            file
        })
        .collect();
    let output = path.join("output");
    let result = generate_on_host_with_breg_access(
        &path.join("identity-deployment.yaml"),
        &facts,
        &output,
        None,
        FunctionKeyOptions::default(),
        None,
        explain_breg,
    );
    if result.is_err() {
        assert!(!output.exists(), "a refused generation must leave no bundle");
    }
    let summary = result?;
    let receipt: Value =
        serde_json::from_slice(&fs::read(output.join(RECEIPT_FILE)).unwrap()).unwrap();
    let expects_default = service["functions"].as_object().unwrap().values().any(|function| {
        function["callers"]["machine"]
            .as_object()
            .is_some_and(|machine| !machine.contains_key("roles"))
    });
    if !expects_default {
        inspect(&output, &receipt);
        return Ok(summary);
    }
    let client = &receipt["clients"]["permits-functions-caller"];
    assert_eq!(client["kind"], "machine");
    let caller_path = output.join("secrets/caller/function-caller.yaml");
    let caller =
        crate::function_caller::read("function-caller.yaml", &fs::read(caller_path).unwrap())
            .expect("the generated caller file reads back");
    assert_eq!(caller.audience, "urn:registry:service:permits:functions");
    assert_eq!(caller.base_url.as_str(), "https://portal.example.test");
    let private_path = output
        .join("secrets/caller")
        .join(caller.signing_key_ref.name());
    let private = zeroize::Zeroizing::new(fs::read_to_string(&private_path).unwrap());
    let key = registry_platform_crypto::PrivateJwk::parse(&private).unwrap();
    let public_path = output.join(client["publicJwksFile"].as_str().unwrap());
    let public: Value = serde_json::from_slice(&fs::read(public_path).unwrap()).unwrap();
    assert_eq!(public, json!({"keys": [key.public()]}));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(private_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    inspect(&output, &receipt);
    Ok(summary)
}

#[test]
fn machine_function_deployment_generates_a_default_caller() {
    machine_service_deployment(
        |_, service, _| {
            service["functions"]["draft-notice"]["callers"]["machine"]["roles"] =
                json!(["clients-1", "clients-2"]);
            service["functions"]["send-reminder"] =
                json!({"callers": {"machine": {"roles": ["clients-2"]}}});
        },
        |output, receipt| {
            let documents = deployment_resources(output);
            let grants = |id: &str| grants_for(&documents, &receipt["clients"][id]["sub"]);
            let functions = "urn:registry:service:permits:functions";
            assert_eq!(receipt["functionBindings"]["machineAudience"], functions);
            assert!(receipt["functionBindings"].get("serviceRoles").is_none());
            assert_eq!(receipt["clients"]["case-portal"]["roles"], json!(["clients-1"]));

            assert_eq!(
                grants("permits-functions-caller"),
                BTreeMap::from([(
                    functions,
                    json!(["function:daily-check"])
                )])
            );
            let agent = output.join(format!(
                "registry-schema/agents/{}.yaml",
                receipt["clients"]["permits-functions-caller"]["sub"]
                    .as_str()
                    .unwrap()
            ));
            assert_eq!(
                parse(&fs::read_to_string(agent).unwrap())["attributes"][ACTOR_KIND],
                "service"
            );
            assert_eq!(
                grants("case-portal")[functions],
                json!(["function:draft-notice"])
            );
            assert_eq!(
                grants("field-agent")[functions],
                json!(["function:draft-notice", "function:send-reminder"])
            );
            assert!(!grants("task-agent").contains_key(functions));
        },
    )
    .unwrap();
}

#[test]
fn function_identity_accepts_nonidentity_members_of_service_functions() {
    machine_service_deployment(
        |_, service, _| {
            service["connections"] = json!({"ledger": {"kind": "postgres"}});
            service["functions"]["portal"] = json!({
                "callers": {"page": {}}, "asCaller": ["registry"],
                "secrets": ["notice-key"], "outbound": ["notice.example.test"],
                "connections": ["ledger"], "limits": {"timeoutSeconds": 20}
            });
        },
        |_, receipt| assert!(receipt["functionBindings"].is_object()),
    )
    .unwrap();
}

#[test]
fn function_identity_accepts_a_function_that_uses_the_service_store() {
    machine_service_deployment(
        |_, service, _| {
            service["store"] = json!({"collections": ["notes"]});
            service["functions"]["portal"] = json!({
                "callers": {"page": {}}, "store": ["notes"]
            });
        },
        |_, receipt| assert!(receipt["functionBindings"].is_object()),
    )
    .unwrap();
}

#[test]
fn function_identity_still_refuses_an_unknown_function_member() {
    let refusal = machine_service_deployment(
        |_, service, _| {
            service["functions"]["portal"] = json!({
                "callers": {"page": {}}, "storage": ["notes"]
            });
        },
        |_, _| panic!("an unknown function member must be refused"),
    )
    .unwrap_err();
    let report = refusal.report().expect("positioned service refusal");
    assert!(report.diagnostics().iter().any(|diagnostic| diagnostic.code
        == "config.unknown-key"
        && diagnostic.message.contains("storage")));
}

#[test]
fn role_restricted_functions_do_not_create_a_default_caller() {
    machine_service_deployment(
        |_, service, _| {
            service["functions"].as_object_mut().unwrap().remove("daily-check");
        },
        |output, receipt| {
            assert!(receipt["clients"].get("permits-functions-caller").is_none());
            assert!(!output.join("secrets/caller").exists());
            let documents = deployment_resources(output);
            let allowed = &receipt["clients"]["case-portal"]["sub"];
            assert_eq!(
                grants_for(&documents, allowed)["urn:registry:service:permits:functions"],
                json!(["function:draft-notice"])
            );
        },
    ).unwrap();
}

#[test]
fn caller_file_and_signer_have_their_own_custody_directory() {
    machine_service_deployment(
        |_, service, _| {
            service["products"] = json!({"breg": {"projects": {"permits": {"path": "registry"}}}});
            service["roles"]["requester"] =
                json!({"actorKind": "service", "accessProfiles": {"breg": ["case-read"]}});
            service["functions"]["draft-notice"]["asService"] =
                json!({"role": "requester", "products": ["permits"]});
        },
        |output, receipt| {
            let names: BTreeSet<_> = fs::read_dir(output.join("secrets/caller"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            let caller = &receipt["clients"]["permits-functions-caller"];
            let session = &receipt["clients"]["permits-functions-requester"];
            let caller_key = caller["signingKeyRef"]
                .as_str()
                .unwrap()
                .strip_prefix("secret:file/")
                .unwrap();
            let session_key = session["signingKeyRef"]
                .as_str()
                .unwrap()
                .strip_prefix("secret:file/")
                .unwrap();
            assert_eq!(
                names,
                BTreeSet::from(["function-caller.yaml".to_owned(), caller_key.to_owned()])
            );
            assert!(output.join("secrets/session").join(session_key).is_file());
        },
    )
    .unwrap();
}

#[test]
fn regeneration_keeps_function_key_bytes() {
    machine_service_deployment(
        |_, service, _| {
            service["products"] = json!({"breg": {"projects": {"permits": {"path": "registry"}}}});
            service["roles"]["requester"] =
                json!({"actorKind": "service", "accessProfiles": {"breg": ["case-read"]}});
            service["functions"]["draft-notice"]["asService"] =
                json!({"role": "requester", "products": ["permits"]});
        },
        |output, receipt| {
            let root = output.parent().unwrap();
            let reuse = root.join("regenerated");
            let facts = [root.join("breg.yaml"), root.join("evidence.yaml")];
            generate_on_host(
                &root.join("identity-deployment.yaml"),
                &facts,
                &reuse,
                None,
                FunctionKeyOptions {
                    previous: Some(output),
                    change: None,
                },
            )
            .unwrap();
            for (client, directory) in [
                ("permits-functions-caller", "secrets/caller"),
                ("permits-functions-requester", "secrets/session"),
            ] {
                let jwks = receipt["clients"][client]["publicJwksFile"]
                    .as_str()
                    .unwrap();
                assert!(
                    fs::read(output.join(jwks)).unwrap() == fs::read(reuse.join(jwks)).unwrap(),
                    "regeneration must preserve the exact JWKS"
                );
                let key = receipt["clients"][client]["signingKeyRef"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("secret:file/")
                    .unwrap();
                assert!(
                    fs::read(output.join(directory).join(key)).unwrap()
                        == fs::read(reuse.join(directory).join(key)).unwrap(),
                    "regeneration must preserve the private key bytes"
                );
            }
        },
    )
    .unwrap();
}

#[test]
fn a_client_that_left_the_files_is_named_once() {
    machine_service_deployment(
        |_, _, _| {},
        |initial, _| {
            let root = initial.parent().unwrap();
            let facts = [root.join("breg.yaml"), root.join("evidence.yaml")];
            let removed = |name: &str, previous: &Path| {
                let output = root.join(name);
                let summary = generate_on_host(
                    &root.join("identity-deployment.yaml"),
                    &facts,
                    &output,
                    None,
                    FunctionKeyOptions {
                        previous: Some(previous),
                        change: None,
                    },
                )
                .unwrap();
                (output, summary.removed_clients)
            };
            let (_, unchanged) = removed("unchanged", initial);
            assert_eq!(unchanged, Vec::<String>::new());

            // Only this function has the default caller.
            let service = root.join("service.yaml");
            let mut document: Value = serde_json::from_slice(&fs::read(&service).unwrap()).unwrap();
            let functions = document["functions"].as_object_mut().unwrap();
            functions.remove("daily-check").unwrap();
            fs::write(&service, serde_json::to_vec(&document).unwrap()).unwrap();
            let (without, gone) = removed("without", initial);
            assert_eq!(
                gone,
                ["Client permits-functions-caller is no longer in the files. ThunderID keeps it without permissions until you delete it."]
            );
            let (_, later) = removed("later", &without);
            assert_eq!(later, Vec::<String>::new());
        },
    )
    .unwrap();
}

#[test]
fn function_key_rotation_overlaps_public_keys_before_retirement() {
    machine_service_deployment(
        |_, _, _| {},
        |initial, receipt| {
            let root = initial.parent().unwrap();
            let client = "permits-functions-caller";
            let public = receipt["clients"][client]["publicJwksFile"]
                .as_str()
                .unwrap();
            let keys_at = |bundle: &Path| -> Value {
                serde_json::from_slice(&fs::read(bundle.join(public)).unwrap()).unwrap()
            };
            let facts = [root.join("breg.yaml"), root.join("evidence.yaml")];
            let write = |output, previous, change| {
                generate_on_host(
                    &root.join("identity-deployment.yaml"),
                    &facts,
                    output,
                    None,
                    FunctionKeyOptions {
                        previous: Some(previous),
                        change,
                    },
                )
            };
            let original = keys_at(initial);
            let old = original["keys"][0]["kid"].as_str().unwrap();
            let refused = root.join("would-remove-last");
            let error = write(
                &refused,
                initial,
                Some(FunctionKeyChange::Retire { client, kid: old }),
            )
            .unwrap_err();
            assert!(error.to_string().contains("active or last function key"));
            assert!(!refused.exists());

            let rotated = root.join("rotated");
            write(
                &rotated,
                initial,
                Some(FunctionKeyChange::Rotate { client }),
            )
            .unwrap();
            let overlap = keys_at(&rotated);
            assert_eq!(overlap["keys"].as_array().unwrap().len(), 2);
            assert_eq!(overlap["keys"][0], original["keys"][0]);
            assert_ne!(overlap["keys"][0]["kid"], overlap["keys"][1]["kid"]);
            let caller_at = |bundle: &Path| {
                crate::function_caller::read(
                    "function-caller.yaml",
                    &fs::read(bundle.join("secrets/caller/function-caller.yaml")).unwrap(),
                )
                .unwrap()
            };
            let new_caller = caller_at(&rotated);
            assert_ne!(
                new_caller.signing_key_ref,
                caller_at(initial).signing_key_ref
            );
            let kid_at = |bundle: &Path, caller: &crate::function_caller::FunctionCaller| {
                let private = zeroize::Zeroizing::new(
                    fs::read_to_string(
                        bundle
                            .join("secrets/caller")
                            .join(caller.signing_key_ref.name()),
                    )
                    .unwrap(),
                );
                registry_platform_crypto::PrivateJwk::parse(&private)
                    .unwrap()
                    .kid
                    .take()
                    .unwrap()
            };
            assert_eq!(overlap["keys"][1]["kid"], kid_at(&rotated, &new_caller));

            let retired = root.join("retired");
            write(
                &retired,
                &rotated,
                Some(FunctionKeyChange::Retire { client, kid: old }),
            )
            .unwrap();
            assert_eq!(keys_at(&retired)["keys"], json!([overlap["keys"][1]]));
            assert_eq!(
                caller_at(&retired).signing_key_ref,
                new_caller.signing_key_ref
            );
            assert_eq!(keys_at(initial), original);
        },
    )
    .unwrap();
}

fn deployment_resources(output: &Path) -> Vec<Value> {
    fs::read_to_string(output.join("resources/resources.yaml"))
        .unwrap()
        .split("---\n")
        .filter(|doc| !doc.trim().is_empty())
        .map(parse)
        .collect()
}

fn grants_for<'a>(documents: &'a [Value], subject: &Value) -> BTreeMap<&'a str, Value> {
    let role = of_type(documents, "role")
        .into_iter()
        .find(|role| {
            role["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == *subject)
        })
        .expect("the subject has a rendered permission role");
    let servers = of_type(documents, "resource_server");
    let permissions = role["permissions"].as_array().unwrap();
    let grants: BTreeMap<_, _> = permissions
        .iter()
        .map(|grant| {
            let server = servers
                .iter()
                .find(|server| server["id"] == grant["resourceServerId"])
                .unwrap();
            (
                server["identifier"].as_str().unwrap(),
                grant["permissions"].clone(),
            )
        })
        .collect();
    assert_eq!(grants.len(), permissions.len(), "one entry per audience");
    grants
}

#[test]
fn two_functions_share_one_service_role_key_with_only_the_product_scope() {
    machine_service_deployment(
        |_, service, _| {
            service["products"] = json!({"breg": {"projects": {"permits": {"path": "registry"}}}});
            service["roles"]["requester"] = json!({"actorKind": "service", "accessProfiles": {
                "breg": ["case-read"], "evidence": ["other-product-read"]
            }});
            let identity = json!({"role": "requester", "products": ["permits"]});
            service["functions"]["draft-notice"]["asService"] = identity.clone();
            service["functions"]["check"] = json!({"callers": {"page": {}}, "asService": identity});
        },
        |output, receipt| {
            let id = &receipt["clients"]["permits-functions-requester"];
            assert_eq!(
                receipt["functionBindings"]["serviceRoles"],
                json!({"requester": {
                    "clientId": "permits-functions-requester",
                    "products": {"permits": {
                        "kind": "breg",
                        "project": "permits",
                        "accessProfiles": ["case-read"],
                        "audience": "urn:breg:example",
                        "scopes": ["records:get", "records:search"]
                    }}
                }})
            );
            assert_eq!(id["kind"], "machine");
            let key_name = id["signingKeyRef"]
                .as_str()
                .unwrap()
                .strip_prefix("secret:file/")
                .unwrap();
            let key_path = output.join("secrets/session").join(key_name);
            let private = zeroize::Zeroizing::new(fs::read_to_string(key_path).unwrap());
            assert!(registry_platform_crypto::PrivateJwk::parse(&private).is_ok());
            let documents = deployment_resources(output);
            assert_eq!(
                grants_for(&documents, &id["sub"]),
                BTreeMap::from([("urn:breg:example", json!(["records:get", "records:search"]))])
            );
        },
    )
    .unwrap();
}

fn public_breg_role(service: &mut Value) {
    service["products"] = json!({"breg": {"projects": {"permits": {"path": "registry"}}}});
    service["roles"]["requester"] = json!({
        "actorKind": "service", "accessProfiles": {"breg": ["case-read"]}
    });
    service["functions"] = json!({"search": {
        "callers": {"public": {}},
        "asService": {"role": "requester", "products": ["permits"]}
    }});
}

fn public_breg_access() -> Value {
    serde_json::from_str(include_str!("../fixtures/identity/breg-access.json")).unwrap()
}

#[test]
fn a_public_function_gets_only_its_dedicated_outbound_identity() {
    machine_service_deployment_with_breg_access(
        |_, service, _| public_breg_role(service),
        |output, receipt| {
            let id = &receipt["clients"]["permits-functions-requester"];
            assert_eq!(id["kind"], "machine");
            assert!(receipt["clients"].get("permits-functions-caller").is_none());
            assert_eq!(
                receipt["functionBindings"]["serviceRoles"]["requester"]["products"]["permits"]["accessProfiles"],
                json!(["case-read"]),
            );
            assert_eq!(
                grants_for(&deployment_resources(output), &id["sub"]),
                BTreeMap::from([("urn:breg:example", json!(["records:get", "records:search"]))]),
            );
        },
        |project| {
            assert_eq!(project.file_name().unwrap(), "registry");
            Some(public_breg_access())
        },
    )
    .unwrap();
    for shared in ["signed function", "authored client"] {
        let err = machine_service_deployment(
            |deployment, service, _| {
                public_breg_role(service);
                if shared == "signed function" {
                    service["functions"]["staff"] = json!({
                        "callers": {"page": {}},
                        "asService": {"role": "requester", "products": ["permits"]}
                    });
                } else {
                    deployment["clients"][0]["roles"] = json!(["requester"]);
                }
            },
            |_, _| {},
        )
        .expect_err(shared);
        assert!(err.report().is_some_and(|report| report
            .diagnostics()
            .iter()
            .any(|finding| finding.code == "identity.deployment.invalid-function-role")));
    }
}

/// An inline webhook caller as the service compiler admits it.
fn webhook_caller() -> Value {
    json!({"scheme": "standard-webhooks", "secret": "payment-webhook", "delivery": "inline"})
}

fn files_under(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn a_webhook_caller_generates_no_machine_identity_and_no_secret() {
    machine_service_deployment(
        |_, service, _| {
            service["functions"]["receive"] = json!({"callers": {"webhook": webhook_caller()}});
        },
        |output, receipt| {
            let documents = deployment_resources(output);
            let functions = "urn:registry:service:permits:functions";
            let grants = |id: &str| grants_for(&documents, &receipt["clients"][id]["sub"]);
            assert_eq!(
                grants("permits-functions-caller"),
                BTreeMap::from([(functions, json!(["function:daily-check"]))])
            );
            assert_eq!(
                grants("case-portal")[functions],
                json!(["function:draft-notice"])
            );
            let mut files = Vec::new();
            files_under(output, &mut files);
            for file in files {
                let bytes = fs::read(&file).unwrap();
                let text = String::from_utf8_lossy(&bytes);
                for absent in ["function:receive", "payment-webhook"] {
                    assert!(!text.contains(absent), "{absent} in {}", file.display());
                }
            }
        },
    )
    .unwrap();

    // Beside its own service identity, a webhook function binds that role
    // as any other function does.
    machine_service_deployment(
        |_, service, _| {
            service["products"] = json!({"breg": {"projects": {"permits": {"path": "registry"}}}});
            service["roles"]["requester"] = json!({
                "actorKind": "service", "accessProfiles": {"breg": ["case-read"]}
            });
            service["functions"] = json!({"receive": {
                "callers": {"webhook": webhook_caller()},
                "asService": {"role": "requester", "products": ["permits"]}
            }});
        },
        |output, receipt| {
            let id = &receipt["clients"]["permits-functions-requester"];
            assert_eq!(id["kind"], "machine");
            assert!(receipt["clients"].get("permits-functions-caller").is_none());
            assert!(receipt["functionBindings"].get("machineAudience").is_none());
            assert_eq!(
                grants_for(&deployment_resources(output), &id["sub"]),
                BTreeMap::from([("urn:breg:example", json!(["records:get", "records:search"]))]),
            );
        },
    )
    .unwrap();
}

#[test]
fn a_public_function_may_not_also_admit_webhooks() {
    let err = machine_service_deployment(
        |_, service, _| {
            public_breg_role(service);
            service["functions"]["search"]["callers"]["webhook"] = webhook_caller();
        },
        |_, _| {},
    )
    .expect_err("public and webhook callers are refused together");
    let report = err.report().expect("a service refusal");
    let [refusal] = report.diagnostics() else {
        panic!("{report}");
    };
    assert_eq!(refusal.code, "identity.deployment.invalid-function-role");
    assert_eq!(refusal.path, "/functions/search/callers");
}

#[test]
fn public_function_identity_requires_a_supported_product() {
    let refusal = machine_service_deployment(
        |_, service, _| {
            service["products"] = json!({"evidence": {"projects": {"eligibility": {"path": "evidence"}}}});
            service["roles"]["requester"] = json!({
                "actorKind": "service", "accessProfiles": {"evidence": ["other-product-read"]}
            });
            service["functions"] = json!({"directory": {
                "callers": {"public": {}},
                "asService": {"role": "requester", "products": ["evidence"]}
            }});
        },
        |_, _| {},
    )
    .expect_err("public roles are limited to BReg and Booking");
    assert!(refusal.report().unwrap().diagnostics().iter().any(|finding|
        finding.code == "identity.deployment.public-function-authority"));
}

fn public_booking_deployment(profiles: &[&str], scopes: &str) -> Result<Summary, ToolingError> {
    machine_service_deployment(
        |_, service, fixture| {
            service["products"] = json!({"booking": {"path": "calendar"}});
            service["roles"]["requester"] = json!({
                "actorKind": "service", "accessProfiles": {"booking": profiles}
            });
            service["functions"] = json!({"calendar": {
                "callers": {"public": {}},
                "asService": {"role": "requester", "products": ["booking"]}
            }});
            fixture.facts.push((
                "booking".to_owned(),
                format!(
                    "{}  - id: reads\n    scopes: [calendar:read]\n    actorKind: service\n",
                    person_facts("booking", scopes)
                        .replace("urn:person:example", "urn:booking:example")
                        .replace("citizen-pages", "permits-functions-requester")
                        .replace("  - id: read\n", "  - id: availability\n")
                ),
            ));
        },
        |output, receipt| {
            if profiles == ["availability"] && scopes == "calendar:availability" {
                let id = &receipt["clients"]["permits-functions-requester"];
                assert_eq!(
                    grants_for(&deployment_resources(output), &id["sub"]),
                    BTreeMap::from([("urn:booking:example", json!(["calendar:availability"]))]),
                );
            }
        },
    )
}

#[test]
fn public_function_identity_requires_booking_availability_only() {
    for (profiles, scopes) in [
        (&["reads"][..], "calendar:availability"),
        (&["availability", "reads"], "calendar:availability"),
        (&["availability"], "calendar:availability, calendar:extra"),
        (&["availability"], "calendar:read"),
    ] {
        let refusal = public_booking_deployment(profiles, scopes)
            .expect_err("public roles require the singleton availability scope");
        assert!(refusal.report().unwrap().diagnostics().iter().any(|finding|
            finding.code == "identity.deployment.public-function-authority"));
    }
}

#[test]
fn public_function_identity_writes_the_exact_booking_availability_grant() {
    public_booking_deployment(&["availability"], "calendar:availability").unwrap();
}

#[test]
fn public_function_identity_refuses_breg_without_access_inspection() {
    let refusal = machine_service_deployment(
        |_, service, _| public_breg_role(service),
        |_, _| {},
    )
    .expect_err("BReg facts alone do not describe the Record grants");
    assert!(refusal.to_string().contains("BReg public access"), "{refusal}");
}

#[test]
fn public_function_identity_requires_the_exact_checked_breg_grant() {
    for (member, value, message) in [
        ("allowCount", json!(true), "outside Record list, get and lookup"),
        ("requiredScopes", json!(["records:get"]), "differ from the checked public profile scopes"),
        ("revisionAccess", Value::Null, "did not report complete access authority"),
    ] {
        let refusal = machine_service_deployment_with_breg_access(
            |_, service, _| public_breg_role(service),
            |_, _| {},
            |_| {
                let mut explanation = public_breg_access();
                explanation["recordTypes"][0]["profiles"][0][member] = value;
                Some(explanation)
            },
        )
        .expect_err("public BReg grants are limited to the exact checked Record scopes");
        assert!(refusal.to_string().contains(message), "{refusal}");
    }
}

#[test]
fn service_role_receipts_keep_product_scopes_when_the_issuer_combines_the_grants() {
    machine_service_deployment(
        |deployment, service, fixture| {
            deployment["personAudience"] = json!("urn:breg:example");
            service["products"] = json!({
                "breg": {"projects": {"permit-register": {"path": "registry"}}},
                "documents": {"path": "documents"}
            });
            service["roles"]["requester"] = json!({"actorKind": "service", "accessProfiles": {
                "breg": ["permit-search", "permit-action"], "documents": ["read"]
            }});
            service["functions"]["draft-notice"]["asService"] =
                json!({"role": "requester", "products": ["permit-register", "documents"]});
            fixture.facts[0].1.push_str(
                r#"  - id: permit-search
    scopes: [permits:search, permits:read]
    actorKind: service
    requesterClients: [permits-functions-requester]
  - id: permit-action
    scopes: [permits:read, permits:act]
    actorKind: service
    requesterClients: [permits-functions-requester]
"#,
            );
            fixture.facts.push((
                "documents".to_owned(),
                person_facts("documents", "documents:get")
                    .replace("urn:person:example", "urn:breg:example")
                    .replace("citizen-pages", "permits-functions-requester"),
            ));
        },
        |output, receipt| {
            let role = &receipt["functionBindings"]["serviceRoles"]["requester"];
            assert_eq!(
                role,
                &json!({
                    "clientId": "permits-functions-requester",
                    "products": {
                        "permit-register": {
                            "kind": "breg",
                            "project": "permit-register",
                            "accessProfiles": ["permit-action", "permit-search"],
                            "audience": "urn:breg:example",
                            "scopes": ["permits:act", "permits:read", "permits:search"]
                        },
                        "documents": {
                            "kind": "documents",
                            "accessProfiles": ["read"],
                            "audience": "urn:breg:example",
                            "scopes": ["documents:get"]
                        }
                    }
                })
            );
            let documents = deployment_resources(output);
            let subject = &receipt["clients"]["permits-functions-requester"]["sub"];
            assert_eq!(
                grants_for(&documents, subject),
                BTreeMap::from([(
                    "urn:breg:example",
                    json!([
                        "documents:get",
                        "permits:act",
                        "permits:read",
                        "permits:search"
                    ])
                )])
            );
            let bytes = fs::read(output.join(RECEIPT_FILE)).unwrap();
            session_receipt::read(RECEIPT_FILE, &bytes).unwrap();
        },
    )
    .unwrap();
}

fn requester_facts(kind: &str) -> (String, String) {
    (
        kind.to_owned(),
        person_facts(kind, &format!("{kind}:request"))
            .replace("urn:person:example", &format!("urn:{kind}:example"))
            .replace("citizen-pages", "permits-functions-requester"),
    )
}

#[test]
fn a_function_reaches_the_one_project_of_a_product_by_the_product_name() {
    for (kind, inventory, profile, project) in [
        ("casework", json!({"path": "casework"}), "read", None),
        (
            "casework",
            json!({"projects": {"north": {"path": "casework"}}}),
            "read",
            None,
        ),
        (
            "evidence",
            json!({"projects": {"checks": {"path": "evidence"}}}),
            "other-product-read",
            Some("checks"),
        ),
        (
            "flow",
            json!({"projects": {"permit-steps": {"path": "flow"}}}),
            "read",
            None,
        ),
    ] {
        machine_service_deployment(
            |_, service, fixture| {
                if kind != "evidence" {
                    fixture.facts.push(requester_facts(kind));
                }
                service["products"] = json!({kind: inventory});
                service["roles"]["requester"] =
                    json!({"actorKind": "service", "accessProfiles": {kind: [profile]}});
                service["functions"]["draft-notice"]["asService"] =
                    json!({"role": "requester", "products": [kind]});
            },
            |_, receipt| {
                let product =
                    &receipt["functionBindings"]["serviceRoles"]["requester"]["products"][kind];
                assert_eq!(product["kind"], kind);
                assert_eq!(product["project"], json!(project));
                assert_eq!(product["accessProfiles"], json!([profile]));
            },
        )
        .unwrap_or_else(|refused| panic!("{kind} {inventory}: {refused}"));
    }
}

#[test]
fn a_function_reaches_each_product_by_the_product_id() {
    for (kind, member) in [
        ("adapter", "adapter"),
        ("booking", "booking"),
        ("casework", "casework"),
        ("documents", "documents"),
        ("document-generation", "documentGeneration"),
        ("notifications", "notifications"),
    ] {
        machine_service_deployment(
            |_, service, fixture| {
                fixture.facts.push((
                    kind.to_owned(),
                    person_facts(kind, &format!("{kind}:use"))
                        .replace("urn:person:example", "urn:product:example")
                        .replace("citizen-pages", "permits-functions-requester")
                        + "  - id: other\n    scopes: [other:use]\n",
                ));
                service["products"] = json!({member: {"path": "project"}});
                service["roles"]["requester"] =
                    json!({"actorKind": "service", "accessProfiles": {kind: ["read"]}});
                service["functions"]["draft-notice"]["asService"] =
                    json!({"role": "requester", "products": [kind]});
            },
            |output, receipt| {
                let bound =
                    &receipt["functionBindings"]["serviceRoles"]["requester"]["products"][kind];
                assert_eq!(bound["kind"], kind);
                assert_eq!(bound["accessProfiles"], json!(["read"]));
                let id = &receipt["clients"]["permits-functions-requester"];
                assert_eq!(
                    grants_for(&deployment_resources(output), &id["sub"]),
                    BTreeMap::from([("urn:product:example", json!([format!("{kind}:use")]))]),
                );
            },
        )
        .unwrap_or_else(|refused| panic!("{kind}: {refused}"));
    }
}

#[test]
fn a_function_needs_a_profile_of_its_role_for_document_generation() {
    let refusal = machine_service_deployment(
        |_, service, _| {
            service["products"] = json!({"documentGeneration": {"path": "project"}});
            service["roles"]["requester"] = json!({
                "actorKind": "service", "accessProfiles": {"evidence": ["other-product-read"]}
            });
            service["functions"]["draft-notice"]["asService"] =
                json!({"role": "requester", "products": ["document-generation"]});
        },
        |_, _| panic!("the role lists no profile for this product"),
    )
    .unwrap_err();
    let [diagnostic] = refusal.report().unwrap().diagnostics() else {
        panic!("expected exactly one diagnostic: {refusal}");
    };
    assert_eq!(
        diagnostic.code,
        "identity.deployment.function-role-no-access-profile"
    );
}

#[test]
fn a_function_service_identity_does_not_reach_one_of_several_projects_of_a_product() {
    const SEVERAL: &str = "identity.deployment.ambiguous-function-product";
    const UNKNOWN: &str = "identity.deployment.unknown-function-product";
    for (kind, named, code) in [
        ("casework", "north", SEVERAL),
        ("casework", "casework", UNKNOWN),
        ("flow", "north", SEVERAL),
        ("flow", "flow", UNKNOWN),
    ] {
        let refusal = machine_service_deployment(
            |_, service, fixture| {
                fixture.facts.push(requester_facts(kind));
                service["products"] = json!({kind: {"projects": {
                    "north": {"path": "north"}, "south": {"path": "south"}
                }}});
                service["roles"]["requester"] =
                    json!({"actorKind": "service", "accessProfiles": {"north": ["read"]}});
                service["functions"]["draft-notice"]["asService"] =
                    json!({"role": "requester", "products": [named]});
            },
            |_, _| panic!("the function must not bind to one of two projects"),
        )
        .unwrap_err();
        let [diagnostic] = refusal.report().unwrap().diagnostics() else {
            panic!("expected exactly one diagnostic: {refusal}");
        };
        assert_eq!(diagnostic.code, code, "{kind} {named}");
        assert_eq!(
            diagnostic.path,
            "/functions/draft-notice/asService/products/0"
        );
    }
}

#[test]
fn a_function_service_identity_does_not_reach_a_repeated_product() {
    let refusal = machine_service_deployment(
        |deployment, service, fixture| {
            // Even a reference matching the kind cannot bind an asService role
            // when two facts documents state that kind.
            deployment["audiences"] = json!({"breg": "urn:breg:example", "land": "urn:breg:land"});
            fixture.facts.push((
                "land".into(),
                fixture.facts[0].1.replace("urn:breg:example", "urn:breg:land"),
            ));
            service["products"] = json!({"breg": {"projects": {"permits": {"path": "registry"}}}});
            service["roles"]["requester"] =
                json!({"actorKind": "service", "accessProfiles": {"breg": ["case-read"]}});
            service["functions"]["draft-notice"]["asService"] =
                json!({"role": "requester", "products": ["permits"]});
        },
        |_, _| panic!("the function must not bind to one of two registers"),
    )
    .unwrap_err();
    let [diagnostic] = refusal.report().unwrap().diagnostics() else {
        panic!("expected exactly one diagnostic");
    };
    assert_eq!(
        diagnostic.code,
        "identity.deployment.function-product-facts-required"
    );
}

#[test]
fn service_role_generation_requires_owning_facts_and_admission() {
    for (profile, admits_generated_client, code) in [
        (
            "omitted-scope-free",
            true,
            "identity.deployment.unknown-profile",
        ),
        (
            "case-read",
            false,
            "identity.deployment.client-not-admitted",
        ),
    ] {
        let refusal = machine_service_deployment(
            |_, service, fixture| {
                service["products"] =
                    json!({"breg": {"projects": {"permits": {"path": "registry"}}}});
                service["roles"]["requester"] =
                    json!({"actorKind": "service", "accessProfiles": {"breg": [profile]}});
                service["functions"]["draft-notice"]["asService"] =
                    json!({"role": "requester", "products": ["permits"]});
                if !admits_generated_client {
                    fixture.facts[0].1 = fixture.facts[0].1.replace(
                        "    purposes: [eligibility]\n",
                        "    purposes: [eligibility]\n    requesterClients: [case-portal, staff-portal]\n",
                    );
                }
            },
            |_, _| panic!("the generated client cannot reach the requested profile"),
        )
        .unwrap_err();
        assert!(refusal
            .report()
            .unwrap()
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == code));
    }
}

#[test]
fn retired_function_caller_is_refused_before_projecting_identity() {
    let refusal = machine_service_deployment(
        |_, service, _| {
            service["functions"]["draft-notice"]["callers"]["coordinator"] = json!({});
        },
        |_, _| {},
    )
    .unwrap_err();
    let report = refusal.report().expect("positioned deployment refusal");
    assert!(report.diagnostics().iter().any(|diagnostic| diagnostic.code
        == "config.removed-key"
        && diagnostic.path == "/functions/draft-notice/callers/coordinator"));
}

#[test]
fn identity_deployment_reserves_the_default_caller_id_for_named_only_functions() {
    let refusal = machine_service_deployment(
        |deployment, service, fixture| {
            service["functions"]
                .as_object_mut()
                .unwrap()
                .remove("daily-check");
            deployment["clients"][0]["id"] = json!("permits-functions-caller");
            fixture.facts[0].1 = fixture.facts[0]
                .1
                .replace("  - case-portal\n", "  - permits-functions-caller\n");
        },
        |_, _| {},
    )
    .expect_err("an authored client cannot claim the default caller id");
    let diagnostic = refusal
        .report()
        .expect("positioned deployment refusal")
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "identity.deployment.function-client-id-collision")
        .expect("client id collision");
    assert_eq!(diagnostic.path, "/clients/0/id");
    assert!(
        diagnostic.message.contains("permits-functions-caller"),
        "{diagnostic:?}"
    );
    assert_eq!(
        diagnostic.suggested_action,
        "Give the authored client a different id. The identity generator owns the default caller client."
    );
}

#[test]
fn function_deployment_refuses_ambiguous_callers_and_unsafe_bindings() {
    let cases = [
        "function-client-id-collision",
        "function-audience-collision",
        "invalid-public-origin",
        "public-origin-mismatch",
        "public-origin-required",
        "too-many-function-scopes",
    ];
    for finding in cases {
        let refusal = machine_service_deployment(
            |deployment, service, fixture| {
                match finding {
                    "function-client-id-collision" => {
                        deployment["clients"][0]["id"] = json!("permits-functions-caller")
                    }
                    "function-audience-collision" => {
                        fixture.facts[0].1 = fixture.facts[0]
                            .1
                            .replace("urn:breg:example", "urn:registry:service:permits:functions")
                    }
                    "invalid-public-origin" => {
                        deployment["publicOrigin"] = json!("https://portal.example.test/path")
                    }
                    "public-origin-mismatch" => {
                        deployment["sessionApps"] = json!([{
                            "id": "dashboard",
                            "origin": "https://other.example.test",
                            "clientSecretRef": "secret:env/DASHBOARD_CLIENT",
                            "redirectUris": ["https://other.example.test/callback"],
                            "postLogoutRedirectUris": ["https://other.example.test/"],
                            "tokenAttributes": ["registry_actor_kind"],
                            "products": ["breg"],
                            "roles": ["browserapps-1"]
                        }])
                    }
                    "public-origin-required" => {
                        deployment.as_object_mut().unwrap().remove("publicOrigin");
                    }
                    "too-many-function-scopes" => {
                        for index in 0..32 {
                            service["functions"][format!("function-{index}")] =
                                json!({"callers": {"machine": {}}});
                        }
                    }
                    _ => unreachable!(),
                }
            },
            |_, _| {},
        )
        .expect_err(finding);
        let expected = format!("identity.deployment.{finding}");
        let matches = match &refusal {
            ToolingError::IdentityRefused { code, .. } => *code == expected,
            other => other.report().is_some_and(|report| {
                report
                    .diagnostics()
                    .iter()
                    .any(|diagnostic| diagnostic.code == expected)
            }),
        };
        assert!(matches, "{finding}: {refusal}");
    }
}

#[test]
fn a_deployment_renders_every_output_file() {
    let generated = case().run().expect("generates");
    let mut paths: Vec<_> = generated.files.keys().map(String::as_str).collect();
    paths.sort_unstable();
    let agents: Vec<_> = paths
        .iter()
        .filter(|path| path.starts_with("registry-schema/agents/"))
        .collect();
    assert_eq!(agents.len(), 3, "one agent per machine client");
    for expected in [
        "deployment.yaml",
        "front-gateway/envoy.yaml",
        "identity-receipt.json",
        "registry-schema/agent-type.yaml",
        "resources/resources.yaml",
    ] {
        assert!(paths.contains(&expected), "missing {expected}");
    }
    assert_eq!(paths.len(), 8);
    assert_eq!(
        text(&generated, crate::front_gateway::FILE),
        crate::front_gateway::render(&crate::version::ThunderIdPin::load().unwrap().version)
    );
    assert!(text(&generated, "deployment.yaml").contains("public_url: https://id.registry.example"));
}

/// ThunderID loads `connection` resources into its identity-provider store
/// only when that store reads files (composite or declarative); the mutable
/// default ignores them, so an exchange would find no assertion authority.
#[test]
fn the_deployment_fragment_lets_thunderid_load_the_generated_connections() {
    let generated = case().run().expect("generates");
    assert!(text(&generated, "resources/resources.yaml").contains("resource_type: connection"));
    let deployment = parse(&text(&generated, "deployment.yaml"));
    assert_eq!(deployment["identity_provider"]["store"], "composite");
}

#[test]
fn deployment_display_text_never_says_local() {
    let generated = case().run().expect("generates");
    for (path, bytes) in &generated.files {
        let text = String::from_utf8_lossy(bytes);
        // `local_attribute` is the upstream mapping key, not display text.
        let text = text.replace("local_attribute", "");
        assert!(
            !text.to_lowercase().contains("local"),
            "{path} describes a deployment as local"
        );
    }
    let resources = text(&generated, "resources/resources.yaml");
    assert!(resources.contains("description: Resource records"));
    assert!(resources.contains("description: Permission records:get"));
}

#[test]
fn two_runs_are_byte_identical() {
    let first = case().run().unwrap();
    let second = case().run().unwrap();
    assert_eq!(first.files, second.files);
}

#[test]
fn secrets_render_as_placeholders_and_nothing_secret_reaches_the_schema_directory() {
    let generated = case().run().unwrap();
    let resources = text(&generated, "resources/resources.yaml");
    for name in [
        "STAFF_PORTAL_CLIENT_SECRET",
        "OFFICER_ONE_PASSWORD",
        "FARMER_ONE_PASSWORD",
    ] {
        assert!(resources.contains(&format!("{{{{.{name}}}}}")), "{name}");
    }
    for (path, bytes) in &generated.files {
        if path.starts_with("registry-schema/") {
            let content = String::from_utf8_lossy(bytes);
            assert!(!content.contains("{{."), "{path} carries a placeholder");
            assert!(!content.contains("clientSecret"), "{path} carries a secret");
            assert!(!content.contains("password"), "{path} carries a password");
        }
    }
    assert_eq!(
        generated.summary.required_environment,
        [
            "FARMER_ONE_PASSWORD",
            "OFFICER_ONE_PASSWORD",
            "STAFF_PORTAL_CLIENT_SECRET"
        ]
    );
}

#[test]
fn private_key_material_is_refused() {
    for member in ["d", "p", "q", "dp", "dq", "qi"] {
        let mut case = case();
        let mut jwks: serde_json::Value =
            serde_json::from_slice(&case.jwks["keys/case-portal.jwks.json"]).unwrap();
        jwks["keys"][0][member] = serde_json::json!("c2VjcmV0");
        case.jwks.insert(
            "keys/case-portal.jwks.json".into(),
            serde_json::to_vec(&jwks).unwrap(),
        );
        assert_eq!(
            case.refusal(),
            ["identity.deployment.private-key-material"],
            "{member}"
        );
    }
}

#[test]
fn a_missing_or_malformed_key_file_is_refused() {
    let mut missing = case();
    missing.jwks.remove("keys/field-agent.jwks.json");
    assert_eq!(missing.refusal(), ["identity.deployment.missing-key-file"]);
    let mut malformed = case();
    malformed
        .jwks
        .insert("keys/field-agent.jwks.json".into(), b"{\"keys\":[]}".to_vec());
    assert_eq!(malformed.refusal(), ["identity.deployment.invalid-key-file"]);
}

#[test]
fn an_http_issuer_is_refused_for_a_deployment_and_dev_stays_loopback_only() {
    let mut case = case();
    for (_, facts) in &mut case.facts {
        *facts = facts.replace("https://id.registry.example", "http://127.0.0.1:8091");
    }
    assert_eq!(case.refusal(), ["identity.facts.issuer-not-https"]);

    // Development validation still refuses a hosted (https) browser origin.
    use crate::description::InteractiveApplication;
    let mut description = crate::testing::synthetic_description();
    description
        .interactive_applications
        .push(InteractiveApplication {
            id: "0197aaaa-0000-7000-8000-0000000000e1".into(),
            client_id: "browser".into(),
            client_secret_file: "secrets/app".into(),
            origin: "https://staff.registry.example".into(),
            redirect_uris: vec!["https://staff.registry.example/cb".into()],
            audience: description.resource_servers[0].identifier.clone(),
            token_attributes: vec!["registry_role".into()],
            session: None,
        });
    assert!(description.validate().is_err());
}

#[test]
fn products_that_disagree_on_the_issuer_or_a_claim_type_are_refused() {
    let mut issuers = case();
    issuers.facts[1].1 = issuers.facts[1]
        .1
        .replace("https://id.registry.example", "https://other.example");
    assert_eq!(issuers.refusal(), ["identity.facts.issuer-mismatch"]);
    let mut claims = case();
    claims.facts[1].1 = claims.facts[1]
        .1
        .replace("registry_actor_kind: string", "registry_actor_kind: string-array");
    assert_eq!(claims.refusal(), ["identity.facts.claim-conflict"]);
}

#[test]
fn a_grant_to_a_client_a_product_does_not_admit_is_refused() {
    // breg admits case-portal and staff-portal only.
    let mut case = case();
    case.deployment = case.deployment.replace(
        "      - product: evidence\n        accessProfiles: [invoke]\n    claims:\n      registry_actor_kind: service\n      evidence_audience",
        "      - product: breg\n        accessProfiles: [case-read]\n    claims:\n      registry_actor_kind: service\n      evidence_audience",
    );
    assert_eq!(case.refusal(), ["identity.deployment.client-not-admitted"]);
}

#[test]
fn a_grant_beyond_a_profiles_requester_clients_is_refused() {
    // evidence admits everyone, but `invoke` is for field-agent alone.
    let mut case = case();
    case.deployment = case.deployment.replace(
        "    grants:\n      - product: breg\n        accessProfiles: [case-read]\n    claims:\n      registry_actor_kind: service\n  - id: field-agent",
        "    grants:\n      - product: evidence\n        accessProfiles: [invoke]\n    claims:\n      registry_actor_kind: service\n  - id: field-agent",
    );
    assert_eq!(case.refusal(), ["identity.deployment.client-not-admitted"]);
}

#[test]
fn unknown_products_and_profiles_are_refused() {
    let mut product = case();
    product.deployment = product.deployment.replace("product: evidence\n        accessProfiles: [invoke]", "product: nowhere\n        accessProfiles: [invoke]");
    let mut profile = case();
    profile.deployment = profile.deployment.replace("accessProfiles: [invoke]", "accessProfiles: [missing]");
    for (case, code, product) in [
        (product, "identity.deployment.unknown-product", "nowhere"),
        (profile, "identity.deployment.unknown-profile", "evidence"),
    ] {
        let Err(error) = case.run() else {
            panic!("the run was accepted");
        };
        let [diagnostic] = error.report().unwrap().diagnostics() else {
            panic!("expected exactly one diagnostic");
        };
        assert_eq!(diagnostic.code, code);
        assert!(diagnostic.path.starts_with("/roles/"));
        assert!(diagnostic.path.ends_with(&format!("/accessProfiles/{product}")));
        let source = diagnostic.source.as_ref().unwrap();
        assert_eq!(source.file, "service.yaml");
        assert!(source.line.is_some());
        assert!(source.column.is_some());
    }
}

#[test]
fn user_claims_are_validated_against_the_merged_facts() {
    let mut unknown = case();
    unknown.deployment = unknown
        .deployment
        .replace("registry_role: officer", "registry_rank: officer");
    assert_eq!(unknown.refusal(), ["identity.deployment.unknown-claim"]);
    let mut typed = case();
    typed.deployment = typed
        .deployment
        .replace("registry_role: officer", "evidence_tags: officer");
    assert_eq!(typed.refusal(), ["identity.deployment.claim-type"]);
    let mut client_claim = case();
    client_claim.deployment = client_claim
        .deployment
        .replace("evidence_tags: [field]", "evidence_tags: field");
    assert_eq!(client_claim.refusal(), ["identity.deployment.claim-type"]);
}

#[test]
fn several_purposes_need_an_explicit_choice() {
    let mut case = case();
    case.facts[0].1 = case.facts[0]
        .1
        .replace("purposes: [eligibility]", "purposes: [eligibility, audit]");
    // case-portal and both users hold case-read.
    assert_eq!(
        case.refusal(),
        ["identity.deployment.ambiguous-purpose"; 3]
    );
    case.deployment = case
        .deployment
        .replace(
            "    claims:\n      registry_actor_kind: service\n  - id: field-agent",
            "    claims:\n      registry_actor_kind: service\n      registry_purpose: audit\n  - id: field-agent",
        )
        .replace(
            "      registry_actor_kind: human\n",
            "      registry_actor_kind: human\n      registry_purpose: audit\n",
        );
    let generated = case.run().expect("an explicit purpose is accepted");
    let agent = agent_for(&generated, "case-portal");
    assert_eq!(agent["attributes"]["registry_purpose"], "audit");
    let documents = resources(&generated);
    assert!(of_type(&documents, "user")
        .iter()
        .all(|user| user["attributes"]["registry_purpose"] == "audit"));
}

#[test]
fn only_the_purposes_of_a_product_that_reads_the_claim_are_derived_or_checked() {
    // Evidence takes its purpose from the request, not from a token claim,
    // so its profiles' purposes neither choose nor contradict the
    // registry_purpose BReg reads.
    let mut case = case();
    case.facts[1].1 = case.facts[1].1.replace(
        "    requesterClients: [field-agent]\n",
        "    purposes: [readiness, audit]\n    requesterClients: [field-agent]\n",
    );
    let generated = case.run().expect("Evidence purposes do not make a token ambiguous");
    assert!(agent_for(&generated, "field-agent")["attributes"]
        .get("registry_purpose")
        .is_none());
    assert_eq!(
        agent_for(&generated, "case-portal")["attributes"]["registry_purpose"],
        "eligibility"
    );
}

#[test]
fn a_machine_client_cannot_claim_to_be_human_nor_a_user_a_service() {
    let mut machine = case();
    machine.deployment = machine.deployment.replacen(
        "      registry_actor_kind: service",
        "      registry_actor_kind: human",
        1,
    );
    assert!(machine
        .refusal()
        .contains(&"identity.deployment.actor-kind-mismatch".to_owned()));
    let mut user = case();
    user.deployment = user.deployment.replacen(
        "      registry_actor_kind: human",
        "      registry_actor_kind: service",
        1,
    );
    assert_eq!(user.refusal(), ["identity.deployment.actor-kind-mismatch"]);
}

#[test]
fn an_actor_kind_the_runtime_cannot_parse_is_refused_on_a_profile_that_names_no_kind() {
    // case-portal holds only case-read, which neither selects by nor
    // requires an actor kind, so only the closed set of kinds refuses it.
    for kind in ["robot", "Service"] {
        let mut case = case();
        case.deployment = case.deployment.replacen(
            "      registry_actor_kind: service",
            &format!("      registry_actor_kind: {kind}"),
            1,
        );
        assert!(
            case.refusal()
                .contains(&"identity.deployment.unknown-actor-kind".to_owned()),
            "accepted {kind}"
        );
    }
}

#[test]
fn the_actor_kind_follows_the_principal_when_the_operator_states_none() {
    let mut case = case();
    case.deployment = case
        .deployment
        .replace("      registry_actor_kind: human\n", "");
    let generated = case.run().expect("generates");
    let resources = text(&generated, "resources/resources.yaml");
    // Each user still carries the human kind, derived from the principal.
    assert!(resources.matches("registry_actor_kind: human").count() >= 2);
}

/// The fixture with a BReg profile that requires `kind` of whoever holds
/// it, without selecting it by that claim, the way Notifications
/// resolves a profile by client id and then checks the kind.
fn case_with_profile_requiring(kind: &str) -> Case {
    let mut case = case();
    case.facts[0]
        .1
        .push_str(&format!("  - id: case-kind\n    scopes: [records:kind]\n    actorKind: {kind}\n"));
    case
}

const CASE_PORTAL_GRANT: &str =
    "        accessProfiles: [case-read]\n    claims:\n      registry_actor_kind: service\n";

#[test]
fn a_machine_clients_kind_follows_a_granted_profile_that_requires_one() {
    let mut case = case_with_profile_requiring("agent");
    case.deployment = case
        .deployment
        .replacen(CASE_PORTAL_GRANT, "        accessProfiles: [case-kind]\n", 1);
    let generated = case.run().expect("generates");
    let agent = agent_for(&generated, "case-portal");
    assert_eq!(agent["attributes"]["registry_actor_kind"], "agent");
}

#[test]
fn a_principal_of_another_kind_than_a_granted_profile_requires_is_refused() {
    let mut machine = case_with_profile_requiring("agent");
    machine.deployment = machine.deployment.replacen(
        CASE_PORTAL_GRANT,
        &CASE_PORTAL_GRANT.replace("[case-read]", "[case-kind]"),
        1,
    );
    assert_eq!(
        machine.refusal(),
        ["identity.deployment.profile-requires-actor-kind"]
    );
    let mut user = case_with_profile_requiring("service");
    user.deployment = user.deployment.replacen(
        "accessProfiles: [case-read, case-write]",
        "accessProfiles: [case-read, case-kind]",
        1,
    );
    assert_eq!(
        user.refusal(),
        ["identity.deployment.profile-requires-actor-kind"]
    );
}

/// Add to `case` an Evidence standing profile that admits only humans and
/// services, the way Evidence refuses an agent without a task grant every
/// profile that does not name agents.
fn with_standing_profile(mut case: Case) -> Case {
    case.facts[1].1 = case.facts[1].1.replace(
        "assertionIssuers:\n",
        "  - id: standing\n    scopes: [evidence:standing]\n    admittedActorKinds: [human, service]\n    requiredClaims: [registry_actor_kind]\nassertionIssuers:\n",
    );
    case.deployment = case.deployment.replacen(
        "        accessProfiles: [task-invoke]\n",
        "        accessProfiles: [task-invoke, standing]\n",
        1,
    );
    case
}

#[test]
fn a_principal_of_a_kind_a_granted_profile_does_not_admit_is_refused() {
    // An agent stated by hand.
    assert_eq!(
        with_standing_profile(case()).refusal(),
        ["identity.deployment.profile-refuses-actor-kind"]
    );
    // An agent derived from Casework's task-assert, which requires one of
    // the client's own token.
    assert_eq!(
        with_standing_profile(case_with_task_assert("")).refusal(),
        ["identity.deployment.profile-refuses-actor-kind"]
    );
    // A service the profile admits is generated.
    let mut service = with_standing_profile(case());
    service.deployment = service
        .deployment
        .replacen("[task-invoke, standing]", "[task-invoke]", 1)
        .replacen(
            "        accessProfiles: [invoke]\n",
            "        accessProfiles: [invoke, standing]\n",
            1,
        );
    service.run().expect("generates");
}

#[test]
fn a_principal_carrying_a_claim_a_granted_profile_refuses_is_refused() {
    let mut case = case();
    case.facts[1].1 = case
        .facts[1]
        .1
        .replace(
            "  evidence_tags: string-array\n",
            "  evidence_tags: string-array\n  evidence_actor: string\n",
        )
        .replace(
            "    requesterClients: [field-agent]\n",
            "    requesterClients: [field-agent]\n    refusedClaims: [evidence_actor]\n",
        );
    case.run().expect("generates without the claim");
    case.deployment = case.deployment.replacen(
        "      evidence_tags: [field]\n",
        "      evidence_tags: [field]\n      evidence_actor: officer-one\n",
        1,
    );
    assert_eq!(
        case.refusal(),
        ["identity.deployment.profile-refuses-claim"]
    );
}

#[test]
fn a_machine_client_granted_a_profile_that_requires_a_human_is_refused() {
    let mut case = case_with_profile_requiring("human");
    case.deployment = case
        .deployment
        .replacen(CASE_PORTAL_GRANT, "        accessProfiles: [case-kind]\n", 1);
    assert_eq!(
        case.refusal(),
        ["identity.deployment.machine-requires-human"]
    );
}

#[test]
fn claims_that_select_an_ungranted_profile_are_refused() {
    // case-portal is granted only BReg profiles; these claims select the
    // Evidence `invoke` profile, whose requester clients admit case-portal.
    let mut case = case();
    case.facts[1].1 = case.facts[1].1.replace(
        "requesterClients: [field-agent]",
        "requesterClients: [case-portal, field-agent]",
    );
    case.deployment = case.deployment.replacen(
        "    claims:\n      registry_actor_kind: service\n  - id: field-agent",
        "    claims:\n      registry_actor_kind: service\n      evidence_tags: [field]\n  - id: field-agent",
        1,
    );
    let report = refusal_report(case.run());
    let found: Vec<_> = placed(&report)
        .into_iter()
        .map(|(code, path, _)| (code, path))
        .collect();
    assert_eq!(
        found[0],
        (
            "identity.deployment.claim-outside-role-products".to_owned(),
            "/clients/0/claims/evidence_tags".to_owned()
        )
    );
    assert_eq!(
        case.refusal(),
        [
            "identity.deployment.claim-outside-role-products",
            "identity.deployment.claims-select-ungranted-profile"
        ]
    );
}

/// A holder claim none of the principal's roles lists is refused at the
/// claim, when checked and when generated.
#[test]
fn a_holder_claim_missing_from_its_roles_is_refused_at_the_claim() {
    let mut staff = staff().officer_claims("      review_districts: [north]\n");
    staff.service = fixture("service.yaml");
    let expected = refused_at(
        "identity.deployment.claim-not-in-role",
        "/users/0/claims/review_districts",
    );
    assert_eq!(staff.check(), expected);
    let report = refusal_report(staff.generate());
    let found: Vec<_> = placed(&report)
        .into_iter()
        .map(|(code, path, _)| (code, path))
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn claims_that_select_a_profile_on_a_second_instance_are_refused() {
    let mut case = case();
    case.deployment = case
        .deployment
        .replace("product: evidence", "product: primary");
    case.deployment.push_str(
        "\naudiences:\n  primary: urn:evidence:example\n  secondary: urn:evidence:secondary\n",
    );
    // Both instances admit field-agent and select invoke with the same claims.
    // Only the primary instance participates in task exchange.
    let (invoke, _) = case.facts[1].1.split_once("  - id: task-invoke").unwrap();
    let secondary = invoke
        .replace("urn:evidence:example", "urn:evidence:secondary")
        .replace("allowedClients: unrestricted", "allowedClients: [field-agent]");
    case.facts.push(("secondary".into(), secondary));
    assert_eq!(
        case.refusal(),
        ["identity.deployment.claims-select-ungranted-profile"]
    );
}

#[test]
fn a_granted_profile_the_clients_claims_cannot_select_is_refused() {
    let mut case = case();
    case.deployment = case
        .deployment
        .replace("evidence_tags: [field]", "evidence_tags: [other]");
    assert_eq!(
        case.refusal(),
        ["identity.deployment.profile-not-selectable"]
    );
}

#[test]
fn a_profile_without_selectors_is_never_checked_against_claims() {
    // BReg states no selectors; its clients may carry any declared claims.
    let mut case = case();
    case.facts[1].1 = case.facts[1]
        .1
        .replace("    selectedBy:\n      registry_actor_kind: [service]\n      evidence_tags: [field]\n", "")
        .replace("    selectedBy:\n      registry_actor_kind: [agent]\n", "");
    assert!(case.run().is_ok());
}

#[test]
fn each_principal_kind_has_its_own_identifier_namespace() {
    // A machine client whose id spells another kind's prefix plus a user's id
    // must not share that user's `sub`.
    let mut case = case();
    case.deployment = case.deployment.replacen(
        "clients:\n",
        "clients:\n  - id: user-officer-one\n    publicJwksFile: keys/case-portal.jwks.json\n    grants:\n      - product: breg\n        accessProfiles: [case-read]\n    claims:\n      registry_actor_kind: service\n",
        1,
    );
    case.facts[0].1 = case.facts[0]
        .1
        .replace("  - staff-portal\n", "  - staff-portal\n  - user-officer-one\n");
    let generated = case.run().expect("generates");
    let receipt: serde_json::Value =
        serde_json::from_str(&text(&generated, "identity-receipt.json")).unwrap();
    let sid = deployment_session_id("https://id.registry.example");
    let machine = local::derived_uuid(&format!("{sid}:machine:user-officer-one"));
    let user = local::derived_uuid(&format!("{sid}:user:officer-one"));
    assert_ne!(machine, user);
    assert_eq!(receipt["clients"]["user-officer-one"]["sub"], machine);
    assert_eq!(receipt["users"]["officer-one"]["sub"], user);
    assert!(receipt["clients"].get("officer-one").is_none());
    assert_eq!(
        receipt["clients"]["staff-portal"]["sub"],
        local::derived_uuid(&format!("{sid}:application:staff-portal"))
    );
}

fn parse(text: &str) -> serde_json::Value {
    #[allow(
        clippy::disallowed_methods,
        reason = "reads back a ThunderID resource this crate rendered, an external format (platform/thunderid-resources) ThunderID owns"
    )]
    serde_norway::from_str(text).expect("yaml")
}

fn agent_for(generated: &Generated, client: &str) -> serde_json::Value {
    generated
        .files
        .iter()
        .filter(|(path, _)| path.starts_with("registry-schema/agents/"))
        .map(|(_, bytes)| parse(std::str::from_utf8(bytes).unwrap()))
        .find(|agent| agent["inboundAuthConfig"][0]["config"]["clientId"] == client)
        .expect("agent")
}

fn resources(generated: &Generated) -> Vec<serde_json::Value> {
    text(generated, "resources/resources.yaml")
        .split("---\n")
        .filter(|part| !part.trim().is_empty())
        .map(parse)
        .collect()
}

fn of_type<'a>(documents: &'a [serde_json::Value], kind: &str) -> Vec<&'a serde_json::Value> {
    documents
        .iter()
        .filter(|document| document["resource_type"] == kind)
        .collect()
}

#[test]
fn machine_clients_carry_public_keys_roles_claims_and_the_crates_ids() {
    let generated = case().run().unwrap();
    let agent = agent_for(&generated, "case-portal");
    let config = &agent["inboundAuthConfig"][0]["config"];
    assert_eq!(config["tokenEndpointAuthMethod"], "private_key_jwt");
    let jwks: serde_json::Value =
        serde_json::from_str(config["certificate"]["value"].as_str().unwrap()).unwrap();
    assert_eq!(jwks["keys"][0]["kid"], "case-portal-key-1");
    assert_eq!(agent["attributes"]["registry_purpose"], "eligibility");
    assert_eq!(agent["attributes"]["registry_actor_kind"], "service");
    // The sub the issuer mints is the machine id the per-kind formula derives.
    let issuer = &generated.summary.issuer;
    let session = deployment_session_id(issuer);
    assert_eq!(
        agent["id"].as_str().unwrap(),
        crate::local::derived_uuid(&format!("{session}:machine:case-portal"))
    );
    let documents = resources(&generated);
    let servers = of_type(&documents, "resource_server");
    let breg = servers
        .iter()
        .find(|server| server["identifier"] == "urn:breg:example")
        .expect("breg server");
    let scopes: Vec<_> = breg["resources"][0]["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|action| action["handle"].as_str().unwrap().to_owned())
        .collect();
    assert!(scopes.contains(&"get".to_owned()) || breg["resources"].as_array().unwrap().len() >= 2);
    let roles = of_type(&documents, "role");
    let role = roles
        .iter()
        .find(|role| {
            role["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|assignment| assignment["id"] == agent["id"])
        })
        .expect("role for case-portal");
    assert_eq!(
        role["permissions"][0]["permissions"],
        serde_json::json!(["records:get", "records:search"])
    );
}

#[test]
fn an_exchange_client_holds_only_the_bootstrap_permission() {
    let generated = case().run().unwrap();
    let agent = agent_for(&generated, "task-agent");
    let config = &agent["inboundAuthConfig"][0]["config"];
    assert!(config["grantTypes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|grant| grant == "urn:ietf:params:oauth:grant-type:token-exchange"));
    let documents = resources(&generated);
    assert_eq!(of_type(&documents, "connection").len(), 1);
    let role = of_type(&documents, "role")
        .into_iter()
        .find(|role| {
            role["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|assignment| assignment["id"] == agent["id"])
        })
        .unwrap();
    assert_eq!(
        role["permissions"].as_array().unwrap().len(),
        1,
        "only the bootstrap resource"
    );
    assert_eq!(
        role["permissions"][0]["permissions"],
        serde_json::json!(["casework:grants:assert"])
    );
}

#[test]
fn browser_apps_users_and_extension_types_render_without_secrets_or_a_logo_by_default() {
    let generated = case().run().unwrap();
    let documents = resources(&generated);
    let app = of_type(&documents, "application")[0];
    assert_eq!(app["url"], "https://staff.registry.example");
    assert!(app.get("logoUrl").is_none());
    assert_eq!(
        app["inboundAuthConfig"][0]["config"]["clientSecret"],
        "{{.STAFF_PORTAL_CLIENT_SECRET}}"
    );
    assert_eq!(
        app["allowedUserTypes"],
        serde_json::json!(["RegistryPerson", "Farmer"])
    );
    let types: Vec<_> = of_type(&documents, "user_type")
        .iter()
        .map(|document| document["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(types, ["RegistryPerson", "Farmer"]);
    let users = of_type(&documents, "user");
    assert_eq!(users.len(), 2);
    let farmer = users
        .iter()
        .find(|user| user["attributes"]["username"] == "farmer-one")
        .unwrap();
    assert_eq!(farmer["type"], "Farmer");
    assert_eq!(farmer["credentials"]["password"], "{{.FARMER_ONE_PASSWORD}}");
    let organization = of_type(&documents, "organization_unit");
    assert_eq!(organization[0]["handle"], "registry");
}

#[test]
fn the_receipt_keys_facts_inputs_by_reference() {
    let mut case = case();
    case.deployment = case.deployment.replace("product: breg", "product: permits");
    case.deployment.push_str(
        "
audiences:
  permits: urn:breg:example
  land: urn:breg:land
  checks: urn:evidence:example
",
    );
    case.facts.push((
        "another.yaml".into(),
        case.facts[0].1.replace("urn:breg:example", "urn:breg:land"),
    ));

    let generated = case.run().unwrap();
    let receipt: Value = serde_json::from_slice(&generated.files[RECEIPT_FILE]).unwrap();
    assert_eq!(
        receipt["inputs"]["facts"],
        json!({
            "permits": {"digest": digest_of(case.facts[0].1.as_bytes())},
            "evidence": {"digest": digest_of(case.facts[1].1.as_bytes())},
            "land": {"digest": digest_of(case.facts[2].1.as_bytes())}
        })
    );
}

#[test]
fn the_receipt_records_inputs_subs_the_pin_and_required_environment() {
    let generated = case().run().unwrap();
    let receipt: serde_json::Value =
        serde_json::from_str(&text(&generated, "identity-receipt.json")).unwrap();
    assert_eq!(
        receipt["apiVersion"],
        "id.registrystack.org/formats/platform/identity-receipt/v1"
    );
    let pin = crate::version::ThunderIdPin::load().unwrap();
    assert_eq!(receipt["thunderid"]["version"], pin.version);
    assert_eq!(receipt["thunderid"]["image"], pin.image);
    assert_eq!(receipt["issuer"], "https://id.registry.example");
    assert_eq!(
        receipt["requiredEnvironment"],
        serde_json::json!([
            "FARMER_ONE_PASSWORD",
            "OFFICER_ONE_PASSWORD",
            "STAFF_PORTAL_CLIENT_SECRET"
        ])
    );
    let digest = receipt["inputs"]["deployment"]["digest"].as_str().unwrap();
    assert!(digest.starts_with("sha256:") && digest.len() == 71);
    assert!(receipt["inputs"]["service"]["digest"].is_string());
    assert!(receipt["inputs"]["facts"]["breg"]["digest"].is_string());
    assert!(receipt["inputs"]["publicJwks"]["case-portal"]["digest"].is_string());
    let agent = agent_for(&generated, "field-agent");
    assert_eq!(receipt["clients"]["field-agent"]["sub"], agent["id"]);
    assert_eq!(receipt["clients"]["field-agent"]["kind"], "machine");
    assert_eq!(receipt["clients"]["staff-portal"]["kind"], "browser");
    let sid = deployment_session_id("https://id.registry.example");
    for user in ["officer-one", "farmer-one"] {
        assert_eq!(
            receipt["users"][user],
            serde_json::json!({
                "kind": "user",
                "sub": local::derived_uuid(&format!("{sid}:user:{user}"))
            })
        );
    }
    // No path and no secret value in the receipt.
    let raw = text(&generated, "identity-receipt.json");
    assert!(!raw.contains("keys/") && !raw.contains("{{."));
}

fn scratch(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "registry-identity-generate-{name}-{}",
        crate::container::random_urlsafe(12).unwrap()
    ));
    fs::create_dir(&root).unwrap();
    root
}

#[test]
fn malformed_flow_runtime_stops_identity_generation_at_the_bad_line() {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("runtime.yaml");
    let output = root.path().join("out");
    fs::write(&runtime, "apiVersion: id.registrystack.org/formats/flow/runtime/v1alpha1\nkind: FlowRuntimeConfig\nclients: [private-marker\n").unwrap();
    let error = generate_on_host_with_breg_access(
        &Path::new(DIR).join("deployment.yaml"),
        &[],
        &output,
        None,
        FunctionKeyOptions::default(),
        RuntimeFiles {
            session: None,
            flow: Some(&runtime),
        },
        |_| None,
    )
    .expect_err("invalid Flow file");
    let text = error.to_string();
    assert!(!text.contains("private-marker"));
    assert!(
        text.contains("Flow runtime") && text.contains("runtime.yaml:4:1"),
        "{text}"
    );
    assert!(!output.exists());
}

#[test]
fn generating_to_a_directory_refuses_an_existing_output_and_matches_the_golden_tree() {
    let root = scratch("directory");
    let facts = [
        Path::new(DIR).join("facts-breg.yaml"),
        Path::new(DIR).join("facts-evidence.yaml"),
    ];
    let existing = root.join("existing");
    fs::create_dir(&existing).unwrap();
    assert!(matches!(
        generate_to_directory(&Path::new(DIR).join("deployment.yaml"), &facts, &existing),
        Err(ToolingError::OutputExists)
    ));
    assert_eq!(fs::read_dir(&existing).unwrap().count(), 0, "output untouched");

    let output = root.join("out");
    let summary =
        generate_to_directory(&Path::new(DIR).join("deployment.yaml"), &facts, &output).unwrap();
    assert_eq!(summary.machine_clients, 3);
    let expected = Path::new(DIR).join("expected");
    if std::env::var_os("REGISTRY_UPDATE_GOLDEN").is_some() {
        for (relative, bytes) in tree(&output) {
            let target = expected.join(&relative);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(target, bytes).unwrap();
        }
    }
    assert_eq!(
        tree(&output),
        tree(&expected),
        "the golden tree differs; regenerate with REGISTRY_UPDATE_GOLDEN=1 and review the diff"
    );
    // A second run into a fresh directory is byte-identical.
    let again = root.join("again");
    generate_to_directory(&Path::new(DIR).join("deployment.yaml"), &facts, &again).unwrap();
    assert_eq!(tree(&output), tree(&again));
}

fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, directory: &Path, found: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, found);
            } else {
                found.insert(
                    path.strip_prefix(root).unwrap().to_string_lossy().into_owned(),
                    fs::read(&path).unwrap(),
                );
            }
        }
    }
    let mut found = BTreeMap::new();
    walk(root, root, &mut found);
    found
}

/// Unpadded base64url of `length` non-zero bytes.
fn member_of(length: usize) -> serde_json::Value {
    use base64::Engine as _;
    serde_json::json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![1u8; length]))
}

#[test]
fn key_file_refusal_allows_only_public_keys_of_a_known_type() {
    let refusal = |keys: serde_json::Value| {
        key_file_refusal(Some(
            serde_json::to_vec(&serde_json::json!({ "keys": keys }))
                .unwrap()
                .as_slice(),
        ))
        .map(|(code, _, _)| code)
    };
    let ec = serde_json::json!({"kty": "EC", "crv": "P-256", "x": member_of(32), "y": member_of(32), "kid": "ec"});
    let rsa = serde_json::json!({"kty": "RSA", "n": member_of(256), "e": "AQAB", "alg": "RS256", "use": "sig", "key_ops": ["verify"], "kid": "rsa"});
    let okp = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": member_of(32), "kid": "okp"});
    assert_eq!(refusal(serde_json::json!([ec, rsa, okp])), None);

    let with = |mut key: serde_json::Value, member: &str| {
        key[member] = serde_json::json!("AA");
        key
    };
    let private = Some("identity.deployment.private-key-material");
    let invalid = Some("identity.deployment.invalid-key-file");
    // A symmetric key is a secret, not a public key.
    assert_eq!(
        refusal(serde_json::json!([{"kty": "oct", "k": "c2VjcmV0"}])),
        private
    );
    assert_eq!(refusal(serde_json::json!([{"kty": "oct"}])), invalid);
    // RSA multi-prime private material.
    assert_eq!(refusal(serde_json::json!([with(rsa.clone(), "oth")])), private);
    assert_eq!(refusal(serde_json::json!([with(ec.clone(), "k")])), private);
    // A type outside the allowlist, a missing public member, an unknown member.
    assert_eq!(
        refusal(serde_json::json!([{"kty": "AKP", "pub": "AA"}])),
        invalid
    );
    assert_eq!(refusal(serde_json::json!([{"kty": "EC", "crv": "P-256", "x": member_of(32), "kid": "k"}])), invalid);
    assert_eq!(refusal(serde_json::json!([with(rsa.clone(), "surprise")])), invalid);
    assert_eq!(refusal(serde_json::json!([{"crv": "Ed25519", "x": member_of(32), "kid": "k"}])), invalid);
    assert_eq!(refusal(serde_json::json!([with(okp, "y")])), invalid);
    // Public members must be non-empty unpadded base64url strings, on a curve
    // ThunderID verifies, with metadata of the registered types.
    let set = |mut key: serde_json::Value, member: &str, value: serde_json::Value| {
        key[member] = value;
        key
    };
    assert_eq!(refusal(serde_json::json!([{"kty": "RSA", "n": null, "e": null, "kid": "k"}])), invalid);
    assert_eq!(refusal(serde_json::json!([set(rsa.clone(), "n", serde_json::json!(""))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(rsa.clone(), "e", serde_json::json!(65537))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(ec.clone(), "x", serde_json::json!("not base64!"))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(ec.clone(), "x", serde_json::json!("AA=="))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(ec.clone(), "y", serde_json::json!("a+b/"))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(ec.clone(), "crv", serde_json::json!("secp256k1"))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(ec.clone(), "crv", serde_json::json!(7))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(ec.clone(), "crv", serde_json::json!("Ed25519"))])), invalid);
    assert_eq!(refusal(serde_json::json!([{"kty": "OKP", "crv": "X25519", "x": member_of(32), "kid": "k"}])), invalid);
    assert_eq!(refusal(serde_json::json!([set(ec.clone(), "kid", serde_json::json!(5))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(rsa.clone(), "use", serde_json::json!(["sig"]))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(rsa.clone(), "key_ops", serde_json::json!("verify"))])), invalid);
    assert_eq!(refusal(serde_json::json!([set(rsa.clone(), "key_ops", serde_json::json!([1]))])), invalid);
}

#[test]
fn every_key_carries_a_kid_that_is_unique_in_the_file() {
    let refusal = |keys: serde_json::Value| {
        key_file_refusal(Some(
            serde_json::to_vec(&serde_json::json!({ "keys": keys }))
                .unwrap()
                .as_slice(),
        ))
        .map(|(code, _, _)| code)
    };
    let key = |kid: Option<&str>| {
        let mut key = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": member_of(32)});
        if let Some(kid) = kid {
            key["kid"] = serde_json::json!(kid);
        }
        key
    };
    let invalid = Some("identity.deployment.invalid-key-file");
    assert_eq!(refusal(serde_json::json!([key(Some("a")), key(Some("b"))])), None);
    assert_eq!(refusal(serde_json::json!([key(None)])), invalid);
    assert_eq!(refusal(serde_json::json!([key(Some("a")), key(None)])), invalid);
    assert_eq!(refusal(serde_json::json!([key(Some("a")), key(Some("a"))])), invalid);
    assert_eq!(refusal(serde_json::json!([key(Some(""))])), invalid);
}

#[test]
fn key_lengths_follow_the_rules_thunderid_applies_at_authentication() {
    let refusal = |key: serde_json::Value| {
        let mut key = key;
        key["kid"] = serde_json::json!("k");
        key_file_refusal(Some(
            serde_json::to_vec(&serde_json::json!({ "keys": [key] }))
                .unwrap()
                .as_slice(),
        ))
        .map(|(code, _, _)| code)
    };
    let invalid = Some("identity.deployment.invalid-key-file");
    let ec = |curve: &str, length: usize| {
        serde_json::json!({"kty": "EC", "crv": curve, "x": member_of(length), "y": member_of(length)})
    };
    for (curve, length) in [("P-256", 32), ("P-384", 48), ("P-521", 66)] {
        assert_eq!(refusal(ec(curve, length)), None, "{curve}");
        assert_eq!(refusal(ec(curve, length - 1)), invalid, "{curve} short");
        assert_eq!(refusal(ec(curve, length + 1)), invalid, "{curve} long");
    }
    // One coordinate of the right length is not enough.
    let mut mixed = ec("P-256", 32);
    mixed["y"] = member_of(33);
    assert_eq!(refusal(mixed), invalid);

    let okp = |length: usize| {
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": member_of(length)})
    };
    assert_eq!(refusal(okp(32)), None);
    assert_eq!(refusal(okp(31)), invalid);
    assert_eq!(refusal(okp(33)), invalid);

    let rsa = |modulus: serde_json::Value, exponent: &str| {
        serde_json::json!({"kty": "RSA", "n": modulus, "e": exponent})
    };
    assert_eq!(refusal(rsa(member_of(256), "AQAB")), None);
    assert_eq!(refusal(rsa(member_of(1024), "AQAB")), None);
    assert_eq!(refusal(rsa(member_of(255), "AQAB")), invalid);
    assert_eq!(refusal(rsa(member_of(1025), "AQAB")), invalid);
    // A modulus with a leading zero byte is not minimally encoded.
    use base64::Engine as _;
    let mut padded = vec![0u8];
    padded.extend(vec![1u8; 256]);
    let padded = serde_json::json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(padded));
    assert_eq!(refusal(rsa(padded, "AQAB")), invalid);
    // Exponent: 1 to 4 bytes, odd, at least 3.
    let exponent = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    assert_eq!(refusal(rsa(member_of(256), &exponent(&[3]))), None);
    assert_eq!(refusal(rsa(member_of(256), &exponent(&[1, 0, 1, 1]))), None);
    assert_eq!(refusal(rsa(member_of(256), &exponent(&[1]))), invalid);
    assert_eq!(refusal(rsa(member_of(256), &exponent(&[4]))), invalid);
    assert_eq!(refusal(rsa(member_of(256), &exponent(&[1, 0, 0, 0, 1]))), invalid);
    assert_eq!(refusal(rsa(member_of(256), &exponent(&[]))), invalid);
    // An exponent with a leading zero byte is not minimally encoded.
    assert_eq!(refusal(rsa(member_of(256), &exponent(&[0, 1, 0, 1]))), invalid);
}

#[test]
fn generated_output_is_private_and_appears_only_when_complete() {
    use std::os::unix::fs::PermissionsExt;
    let root = scratch("private");
    let facts = [
        Path::new(DIR).join("facts-breg.yaml"),
        Path::new(DIR).join("facts-evidence.yaml"),
    ];
    let output = root.join("out");
    generate_to_directory(&Path::new(DIR).join("deployment.yaml"), &facts, &output).unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&output), 0o700);
    for entry in walk_paths(&output) {
        let expected = if entry.is_dir() { 0o700 } else { 0o600 };
        assert_eq!(mode(&entry), expected, "{}", entry.display());
    }
    // Only the finished output remains beside the parent's other entries.
    let names: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["out"]);
    // A refused generation leaves nothing behind.
    let refused = root.join("refused");
    let missing = [root.join("absent.yaml")];
    assert!(generate_to_directory(&Path::new(DIR).join("deployment.yaml"), &missing, &refused).is_err());
    assert!(fs::symlink_metadata(&refused).is_err());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
}

fn walk_paths(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(walk_paths(&path));
        }
        found.push(path);
    }
    found
}

/// BReg facts whose `case-write` profile selects by a renamed scope claim, as
/// Notifications states its own. Only the machine client states that claim here,
/// so the user who keeps `case-write` is given it separately.
fn scope_claim_case(case_portal_scopes: &str) -> Case {
    let mut case = case();
    case.facts[0].1 = case.facts[0]
        .1
        .replace(
            "  registry_role: string\n",
            "  registry_role: string\n  registry_scopes: string-array\n",
        )
        .replace(
            "    scopes: [records:patch]\n",
            "    scopes: [records:patch]\n    selectedBy:\n      registry_scopes: [records:patch]\n",
        );
    case.deployment = case
        .deployment
        .replacen(
            "    claims:\n      registry_actor_kind: service\n  - id: field-agent",
            &format!(
                "    claims:\n      registry_actor_kind: service\n      registry_scopes: {case_portal_scopes}\n  - id: field-agent"
            ),
            1,
        )
        .replace("accessProfiles: [case-read, case-write]", "accessProfiles: [case-read]");
    case
}

#[test]
fn a_scope_claim_may_carry_only_scopes_the_grants_give() {
    // Exactly the granted profile's scopes.
    scope_claim_case("[records:get, records:search]")
        .run()
        .expect("generates");
    assert_eq!(
        scope_claim_case("[records:get]").refusal(),
        ["identity.deployment.scope-claim-incomplete-role-union"]
    );
    // A scope no granted profile gives, which selects no other profile.
    let excess = scope_claim_case("[records:get, records:delete]");
    assert_eq!(
        excess.refusal(),
        ["identity.deployment.scope-claim-exceeds-grants"]
    );
}

#[test]
fn a_user_selects_an_array_claim_profile_with_a_list() {
    let officer = |scopes: Option<&str>| {
        let mut case = scope_claim_case("[records:get, records:search]");
        let claim = scopes.map_or_else(String::new, |scopes| {
            format!("      registry_scopes: {scopes}\n")
        });
        case.deployment = case.deployment.replacen(
            "      registry_role: officer\n    grants:\n      - product: breg\n        accessProfiles: [case-read]",
            &format!("      registry_role: officer\n{claim}    grants:\n      - product: breg\n        accessProfiles: [case-read, case-write]"),
            1,
        );
        case
    };
    let generated = officer(Some("[records:get, records:search, records:patch]"))
        .run()
        .expect("a user list selects the granted profile");
    let documents = resources(&generated);
    let user = of_type(&documents, "user")
        .into_iter()
        .find(|user| user["attributes"]["username"] == "officer-one")
        .expect("officer-one");
    assert_eq!(
        user["attributes"]["registry_scopes"],
        json!(["records:get", "records:search", "records:patch"])
    );
    // Without the claim, or with too few of the selected values, nothing
    // selects the granted profile; a scalar is the wrong type.
    let Err(refused) = officer(None).run() else {
        panic!("the run was accepted")
    };
    let diagnostics = refused.report().expect("a report").diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].code,
        "identity.deployment.profile-not-selectable"
    );
    assert!(diagnostics[0].path.ends_with("/roles"));
    assert_eq!(
        officer(Some("[records:get, records:search]")).refusal(),
        [
            "identity.deployment.profile-not-selectable",
            "identity.deployment.scope-claim-incomplete-role-union"
        ]
    );
    assert!(
        officer(Some("records:patch"))
            .refusal()
            .contains(&"identity.deployment.claim-type".to_owned())
    );
}

/// The shipped staff fixture with BReg declaring `review_districts` as a
/// list and the officer's role carrying it, as a reviewer's district
/// assignment would be.
struct Staff {
    deployment: String,
    service: String,
    breg: String,
}

fn staff() -> Staff {
    Staff {
        deployment: fixture("deployment.yaml"),
        service: fixture("service.yaml").replacen(
            "  case-officer:\n    actorKind: human\n    claims: [registry_role]\n",
            "  case-officer:\n    actorKind: human\n    claims: [registry_role, review_districts]\n",
            1,
        ),
        breg: fixture("facts-breg.yaml").replacen(
            "  registry_role: string\n",
            "  registry_role: string\n  review_districts: string-array\n",
            1,
        ),
    }
}

impl Staff {
    /// State `claims` for officer-one after its existing claims.
    fn officer_claims(mut self, claims: &str) -> Self {
        self.deployment = self.deployment.replacen(
            "      registry_role: officer\n",
            &format!("      registry_role: officer\n{claims}"),
            1,
        );
        self
    }

    /// Add officer-two, placed in the south unit with its own districts, and
    /// carry the districts in the staff portal's tokens.
    fn with_second_officer(mut self) -> Self {
        self.deployment = self
            .deployment
            .replacen(
                "    roles: [case-officer]\n",
                "    roles: [case-officer]\n  - id: officer-two\n    username: officer-two\n    email: officer.two@agency.example\n    passwordRef: secret:env/OFFICER_TWO_PASSWORD\n    claims:\n      ouHandle: south\n      registry_role: officer\n      review_districts: [east, west]\n    roles: [case-officer]\n",
                1,
            )
            .replacen(
                "tokenAttributes: [registry_actor_kind, registry_role]",
                "tokenAttributes: [registry_actor_kind, registry_role, review_districts]",
                1,
            );
        self
    }

    fn check(&self) -> Vec<(String, String)> {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        self.write_inputs(root);
        let report = crate::identity_check::check_file(
            &root.join("deployment.yaml"),
            &[root.join("facts-breg.yaml"), root.join("facts-evidence.yaml")],
        )
        .report;
        placed(&report)
            .into_iter()
            .map(|(code, path, _)| (code, path))
            .collect()
    }

    /// Write the deployment, its companions and key files into `root`.
    fn write_inputs(&self, root: &Path) {
        fs::create_dir(root.join("keys")).unwrap();
        for name in ["case-portal", "field-agent", "task-agent"] {
            let key = format!("keys/{name}.jwks.json");
            fs::write(root.join(&key), fixture(&key)).unwrap();
        }
        for (name, text) in [
            ("deployment.yaml", &self.deployment),
            ("service.yaml", &self.service),
            ("facts-breg.yaml", &self.breg),
            ("facts-evidence.yaml", &fixture("facts-evidence.yaml")),
        ] {
            fs::write(root.join(name), text).unwrap();
        }
    }

    fn generate(&self) -> Result<Generated, ToolingError> {
        let evidence = fixture("facts-evidence.yaml");
        let facts = [
            Source {
                label: "facts-breg.yaml",
                bytes: self.breg.as_bytes(),
            },
            Source {
                label: "facts-evidence.yaml",
                bytes: evidence.as_bytes(),
            },
        ];
        generate(&Inputs {
            deployment: Source {
                label: "deployment.yaml",
                bytes: self.deployment.as_bytes(),
            },
            service: Source {
                label: "service.yaml",
                bytes: self.service.as_bytes(),
            },
            facts: &facts,
            public_jwks: &case().jwks,
        })
    }
}

fn refused_at(code: &str, path: &str) -> Vec<(String, String)> {
    vec![(code.to_owned(), path.to_owned())]
}

#[test]
fn two_staff_users_carry_their_own_string_array_claims() {
    let staff = staff()
        .officer_claims("      review_districts: [north, south]\n")
        .with_second_officer();
    assert_eq!(staff.check(), []);
    let generated = staff.generate().expect("generates");
    let documents = resources(&generated);
    let person = of_type(&documents, "user_type")
        .into_iter()
        .find(|user_type| user_type["name"] == "RegistryPerson")
        .expect("RegistryPerson");
    assert_eq!(
        person["schema"]["review_districts"],
        json!({"type": "array", "items": {"type": "string"}, "displayName": "review_districts"})
    );
    assert_eq!(
        person["schema"]["registry_role"],
        json!({"type": "string", "displayName": "registry_role"})
    );
    let users = of_type(&documents, "user");
    let user = |name: &str| {
        users
            .iter()
            .find(|user| user["attributes"]["username"] == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    for (name, unit, districts) in [
        ("officer-one", "registry/north", json!(["north", "south"])),
        ("officer-two", "registry/south", json!(["east", "west"])),
    ] {
        let user = user(name);
        assert_eq!(user["ouHandle"], unit, "{name}");
        assert_eq!(user["attributes"]["review_districts"], districts, "{name}");
        assert_eq!(user["attributes"]["registry_role"], "officer", "{name}");
        assert!(user["attributes"].get("ouHandle").is_none(), "{name}");
    }
    let farmer = user("farmer-one");
    assert_eq!(farmer["attributes"]["registry_role"], "farmer");
    assert!(farmer["attributes"].get("review_districts").is_none());
    let app = of_type(&documents, "application")[0];
    let carried = &app["inboundAuthConfig"][0]["config"]["token"]["accessToken"]["userConfig"]
        ["attributes"];
    assert!(
        carried
            .as_array()
            .unwrap()
            .contains(&json!("review_districts"))
    );
}

/// District codes that look like numbers or YAML booleans stay strings,
/// spelled and ordered as written, in the resources written to disk. The
/// consumer is ThunderID, which reads these files with its own YAML library,
/// so the test asserts the written bytes: each code is quoted, and a YAML 1.1
/// reader cannot turn `no` into a boolean or `01` into a number. Reading the
/// file back with the library that wrote it would prove neither.
#[test]
fn numeric_looking_staff_claim_values_stay_strings_in_the_written_resources() {
    let staff = staff().officer_claims("      review_districts: [\"01\", \"no\", \"true\", \"42\"]\n");
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    staff.write_inputs(root);
    let output = root.join("out");
    generate_to_directory(
        &root.join("deployment.yaml"),
        &[root.join("facts-breg.yaml"), root.join("facts-evidence.yaml")],
        &output,
    )
    .expect("generates");
    let written = fs::read_to_string(output.join("resources/resources.yaml")).unwrap();
    for code in ["'01'", "'no'", "'true'", "'42'"] {
        assert!(
            written.contains(&format!("- {code}\n")),
            "{code} is not quoted in:\n{written}"
        );
    }
    let documents: Vec<serde_json::Value> = written
        .split("---\n")
        .filter(|part| !part.trim().is_empty())
        .map(parse)
        .collect();
    let user = of_type(&documents, "user")
        .into_iter()
        .find(|user| user["attributes"]["username"] == "officer-one")
        .expect("officer-one");
    let districts = user["attributes"]["review_districts"]
        .as_array()
        .expect("a list");
    assert!(districts.iter().all(serde_json::Value::is_string), "{districts:?}");
    assert_eq!(*districts, [json!("01"), json!("no"), json!("true"), json!("42")]);
    let person = of_type(&documents, "user_type")
        .into_iter()
        .find(|user_type| user_type["name"] == "RegistryPerson")
        .expect("RegistryPerson");
    assert_eq!(
        person["schema"]["review_districts"],
        json!({"type": "array", "items": {"type": "string"}, "displayName": "review_districts"})
    );
}

#[test]
fn a_staff_claim_must_have_its_declared_type() {
    assert_eq!(
        staff()
            .officer_claims("      review_districts: north\n")
            .check(),
        refused_at(
            "identity.deployment.claim-type",
            "/users/0/claims/review_districts"
        )
    );
    let mut scalar_declared = staff().officer_claims("      review_districts: [north, south]\n");
    scalar_declared.breg = scalar_declared
        .breg
        .replace("review_districts: string-array", "review_districts: string");
    assert_eq!(
        scalar_declared.check(),
        refused_at(
            "identity.deployment.claim-type",
            "/users/0/claims/review_districts"
        )
    );
    // A single string still meets a string declaration.
    scalar_declared.deployment = scalar_declared
        .deployment
        .replace("review_districts: [north, south]", "review_districts: north");
    assert_eq!(scalar_declared.check(), []);
    // An application carries a declared list claim in its tokens, but not an
    // undeclared one.
    let mut undeclared = staff().with_second_officer();
    undeclared.deployment = undeclared.deployment.replace(
        "registry_role, review_districts]",
        "registry_role, review_districts, review_wards]",
    );
    assert_eq!(
        undeclared.officer_claims("      review_districts: [north]\n").check(),
        refused_at(
            "identity.deployment.unknown-claim",
            "/browserApps/0/tokenAttributes"
        )
    );
}

#[test]
fn a_staff_claim_list_holds_only_declared_bounded_strings() {
    let mut undeclared = staff().officer_claims("      review_wards: [one, two]\n");
    undeclared.service = undeclared
        .service
        .replace("[registry_role, review_districts]", "[registry_role, review_wards]");
    assert_eq!(
        undeclared.check(),
        refused_at(
            "identity.deployment.unknown-claim",
            "/users/0/claims/review_wards"
        )
    );
    assert_eq!(
        staff()
            .officer_claims("      review_districts: [north, 3]\n")
            .check(),
        refused_at(
            "config.expected-string",
            "/users/0/claims/review_districts/1"
        )
    );
    let long = format!("[{}]", "x".repeat(513));
    let many = format!(
        "[{}]",
        (0..33).map(|n| format!("d{n}")).collect::<Vec<_>>().join(", ")
    );
    for (value, path) in [
        ("[]", "/users/0/claims/review_districts"),
        ("[north, \"\"]", "/users/0/claims/review_districts/1"),
        (long.as_str(), "/users/0/claims/review_districts/0"),
        (many.as_str(), "/users/0/claims/review_districts"),
    ] {
        assert_eq!(
            staff()
                .officer_claims(&format!("      review_districts: {value}\n"))
                .check(),
            refused_at("identity.deployment.invalid-claim", path),
            "{value}"
        );
    }
}

impl Staff {
    /// Declare `review_districts` on the farmer user type beside `national_id`.
    fn farmer_districts(mut self) -> Self {
        self.deployment = self.deployment.replacen(
            "    attributes: [national_id]\n",
            "    attributes: [national_id, review_districts]\n",
            1,
        );
        self
    }

    /// Give officer-one the farmer user type.
    fn officer_is_farmer(mut self) -> Self {
        self.deployment = self.deployment.replacen(
            "    passwordRef: secret:env/OFFICER_ONE_PASSWORD\n",
            "    passwordRef: secret:env/OFFICER_ONE_PASSWORD\n    userType: farmer\n",
            1,
        );
        self
    }
}

fn farmer_schema(generated: &Generated) -> serde_json::Value {
    let documents = resources(generated);
    of_type(&documents, "user_type")
        .into_iter()
        .find(|user_type| user_type["name"] == "Farmer")
        .expect("Farmer")["schema"]
        .clone()
}

/// A user type attribute takes the type the products declare for it, so a
/// list attribute is a list before any user of the type exists, as for staff
/// created outside the deployment file. An attribute no product declares
/// stays a string.
#[test]
fn a_user_type_attribute_takes_the_declared_type_with_no_users() {
    let staff = staff().farmer_districts();
    assert_eq!(staff.check(), []);
    let schema = farmer_schema(&staff.generate().expect("generates"));
    assert_eq!(
        schema["review_districts"],
        json!({"type": "array", "items": {"type": "string"}, "displayName": "review_districts"})
    );
    assert_eq!(
        schema["national_id"],
        json!({"type": "string", "displayName": "national_id"})
    );
}

/// Adding a user of the type who carries the list changes nothing about the
/// rendered type, so a type created first and filled later stays the same.
#[test]
fn a_user_type_renders_the_same_once_users_carry_the_attribute() {
    let before = farmer_schema(&staff().farmer_districts().generate().expect("generates"));
    let later = staff()
        .farmer_districts()
        .officer_is_farmer()
        .officer_claims("      review_districts: [north, south]\n");
    assert_eq!(later.check(), []);
    let generated = later.generate().expect("generates");
    assert_eq!(farmer_schema(&generated), before);
    let documents = resources(&generated);
    let officer = of_type(&documents, "user")
        .into_iter()
        .find(|user| user["attributes"]["username"] == "officer-one")
        .expect("officer-one");
    assert_eq!(officer["type"], "Farmer");
    assert_eq!(
        officer["attributes"]["review_districts"],
        json!(["north", "south"])
    );
}

/// A user of the type whose claim has the other shape than the declared list
/// is refused at the claim, when checked and when generated.
#[test]
fn a_user_type_refuses_a_scalar_user_claim_against_a_list_type() {
    let scalar = staff()
        .farmer_districts()
        .officer_is_farmer()
        .officer_claims("      review_districts: north\n");
    let expected = refused_at(
        "identity.deployment.claim-type",
        "/users/0/claims/review_districts",
    );
    assert_eq!(scalar.check(), expected);
    let report = refusal_report(scalar.generate());
    let found: Vec<_> = placed(&report)
        .into_iter()
        .map(|(code, path, _)| (code, path))
        .collect();
    assert_eq!(found, expected);
}

/// A staff list holds each district once: a repeat is refused when the
/// deployment is checked and when it is generated, and distinct values are
/// rendered as written.
#[test]
fn a_staff_claim_list_holds_each_value_once() {
    let repeated = staff().officer_claims("      review_districts: [north, north]\n");
    assert_eq!(
        repeated.check(),
        refused_at(
            "config.duplicate-item",
            "/users/0/claims/review_districts/1"
        )
    );
    let report = refusal_report(repeated.generate());
    let found: Vec<_> = placed(&report)
        .into_iter()
        .map(|(code, path, _)| (code, path))
        .collect();
    assert_eq!(
        found,
        refused_at(
            "config.duplicate-item",
            "/users/0/claims/review_districts/1"
        )
    );
    let distinct = staff().officer_claims("      review_districts: [north, south]\n");
    assert_eq!(distinct.check(), []);
    let generated = distinct.generate().expect("generates");
    let documents = resources(&generated);
    let user = of_type(&documents, "user")
        .into_iter()
        .find(|user| user["attributes"]["username"] == "officer-one")
        .expect("officer-one");
    assert_eq!(
        user["attributes"]["review_districts"],
        json!(["north", "south"])
    );
}

#[test]
fn a_staff_users_unit_and_actor_kind_stay_single_strings() {
    let listed_unit = Staff {
        deployment: fixture("deployment.yaml")
            .replacen("      ouHandle: north\n", "      ouHandle: [north]\n", 1),
        ..staff()
    };
    assert_eq!(
        listed_unit.check(),
        refused_at("identity.deployment.claim-type", "/users/0/claims/ouHandle")
    );
    assert_eq!(
        staff()
            .officer_claims("      registry_actor_kind: [human]\n")
            .check(),
        refused_at(
            "identity.deployment.claim-type",
            "/users/0/claims/registry_actor_kind"
        )
    );
    // An unknown string keeps its own diagnostic.
    let unknown_unit = Staff {
        deployment: fixture("deployment.yaml")
            .replacen("      ouHandle: north\n", "      ouHandle: east\n", 1),
        ..staff()
    };
    assert_eq!(
        unknown_unit.check(),
        refused_at("identity.deployment.unknown-unit", "/users/0/claims/ouHandle")
    );
    assert_eq!(
        staff()
            .officer_claims("      registry_actor_kind: robot\n")
            .check(),
        refused_at(
            "identity.deployment.unknown-actor-kind",
            "/users/0/claims/registry_actor_kind"
        )
    );
}

/// The product-facing claim checks name each offending claim: an
/// undeclared one and one of the wrong type are both reported, each at its
/// own path, beside a valid scalar and a valid list claim.
#[test]
fn each_undeclared_or_mistyped_claim_is_refused_at_its_own_path() {
    let mut both =
        staff().officer_claims("      review_districts: north\n      review_wards: [one, two]\n");
    both.service = both.service.replace(
        "[registry_role, review_districts]",
        "[registry_role, review_districts, review_wards]",
    );
    let mut found = both.check();
    found.sort();
    assert_eq!(
        found,
        [
            (
                "identity.deployment.claim-type".to_owned(),
                "/users/0/claims/review_districts".to_owned()
            ),
            (
                "identity.deployment.unknown-claim".to_owned(),
                "/users/0/claims/review_wards".to_owned()
            ),
        ]
    );
    let valid = staff().officer_claims("      review_districts: [north, south]\n");
    assert_eq!(valid.check(), []);
}

/// A machine client's claim of the wrong type, or over the value bound,
/// names the claim; the bound is checked before the issuer description is
/// built, so it is never refused there without a path.
#[test]
fn a_machine_client_claim_is_refused_at_its_own_path() {
    let mut typed = case();
    typed.deployment = typed
        .deployment
        .replace("evidence_tags: [field]", "evidence_tags: field");
    let report = refusal_report(typed.run());
    let found: Vec<_> = placed(&report)
        .into_iter()
        .map(|(code, path, _)| (code, path))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "identity.deployment.claim-type");
    assert!(
        found[0].1.starts_with("/clients/") && found[0].1.ends_with("/claims/evidence_tags"),
        "{found:?}"
    );
    let mut long = case();
    long.deployment = long.deployment.replace(
        "evidence_tags: [field]",
        &format!("evidence_tags: [field, {}]", "x".repeat(513)),
    );
    let report = refusal_report(long.run());
    let found: Vec<_> = placed(&report)
        .into_iter()
        .map(|(code, path, _)| (code, path))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "identity.deployment.invalid-claim");
    assert!(
        found[0].1.starts_with("/clients/") && found[0].1.ends_with("/claims/evidence_tags/1"),
        "{found:?}"
    );
}

#[test]
fn a_machine_client_is_never_derived_human() {
    // case-read requires the human kind; case-portal is a machine client that
    // states no kind, so nothing may derive `human` for it.
    let mut case = case();
    case.facts[0].1 = case.facts[0].1.replacen(
        "    scopes: [records:get, records:search]\n",
        "    scopes: [records:get, records:search]\n    selectedBy:\n      registry_actor_kind: [human]\n",
        1,
    );
    case.deployment = case.deployment.replacen(
        "    claims:\n      registry_actor_kind: service\n  - id: field-agent",
        "  - id: field-agent",
        1,
    );
    let Err(refused) = case.run() else {
        panic!("the run was accepted")
    };
    let diagnostics = refused.report().expect("a report").diagnostics();
    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(
        diagnostics[0].code,
        "identity.deployment.machine-requires-human"
    );
    assert!(diagnostics[0].path.starts_with("/clients/0"));
    assert!(diagnostics[0].path.ends_with("/roles"));
}

#[test]
fn template_syntax_in_a_key_file_member_is_refused() {
    for member in [
        json!({"kid": "{{.SIGNING_KEY}}"}),
        json!({"kid": "k}}"}),
        json!({"alg": "{{"}),
    ] {
        let mut key = json!({"kty": "EC", "crv": "P-256", "x": "AA", "y": "BB"});
        key.as_object_mut()
            .unwrap()
            .extend(member.as_object().unwrap().clone());
        let bytes = serde_json::to_vec(&json!({ "keys": [key] })).unwrap();
        assert_eq!(
            key_file_refusal(Some(&bytes)).map(|(code, _, _)| code),
            Some("identity.deployment.template-syntax-in-key-file")
        );
    }
    // A delimiter in a member name counts, at any depth.
    for text in [
        r#"{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"BB","{{name":"v"}]}"#,
        r#"{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"BB","ext":{"a}}b":"v"}}]}"#,
    ] {
        assert_eq!(
            key_file_refusal(Some(text.as_bytes())).map(|(code, _, _)| code),
            Some("identity.deployment.template-syntax-in-key-file"),
            "{text}"
        );
    }
    // A JSON escape does not hide it.
    let bytes = br#"{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"BB","kid":"\u007b\u007bX"}]}"#;
    assert_eq!(
        key_file_refusal(Some(bytes)).map(|(code, _, _)| code),
        Some("identity.deployment.template-syntax-in-key-file")
    );
}

#[test]
fn an_output_that_appears_before_publication_is_refused_and_left_alone() {
    let root = scratch("race");
    let output = root.join("out");
    let files = BTreeMap::from([("a.txt".to_owned(), b"a".to_vec())]);
    let result = write_private_tree_with(&output, &files, &BTreeMap::new(), || {
        fs::create_dir(&output).unwrap();
    });
    assert!(matches!(result, Err(ToolingError::OutputExists)));
    assert_eq!(fs::read_dir(&output).unwrap().count(), 0, "left untouched");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "no staging left");
}

#[test]
fn only_the_keys_member_of_a_key_file_is_accepted() {
    for extra in [
        r#""note": "{{.SIGNING_KEY}}""#,
        r#""note": "plain""#,
        r#""{{name": 1"#,
    ] {
        let text = format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"AA","y":"BB"}}],{extra}}}"#
        );
        assert_eq!(
            key_file_refusal(Some(text.as_bytes())).map(|(code, _, _)| code),
            Some("identity.deployment.unexpected-key-file-member"),
            "{extra}"
        );
    }
}

#[test]
fn every_generated_placeholder_must_appear_exactly_once() {
    let one = |text: &str| BTreeMap::from([("a".to_owned(), text.as_bytes().to_vec())]);
    let names = ["SECRET_A".to_owned()];
    assert!(assert_only_known_placeholders(&one("x: '{{.SECRET_A}}'"), &names).is_ok());
    // A verbatim second copy of a placeholder this run emitted.
    assert!(assert_only_known_placeholders(
        &one("x: '{{.SECRET_A}}' y: '{{.SECRET_A}}'"),
        &names
    )
    .is_err());
    // A placeholder that was meant to be emitted but is missing.
    assert!(assert_only_known_placeholders(&one("x: plain"), &names).is_err());
}

#[test]
fn a_scope_claim_is_bounded_by_the_products_that_select_by_it() {
    // field-agent is granted only Evidence, which does not select by
    // `registry_scopes`; BReg does. An Evidence scope in that claim is a scope
    // no grant of a product reading the claim gives.
    let mut case = scope_claim_case("[records:get, records:search]");
    case.deployment = case.deployment.replacen(
        "      evidence_tags: [field]\n",
        "      evidence_tags: [field]\n      registry_scopes: [evidence:invoke]\n",
        1,
    );
    assert_eq!(
        case.refusal(),
        ["identity.deployment.scope-claim-exceeds-grants"]
    );
}

#[test]
fn the_receipt_is_published_last() {
    let names = ["resources", "identity-receipt.json", "deployment.yaml", "agents"]
        .map(std::ffi::OsString::from)
        .to_vec();
    let ordered: Vec<_> = in_publication_order(names)
        .into_iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        ordered,
        ["agents", "deployment.yaml", "resources", "identity-receipt.json"]
    );
}

#[test]
fn an_exchange_profiles_scope_is_not_a_scope_a_claim_may_carry() {
    // Evidence selects by `registry_scopes`; its exchange profile `task-invoke`
    // gives `evidence:task`, but an exchanged token is not selected by claim.
    let mut case = case();
    case.facts[1].1 = case.facts[1]
        .1
        .replace(
            "  evidence_tags: string-array\n",
            "  evidence_tags: string-array\n  registry_scopes: string-array\n",
        )
        .replace(
            "      evidence_tags: [field]\n",
            "      evidence_tags: [field]\n      registry_scopes: [evidence:invoke]\n",
        );
    case.deployment = case.deployment.replacen(
        "      evidence_tags: [field]\n",
        "      evidence_tags: [field]\n      registry_scopes: [evidence:invoke]\n",
        1,
    );
    case.run().expect("the exact granted scope generates");
    case.deployment = case.deployment.replacen(
        "      registry_actor_kind: agent\n",
        "      registry_actor_kind: agent\n      registry_scopes: [evidence:task]\n",
        1,
    );
    assert_eq!(
        case.refusal(),
        ["identity.deployment.scope-claim-exceeds-grants"]
    );
}

/// BReg-only facts whose profiles state no actor kind and whose runtime
/// declares the actor-kind claim, as `bregctl generate identity-facts` writes
/// them, with a deployment that states no kind for its client.
fn untyped_breg_only_case() -> Case {
    let mut case = case();
    case.facts = vec![(
        "breg".into(),
        "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: breg\nissuer: https://id.registry.example\naudience: urn:breg:example\nallowedClients:\n- case-portal\nclaims:\n  registry_actor_kind: string\naccessProfiles:\n- id: case-read\n  scopes:\n  - records:get\n".into(),
    )];
    case.deployment = "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1\nkind: PlatformIdentityDeployment\norganizationUnit:\n  handle: registry\n  name: Registry\n  description: Registry Stack deployment\nclients:\n  - id: case-portal\n    publicJwksFile: keys/case-portal.jwks.json\n    grants:\n      - product: breg\n        accessProfiles: [case-read]\n".into();
    case
}

#[test]
fn a_breg_only_client_of_untyped_profiles_gets_a_service_kind_claim() {
    let generated = untyped_breg_only_case().run().expect("generates");
    let agent = agent_for(&generated, "case-portal");
    assert_eq!(agent["attributes"]["registry_actor_kind"], "service");
}

/// Notifications facts with a renamed scope claim, as `notificationsctl generate
/// identity-facts` writes them: two profiles require the same scope and name
/// disjoint requester clients, so the runtime picks one by client id.
const NOTIFICATIONS_TWO_SENDERS: &str = "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: notifications\nissuer: https://id.registry.example\naudience: urn:notifications:example\nallowedClients:\n- case-portal\n- field-agent\nclaims:\n  registry_actor_kind: string\n  notifications_scopes: string-array\naccessProfiles:\n- id: clinic-sender\n  scopes:\n  - notifications:send\n  requesterClients:\n  - case-portal\n  selectedBy:\n    notifications_scopes:\n    - notifications:send\n- id: school-sender\n  scopes:\n  - notifications:send\n  requesterClients:\n  - field-agent\n  selectedBy:\n    notifications_scopes:\n    - notifications:send\n";

#[test]
fn a_profile_whose_requester_clients_exclude_the_client_is_never_selected_for_it() {
    let mut case = case();
    case.facts
        .push(("notifications".into(), NOTIFICATIONS_TWO_SENDERS.into()));
    case.deployment = case.deployment.replacen(
        "        accessProfiles: [case-read]\n    claims:\n      registry_actor_kind: service\n",
        "        accessProfiles: [case-read]\n      - product: notifications\n        accessProfiles: [clinic-sender]\n    claims:\n      registry_actor_kind: service\n      notifications_scopes: [notifications:send]\n",
        1,
    );
    // The scopes also match school-sender, which Notifications never resolves
    // for case-portal: it selects the profile by client id first.
    case.run().expect("generates");

    // Once the product's allowed clients exclude case-portal, it is not
    // selected either; a profile that admits it still is.
    let mut admitting = case;
    admitting.facts[2].1 = admitting.facts[2]
        .1
        .replace("  - field-agent\n", "  - field-agent\n  - case-portal\n");
    assert_eq!(
        admitting.refusal(),
        ["identity.deployment.claims-select-ungranted-profile"]
    );
}

#[test]
fn a_user_is_selected_only_through_a_browser_application_the_profile_admits() {
    // `case-review` selects officers but names only the case-portal machine
    // client, so officer-one, who reaches BReg through staff-portal alone,
    // can never be resolved to it.
    let review = |clients: &str| {
        let mut case = case();
        case.facts[0].1 = case.facts[0].1.replace(
            "  - id: case-write\n",
            &format!(
                "  - id: case-review\n    scopes: [records:review]\n    requesterClients: [{clients}]\n    selectedBy:\n      registry_role: [officer]\n  - id: case-write\n"
            ),
        );
        case
    };
    review("case-portal").run().expect("generates");
    assert_eq!(
        review("staff-portal").refusal(),
        ["identity.deployment.claims-select-ungranted-profile"]
    );
}

#[test]
fn a_browser_application_carries_the_actor_kind_its_users_are_given() {
    // BReg refuses a token without registry_actor_kind; the operator lists
    // only registry_role, and the user's kind is derived.
    let mut case = case();
    case.deployment = case
        .deployment
        .replace(
            "tokenAttributes: [registry_actor_kind, registry_role]",
            "tokenAttributes: [registry_role]",
        )
        .replace("      registry_actor_kind: human\n", "");
    let generated = case.run().expect("generates");
    let documents = resources(&generated);
    let app = of_type(&documents, "application")[0];
    let token = &app["inboundAuthConfig"][0]["config"]["token"];
    for projection in [
        &token["accessToken"]["userConfig"]["attributes"],
        &token["idToken"]["userAttributes"],
    ] {
        assert_eq!(
            *projection,
            serde_json::json!(["registry_role", "registry_actor_kind", "registry_purpose"])
        );
    }
    let users = of_type(&documents, "user");
    assert!(users
        .iter()
        .all(|user| user["attributes"]["registry_actor_kind"] == "human"));
}

#[test]
fn a_browser_application_with_no_room_for_the_actor_kind_is_refused() {
    let names: Vec<String> = (1..=16).map(|n| format!("claim_{n:02}")).collect();
    let mut case = case();
    // No BReg profile requires a purpose here, so only the actor kind is
    // missing from the application's tokens.
    case.facts[0].1 = case.facts[0]
        .1
        .replace("    purposes: [eligibility]\n", "");
    case.facts[0].1 = case.facts[0].1.replace(
        "  registry_role: string\n",
        &format!(
            "  registry_role: string\n{}",
            names
                .iter()
                .map(|name| format!("  {name}: string\n"))
                .collect::<String>()
        ),
    );
    case.deployment = case.deployment.replace(
        "tokenAttributes: [registry_actor_kind, registry_role]",
        &format!("tokenAttributes: [{}]", names.join(", ")),
    );
    let Err(refused) = case.run() else {
        panic!("the run was accepted")
    };
    let diagnostics = refused.report().expect("a report").diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].code,
        "identity.deployment.actor-kind-not-projected"
    );
    assert_eq!(diagnostics[0].path, "/browserApps/0/tokenAttributes");
    assert!(diagnostics[0].message.contains("registry_actor_kind"));
}

/// A second BReg application that signs in only `RegistryPerson` users.
const FIELD_PORTAL: &str = "  - id: field-portal\n    clientSecretRef: secret:env/FIELD_PORTAL_CLIENT_SECRET\n    origin: https://field.registry.example\n    redirectUris: [https://field.registry.example/auth/callback]\n    product: breg\n    tokenAttributes: [registry_actor_kind, registry_role]\n    grants:\n      - product: breg\n        accessProfiles: [case-read]\nusers:\n";

#[test]
fn a_typed_user_reaches_a_product_through_every_application_of_it() {
    // ThunderID does not limit sign-in by user type, so removing the type
    // from the only BReg application changes nothing about reach.
    let mut case = case();
    case.deployment = case.deployment.replace("    userTypes: [farmer]\n", "");
    assert!(case.run().is_ok(), "{:?}", case.run().err());
}

#[test]
fn selection_counts_every_application_whatever_the_users_type() {
    // `case-review` selects farmers and names only field-portal, which does
    // not list the farmer type. A farmer can still sign in there, so
    // farmer-one is resolved to it whichever application it names.
    let review = |clients: &str| {
        let mut case = case();
        case.facts[0].1 = case.facts[0]
            .1
            .replace("  - staff-portal\n", "  - staff-portal\n  - field-portal\n")
            .replace(
                "  - id: case-write\n",
                &format!(
                    "  - id: case-review\n    scopes: [records:review]\n    requesterClients: [{clients}]\n    selectedBy:\n      registry_role: [farmer]\n  - id: case-write\n"
                ),
            );
        case.deployment = case.deployment.replace("users:\n", FIELD_PORTAL);
        case
    };
    for clients in ["field-portal", "staff-portal"] {
        assert_eq!(
            review(clients).refusal(),
            ["identity.deployment.claims-select-ungranted-profile"],
            "{clients}"
        );
    }
}

#[test]
fn a_user_carries_the_purpose_its_grants_give_and_its_application_projects_it() {
    // BReg refuses a token for case-read without a registry_purpose it lists.
    let generated = case().run().expect("generates");
    let documents = resources(&generated);
    let users = of_type(&documents, "user");
    assert_eq!(users.len(), 2);
    assert!(users
        .iter()
        .all(|user| user["attributes"]["registry_purpose"] == "eligibility"));
    let app = of_type(&documents, "application")[0];
    let token = &app["inboundAuthConfig"][0]["config"]["token"];
    for projection in [
        &token["accessToken"]["userConfig"]["attributes"],
        &token["idToken"]["userAttributes"],
    ] {
        assert_eq!(
            *projection,
            serde_json::json!(["registry_actor_kind", "registry_role", "registry_purpose"])
        );
    }
}

#[test]
fn a_users_purpose_must_be_one_its_grants_give() {
    let mut case = case();
    case.deployment = case
        .deployment
        .replacen(
            "      registry_role: officer\n",
            "      registry_role: officer\n      registry_purpose: audit\n",
            1,
        );
    assert_eq!(case.refusal(), ["identity.deployment.purpose-not-granted"]);
}

#[test]
fn a_browser_application_with_no_room_for_the_purpose_is_refused() {
    let names: Vec<String> = (1..=15).map(|n| format!("claim_{n:02}")).collect();
    let mut case = case();
    case.facts[0].1 = case.facts[0].1.replace(
        "  registry_role: string\n",
        &format!(
            "  registry_role: string\n{}",
            names
                .iter()
                .map(|name| format!("  {name}: string\n"))
                .collect::<String>()
        ),
    );
    case.deployment = case.deployment.replace(
        "tokenAttributes: [registry_actor_kind, registry_role]",
        &format!("tokenAttributes: [registry_actor_kind, {}]", names.join(", ")),
    );
    let Err(refused) = case.run() else {
        panic!("the run was accepted")
    };
    let diagnostics = refused.report().expect("a report").diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "identity.deployment.purpose-not-projected");
    assert_eq!(diagnostics[0].path, "/browserApps/0/tokenAttributes");
    assert!(diagnostics[0].message.contains("registry_purpose"));
}

#[test]
fn a_deployment_may_state_more_users_and_applications_than_a_development_session() {
    // The deployment file allows 256 of each; a development session's bounds
    // are smaller and stay so.
    let mut case = case();
    case.facts[0].1 = case.facts[0].1.replace(
        "allowedClients:\n  - case-portal\n  - staff-portal\n",
        "delegatingClients: [task-agent]\nallowedClients: unrestricted\n",
    );
    let mut apps = String::new();
    for n in 1..256 {
        apps.push_str(&format!(
            "  - id: portal-{n}\n    clientSecretRef: secret:env/PORTAL_{n}_CLIENT_SECRET\n    origin: https://portal-{n}.registry.example\n    redirectUris: [https://portal-{n}.registry.example/auth/callback]\n    product: breg\n    tokenAttributes: [registry_role]\n    grants:\n      - product: breg\n        accessProfiles: [case-read]\n"
        ));
    }
    let mut users = String::new();
    for n in 1..255 {
        users.push_str(&format!(
            "  - id: person-{n}\n    username: person-{n}\n    email: person.{n}@agency.example\n    passwordRef: secret:env/PERSON_{n}_PASSWORD\n    grants:\n      - product: breg\n        accessProfiles: [case-read]\n"
        ));
    }
    case.deployment = case
        .deployment
        .replace("users:\n", &format!("{apps}users:\n{users}"));
    let generated = case.run().expect("generates");
    let documents = resources(&generated);
    assert_eq!(of_type(&documents, "application").len(), 256);
    assert_eq!(of_type(&documents, "user").len(), 256);
}

/// BReg reading its principal from `registry_principal` on every profile, as
/// a project whose access profiles name that claim does, and a deployment
/// whose principals all carry it.
fn principal_case() -> Case {
    let mut case = case();
    case.facts[0].1 = case.facts[0]
        .1
        .replace(
            "  registry_role: string\n",
            "  registry_principal: string\n  registry_role: string\n",
        )
        .replace(
            "    purposes: [eligibility]\n",
            "    purposes: [eligibility]\n    requiredClaims: [registry_principal]\n",
        )
        .replace(
            "    scopes: [records:patch]\n",
            "    scopes: [records:patch]\n    requiredClaims: [registry_principal]\n",
        );
    case.deployment = case
        .deployment
        .replacen(
            "      registry_actor_kind: service\n",
            "      registry_actor_kind: service\n      registry_principal: case-portal\n",
            1,
        )
        .replace(
            "tokenAttributes: [registry_actor_kind, registry_role]",
            "tokenAttributes: [registry_actor_kind, registry_principal, registry_role]",
        )
        .replace(
            "      registry_role: officer\n",
            "      registry_principal: officer-one\n      registry_role: officer\n",
        )
        .replace(
            "      registry_role: farmer\n",
            "      registry_principal: farmer-one\n      registry_role: farmer\n",
        );
    case
}

/// The one diagnostic a refused run reports, as code and path.
fn only_finding(case: &Case) -> (String, String) {
    let Err(refused) = case.run() else {
        panic!("the run was accepted")
    };
    let diagnostics = refused.report().expect("a report").diagnostics();
    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    (diagnostics[0].code.clone(), diagnostics[0].path.clone())
}

#[test]
fn principals_that_carry_every_claim_their_profiles_require_generate() {
    // field-agent carries no registry_principal: it holds no BReg profile.
    let generated = principal_case().run().expect("generates");
    let documents = resources(&generated);
    let app = of_type(&documents, "application")[0];
    let token = &app["inboundAuthConfig"][0]["config"]["token"];
    assert!(token["accessToken"]["userConfig"]["attributes"]
        .as_array()
        .expect("a projection")
        .contains(&serde_json::json!("registry_principal")));
}

#[test]
fn a_machine_client_without_a_claim_its_profile_requires_is_refused() {
    // BReg rejects a token without its principal claim at authentication,
    // after generation and the check would otherwise have passed it.
    let mut case = principal_case();
    case.deployment = case
        .deployment
        .replace("      registry_principal: case-portal\n", "");
    assert_eq!(
        only_finding(&case),
        (
            "identity.deployment.required-claim-missing".to_owned(),
            "/clients/0/claims".to_owned()
        )
    );
}

#[test]
fn a_user_without_a_claim_its_profile_requires_is_refused() {
    let mut case = principal_case();
    case.deployment = case
        .deployment
        .replace("      registry_principal: farmer-one\n", "");
    assert_eq!(
        only_finding(&case),
        (
            "identity.deployment.required-claim-missing".to_owned(),
            "/users/1/claims".to_owned()
        )
    );
}

#[test]
fn a_browser_application_that_does_not_project_a_required_claim_is_refused() {
    let mut case = principal_case();
    case.deployment = case.deployment.replace(
        "tokenAttributes: [registry_actor_kind, registry_principal, registry_role]",
        "tokenAttributes: [registry_actor_kind, registry_role]",
    );
    assert_eq!(
        only_finding(&case),
        (
            "identity.deployment.required-claim-not-projected".to_owned(),
            "/browserApps/0/tokenAttributes".to_owned()
        )
    );
}

#[test]
fn a_required_claim_the_generator_derives_counts_as_carried() {
    // No principal states registry_actor_kind or registry_purpose, and the
    // application lists neither: the generator derives and projects both.
    let mut case = case();
    case.facts[0].1 = case.facts[0].1.replace(
        "    purposes: [eligibility]\n",
        "    purposes: [eligibility]\n    requiredClaims: [registry_actor_kind, registry_purpose]\n",
    );
    case.deployment = case
        .deployment
        .replace(
            "tokenAttributes: [registry_actor_kind, registry_role]",
            "tokenAttributes: [registry_role]",
        )
        .replace("      registry_actor_kind: human\n", "")
        .replacen("    claims:\n      registry_actor_kind: service\n", "", 1);
    case.run().expect("generates");
}

#[test]
fn an_exchange_profiles_required_claims_are_not_asked_of_the_client() {
    // The exchanged token's claims come from the assertion, not from the
    // client that presents it. The Evidence fixture states the requirement
    // on its exchange profile and the agent client carries neither Evidence claim.
    let case = case();
    assert!(case.facts[1].1.contains(
        "      registry_actor_kind: [agent]\n    requiredClaims: [evidence_audience, evidence_tags, registry_actor_kind]\n    exchange:"
    ));
    let agent = case.deployment.split("id: task-agent").nth(1).unwrap();
    assert!(!agent.split("browserApps:").next().unwrap().contains("evidence_"));
    case.run().expect("generates");
}

/// Casework's facts with the assertion endpoint the task agent bootstraps
/// at: Casework refuses the client's own token there unless it is an agent.
const CASEWORK_TASK_ASSERT: &str = "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: casework\nissuer: https://id.registry.example\naudience: urn:casework:example\nallowedClients: unrestricted\nclaims:\n  registry_actor_kind: string\naccessProfiles:\n- id: task-assert\n  scopes:\n  - casework:grants:assert\n  actorKind: agent\n  exchange:\n    assertionIssuerId: authority\n    bootstrapAudience: urn:casework:example\n    bootstrapScope: casework:grants:assert\nassertionIssuers:\n- id: authority\n  issuer: https://authority.example\n  jwksUrl: https://authority.example/jwks\n  mapping: institutional-grant\n";

const TASK_AGENT_GRANT: &str =
    "        accessProfiles: [task-invoke]\n    claims:\n      registry_actor_kind: agent\n";

/// The fixture with task-agent also granted Casework's task-assert, with
/// `claims` in place of its stated claims.
fn case_with_task_assert(claims: &str) -> Case {
    let mut case = case();
    case.facts
        .push(("casework".into(), CASEWORK_TASK_ASSERT.into()));
    assert!(case.deployment.contains(TASK_AGENT_GRANT));
    case.deployment = case.deployment.replacen(
        TASK_AGENT_GRANT,
        &format!("        accessProfiles: [task-invoke]\n      - product: casework\n        accessProfiles: [task-assert]\n{claims}"),
        1,
    );
    case
}

#[test]
fn an_exchange_profiles_actor_kind_is_required_of_the_clients_own_token() {
    // The client's bootstrap token is its own, so the kind an exchange
    // profile requires settles the client's kind when it states none.
    let generated = case_with_task_assert("").run().expect("generates");
    let agent = agent_for(&generated, "task-agent");
    assert_eq!(agent["attributes"]["registry_actor_kind"], "agent");

    // A client of another kind would be refused at the assertion endpoint.
    let service =
        case_with_task_assert("    claims:\n      registry_actor_kind: service\n");
    assert_eq!(
        service.refusal(),
        ["identity.deployment.profile-requires-actor-kind"]
    );
}

/// BReg's facts reading `ouHandle` as a string claim, as a project whose row
/// boundary names the claim does.
fn reading_the_unit_claim(mut case: Case) -> Case {
    case.facts[0].1 = case.facts[0]
        .1
        .replace("  registry_role: string\n", "  registry_role: string\n  ouHandle: string\n");
    case
}

fn organization_units(generated: &Generated) -> Vec<serde_json::Value> {
    of_type(&resources(generated), "organization_unit")
        .into_iter()
        .cloned()
        .collect()
}

fn user_named(documents: &[serde_json::Value], username: &str) -> serde_json::Value {
    of_type(documents, "user")
        .into_iter()
        .find(|user| user["attributes"]["username"] == username)
        .expect("user")
        .clone()
}

fn unit_claim_projections(app: &serde_json::Value) -> [serde_json::Value; 2] {
    let token = &app["inboundAuthConfig"][0]["config"]["token"];
    [
        token["accessToken"]["userConfig"]["attributes"].clone(),
        token["idToken"]["userAttributes"].clone(),
    ]
}

#[test]
fn a_principal_that_needs_a_unit_claim_and_has_no_unit_is_refused() {
    let mut case = reading_the_unit_claim(case());
    case.facts[0].1 = case.facts[0].1.replace(
        "    purposes: [eligibility]\n",
        "    purposes: [eligibility]\n    requiredClaims: [ouHandle]\n",
    );
    // The case portal, the officer and the farmer hold `case-read`. Only the
    // officer is placed in a unit.
    let Err(refused) = case.run() else {
        panic!("the run was accepted")
    };
    let found: Vec<_> = refused
        .report()
        .expect("a report")
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
        .collect();
    assert_eq!(
        found,
        [
            (
                "identity.deployment.required-claim-missing".to_owned(),
                "/clients/0/claims".to_owned()
            ),
            (
                "identity.deployment.required-claim-missing".to_owned(),
                "/users/1/claims".to_owned()
            ),
        ]
    );

    // Placed in a unit, a principal carries the claim.
    case.deployment = case
        .deployment
        .replacen(
            "      registry_actor_kind: service\n",
            "      registry_actor_kind: service\n      ouHandle: north\n",
            1,
        )
        .replace(
            "      registry_role: farmer\n",
            "      registry_role: farmer\n      ouHandle: south\n",
        );
    case.run().expect("every principal that needs a unit is placed");
}

#[test]
fn a_user_with_a_unit_claim_is_placed_in_it_and_carries_no_unit_or_jurisdiction_attribute() {
    let generated = reading_the_unit_claim(case()).run().expect("generates");
    let documents = resources(&generated);
    let sid = deployment_session_id(&generated.summary.issuer);

    let officer = user_named(&documents, "officer-one");
    assert_eq!(officer["ouHandle"], "registry/north");
    // The farmer is placed in no unit and stays in the deployment unit.
    assert_eq!(user_named(&documents, "farmer-one")["ouHandle"], "registry");
    for user in of_type(&documents, "user") {
        let attributes = user["attributes"].as_object().expect("attributes");
        for name in ["ouHandle", "jurisdiction"] {
            assert!(!attributes.contains_key(name), "{name} is a user attribute");
        }
    }
    for schema in of_type(&documents, "user_type") {
        let schema = schema["schema"].as_object().expect("a schema");
        for name in ["ouHandle", "jurisdiction"] {
            assert!(!schema.contains_key(name), "{name} is in a user schema");
        }
    }
    // The application carries the unit claim, and no stale attribute.
    let app = of_type(&documents, "application")[0];
    for projection in unit_claim_projections(app) {
        let names = projection.as_array().expect("a projection");
        assert!(names.contains(&serde_json::json!("ouHandle")), "{names:?}");
        assert!(!names.contains(&serde_json::json!("jurisdiction")), "{names:?}");
    }
    let north = local::derived_uuid(&format!("{sid}:organization-unit:registry/north"));
    assert!(organization_units(&generated)
        .iter()
        .any(|unit| unit["id"] == north.as_str()));
}

#[test]
fn a_machine_client_with_a_unit_claim_is_placed_and_projects_it() {
    let generated = case().run().expect("generates");
    let agent = agent_for(&generated, "field-agent");
    assert_eq!(agent["ouHandle"], "registry/south");
    assert!(agent["attributes"].get("ouHandle").is_none());
    let config = &agent["inboundAuthConfig"][0]["config"];
    let projected = config["token"]["accessToken"]["clientConfig"]["attributes"]
        .as_array()
        .expect("a projection");
    assert!(projected.contains(&serde_json::json!("ouHandle")), "{projected:?}");
    // An unplaced client stays in the deployment unit and projects nothing.
    let other = agent_for(&generated, "case-portal");
    assert_eq!(other["ouHandle"], "registry");
    assert!(!other["inboundAuthConfig"][0]["config"]["token"]["accessToken"]["clientConfig"]
        ["attributes"]
        .as_array()
        .expect("a projection")
        .contains(&serde_json::json!("ouHandle")));
    // The agent schema declares no unit attribute.
    let agent_type = parse(&text(&generated, "registry-schema/agent-type.yaml"));
    let schema = agent_type["schema"].as_object().expect("a schema");
    for name in ["ouHandle", "jurisdiction"] {
        assert!(!schema.contains_key(name), "{name} is in the agent schema");
    }
    // A product that reads the claim as a list cannot be served by a unit.
    let mut list = case();
    list.facts[0].1 = list.facts[0]
        .1
        .replace("  registry_role: string\n", "  registry_role: string\n  ouHandle: string-array\n");
    assert!(list
        .refusal()
        .contains(&"identity.deployment.claim-type".to_owned()));
}

#[test]
fn applications_carry_the_unit_claim_when_their_product_reads_it() {
    let generated = reading_the_unit_claim(case()).run().expect("generates");
    let documents = resources(&generated);
    for projection in unit_claim_projections(of_type(&documents, "application")[0]) {
        assert_eq!(
            projection,
            serde_json::json!([
                "registry_actor_kind",
                "registry_role",
                "registry_purpose",
                "ouHandle"
            ])
        );
    }
    // A product that does not read the claim projects nothing.
    let silent = case().run().expect("generates");
    for projection in unit_claim_projections(of_type(&resources(&silent), "application")[0]) {
        assert!(!projection
            .as_array()
            .expect("a projection")
            .contains(&serde_json::json!("ouHandle")));
    }

    // At 16 listed attributes the claim cannot be added.
    let names: Vec<String> = (1..=15).map(|n| format!("claim_{n:02}")).collect();
    let mut full = reading_the_unit_claim(case());
    full.facts[0].1 = full.facts[0]
        .1
        .replace("    purposes: [eligibility]\n", "")
        .replace(
            "  registry_role: string\n",
            &format!(
                "  registry_role: string\n{}",
                names
                    .iter()
                    .map(|name| format!("  {name}: string\n"))
                    .collect::<String>()
            ),
        );
    full.deployment = full.deployment.replace(
        "tokenAttributes: [registry_actor_kind, registry_role]",
        &format!("tokenAttributes: [registry_actor_kind, {}]", names.join(", ")),
    );
    assert_eq!(
        only_finding(&full),
        (
            "identity.deployment.unit-claim-not-projected".to_owned(),
            "/browserApps/0/tokenAttributes".to_owned()
        )
    );
}

#[test]
fn each_unit_renders_as_a_child_of_the_deployment_unit() {
    for home in ["registry", "default"] {
        let mut case = case();
        case.deployment = case
            .deployment
            .replace("  handle: registry\n", &format!("  handle: {home}\n"));
        let generated = case.run().expect("generates");
        let sid = deployment_session_id(&generated.summary.issuer);
        let parent = if home == "default" {
            crate::description::DEFAULT_OU_ID.to_owned()
        } else {
            local::derived_uuid(&format!("{sid}:organization-unit:{home}"))
        };
        let units = organization_units(&generated);
        let children: Vec<_> = units.iter().filter(|unit| unit.get("parent").is_some()).collect();
        assert_eq!(children.len(), 2, "{home}");
        for (child, (handle, name)) in children
            .iter()
            .zip([("north", "North district"), ("south", "south")])
        {
            assert_eq!(child["handle"], handle);
            assert_eq!(child["name"], name, "a unit without a name takes its handle");
            assert_eq!(child["parent"], parent.as_str());
            assert_eq!(
                child["id"],
                local::derived_uuid(&format!("{sid}:organization-unit:{home}/{handle}")).as_str()
            );
            assert_eq!(child["isRegistrationFlowEnabled"], false);
        }
        // Under `default` the bootstrap unit already exists and has no document.
        assert_eq!(units.len(), if home == "default" { 2 } else { 3 }, "{home}");
        let officer = user_named(&resources(&generated), "officer-one");
        assert_eq!(officer["ouHandle"], format!("{home}/north"));
    }
}

#[test]
fn generated_resources_open_no_self_registration_and_carry_no_flow() {
    let generated = reading_the_unit_claim(case()).run().expect("generates");
    let documents = resources(&generated);
    for unit in of_type(&documents, "organization_unit") {
        if let Some(open) = unit.get("isRegistrationFlowEnabled") {
            assert_eq!(*open, false, "{unit}");
        }
    }
    assert_eq!(of_type(&documents, "organization_unit").len(), 3);
    for user_type in of_type(&documents, "user_type") {
        assert_eq!(user_type["allowSelfRegistration"], false);
    }
    for app in of_type(&documents, "application") {
        assert_eq!(app["isRegistrationFlowEnabled"], false);
        assert_eq!(app["isRecoveryFlowEnabled"], false);
    }
    for document in &documents {
        let kind = document["resource_type"].as_str().expect("a resource type");
        assert!(!kind.contains("flow"), "a generated {kind} document");
    }
    let everything: String = generated
        .files
        .values()
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .collect();
    assert!(!everything.contains("AttributeCollector"));
    assert!(!everything.contains("allowSelfRegistration: true"));
    assert!(!everything.contains("isRegistrationFlowEnabled: true"));
}

/// Facts of a product a person reaches from a page: it shares the person
/// audience and lists the session application.
fn person_facts(product: &str, scope: &str) -> String {
    format!(
        "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: {product}\nissuer: https://id.registry.example\naudience: urn:person:example\nallowedClients:\n  - citizen-pages\nclaims:\n  registry_actor_kind: string\naccessProfiles:\n  - id: read\n    scopes: [{scope}]\n"
    )
}

const SESSION_DEPLOYMENT: &str = "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit:
  handle: registry
  name: Registry
personAudience: urn:person:example
sessionApps:
  - id: citizen-pages
    clientSecretRef: secret:env/CITIZEN_PAGES_CLIENT_SECRET
    origin: https://pages.registry.example
    redirectUris: [https://pages.registry.example/auth/callback]
    postLogoutRedirectUris: [https://pages.registry.example/signed-out]
    products: [breg, documents]
    tokenAttributes: [registry_actor_kind]
    grants:
      - product: breg
        accessProfiles: [read]
      - product: documents
        accessProfiles: [read]
";

fn session_case() -> Case {
    Case {
        deployment: SESSION_DEPLOYMENT.to_owned(),
        facts: vec![
            ("breg".into(), person_facts("breg", "records:get")),
            ("documents".into(), person_facts("documents", "documents:get")),
        ],
        jwks: BTreeMap::new(),
    }
}

#[test]
fn function_roles_use_a_permission_unique_at_the_person_audience() {
    let run = |also_documents: bool, has_sign_in: bool| {
        let case = session_case();
        let facts: Vec<_> = case
            .facts
            .iter()
            .map(|(label, text)| Source {
                label,
                bytes: text.as_bytes(),
            })
            .collect();
        let (mut deployment, service) = role_documents(&case.deployment, &facts);
        if !has_sign_in {
            let mut input: Value = serde_json::from_slice(&deployment).unwrap();
            input["sessionApps"][0]["roles"] = json!(["resident"]);
            deployment = serde_json::to_vec(&input).unwrap();
        }
        let mut service: Value = serde_json::from_slice(&service).unwrap();
        service["functions"] = json!({"permits":{"callers":{"page":{"roles":["sessionapps-1"]}}}});
        service["roles"]["resident"] =
            json!({"actorKind":"human","accessProfiles":{"breg":["read"]}});
        service["roles"]["robot"] =
            json!({"actorKind":"service","accessProfiles":{"documents":["read"]}});
        if also_documents {
            service["roles"]["resident"]["accessProfiles"]["documents"] = json!(["read"]);
        }
        generate(&Inputs {
            deployment: Source {
                label: "deployment.yaml",
                bytes: &deployment,
            },
            service: Source {
                label: "service.yaml",
                bytes: &serde_json::to_vec(&service).unwrap(),
            },
            facts: &facts,
            public_jwks: &case.jwks,
        })
    };
    let receipt: Value =
        serde_json::from_slice(&run(false, true).unwrap().files[RECEIPT_FILE]).unwrap();
    assert_eq!(
        receipt["personRoles"],
        json!({"sessionapps-1":{"audience":"urn:person:example","scope":"documents:get"}})
    );
    let shared = run(true, true).expect("the issuer supplies a separate role permission");
    let receipt: Value = serde_json::from_slice(&shared.files[RECEIPT_FILE]).unwrap();
    assert_eq!(
        receipt["personRoles"],
        json!({"sessionapps-1":{"audience":"urn:person:example","scope":"flow:role:sessionapps-1"}})
    );
    let refused = run(true, false).expect_err("the role needs a sign-in");
    let report = refused.report().unwrap();
    let finding = &report.diagnostics()[0];
    assert_eq!(finding.code, "rstack.service.function-role-without-scope");
    assert_eq!(finding.path, "/functions/permits/callers/page/roles/0");
}

#[test]
fn a_session_application_projects_the_unit_claim_for_each_product_that_reads_it() {
    let mut case = session_case();
    case.facts[0].1 = case.facts[0].1.replace(
        "  registry_actor_kind: string\n",
        "  registry_actor_kind: string\n  ouHandle: string\n",
    );
    let generated = case.run().expect("generates");
    let documents = resources(&generated);
    let app = of_type(&documents, "application")[0];
    for projection in unit_claim_projections(app) {
        assert!(projection
            .as_array()
            .unwrap()
            .iter()
            .any(|claim| claim == "ouHandle"));
    }
}

#[test]
fn a_session_application_renders_what_distinguishes_it_from_a_browser_application() {
    let session = session_case().run().expect("generates");
    let documents = resources(&session);
    let app = of_type(&documents, "application")[0];
    let config = &app["inboundAuthConfig"][0]["config"];
    let browser = case().run().unwrap();
    let browser_documents = resources(&browser);
    let browser_config =
        &of_type(&browser_documents, "application")[0]["inboundAuthConfig"][0]["config"];
    assert_eq!(
        config["grantTypes"],
        serde_json::json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(browser_config["grantTypes"], serde_json::json!(["authorization_code"]));
    assert_eq!(
        config["postLogoutRedirectUris"],
        serde_json::json!(["https://pages.registry.example/signed-out"])
    );
    assert_eq!(
        browser_config["postLogoutRedirectUris"],
        serde_json::json!(["https://staff.registry.example"])
    );
    assert_eq!(config["token"]["accessToken"]["defaultAudience"], "urn:person:example");
    assert_eq!(config["clientSecret"], "{{.CITIZEN_PAGES_CLIENT_SECRET}}");
    // What both kinds share: the authentication method, PKCE and the flow.
    for member in ["tokenEndpointAuthMethod", "pkceRequired", "publicClient"] {
        assert_eq!(config[member], browser_config[member], "{member}");
    }
    assert_eq!(
        config["token"]["accessToken"]["userConfig"]["validityPeriod"],
        browser_config["token"]["accessToken"]["userConfig"]["validityPeriod"]
    );
    assert_eq!(
        app["authFlowId"],
        of_type(&browser_documents, "application")[0]["authFlowId"],
        "the same session-enabled flow"
    );
}

#[test]
fn the_default_audience_is_the_first_listed_product_and_the_set_counts_shared_audiences_once() {
    let mut case = session_case();
    case.facts.push((
        "evidence".into(),
        person_facts("evidence", "evidence:get").replace("urn:person:example", "urn:evidence:example"),
    ));
    case.deployment = case
        .deployment
        .replace("products: [breg, documents]", "products: [evidence, breg, documents]")
        .replace(
            "      - product: documents\n        accessProfiles: [read]\n",
            "      - product: documents\n        accessProfiles: [read]\n      - product: evidence\n        accessProfiles: [read]\n",
        );
    let generated = case.run().expect("generates");
    let documents = resources(&generated);
    let app = of_type(&documents, "application")[0];
    assert_eq!(
        app["inboundAuthConfig"][0]["config"]["token"]["accessToken"]["defaultAudience"],
        "urn:evidence:example"
    );
    assert_eq!(of_type(&documents, "resource_server").len(), 2);
}

#[test]
fn the_role_of_a_session_application_covers_every_product_it_lists_and_no_more() {
    let documents_of = |generated: &Generated| resources(generated);
    let generated = session_case().run().unwrap();
    let documents = documents_of(&generated);
    let servers = of_type(&documents, "resource_server");
    assert_eq!(servers.len(), 1, "the members share one resource server");
    let roles = of_type(&documents, "role");
    assert_eq!(roles.len(), 1);
    let permissions = serde_json::to_string(&roles[0]["permissions"]).unwrap();
    assert!(permissions.contains("records:get") && permissions.contains("documents:get"));

    let mut narrow = session_case();
    narrow.deployment = narrow.deployment.replace(
        "      - product: documents\n        accessProfiles: [read]\n",
        "",
    );
    let generated = narrow.run().expect("generates");
    let documents = documents_of(&generated);
    let roles = of_type(&documents, "role");
    let permissions = serde_json::to_string(&roles[0]["permissions"]).unwrap();
    assert!(permissions.contains("records:get"));
    assert!(
        !permissions.contains("documents:get"),
        "a grant resolves to its own product's profiles only"
    );
}

#[test]
fn a_session_application_is_counted_and_recorded_as_its_own_kind() {
    let generated = session_case().run().unwrap();
    assert_eq!(generated.summary.session_apps, 1);
    assert_eq!(generated.summary.browser_apps, 0);
    let receipt: serde_json::Value =
        serde_json::from_str(&text(&generated, "identity-receipt.json")).unwrap();
    assert_eq!(receipt["clients"]["citizen-pages"]["kind"], "session");
    assert_eq!(
        receipt["requiredEnvironment"],
        serde_json::json!(["CITIZEN_PAGES_CLIENT_SECRET"])
    );
}

#[test]
fn a_listed_product_that_does_not_admit_the_session_client_is_refused() {
    let mut case = session_case();
    case.facts[1].1 = case.facts[1].1.replace("- citizen-pages", "- someone-else");
    assert!(case
        .refusal()
        .contains(&"identity.deployment.client-not-admitted".to_owned()));
}

#[test]
fn an_unknown_product_is_refused_and_a_grant_outside_the_listed_products_too() {
    let mut unknown = session_case();
    unknown.deployment = unknown.deployment.replace("[breg, documents]", "[breg, nowhere]");
    assert!(unknown
        .refusal()
        .contains(&"identity.deployment.unknown-product".to_owned()));
    let mut outside = session_case();
    outside.deployment = outside.deployment.replace("[breg, documents]", "[breg]");
    assert!(outside
        .refusal()
        .contains(&"identity.deployment.grant-outside-products".to_owned()));
}

#[test]
fn a_client_id_is_unique_across_clients_browser_applications_and_session_applications() {
    let mut case = case();
    case.deployment = case.deployment.replace(
        "users:\n",
        "sessionApps:\n  - id: staff-portal\n    clientSecretRef: secret:env/PAGES_SECRET\n    origin: https://pages.registry.example\n    redirectUris: [https://pages.registry.example/cb]\n    postLogoutRedirectUris: [https://pages.registry.example/out]\n    products: [breg]\n    tokenAttributes: [registry_actor_kind]\n    grants:\n      - product: breg\n        accessProfiles: [case-read]\nusers:\n",
    );
    assert!(case
        .refusal()
        .contains(&"identity.deployment.duplicate-client".to_owned()));
}

#[test]
fn the_person_audience_refusals_reach_the_generator() {
    let mut clash = session_case();
    clash.facts[1].1 = person_facts("documents", "records:get");
    assert_eq!(clash.refusal(), ["identity.person-audience.shared-scope"]);
    let mut without = session_case();
    without.deployment = without.deployment.replace("personAudience: urn:person:example\n", "");
    assert_eq!(without.refusal(), ["identity.facts.duplicate-audience"]);
}

fn session_deployment_with(extra: &str) -> String {
    format!("{SESSION_DEPLOYMENT}{extra}")
}

const SESSION_USER: &str = "users:
  - id: citizen-one
    username: citizen-one
    email: citizen.one@agency.example
    passwordRef: secret:env/CITIZEN_ONE_PASSWORD
    claims:
      registry_actor_kind: human
    grants:
      - product: breg
        accessProfiles: [read]
";

#[test]
fn a_user_reaches_a_product_through_a_session_application_that_lists_it() {
    let mut case = session_case();
    case.deployment = session_deployment_with(SESSION_USER);
    let generated = case.run().expect("generates");
    assert_eq!(generated.summary.users, 1);
    // Another product the session application does not list is not reached.
    let mut unlisted = session_case();
    unlisted.deployment = session_deployment_with(SESSION_USER)
        .replace("products: [breg, documents]", "products: [documents]")
        .replace(
            "      - product: breg\n        accessProfiles: [read]\n      - product: documents",
            "      - product: documents",
        );
    assert!(unlisted
        .refusal()
        .contains(&"identity.deployment.client-not-admitted".to_owned()));
}

#[test]
fn a_session_application_must_project_the_claims_its_granted_profiles_require() {
    let mut case = session_case();
    case.facts[0].1 = case.facts[0]
        .1
        .replace("  registry_actor_kind: string\n", "  registry_actor_kind: string\n  registry_role: string\n")
        .replace(
            "  - id: read\n",
            "  - id: read\n    requiredClaims: [registry_role]\n",
        );
    assert!(case
        .refusal()
        .contains(&"identity.deployment.required-claim-not-projected".to_owned()));
    case.deployment = case.deployment.replace(
        "tokenAttributes: [registry_actor_kind]",
        "tokenAttributes: [registry_actor_kind, registry_role]",
    );
    assert!(case.run().is_ok());
}

#[test]
fn an_exchange_profile_cannot_be_granted_to_a_session_application() {
    let mut case = session_case();
    case.facts.push((
        "evidence".into(),
        "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: evidence\nissuer: https://id.registry.example\naudience: urn:evidence:example\nallowedClients:\n  - citizen-pages\nclaims:\n  registry_actor_kind: string\naccessProfiles:\n  - id: task\n    scopes: [evidence:task]\n    exchange:\n      assertionIssuerId: authority\n      bootstrapAudience: urn:casework:example\n      bootstrapScope: casework:grants:assert\nassertionIssuers:\n  - id: authority\n    issuer: https://authority.example\n    jwksUrl: https://authority.example/jwks\n    mapping: institutional-grant\n".into(),
    ));
    case.deployment = case
        .deployment
        .replace("products: [breg, documents]", "products: [breg, documents, evidence]")
        + "";
    case.deployment = case.deployment.replace(
        "      - product: documents\n        accessProfiles: [read]\n",
        "      - product: documents\n        accessProfiles: [read]\n      - product: evidence\n        accessProfiles: [task]\n",
    );
    assert!(case
        .refusal()
        .contains(&"identity.deployment.exchange-not-interactive".to_owned()));
}

/// Facts of a product on the person audience with its own profiles per client.
fn documents_by_client() -> String {
    "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: documents\nissuer: https://id.registry.example\naudience: urn:person:example\nallowedClients:\n  - citizen-pages\n  - staff-pages\nclaims:\n  registry_actor_kind: string\naccessProfiles:\n  - id: citizen-read\n    scopes: [documents:get]\n    requesterClients: [citizen-pages]\n  - id: staff-read\n    scopes: [documents:get]\n    requesterClients: [staff-pages]\n".into()
}

fn two_clients_case(user_profiles: &str) -> Case {
    let app = |id: &str, secret: &str, profile: &str| {
        format!("  - id: {id}\n    clientSecretRef: secret:env/{secret}\n    origin: https://{id}.registry.example\n    redirectUris: [https://{id}.registry.example/cb]\n    postLogoutRedirectUris: [https://{id}.registry.example/out]\n    products: [documents]\n    tokenAttributes: [registry_actor_kind]\n    grants:\n      - product: documents\n        accessProfiles: [{profile}]\n")
    };
    Case {
        deployment: format!(
            "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1\nkind: PlatformIdentityDeployment\norganizationUnit:\n  handle: registry\n  name: Registry\npersonAudience: urn:person:example\nsessionApps:\n{}{}users:\n  - id: citizen-one\n    username: citizen-one\n    email: citizen.one@agency.example\n    passwordRef: secret:env/CITIZEN_ONE_PASSWORD\n    claims:\n      registry_actor_kind: human\n    grants:\n      - product: documents\n        accessProfiles: [{user_profiles}]\n",
            app("citizen-pages", "CITIZEN_SECRET", "citizen-read"),
            app("staff-pages", "STAFF_SECRET", "staff-read"),
        ),
        facts: vec![("documents".into(), documents_by_client())],
        jwks: BTreeMap::new(),
    }
}

#[test]
fn a_profile_an_interactive_client_selects_holds_a_scope_of_its_own() {
    // `staff-read` shares `documents:get` with `citizen-read`: a token from
    // either application would carry the scope the other's profile needs.
    assert!(two_clients_case("citizen-read")
        .refusal()
        .contains(&"identity.deployment.profile-without-own-scope".to_owned()));
    // A superset profile leaves the smaller one without a scope of its own.
    let mut superset = two_clients_case("citizen-read");
    superset.facts[0].1 = superset.facts[0].1.replace(
        "scopes: [documents:get]\n    requesterClients: [staff-pages]",
        "scopes: [documents:get, documents:put]\n    requesterClients: [staff-pages]",
    );
    assert!(superset
        .refusal()
        .contains(&"identity.deployment.profile-without-own-scope".to_owned()));
    // Distinct scopes pass, whoever is granted what.
    let mut distinct = two_clients_case("citizen-read");
    distinct.facts[0].1 = distinct.facts[0].1.replace(
        "scopes: [documents:get]\n    requesterClients: [staff-pages]",
        "scopes: [documents:put]\n    requesterClients: [staff-pages]",
    );
    assert!(distinct.run().is_ok());
    // The rule holds with no user in the file and for a typed user.
    let mut no_users = two_clients_case("citizen-read");
    no_users.deployment = no_users.deployment.split("users:\n").next().unwrap().to_owned();
    assert!(no_users
        .refusal()
        .contains(&"identity.deployment.profile-without-own-scope".to_owned()));
}

#[test]
fn a_profile_only_a_machine_client_selects_needs_no_scope_of_its_own() {
    let mut case = two_clients_case("citizen-read");
    case.facts[0].1 = documents_by_client()
        .replace(
            "scopes: [documents:get]\n    requesterClients: [citizen-pages]",
            "scopes: [documents:get, documents:own]\n    requesterClients: [citizen-pages]",
        )
        .replace(
            "  - id: staff-read\n    scopes: [documents:get]\n    requesterClients: [staff-pages]\n",
            "  - id: staff-read\n    scopes: [documents:staff]\n    requesterClients: [staff-pages]\n  - id: machine-read\n    scopes: [documents:get]\n    requesterClients: [machine-reader]\n",
        );
    case.deployment = case.deployment.replace("citizen-read, staff-read", "citizen-read");
    assert!(case.run().is_ok(), "{:?}", case.run().err());
}

#[test]
fn a_browser_application_counts_as_an_interactive_client_of_a_shared_scope() {
    let mut case = two_clients_case("citizen-read");
    // `citizen-read` has a scope of its own, so only `staff-read`, selected
    // by the browser application `staff-pages`, can trigger the rule.
    case.facts[0].1 = case.facts[0].1.replace(
        "scopes: [documents:get]\n    requesterClients: [citizen-pages]",
        "scopes: [documents:get, documents:citizen]\n    requesterClients: [citizen-pages]",
    );
    let sessions = case.deployment.find("  - id: staff-pages").unwrap();
    let users = case.deployment.find("users:\n").unwrap();
    case.deployment = format!(
        "{}browserApps:\n  - id: staff-pages\n    clientSecretRef: secret:env/STAFF_SECRET\n    origin: https://staff-pages.registry.example\n    redirectUris: [https://staff-pages.registry.example/cb]\n    product: breg\n    tokenAttributes: [registry_actor_kind]\n    grants:\n      - product: breg\n        accessProfiles: [read]\n{}",
        &case.deployment[..sessions],
        &case.deployment[users..]
    );
    case.facts.push(("breg".into(), person_facts("breg", "records:get").replace("- citizen-pages", "- staff-pages")));
    let error = case.run().unwrap_err();
    let report = error.report().expect("a refused deployment");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "identity.deployment.profile-without-own-scope")
        .expect("the rule fires");
    assert_eq!(diagnostic.path, "/browserApps/0");
}

#[test]
fn a_declared_person_audience_no_product_uses_is_refused_as_unused() {
    let mut case = session_case();
    case.deployment = case
        .deployment
        .replace("personAudience: urn:person:example", "personAudience: urn:person:exmaple");
    assert_eq!(case.refusal(), ["identity.person-audience.unused"]);
}

#[test]
fn a_deployment_that_does_not_decode_is_reported_beside_a_facts_refusal() {
    let mut case = session_case();
    // The facts disagree on the issuer, and the deployment states an
    // unknown member.
    case.facts[1].1 = case.facts[1].1.replace("https://id.registry.example", "https://other.example");
    case.deployment = case.deployment.replace("organizationUnit:", "organizationUnits:");
    let codes = case.refusal();
    assert!(codes.contains(&"identity.facts.issuer-mismatch".to_owned()), "{codes:?}");
    assert!(codes.len() >= 2, "{codes:?}");
}

#[test]
fn a_facts_refusal_and_a_deployment_check_are_both_reported() {
    let mut case = session_case();
    case.facts[1].1 = case.facts[1].1.replace("https://id.registry.example", "https://other.example");
    case.deployment = case
        .deployment
        .replace("origin: https://pages.registry.example", "origin: http://pages.registry.example");
    let codes = case.refusal();
    assert!(codes.contains(&"identity.facts.issuer-mismatch".to_owned()), "{codes:?}");
    assert!(codes.contains(&"identity.deployment.invalid-origin".to_owned()), "{codes:?}");
}

#[test]
fn the_receipt_records_the_person_audience_and_each_session_applications_audiences() {
    let mut case = session_case();
    case.facts.push((
        "zebra".into(),
        person_facts("zebra", "zebra:get").replace("urn:person:example", "urn:zebra:example"),
    ));
    case.facts.push((
        "alpha".into(),
        person_facts("alpha", "alpha:get").replace("urn:person:example", "urn:alpha:example"),
    ));
    case.deployment = case
        .deployment
        .replace("products: [breg, documents]", "products: [zebra, breg, alpha, documents]")
        .replace(
            "      - product: documents\n        accessProfiles: [read]\n",
            "      - product: documents\n        accessProfiles: [read]\n      - product: zebra\n        accessProfiles: [read]\n      - product: alpha\n        accessProfiles: [read]\n",
        );
    let generated = case.run().expect("generates");
    let receipt: serde_json::Value =
        serde_json::from_str(&text(&generated, "identity-receipt.json")).unwrap();
    assert_eq!(
        receipt["personAudience"],
        serde_json::json!({"audience": "urn:person:example", "products": ["breg", "documents"]})
    );
    assert_eq!(
        receipt["sessionApps"]["citizen-pages"],
        serde_json::json!({
            "products": ["zebra", "breg", "alpha", "documents"],
            "audiences": ["urn:person:example", "urn:alpha:example", "urn:zebra:example"]
        })
    );
}

#[test]
fn a_receipt_without_session_applications_has_no_person_members() {
    let generated = case().run().unwrap();
    let receipt: serde_json::Value =
        serde_json::from_str(&text(&generated, "identity-receipt.json")).unwrap();
    assert!(receipt.get("personAudience").is_none());
    assert!(receipt.get("sessionApps").is_none());
}

#[test]
fn a_listed_product_without_a_resource_server_is_refused_at_its_member() {
    let mut case = session_case();
    case.facts.push((
        "ledger".into(),
        "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: ledger\nissuer: https://id.registry.example\naudience: urn:ledger:example\nallowedClients:\n  - citizen-pages\nclaims:\n  registry_actor_kind: string\n".into(),
    ));
    case.deployment = case
        .deployment
        .replace("products: [breg, documents]", "products: [breg, documents, ledger]");
    assert_eq!(case.refusal(), ["identity.deployment.product-without-resource-server"]);
}

#[test]
fn a_role_on_the_shared_server_stays_within_the_permission_bound() {
    let scopes = |range: std::ops::Range<usize>| {
        range.map(|n| format!("documents:s{n:02}")).collect::<Vec<_>>().join(", ")
    };
    let mut case = session_case();
    case.facts[1].1 = person_facts("documents", &scopes(0..15)).replace(
        "accessProfiles:\n  - id: read\n",
        &format!(
            "accessProfiles:\n  - id: more\n    scopes: [{}]\n  - id: read\n",
            scopes(16..32)
        ),
    );
    case.deployment = case.deployment.replace(
        "      - product: documents\n        accessProfiles: [read]\n",
        "      - product: documents\n        accessProfiles: [read, more]\n",
    );
    case.facts[0].1 = person_facts("breg", "records:get");
    assert!(case.run().is_ok(), "32 permissions on one server are within the bound: {:?}", case.run().err());
    case.facts[1].1 = case.facts[1].1.replace("documents:s31", "documents:s31, documents:s32");
    assert!(case
        .refusal()
        .contains(&"identity.deployment.too-many-permissions".to_owned()));
}

#[test]
fn an_exchange_profile_is_granted_only_to_a_client_that_declares_side_registry() {
    assert!(case().run().is_ok(), "the fixture's task-agent declares side: registry");
    let mut unmarked = case();
    assert!(unmarked.deployment.contains("    side: registry\n"));
    unmarked.deployment = unmarked.deployment.replace("    side: registry\n", "");
    assert!(unmarked
        .refusal()
        .contains(&"identity.deployment.exchange-on-host-client".to_owned()));
    let mut host = case();
    host.deployment = host.deployment.replace("side: registry", "side: host");
    assert!(host
        .refusal()
        .contains(&"identity.deployment.exchange-on-host-client".to_owned()));
}

#[test]
fn a_host_client_without_an_exchange_grant_needs_no_side() {
    // case-portal and field-agent state no side and hold no exchange profile.
    assert!(!case().deployment.contains("id: case-portal\n    publicJwksFile: keys/case-portal.jwks.json\n    side"));
    assert!(case().run().is_ok());
}

#[test]
fn a_delegating_client_is_refused_in_allowed_clients_of_non_delegating_products() {
    let mut c = case();
    // task-agent holds the token-exchange grant and has actorKind: agent.
    // Listing it in allowedClients of Document Store (which does not declare
    // delegation and has no institutional-grant exchange profile for it) must
    // be refused with a diagnostic naming the client, product, and fix.
    c.facts.push((
        "documents".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: documents
issuer: https://id.registry.example
audience: urn:documents:example
allowedClients:
  - task-agent
claims:
  registry_actor_kind: string
accessProfiles:
  - id: read
    scopes: [documents:read]
    requesterClients: [task-agent]
"#
        .to_owned(),
    ));
    let report = match c.run() {
        Err(ToolingError::FileRefused { report, .. }) => report,
        other => panic!("expected FileRefused, got {other:?}"),
    };
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|d| d.code == "identity.deployment.delegating-client-not-allowed")
        .unwrap_or_else(|| {
            panic!(
                "expected identity.deployment.delegating-client-not-allowed, got {:?}",
                report
                    .diagnostics()
                    .iter()
                    .map(|d| (&d.code, &d.message))
                    .collect::<Vec<_>>()
            )
        });
    assert!(
        diagnostic.message.contains("task-agent") && diagnostic.message.contains("documents"),
        "message must name client and product: {}",
        diagnostic.message
    );
    assert!(
        diagnostic.suggested_action.contains("allowedClients"),
        "action must explain the fix: {}",
        diagnostic.suggested_action
    );

    // BReg without delegating clients also refuses a delegating client
    // listed in allowedClients.
    let mut breg_plain = case();
    breg_plain.facts[0].1 = breg_plain.facts[0]
        .1
        .replace("  - staff-portal\n", "  - staff-portal\n  - task-agent\n");
    assert!(
        breg_plain
            .refusal()
            .contains(&"identity.deployment.delegating-client-not-allowed".to_owned()),
        "BReg without delegating clients must refuse an exchange client in allowedClients"
    );

    // Casework without delegating clients refuses the delegating client
    // when it is not holding an institutional-grant exchange profile there and
    // Casework is not the exchange's bootstrap audience.
    let mut cw = case();
    cw.facts.push((
        "casework".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: casework
issuer: https://id.registry.example
audience: urn:casework:review
allowedClients:
  - task-agent
claims:
  registry_actor_kind: string
accessProfiles:
  - id: staff
    scopes: [casework:staff]
"#
        .to_owned(),
    ));
    assert!(
        cw.refusal()
            .contains(&"identity.deployment.delegating-client-not-allowed".to_owned()),
        "casework without delegating clients must refuse an exchange client in allowedClients"
    );
}

#[test]
fn breg_checks_each_exchange_client_even_when_it_accepts_delegation() {
    let mut c = case();
    c.facts[0].1 = c.facts[0].1.replace(
        "allowedClients:\n  - case-portal\n  - staff-portal\n",
        "delegatingClients: [task-agent]\nallowedClients: unrestricted\n",
    );
    c.run().expect("BReg accepts delegation from task-agent");

    let (clients, apps) = c.deployment.split_once("browserApps:").unwrap();
    let (_, agent) = clients.split_once("  - id: task-agent\n").unwrap();
    let second = agent.replace("task-agent", "other-agent");
    c.deployment = format!("{clients}  - id: other-agent\n{second}browserApps:{apps}");
    c.jwks.insert(
        "keys/other-agent.jwks.json".into(),
        fixture("keys/field-agent.jwks.json").into_bytes(),
    );
    let Err(error) = c.run() else {
        panic!("BReg accepted other-agent alongside its trusted task-agent")
    };
    let diagnostics = error.report().unwrap().diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "identity.deployment.delegating-client-not-allowed");
    assert!(diagnostics[0].message.contains("other-agent"));
    assert!(diagnostics[0].message.contains("breg"));
}

#[test]
fn a_delegating_client_is_admitted_in_allowed_clients_of_delegating_products() {
    // BReg declares delegation when trustedActors is configured; Casework
    // declares delegation when its delegated staff reader is configured.
    let mut c = case();
    c.facts[0].1 = c.facts[0]
        .1
        .replace(
            "allowedClients:\n",
            "delegatingClients: [task-agent]\nallowedClients:\n",
        )
        .replace("  - staff-portal\n", "  - staff-portal\n  - task-agent\n");
    c.facts.push((
        "casework".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: casework
issuer: https://id.registry.example
audience: urn:casework:review
delegatingClients: [task-agent]
allowedClients:
  - task-agent
claims:
  registry_actor_kind: string
accessProfiles:
  - id: staff
    scopes: [casework:staff]
"#
        .to_owned(),
    ));
    c.run()
        .expect("BReg and delegating Casework admit an exchange client in allowedClients");
}

#[test]
fn a_service_exchange_client_is_checked_against_non_delegating_products() {
    // A service (non-agent) client holding a token-exchange grant must also be
    // refused when admitted by a product that neither declares delegation nor
    // owns that exchange.
    let mut c = case();
    c.facts[1].1 = c.facts[1].1.replace(
        "    selectedBy:\n      registry_actor_kind: [agent]\n",
        "    selectedBy:\n      registry_actor_kind: [service]\n",
    );
    c.deployment = c.deployment.replace(
        "  - id: task-agent\n    publicJwksFile: keys/task-agent.jwks.json\n    side: registry\n    grants:\n      - product: evidence\n        accessProfiles: [task-invoke]\n    claims:\n      registry_actor_kind: agent\n",
        "  - id: task-agent\n    publicJwksFile: keys/task-agent.jwks.json\n    side: registry\n    grants:\n      - product: evidence\n        accessProfiles: [task-invoke]\n    claims:\n      registry_actor_kind: service\n",
    );
    c.facts.push((
        "documents".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: documents
issuer: https://id.registry.example
audience: urn:documents:example
allowedClients:
  - task-agent
claims:
  registry_actor_kind: string
accessProfiles:
  - id: read
    scopes: [documents:read]
    requesterClients: [task-agent]
"#
        .to_owned(),
    ));
    assert!(
        c.refusal()
            .contains(&"identity.deployment.delegating-client-not-allowed".to_owned()),
        "a service client holding token-exchange must be refused in documents allowedClients"
    );

    // Removing the exchange client from documents allowedClients makes it pass.
    let mut accepted = c;
    accepted.facts[2].1 = accepted.facts[2]
        .1
        .replace("  - task-agent\n", "  - case-portal\n")
        .replace("requesterClients: [task-agent]", "requesterClients: [case-portal]");
    accepted
        .run()
        .expect("a non-delegating product that does not admit the service exchange client passes");
}

#[test]
fn unrestricted_allowed_clients_refuses_an_exchange_client_on_non_delegating_products() {
    let mut c = case();
    c.facts.push((
        "documents".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: documents
issuer: https://id.registry.example
audience: urn:documents:example
allowedClients: unrestricted
claims:
  registry_actor_kind: string
accessProfiles:
  - id: read
    scopes: [documents:read]
"#
        .to_owned(),
    ));
    assert!(
        c.refusal()
            .contains(&"identity.deployment.delegating-client-not-allowed".to_owned()),
        "allowedClients: unrestricted admits every client and must refuse an exchange client"
    );

    // Naming explicit clients that exclude task-agent passes.
    let mut restricted = c;
    restricted.facts[2].1 = restricted.facts[2]
        .1
        .replace("allowedClients: unrestricted", "allowedClients:\n  - case-portal");
    restricted
        .run()
        .expect("explicit allowedClients excluding the exchange client passes");
}

#[test]
fn casework_task_authority_bootstrap_audience_admits_task_agent() {
    // Mirrors runtime-task-authority.yaml + legacy-test-template.txt:
    // Casework is the task authority (audience urn:casework:example) with
    // task-agent in allowedClients and no delegating clients, while task-agent
    // holds only Evidence's institutional-grant exchange whose bootstrapAudience
    // is urn:casework:example.
    let mut c = case();
    c.facts.push((
        "casework".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: casework
issuer: https://id.registry.example
audience: urn:casework:example
allowedClients:
  - casework-staff
  - task-agent
  - task-status
claims:
  registry_actor_kind: string
accessProfiles:
  - id: staff
    scopes: [casework:staff]
"#
        .to_owned(),
    ));
    c.run()
        .expect("Casework as the exchange bootstrap audience must admit task-agent");

    // If Casework has a different audience (not the bootstrap audience), task-agent
    // in its allowedClients is refused.
    let mut unrelated = c;
    unrelated.facts[2].1 = unrelated.facts[2]
        .1
        .replace("audience: urn:casework:example", "audience: urn:casework:other");
    assert!(
        unrelated
            .refusal()
            .contains(&"identity.deployment.delegating-client-not-allowed".to_owned()),
        "Casework with a non-bootstrap audience must refuse task-agent in allowedClients"
    );
}

#[test]
fn a_first_party_exchange_profile_is_exempt_on_the_product_that_declares_it() {
    // A product that declares a first-party exchange profile (whose generated
    // mapping adds no delegation claim) admits its own exchange client, even with
    // `allowedClients: unrestricted`, while another non-delegating product that
    // admits that client is still refused.
    let mut c = case();
    c.facts[1].1 = c.facts[1].1.replace(
        "    mapping: institutional-grant",
        "    mapping: first-party\n    projectedClaims:\n      district: string",
    );
    c.run()
        .expect("a first-party exchange profile is exempt on the product that declares it");

    c.facts.push((
        "documents".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: documents
issuer: https://id.registry.example
audience: urn:documents:example
allowedClients:
  - task-agent
claims:
  registry_actor_kind: string
accessProfiles:
  - id: read
    scopes: [documents:read]
    requesterClients: [task-agent]
"#
        .to_owned(),
    ));
    assert!(
        c.refusal()
            .contains(&"identity.deployment.delegating-client-not-allowed".to_owned()),
        "another non-delegating product admitting the first-party exchange client must be refused"
    );
}

#[test]
fn breg_checks_each_exchange_client_outside_the_session_grant() {
    let mut c = session_exchange_case();
    c.facts[0].1 = c.facts[0].1.replace(
        "allowedClients:\n",
        "delegatingClients: [task-agent]\nallowedClients:\n  - task-agent\n",
    );
    let runtime = SESSION_EXCHANGE_RUNTIME.replace("  - audience: person\n", "");
    let entry = DEFAULT_EXCHANGE_CLIENT_ENTRY.replace("[breg, casework, documents]", "[casework, documents]");
    let run = |case: &Case| project_session_case(case, &runtime, &entry, &json!({}), false);
    let Err(error) = run(&c) else {
        panic!("BReg accepted citizen-product-exchange outside its session grant")
    };
    let diagnostics = error.report().unwrap().diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "identity.deployment.delegating-client-not-allowed");
    assert!(diagnostics[0].message.contains("citizen-product-exchange"));
    c.facts[0].1 = c.facts[0].1.replace(
        "delegatingClients: [task-agent]",
        "delegatingClients: [task-agent, citizen-product-exchange]",
    );
    run(&c).expect("BReg accepts both delegating clients");
}

#[test]
fn a_session_exchange_client_admitted_by_an_unlisted_non_delegating_product_is_refused() {
    let run_with_extra_fact = |extra_product: &str, extra_fact: &str| {
        let mut c = session_exchange_case();
        c.facts.push((extra_product.into(), extra_fact.to_owned()));
        project_session_case(
            &c,
            SESSION_EXCHANGE_RUNTIME,
            DEFAULT_EXCHANGE_CLIENT_ENTRY,
            &json!({}),
            session_exchange::PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS,
        )
    };

    // 1. Unlisted non-delegating product naming citizen-product-exchange in allowedClients -> refused.
    let named = r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: notifications
issuer: https://id.registry.example
audience: urn:notifications:example
allowedClients:
  - citizen-product-exchange
claims:
  registry_actor_kind: string
accessProfiles:
  - id: send
    scopes: [notifications:send]
"#;
    let err = run_with_extra_fact("notifications", named).expect_err("named unlisted product refused");
    let codes: Vec<_> = err
        .report()
        .expect("report")
        .diagnostics()
        .iter()
        .map(|d| d.code.clone())
        .collect();
    assert!(
        codes.contains(&"identity.deployment.delegating-client-not-allowed".to_owned()),
        "expected delegating-client-not-allowed, got {codes:?}"
    );

    // 2. Unlisted non-delegating product with allowedClients: unrestricted -> refused.
    let unrestricted = named.replace(
        "allowedClients:\n  - citizen-product-exchange",
        "allowedClients: unrestricted",
    );
    let err = run_with_extra_fact("notifications", &unrestricted)
        .expect_err("unrestricted unlisted product refused");
    let codes: Vec<_> = err
        .report()
        .expect("report")
        .diagnostics()
        .iter()
        .map(|d| d.code.clone())
        .collect();
    assert!(
        codes.contains(&"identity.deployment.delegating-client-not-allowed".to_owned()),
        "expected delegating-client-not-allowed for unrestricted, got {codes:?}"
    );

    // 3. Unlisted non-delegating product admitting only other clients -> accepted.
    let excluded = named.replace("citizen-product-exchange", "case-portal");
    run_with_extra_fact("notifications", &excluded)
        .expect("unlisted product excluding the session exchange client is accepted");
}

#[test]
fn non_delegating_exchange_clients_are_not_refused() {
    // 1. eSignet sign-in (sessionExchangeClients) for Document Store and Booking.
    let mut c = session_exchange_case();
    c.facts.push((
        "booking".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: booking
issuer: https://id.registry.example
audience: urn:booking:example
allowedClients:
  - citizen-product-exchange
claims:
  registry_actor_kind: string
accessProfiles:
  - id: resident-booking
    scopes: [booking:read]
    requesterClients: [citizen-product-exchange]
"#
        .to_owned(),
    ));
    let runtime = SESSION_EXCHANGE_RUNTIME.replace(
        "  - audience: urn:excluded\n",
        "  - audience: urn:booking:example\n    signIns: [citizen]\n  - audience: urn:excluded\n",
    );
    let exchange_entry = "\nsessionExchangeClients:\n  - id: citizen-product-exchange\n    identityProvider: https://upstream.example/issuer\n    products: [breg, casework, documents, booking]\n    roles: []\n";
    let facts_sources: Vec<_> = c
        .facts
        .iter()
        .map(|(label, value)| Source {
            label,
            bytes: value.as_bytes(),
        })
        .collect();
    let deployment_template = format!("{}{exchange_entry}", c.deployment);
    let (deployment, service) = role_documents(&deployment_template, &facts_sources);
    generate_with_session_runtime_enforcement(
        &Inputs {
            deployment: Source {
                label: "deployment.yaml",
                bytes: &deployment,
            },
            service: Source {
                label: "service.yaml",
                bytes: &service,
            },
            facts: &facts_sources,
            public_jwks: &c.jwks,
        },
        Some(Source {
            label: "session.yaml",
            bytes: runtime.as_bytes(),
        }),
        session_exchange::PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS,
    )
    .expect("eSignet sign-in exchange client for Document Store and Booking is admitted");

    // 2. Casework task grants for Evidence (with task-agent listed in Evidence's allowedClients).
    let mut evidence_case = case();
    evidence_case.facts[1].1 = evidence_case.facts[1].1.replace(
        "allowedClients: unrestricted",
        "allowedClients:\n  - field-agent\n  - task-agent",
    );
    evidence_case
        .run()
        .expect("Casework task-grant exchange client for Evidence is admitted");

    // 3. Casework task grants for Booking (with task-agent listed in Booking's allowedClients).
    let mut booking_case = case();
    booking_case.facts.push((
        "booking".into(),
        r#"apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: booking
issuer: https://id.registry.example
audience: urn:booking:example
allowedClients:
  - task-agent
claims:
  registry_actor_kind: string
accessProfiles:
  - id: task-book
    scopes: [booking:book]
    selectedBy:
      registry_actor_kind: [agent]
    exchange:
      assertionIssuerId: authority
      bootstrapAudience: urn:casework:example
      bootstrapScope: casework:grants:assert
assertionIssuers:
  - id: authority
    issuer: https://authority.example
    jwksUrl: https://authority.example/jwks
    mapping: institutional-grant
"#
        .to_owned(),
    ));
    booking_case.deployment = booking_case.deployment.replace(
        "      - product: evidence\n        accessProfiles: [task-invoke]\n",
        "      - product: evidence\n        accessProfiles: [task-invoke]\n      - product: booking\n        accessProfiles: [task-book]\n",
    );
    booking_case
        .run()
        .expect("Casework task-grant exchange client for Booking is admitted");
}

#[test]
fn a_browser_application_is_never_granted_an_exchange_profile() {
    let mut case = case();
    case.deployment = case.deployment.replace(
        "    grants:\n      - product: breg\n        accessProfiles: [case-read]\nusers:",
        "    grants:\n      - product: breg\n        accessProfiles: [case-read]\n      - product: evidence\n        accessProfiles: [task-invoke]\nusers:",
    );
    assert!(case
        .refusal()
        .contains(&"identity.deployment.exchange-not-interactive".to_owned()));
}

#[test]
fn the_receipt_shows_which_machine_clients_hold_an_exchange_grant_and_their_side() {
    let generated = case().run().unwrap();
    let receipt: serde_json::Value =
        serde_json::from_str(&text(&generated, "identity-receipt.json")).unwrap();
    assert_eq!(receipt["clients"]["task-agent"]["exchange"], true);
    assert_eq!(receipt["clients"]["task-agent"]["side"], "registry");
    assert!(receipt["clients"]["field-agent"].get("exchange").is_none());
    assert!(receipt["clients"]["staff-portal"].get("exchange").is_none());
}

/// Documents facts with `profiles` named `p00`.. of `each` scopes.
fn many_scope_documents(profiles: usize, each: usize) -> String {
    let mut text = "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: documents\nissuer: https://id.registry.example\naudience: urn:person:example\nallowedClients:\n  - citizen-pages\n  - citizen-portal\n  - case-portal\nclaims:\n  registry_actor_kind: string\naccessProfiles:\n".to_owned();
    for profile in 0..profiles {
        let scopes: Vec<String> = (0..each).map(|n| format!("documents:p{profile}s{n:02}")).collect();
        text.push_str(&format!("  - id: p{profile:02}\n    scopes: [{}]\n", scopes.join(", ")));
    }
    text
}

fn grants_of_every_documents_profile(profiles: usize) -> String {
    let names: Vec<String> = (0..profiles).map(|n| format!("p{n:02}")).collect();
    format!("      - product: breg\n        accessProfiles: [read]\n      - product: documents\n        accessProfiles: [{}]\n", names.join(", "))
}

#[test]
fn a_browser_application_a_machine_client_and_a_user_stay_within_the_permission_bound() {
    let over = grants_of_every_documents_profile(3);
    // 3 profiles of 11 scopes and breg's one make 34 permissions on one server.
    let mut base = session_case();
    base.facts[1].1 = many_scope_documents(3, 11);
    base.facts[0].1 = base.facts[0].1.replace("- citizen-pages", "- citizen-pages\n  - citizen-portal\n  - case-portal");
    base.jwks = case().jwks;

    // A browser application.
    let mut browser = base.clone();
    browser.deployment = "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1\nkind: PlatformIdentityDeployment\norganizationUnit:\n  handle: registry\n  name: Registry\npersonAudience: urn:person:example\nbrowserApps:\n  - id: citizen-portal\n    clientSecretRef: secret:env/CITIZEN_PORTAL_SECRET\n    origin: https://portal.registry.example\n    redirectUris: [https://portal.registry.example/cb]\n    product: breg\n    tokenAttributes: [registry_actor_kind]\n    grants:\n".to_owned() + &over;
    assert!(browser
        .refusal()
        .contains(&"identity.deployment.too-many-permissions".to_owned()));

    // A machine client.
    let mut machine = base.clone();
    machine.deployment = "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1\nkind: PlatformIdentityDeployment\norganizationUnit:\n  handle: registry\n  name: Registry\npersonAudience: urn:person:example\nclients:\n  - id: case-portal\n    publicJwksFile: keys/case-portal.jwks.json\n    claims:\n      registry_actor_kind: service\n    grants:\n".to_owned() + &over;
    assert!(machine
        .refusal()
        .contains(&"identity.deployment.too-many-permissions".to_owned()));

    // A user, reaching both products through a session application whose own
    // grants are small.
    let mut user = base.clone();
    user.deployment = SESSION_DEPLOYMENT.replace("accessProfiles: [read]\n      - product: documents\n        accessProfiles: [read]", "accessProfiles: [read]\n      - product: documents\n        accessProfiles: [p00]")
        + "users:\n  - id: citizen-one\n    username: citizen-one\n    email: citizen.one@agency.example\n    passwordRef: secret:env/CITIZEN_ONE_PASSWORD\n    claims:\n      registry_actor_kind: human\n    grants:\n"
        + &over;
    assert!(user
        .refusal()
        .contains(&"identity.deployment.too-many-permissions".to_owned()));
}

/// BReg-shaped facts on `audience` with two profiles per `profiles` pair of
/// `(id, scopes, requesterClients)`; no requesterClients makes it open.
fn breg_profiles(audience: &str, profiles: &[(&str, &str, Option<&str>)]) -> String {
    let mut text = format!("apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: PlatformIdentityFacts\nproduct: breg\nissuer: https://id.registry.example\naudience: {audience}\nallowedClients:\n  - citizen-pages\n  - staff-pages\nclaims:\n  registry_actor_kind: string\naccessProfiles:\n");
    for (id, scopes, clients) in profiles {
        text.push_str(&format!("  - id: {id}\n    scopes: [{scopes}]\n"));
        if let Some(clients) = clients {
            text.push_str(&format!("    requesterClients: [{clients}]\n"));
        }
    }
    text
}

fn breg_session_case(audience: &str, person: bool, profiles: &[(&str, &str, Option<&str>)]) -> Case {
    let app = |id: &str, secret: &str, profile: &str| {
        format!("  - id: {id}\n    clientSecretRef: secret:env/{secret}\n    origin: https://{id}.registry.example\n    redirectUris: [https://{id}.registry.example/cb]\n    postLogoutRedirectUris: [https://{id}.registry.example/out]\n    products: [breg]\n    tokenAttributes: [registry_actor_kind]\n    grants:\n      - product: breg\n        accessProfiles: [{profile}]\n")
    };
    let first = profiles[0].0;
    Case {
        deployment: format!(
            "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1\nkind: PlatformIdentityDeployment\norganizationUnit:\n  handle: registry\n  name: Registry\n{}sessionApps:\n{}{}",
            if person { format!("personAudience: {audience}\n") } else { String::new() },
            app("citizen-pages", "CITIZEN_SECRET", first),
            app("staff-pages", "STAFF_SECRET", profiles.get(1).map_or(first, |profile| profile.0)),
        ),
        facts: vec![("breg".into(), breg_profiles(audience, profiles))],
        jwks: BTreeMap::new(),
    }
}

#[test]
fn the_own_scope_rule_holds_on_every_audience() {
    let shared = [
        ("citizen-read", "records:get", Some("citizen-pages")),
        ("staff-read", "records:get", Some("staff-pages")),
    ];
    // BReg on its own audience, with no person audience declared.
    let error_codes = breg_session_case("urn:breg:example", false, &shared).refusal();
    assert!(error_codes.contains(&"identity.deployment.profile-without-own-scope".to_owned()));
    let distinct = [
        ("citizen-read", "records:get", Some("citizen-pages")),
        ("staff-read", "records:patch", Some("staff-pages")),
    ];
    let case = breg_session_case("urn:breg:example", false, &distinct);
    assert!(case.run().is_ok(), "{:?}", case.run().err());
}

#[test]
fn a_profile_with_no_requester_clients_counts_when_an_interactive_client_is_admitted() {
    let nested = [
        ("holder", "records:get, records:own", Some("citizen-pages")),
        ("officer", "records:get", None),
    ];
    assert!(breg_session_case("urn:breg:example", false, &nested)
        .refusal()
        .contains(&"identity.deployment.profile-without-own-scope".to_owned()));
    let own = [
        ("holder", "records:get, records:own", Some("citizen-pages")),
        ("officer", "records:get, records:officer", None),
    ];
    assert!(breg_session_case("urn:breg:example", false, &own).run().is_ok());
}

#[test]
fn an_open_profile_no_interactive_client_is_admitted_to_is_not_checked() {
    // The product admits only a machine client, so no application reaches it.
    let mut case = breg_session_case(
        "urn:breg:example",
        false,
        &[
            ("holder", "records:get", None),
            ("officer", "records:get", None),
        ],
    );
    case.facts[0].1 = case.facts[0]
        .1
        .replace("  - citizen-pages\n  - staff-pages\n", "  - machine-client\n");
    case.deployment = case.deployment.split("sessionApps:").next().unwrap().to_owned()
        + "clients:\n  - id: machine-client\n    publicJwksFile: keys/case-portal.jwks.json\n    claims:\n      registry_actor_kind: service\n    grants:\n      - product: breg\n        accessProfiles: [holder, officer]\n";
    case.jwks = case_jwks();
    assert!(case.run().is_ok(), "{:?}", case.run().err());
}

fn case_jwks() -> BTreeMap<String, Vec<u8>> {
    case().jwks
}

#[test]
fn the_own_scope_rule_holds_for_a_typed_user_in_the_file() {
    let mut case = two_clients_case("citizen-read");
    case.deployment = case.deployment.replace(
        "    passwordRef: secret:env/CITIZEN_ONE_PASSWORD\n",
        "    passwordRef: secret:env/CITIZEN_ONE_PASSWORD\n    userType: citizen\n",
    );
    case.deployment = case.deployment.replacen(
        "    tokenAttributes: [registry_actor_kind]\n",
        "    tokenAttributes: [registry_actor_kind]\n    userTypes: [citizen]\n",
        1,
    ) + "userTypes:\n  - id: citizen\n    name: Citizen\n";
    assert!(case
        .refusal()
        .contains(&"identity.deployment.profile-without-own-scope".to_owned()));
}

/// A deployment with every kind of person-facing resource: a browser
/// application, a session application, an extension user type with
/// attributes and users with claims.
fn person_facing_case() -> Case {
    let mut case = case();
    case.deployment = format!(
        "personAudience: urn:person:example\n{}",
        case.deployment.replace(
            "users:\n",
            "sessionApps:\n  - id: citizen-pages\n    clientSecretRef: secret:env/CITIZEN_PAGES_CLIENT_SECRET\n    origin: https://pages.registry.example\n    redirectUris: [https://pages.registry.example/auth/callback]\n    postLogoutRedirectUris: [https://pages.registry.example/signed-out]\n    products: [documents]\n    tokenAttributes: [registry_actor_kind]\n    grants:\n      - product: documents\n        accessProfiles: [read]\nusers:\n",
        )
    );
    case.facts
        .push(("documents".into(), person_facts("documents", "documents:get")));
    case
}

/// Every token attribute comes from the deployment file, a declared issuer
/// or the generator: no generated user type or application lets a person
/// register, and self-edits of the user record go to administrators.
#[test]
fn no_generated_resource_lets_a_person_register_or_edit_their_own_record() {
    let generated = person_facing_case().run().expect("generates");
    let documents = resources(&generated);
    let user_types = of_type(&documents, "user_type");
    let names: Vec<_> = user_types
        .iter()
        .map(|document| document["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["RegistryPerson", "Farmer"]);
    let farmer = user_types[1];
    assert!(farmer["schema"].get("national_id").is_some());
    for user_type in &user_types {
        assert_eq!(
            user_type["allowSelfRegistration"],
            serde_json::Value::Bool(false),
            "{}",
            user_type["name"]
        );
    }
    let users = of_type(&documents, "user");
    assert!(users
        .iter()
        .all(|user| user["attributes"]["registry_role"].is_string()));
    let applications = of_type(&documents, "application");
    let descriptions: Vec<_> = applications
        .iter()
        .map(|document| document["description"].as_str().unwrap())
        .collect();
    assert_eq!(descriptions.len(), 2);
    assert!(descriptions.contains(&"Browser application"));
    assert!(descriptions.contains(&"Session application"));
    for application in &applications {
        assert_eq!(
            application["isRegistrationFlowEnabled"],
            serde_json::Value::Bool(false),
            "{}",
            application["name"]
        );
    }
    for output in [generated, case().run().unwrap(), session_case().run().unwrap()] {
        assert!(output.files.contains_key(crate::front_gateway::FILE));
    }
}

#[test]
fn static_authority_claims_cannot_pool_permissions_from_distinct_products() {
    let mut case = scope_claim_case("[records:get, records:search, second:read]");
    case.facts.push((
        "second".into(),
        "\
apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: second
issuer: https://id.registry.example
audience: urn:second:example
allowedClients: [case-portal]
claims:
  registry_actor_kind: string
  registry_scopes: string-array
  registry_purpose: string
accessProfiles:
  - id: read-second
    scopes: [second:read]
    purposes: [audit]
    selectedBy:
      registry_scopes: [second:read]
"
        .into(),
    ));
    case.deployment = case.deployment.replacen(
        "        accessProfiles: [case-read]\n    claims:",
        "        accessProfiles: [case-read]\n      - product: second\n        accessProfiles: [read-second]\n    claims:",
        1,
    );
    let diagnostics = case.refusal();
    assert!(diagnostics
        .iter()
        .any(|code| code == "identity.deployment.incompatible-product-purposes"));
    assert!(diagnostics
        .iter()
        .any(|code| code == "identity.deployment.scope-claim-exceeds-grants"));
    case.deployment = case.deployment.replacen(
        "      registry_scopes:",
        "      registry_purpose: eligibility\n      registry_scopes:",
        1,
    );
    assert!(case
        .refusal()
        .iter()
        .any(|code| code == "identity.deployment.purpose-not-granted"));
}
