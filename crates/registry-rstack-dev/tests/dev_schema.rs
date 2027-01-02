#![allow(
    clippy::disallowed_methods,
    reason = "tests read back a published contract or fixture to assert on it; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0
//! The generated development plan, journey and service schemas accept each format's
//! committed example and refuse the shapes the reader refuses.

use std::path::Path;

use jsonschema::{Draft, JSONSchema};
use registry_rstack_dev::schema::documents;
use serde_json::{json, Value};

/// Each generated schema and the committed minimal example of its format.
const EXAMPLES: &[(&str, &str)] = &[
    (
        "dev.v1alpha1.schema.json",
        "products/platform/examples/licensing/dev.yaml",
    ),
    (
        "journeys.v1alpha1.schema.json",
        "products/platform/conformance/projects/breg-project-dev/dev-journeys.yaml",
    ),
    (
        "service.v1alpha1.schema.json",
        "products/platform/conformance/projects/breg-project-dev/service.yaml",
    ),
    (
        "access-report.v1alpha1.schema.json",
        "crates/registry-rstack/tests/access-report.golden.json",
    ),
];

/// The identifiers the catalog records, in file-name order.
const IDENTIFIERS: [&str; 4] = [
    "https://id.registrystack.org/schemas/rstack/access-report/access-report.v1alpha1.schema.json",
    "https://id.registrystack.org/schemas/rstack/dev/dev.v1alpha1.schema.json",
    "https://id.registrystack.org/schemas/rstack/journeys/journeys.v1alpha1.schema.json",
    "https://id.registrystack.org/schemas/rstack/service/service.v1alpha1.schema.json",
];

#[test]
fn service_schema_requires_a_nonempty_ui_build_argument_list() {
    let schema = compile(&documents().unwrap()["service.v1alpha1.schema.json"]);
    let mut service =
        example("products/platform/examples/service-previews/business-registration/service.yaml");
    service["ui"]["build"] = json!(["pnpm", "exec", "vite", "build"]);
    assert!(schema.is_valid(&service));
    for command in [json!("pnpm exec vite build"), json!([])] {
        service["ui"]["build"] = command;
        assert!(!schema.is_valid(&service));
    }
}

#[test]
fn dev_schema_accepts_only_a_boolean_client_credentials_opt_in() {
    let schema = compile(&documents().unwrap()["dev.v1alpha1.schema.json"]);
    let mut plan = example("products/platform/conformance/projects/breg-project-dev/dev.yaml");
    plan["people"]["operator"]["clientCredentials"] = json!(true);
    assert!(schema.is_valid(&plan));
    plan["people"]["operator"]["clientCredentials"] = json!("true");
    assert!(!schema.is_valid(&plan));
}

#[test]
fn dev_schema_accepts_only_boolean_preview_email_verification() {
    let schema = compile(&documents().unwrap()["dev.v1alpha1.schema.json"]);
    let mut plan = example("products/platform/conformance/projects/breg-project-dev/dev.yaml");
    for value in [json!(true), json!(false), json!("true"), Value::Null] {
        plan["people"]["operator"]["emailVerified"] = value.clone();
        assert_eq!(schema.is_valid(&plan), value.is_boolean(), "{value}");
    }
}

#[test]
fn service_schema_accepts_only_an_argument_list_for_dev_ui() {
    let schema = compile(&documents().unwrap()["service.v1alpha1.schema.json"]);
    let mut service =
        example("products/platform/examples/service-previews/business-registration/service.yaml");
    service["ui"]["dev"] =
        json!({"command": ["node", "server.mjs"], "url": "http://localhost:5173/staff/"});
    assert!(schema.is_valid(&service));
    for command in [json!("node server.mjs"), json!([])] {
        service["ui"]["dev"]["command"] = command;
        assert!(!schema.is_valid(&service));
    }
}

#[test]
fn service_schema_uses_the_shared_absolute_url_for_dev_ui() {
    let documents = documents().unwrap();
    let text = &documents["service.v1alpha1.schema.json"];
    let value: Value = serde_json::from_str(text).unwrap();
    let url = &value["$defs"]["UiDev"]["properties"]["url"];
    assert_eq!(url["$ref"], "#/$defs/Url");
    assert!(url["description"]
        .as_str()
        .unwrap()
        .contains("HTTP URL on loopback"));

    let schema = compile(text);
    let mut service =
        example("products/platform/examples/service-previews/business-registration/service.yaml");
    for (url, accepted) in [
        ("http://localhost:5173/staff/", true),
        ("/staff/", false),
        ("http://localhost:5173/staff pages", false),
        ("http://user@localhost:5173/staff/", false),
    ] {
        service["ui"]["dev"] = json!({"command": ["node", "server.mjs"], "url": url});
        assert_eq!(schema.is_valid(&service), accepted, "{url}");
    }
}

#[test]
fn dev_schema_checks_tcp_connection_names_and_addresses() {
    let documents = documents().unwrap();
    let schema = compile(&documents["dev.v1alpha1.schema.json"]);
    let mut project = example("products/platform/examples/licensing/dev.yaml");
    project["connections"] = json!({"mainframe": {"host": "::1", "port": 3270}});
    assert!(schema.is_valid(&project));
    project["connections"] = json!({
        "a": {"host": "localhost", "port": 3270},
        (format!("a{}2", "-".repeat(28))): {"host": "localhost", "port": 3270}
    });
    assert!(schema.is_valid(&project));
    for invalid in [
        json!({"mainframe": {"host": "localhost", "port": 0}}),
        json!({"mainframe": {"host": "localhost", "port": 65536}}),
        json!({"mainframe": {"host": "localhost", "port": 3270, "database": "ledger"}}),
        json!({"main_frame": {"host": "localhost", "port": 3270}}),
        json!({"mainframe-": {"host": "localhost", "port": 3270}}),
    ] {
        project["connections"] = invalid;
        assert!(!schema.is_valid(&project), "{project}");
    }
}

#[test]
fn dev_schema_checks_evidence_source_mocks_and_ask_on_start() {
    let documents = documents().unwrap();
    let mut plan = example("products/evidence/examples/standalone/dev.yaml");
    plan["sourceMocks"] = json!({"synthetic-register": {"configFile": "mocks/source.yaml"}});
    plan["askOnStart"] = json!({"definition": "adult-status", "subject": "adult", "as": "caller"});

    for (name, document) in [
        ("generated", documents["dev.v1alpha1.schema.json"].as_str()),
        (
            "committed",
            include_str!("../../../products/platform/generated/dev/dev.v1alpha1.schema.json"),
        ),
    ] {
        let schema = compile(document);
        assert!(schema.is_valid(&plan), "{name} schema rejected the starter");
        for (key, invalid) in [
            ("sourceMocks", json!({"synthetic-register": {}})),
            (
                "askOnStart",
                json!({"definition": "adult-status", "subject": "adult"}),
            ),
        ] {
            let mut changed = plan.clone();
            changed.as_object_mut().unwrap().remove(key);
            assert!(schema.is_valid(&changed), "{name} schema required {key}");
            changed[key] = invalid;
            assert!(
                !schema.is_valid(&changed),
                "{name} schema accepted incomplete {key}"
            );
        }
    }
}

#[test]
fn dev_schema_accepts_only_the_evidence_connection_and_identity() {
    let schema = compile(&documents().unwrap()["dev.v1alpha1.schema.json"]);
    let mut project = example("products/platform/examples/licensing/dev.yaml");
    project["bindings"] = json!({"evidenceSource": {
        "connection": "registry", "identity": "evidence-source"
    }});
    assert!(schema.is_valid(&project));
    project["bindings"]["evidenceSource"]["scope"] = json!("registry:evidence:lookup");
    assert!(!schema.is_valid(&project));
    project["bindings"]["evidenceSource"] = json!({"connection": "registry"});
    assert!(!schema.is_valid(&project));
    project["bindings"]["evidenceSource"]["identity"] = json!("Bad Identity");
    assert!(!schema.is_valid(&project));
}

#[test]
fn dev_schema_takes_a_review_binding_for_each_named_pair() {
    let schema = compile(&documents().unwrap()["dev.v1alpha1.schema.json"]);
    let mut project = example("products/breg/acceptance/reviewed-evidence-journey/dev.yaml");
    assert!(schema.is_valid(&project));
    project["bindings"] = json!({
        "bregReviewAuthorities": {"casework": {"producer": "registry", "identity": "producer"}},
        "caseworkContextProviders": {
            "registry": {"identity": "context-status"},
            "labels": {"identity": "label-status"},
        },
    });
    assert!(schema.is_valid(&project));
    // The key names the pair, and the service supplies its Action.
    for (map, entry, member) in [
        ("bregReviewAuthorities", "casework", "id"),
        ("caseworkContextProviders", "labels", "id"),
        ("caseworkContextProviders", "labels", "action"),
        ("caseworkContextProviders", "labels", "reviewAuthority"),
    ] {
        let mut changed = project.clone();
        changed["bindings"][map][entry][member] = json!("casework");
        assert!(!schema.is_valid(&changed), "{map} {member}");
    }
    let mut changed = project.clone();
    changed["bindings"]["caseworkContextProviders"]["labels"] = json!({});
    assert!(!schema.is_valid(&changed));
    project["bindings"]["caseworkContextProviders"] =
        json!({"Bad Key": {"identity": "label-status"}});
    assert!(!schema.is_valid(&project));
}

#[test]
fn service_schema_accepts_role_free_public_projects_and_checks_role_members() {
    use registry_platform_config::service_roles::decode_service_roles;

    let documents = documents().expect("the development schemas generate");
    let schema = compile(&documents["service.v1alpha1.schema.json"]);
    let public = example("products/discovery/examples/starter/service.yaml");
    let dev = example("products/discovery/examples/starter/dev.yaml");
    assert_eq!(dev["people"], json!({}));
    assert!(schema.is_valid(&public));
    let decode = |service: &Value| {
        decode_service_roles("service.yaml", &serde_json::to_vec(service).unwrap())
    };
    assert!(decode(&public).unwrap().is_empty());
    for kind in ["human", "agent", "service"] {
        let mut page = public.clone();
        page["roles"] = json!({"officer": {"actorKind": kind}});
        assert_eq!(schema.is_valid(&page), kind == "human", "{kind}");
        page["roles"]["officer"]["accessProfiles"] = json!({"breg": ["reader"]});
        assert!(schema.is_valid(&page), "{kind}");
    }
    let mut empty = public;
    empty["roles"] = json!({});
    assert!(!schema.is_valid(&empty));
    let report = decode(&empty).unwrap_err();
    assert_eq!(report.diagnostics()[0].code, "rstack.service.invalid-roles");
    let mut invalid =
        example("products/platform/conformance/projects/breg-project-dev/service.yaml");
    invalid["roles"]["operator"]["accessProfiles"]["invalid product"] = json!(["reader"]);
    assert!(!schema.is_valid(&invalid));
}

fn repository_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("the crate lives two levels below the repository root")
}

fn compile(document: &str) -> JSONSchema {
    let value: Value = serde_json::from_str(document).expect("a generated schema is JSON");
    JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .compile(&value)
        .expect("a generated schema compiles as 2020-12")
}

fn example(path: &str) -> Value {
    let text = std::fs::read_to_string(repository_root().join(path))
        .expect("the committed example is readable");
    // A JSON document is also YAML, so one parser reads every example.
    serde_norway::from_str(&text).expect("the committed example parses")
}

#[test]
fn every_committed_example_satisfies_its_generated_schema() {
    let documents = documents().expect("the development schemas generate");
    assert_eq!(documents.len(), EXAMPLES.len());
    for (file, path) in EXAMPLES {
        let schema = compile(&documents[*file]);
        let instance = example(path);
        let problems = match schema.validate(&instance) {
            Ok(()) => Vec::new(),
            Err(errors) => errors
                .map(|error| format!("{} at {}", error, error.instance_path))
                .collect(),
        };
        assert!(problems.is_empty(), "{path} under {file}: {problems:?}");
    }
}

#[test]
fn the_plan_schema_names_the_rstack_dev_format() {
    let documents = documents().expect("the development schemas generate");
    let schema: Value = serde_json::from_str(&documents["dev.v1alpha1.schema.json"])
        .expect("a generated schema is JSON");

    assert_eq!(schema["$id"], IDENTIFIERS[1]);
    assert_eq!(
        schema["properties"]["apiVersion"]["const"],
        "id.registrystack.org/formats/rstack/dev/v1alpha1"
    );
    assert_eq!(schema["properties"]["kind"]["const"], "RStackDev");
}

#[test]
fn the_dev_schema_takes_the_service_inventory_and_requires_audiences() {
    let documents = documents().expect("the development schemas generate");
    let schema = compile(&documents["dev.v1alpha1.schema.json"]);
    let plan = example(EXAMPLES[0].1);
    assert!(schema.is_valid(&plan));

    let flow_only = json!({
        "apiVersion":plan["apiVersion"], "kind":"RStackDev", "issuer":"run",
        "people":{}, "audiences":{}, "journeyFile":"dev-journeys.yaml"
    });
    assert!(schema.is_valid(&flow_only), "Flow assigns its own audience");
    let mut missing_native = flow_only;
    missing_native["products"] = json!({"breg":{"projects":{"register":{"path":"."}}}});
    assert!(!schema.is_valid(&missing_native));

    let mut without_audiences = plan.clone();
    without_audiences
        .as_object_mut()
        .expect("the development example is a mapping")
        .remove("audiences");
    assert!(
        !schema.is_valid(&without_audiences),
        "audiences are required"
    );

    assert!(plan.get("products").is_none());
    let service = example("products/platform/examples/licensing/service.yaml");
    assert!(service["products"].is_object());
    let mut dev_owned = plan.clone();
    dev_owned["products"] = service["products"].clone();
    assert!(
        schema.is_valid(&dev_owned),
        "a development plan may still supply the inventory"
    );

    let mut named = plan.clone();
    named["products"] = json!({"casework": {"projects": {"north": {"path": "north"}}}});
    assert!(schema.is_valid(&named), "Casework projects can have names");

    for products in [
        json!([{"product": "breg", "project": "registry", "audience": "urn:example:licences"}]),
        json!({"unknown": {"path": "registry"}}),
        json!({"casework": {"path": "casework", "projects": {"north": {"path": "north"}}}}),
        json!({"booking": {"projects": {"booking": {"path": "booking"}}}}),
    ] {
        let mut changed = plan.clone();
        changed["products"] = products;
        assert!(!schema.is_valid(&changed), "{changed}");
    }

    let audiences = plan["audiences"].clone();
    let mut changed = plan;
    for invalid in [
        json!({}),
        json!({"licences.branch": "urn:example:licences"}),
        json!({"licences": ""}),
        json!({"licences": null}),
    ] {
        changed["audiences"] = invalid;
        assert!(!schema.is_valid(&changed), "{changed}");
    }
    changed["audiences"] = audiences;
    assert!(schema.is_valid(&changed));
}

#[test]
fn flow_binding_keys_grants_and_owner_projections_are_closed() {
    let documents = documents().unwrap();
    let schema = compile(&documents["dev.v1alpha1.schema.json"]);
    let mut plan = example(EXAMPLES[0].1);
    let binding: Value = serde_json::from_str(include_str!(
        "../../../products/flow/integration/dev-permit.json"
    ))
    .unwrap();
    plan["bindings"]["flow"]["desk"] = binding;
    assert!(schema.is_valid(&plan));
    for path in [
        "/providers",
        "/providers/register/operations",
        "/providers/register/operations/read/variants/0/settings",
        "/hook/projection",
    ] {
        let mut bad = plan.clone();
        let map = bad["bindings"]["flow"]["desk"].pointer_mut(path).unwrap();
        map[""] = map.as_object().unwrap().values().next().unwrap().clone();
        assert!(!schema.is_valid(&bad), "{path}");
    }
    for path in [
        "/providers/register/operations/read/variants/0/register",
        "/providers/register/operations/read/variants/0/register/read/filing",
        "/providers/offices/operations/review/variants/0/human",
    ] {
        let mut bad = plan.clone();
        bad["bindings"]["flow"]["desk"].pointer_mut(path).unwrap()["unknown"] = json!(true);
        assert!(!schema.is_valid(&bad), "{path}");
    }
}

#[test]
fn the_service_schema_matches_the_authored_header_and_closed_product_shape() {
    let documents = documents().expect("the development schemas generate");
    let document = &documents["service.v1alpha1.schema.json"];
    let published: Value = serde_json::from_str(document).unwrap();
    assert_eq!(published["$id"], IDENTIFIERS[3]);
    assert_eq!(
        published["properties"]["apiVersion"]["const"],
        "id.registrystack.org/formats/rstack/service/v1alpha1"
    );
    assert_eq!(published["properties"]["kind"]["const"], "RStackService");

    let schema = compile(document);
    let valid = example(EXAMPLES[2].1);
    for products in [
        json!({}),
        json!({"breg": {"projects": {}}}),
        json!({"breg": {"projects": {"invalid.id": {"path": "registry"}}}}),
        json!({"coordinator": {"path": "workflow"}}),
        json!({"coordinator": {"projects": {"prepare": {"path": "first"}, "issue": {"path": "second"}}}}),
        json!({"notifications": {"path": "notices", "unknown": true}}),
    ] {
        let mut changed = valid.clone();
        changed["products"] = products;
        assert!(!schema.is_valid(&changed), "{changed}");
    }

    let mut changed = valid;
    changed["products"] = json!({
        "evidence": {"projects": {"documents": {"path": "evidence"}, "checks": {"path": "checks"}}},
        "notifications": {"path": "notices"},
    });
    assert!(schema.is_valid(&changed), "{changed}");
    changed["ui"] = Value::Null;
    assert!(!schema.is_valid(&changed));
}

#[test]
fn service_schema_allows_stream_limits_with_defaults() {
    let schema = compile(include_str!(
        "../../../products/platform/generated/dev/service.v1alpha1.schema.json"
    ));
    let mut service =
        example("products/platform/examples/service-previews/business-registration/service.yaml");
    service["functions"]["register-business"]["limits"] = json!({"timeoutSeconds": 1});
    assert!(schema.is_valid(&service));
    service["functions"]["register-business"]["limits"]["stream"] = json!({});
    assert!(schema.is_valid(&service));
    check_stream_limits(|stream| {
        service["functions"]["register-business"]["limits"]["stream"] = stream;
        schema.is_valid(&service)
    });
}

#[test]
fn access_report_schema_requires_complete_limits_only_for_streams() {
    let schema = compile(include_str!(
        "../../../products/platform/generated/dev/access-report.v1alpha1.schema.json"
    ));
    let mut report = example("crates/registry-rstack/tests/access-report.golden.json");
    assert!(schema.is_valid(&report));
    report["functions"][0]["limits"]["timeoutSeconds"] = json!(1);
    let mut accepts = |stream| {
        report["functions"][0]["limits"]["stream"] = stream;
        schema.is_valid(&report)
    };
    check_stream_limits(&mut accepts);
    for member in ["idleSeconds", "maximumSeconds", "productCalls"] {
        let mut partial = json!({"idleSeconds": 30, "maximumSeconds": 60, "productCalls": false});
        partial.as_object_mut().unwrap().remove(member).unwrap();
        assert!(!accepts(partial), "missing {member}");
    }
}

fn check_stream_limits(mut accepts: impl FnMut(Value) -> bool) {
    let complete = json!({"idleSeconds": 30, "maximumSeconds": 60, "productCalls": false});
    assert!(accepts(complete.clone()));
    assert!(!accepts(Value::Null));
    assert!(!accepts(json!(true)));
    for member in ["idleSeconds", "maximumSeconds"] {
        for (seconds, valid) in [
            (json!(1), true),
            (json!(900), true),
            (json!(0), false),
            (json!(901), false),
            (json!(1.5), false),
            (json!("30"), false),
        ] {
            let mut stream = complete.clone();
            stream[member] = seconds;
            assert_eq!(accepts(stream), valid, "{member}");
        }
    }
    for (member, value) in [("productCalls", json!("false")), ("maxSeconds", json!(60))] {
        let mut stream = complete.clone();
        stream[member] = value;
        assert!(!accepts(stream), "{member}");
    }
}

/// Examples that run one product alone.
#[test]
fn the_single_product_examples_satisfy_the_plan_schema() {
    let documents = documents().expect("the development schemas generate");
    let plan = compile(&documents["dev.v1alpha1.schema.json"]);
    let journeys = compile(&documents["journeys.v1alpha1.schema.json"]);

    for directory in [
        "products/breg/examples/minimal",
        "products/casework/examples/standalone-decision",
        "products/evidence/examples/standalone",
    ] {
        let journey_file = "dev-journeys.yaml";
        assert!(
            plan.is_valid(&example(&format!("{directory}/dev.yaml"))),
            "{directory}/dev.yaml"
        );
        assert!(
            journeys.is_valid(&example(&format!("{directory}/{journey_file}"))),
            "{directory}/{journey_file}"
        );
    }
}

fn project_dev_with_studio_identifiers() -> Value {
    let mut plan = example("products/platform/examples/licensing/dev.yaml");
    let applicant = plan["people"]
        .as_object_mut()
        .expect("people is a mapping")
        .remove("applicant")
        .expect("the licensing example has an applicant");
    plan["people"]["date_of_birth"] = applicant;
    plan["people"]["date_of_birth"]["roles"] = json!(["date_of_birth"]);
    plan["schemaTestPeople"] = json!({
        "review_flow": {"read.v1": "date_of_birth"}
    });
    plan
}

fn journeys_with_studio_identifiers() -> Value {
    let mut journeys =
        example("products/platform/conformance/projects/breg-project-dev/dev-journeys.yaml");
    journeys["journeys"][0]["id"] = json!("review_flow");
    journeys["journeys"][0]["steps"][0]["id"] = json!("read.v1");
    journeys["journeys"][0]["steps"][0]["as"] = json!("date_of_birth");
    journeys["journeys"][0]["steps"][0]["capture"] =
        json!({"draftEtag": {"type": "pointer", "pointer": "/etag"}});
    journeys
}

#[test]
fn project_dev_schema_accepts_the_readers_local_and_derived_identifiers() {
    let documents = documents().expect("the development schemas generate");
    let schema = compile(&documents["dev.v1alpha1.schema.json"]);

    assert!(schema.is_valid(&project_dev_with_studio_identifiers()));
}

#[test]
fn journeys_schema_accepts_the_readers_local_derived_and_capture_identifiers() {
    let documents = documents().expect("the development schemas generate");
    let schema = compile(&documents["journeys.v1alpha1.schema.json"]);

    assert!(schema.is_valid(&journeys_with_studio_identifiers()));
}

#[test]
fn project_dev_schema_refuses_identifiers_the_reader_refuses() {
    let documents = documents().expect("the development schemas generate");
    let schema = compile(&documents["dev.v1alpha1.schema.json"]);
    let valid = project_dev_with_studio_identifiers();

    for person in ["-person", "1person", "Person", "person.name"] {
        let mut changed = valid.clone();
        let value = changed["people"]
            .as_object_mut()
            .unwrap()
            .remove("date_of_birth")
            .unwrap();
        changed["people"][person] = value;
        assert!(!schema.is_valid(&changed), "person identifier: {person}");
    }

    let mut bad_step_reference = valid.clone();
    bad_step_reference["schemaTestPeople"]["review_flow"] = json!({"read..v1": "date_of_birth"});
    assert!(!schema.is_valid(&bad_step_reference));

    let mut bad_journey_reference = valid.clone();
    let people = bad_journey_reference["schemaTestPeople"]
        .as_object_mut()
        .unwrap()
        .remove("review_flow")
        .unwrap();
    bad_journey_reference["schemaTestPeople"]["review.flow"] = people;
    assert!(!schema.is_valid(&bad_journey_reference));

    let mut bad_person_reference = valid.clone();
    bad_person_reference["schemaTestPeople"]["review_flow"] = json!({"read.v1": "date.of.birth"});
    assert!(!schema.is_valid(&bad_person_reference));

    let mut inline_journey = valid;
    inline_journey["journey"] = json!({"id": "inline", "steps": []});
    assert!(!schema.is_valid(&inline_journey));
}

#[test]
fn project_dev_schema_refuses_person_audiences_the_reader_refuses() {
    let documents = documents().expect("the development schemas generate");
    let schema = compile(&documents["dev.v1alpha1.schema.json"]);
    let mut plan = project_dev_with_studio_identifiers();

    let at_limit = format!("urn:test:{}", "p".repeat(256 - "urn:test:".len()));
    for accepted in [
        "urn:test:people",
        "https://people.example.test/audience",
        &at_limit,
    ] {
        plan["personAudience"] = json!(accepted);
        assert!(schema.is_valid(&plan), "personAudience: {accepted}");
    }
    for refused in [
        "people",
        "",
        "urn:test:people#fragment",
        "urn:test:with space",
        "urn:test:p\u{e9}ople",
        "https:\\people.example.test",
        "urn:test:a|b",
        &format!("{at_limit}p"),
    ] {
        plan["personAudience"] = json!(refused);
        assert!(!schema.is_valid(&plan), "personAudience: {refused}");
    }
}

#[test]
fn journeys_schema_refuses_identifiers_the_reader_refuses() {
    let documents = documents().expect("the development schemas generate");
    let schema = compile(&documents["journeys.v1alpha1.schema.json"]);
    let valid = journeys_with_studio_identifiers();

    for step in ["-read", "1read", ".read", "read.", "read..v1", "read.-v1"] {
        let mut changed = valid.clone();
        changed["journeys"][0]["steps"][0]["id"] = json!(step);
        assert!(!schema.is_valid(&changed), "step identifier: {step}");
    }
    for capture in ["1draft", "draft_etag", "draft.etag"] {
        let mut changed = valid.clone();
        let value = changed["journeys"][0]["steps"][0]["capture"]
            .as_object_mut()
            .unwrap()
            .remove("draftEtag")
            .unwrap();
        changed["journeys"][0]["steps"][0]["capture"][capture] = value;
        assert!(!schema.is_valid(&changed), "capture identifier: {capture}");
    }

    let mut bad_person_alias = valid.clone();
    bad_person_alias["journeys"][0]["steps"][0]["as"] = json!("date.of.birth");
    assert!(!schema.is_valid(&bad_person_alias));

    let mut bad_journey_id = valid;
    bad_journey_id["journeys"][0]["id"] = json!("review.flow");
    assert!(!schema.is_valid(&bad_journey_id));
}

#[test]
fn authored_journeys_schema_closes_the_envelope_and_reuses_runner_steps() {
    let documents = documents().expect("the development schemas generate");
    let schema = compile(&documents["journeys.v1alpha1.schema.json"]);
    let valid =
        example("products/platform/conformance/projects/breg-project-dev/dev-journeys.yaml");
    assert!(schema.is_valid(&valid));
    let mut unknown = valid.clone();
    unknown["unexpected"] = json!(true);
    assert!(!schema.is_valid(&unknown));
    let mut invalid_step = valid;
    invalid_step["journeys"][0]["steps"][0]["product"] = json!("other");
    assert!(!schema.is_valid(&invalid_step));
}

#[test]
fn project_dev_schema_requires_a_journey_file_and_refuses_an_inline_journey() {
    let documents = documents().expect("the development schemas generate");
    let schema = compile(&documents["dev.v1alpha1.schema.json"]);
    let valid = example("products/platform/examples/licensing/dev.yaml");
    assert!(schema.is_valid(&valid));

    let mut inline = valid.clone();
    inline["journey"] = json!({"id": "inline", "steps": []});
    assert!(!schema.is_valid(&inline));

    let mut missing = valid;
    missing.as_object_mut().unwrap().remove("journeyFile");
    assert!(!schema.is_valid(&missing));
}

#[test]
fn each_identifier_names_the_format_and_its_version() {
    let documents = documents().expect("the development schemas generate");
    assert_eq!(documents.len(), IDENTIFIERS.len());
    for ((file, document), identifier) in documents.iter().zip(IDENTIFIERS) {
        let value: Value = serde_json::from_str(document).expect("a generated schema is JSON");
        let format = file.split('.').next().expect("a file name has a stem");
        assert!(identifier.ends_with(&format!("/{format}/{file}")));
        assert_eq!(value["$id"], identifier);
        assert_eq!(
            value["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
    }
}

#[test]
fn the_preview_examples_satisfy_the_composed_dev_and_service_schemas() {
    let documents = documents().unwrap();
    let service = compile(&documents["service.v1alpha1.schema.json"]);
    let dev = compile(&documents["dev.v1alpha1.schema.json"]);
    for name in ["medical-renewal", "business-registration", "task-notices"] {
        let project = format!("products/platform/examples/service-previews/{name}");
        assert!(
            service.is_valid(&example(&format!("{project}/service.yaml"))),
            "{name}"
        );
        let mut settings = example(&format!("{project}/dev.yaml"));
        assert!(dev.is_valid(&settings), "{name}");
        settings["issuer"] = json!("https://example.invalid");
        assert!(!dev.is_valid(&settings), "a preview uses the run issuer");
        settings["issuer"] = json!("run");
        settings["products"] = json!({"breg": {"projects": {"businesses": {"path": "project"}}}});
        assert!(
            !dev.is_valid(&settings),
            "a preview takes its products from service.yaml"
        );
    }
}

#[test]
fn the_service_schema_accepts_role_only_identity_services() {
    let documents = documents().unwrap();
    let service = compile(&documents["service.v1alpha1.schema.json"]);
    let mut identity = example("products/platform/examples/identity/service.yaml");
    assert!(service.is_valid(&identity), "{identity}");
    identity["roles"] = json!({});
    assert!(!service.is_valid(&identity), "{identity}");
}

#[test]
fn the_service_schema_refuses_the_secret_names_and_hosts_the_compiler_refuses() {
    let documents = documents().unwrap();
    let service = compile(&documents["service.v1alpha1.schema.json"]);
    let mut declaration =
        example("products/platform/examples/service-previews/business-registration/service.yaml");
    let function = |declaration: &mut Value, member: &str, value: Value| {
        declaration["functions"]["register-business"][member] = value;
    };
    for (member, accepted) in [
        ("secrets", json!(["sms-api-key", "k9", "s".repeat(63)])),
        (
            "outbound",
            json!(["api.example.org", "sms-gateway", "10-up.example"]),
        ),
    ] {
        function(&mut declaration, member, accepted.clone());
        assert!(service.is_valid(&declaration), "{accepted}");
    }
    for (member, refused) in [
        ("secrets", json!("SMS_KEY")),
        ("secrets", json!("sms_key")),
        ("secrets", json!("9lives")),
        ("secrets", json!(format!("s{}", "a".repeat(63)))),
        ("outbound", json!("https://api.example.org")),
        ("outbound", json!("api.example.org:443")),
        ("outbound", json!("api.example.org/v1")),
        ("outbound", json!("API.example.org")),
        ("outbound", json!("-bad.example.org")),
        ("outbound", json!("a..b")),
    ] {
        function(&mut declaration, member, json!([refused]));
        assert!(!service.is_valid(&declaration), "{member} {refused}");
    }
}

#[test]
fn the_service_schema_accepts_postgres_connection_migrations_and_refuses_tcp_or_malformed() {
    let documents = documents().unwrap();
    let service = compile(&documents["service.v1alpha1.schema.json"]);
    let base =
        example("products/platform/examples/service-previews/business-registration/service.yaml");

    for connections in [
        json!({"ledger": {"kind": "postgres"}}),
        json!({"ledger": {"kind": "postgres", "migrations": "migrations/ledger"}}),
        json!({"mainframe": {"kind": "tcp"}}),
    ] {
        let mut declaration = base.clone();
        declaration["connections"] = connections.clone();
        assert!(service.is_valid(&declaration), "{connections}");
    }

    for connections in [
        json!({"mainframe": {"kind": "tcp", "migrations": "migrations/mainframe"}}),
        json!({"ledger": {"kind": "postgres", "migrations": ""}}),
        json!({"ledger": {"kind": "postgres", "migrations": {}}}),
        json!({"ledger": {"kind": "postgres", "migrations": ["0001_init.sql"]}}),
        json!({"ledger": {"kind": "postgres", "migrations": null}}),
        json!({"_store": {"kind": "postgres"}}),
        json!({"ledger": {"kind": "postgres", "migrations": "migrations/ledger", "extra": true}}),
    ] {
        let mut declaration = base.clone();
        declaration["connections"] = connections.clone();
        assert!(!service.is_valid(&declaration), "{connections}");
    }
}

#[test]
fn the_service_schema_accepts_store_collections_and_refuses_the_shapes_the_compiler_refuses() {
    let documents = documents().unwrap();
    let service = compile(&documents["service.v1alpha1.schema.json"]);
    let base =
        example("products/platform/examples/service-previews/business-registration/service.yaml");
    assert!(service.is_valid(&base), "a service without a store");

    let with = |store: Value, function: Option<Value>| {
        let mut declaration = base.clone();
        declaration["store"] = store;
        if let Some(function) = function {
            declaration["functions"]["register-business"]["store"] = function;
        }
        declaration
    };

    for declaration in [
        with(json!({"collections": ["cursors"]}), None),
        with(
            json!({"collections": ["cursors", "leases", "seen-events", "a"]}),
            Some(json!(["cursors", "seen-events"])),
        ),
        with(
            json!({"collections": [format!("c{}", "a".repeat(29))]}),
            None,
        ),
    ] {
        assert!(service.is_valid(&declaration), "{declaration}");
    }

    for store in [
        json!(null),
        json!([]),
        json!({}),
        json!({"collections": []}),
        json!({"collections": "cursors"}),
        json!({"collections": ["cursors", "cursors"]}),
        json!({"collections": ["_store"]}),
        json!({"collections": ["Cursors"]}),
        json!({"collections": ["seen_events"]}),
        json!({"collections": ["cursors-"]}),
        json!({"collections": ["9cursors"]}),
        json!({"collections": [format!("c{}", "a".repeat(30))]}),
        json!({"collections": [1]}),
        json!({"collections": ["cursors"], "ttl": 60}),
    ] {
        let declaration = with(store.clone(), None);
        assert!(!service.is_valid(&declaration), "{store}");
    }

    for function in [
        json!(null),
        json!("cursors"),
        json!([]),
        json!({"collections": ["cursors"]}),
        json!(["cursors", "cursors"]),
        json!(["_store"]),
        json!(["Cursors"]),
        json!(["cursors-"]),
        json!([1]),
    ] {
        let declaration = with(json!({"collections": ["cursors"]}), Some(function.clone()));
        assert!(!service.is_valid(&declaration), "{function}");
    }

    let mut scheduled = with(
        json!({"collections": ["cursors"]}),
        Some(json!(["cursors"])),
    );
    scheduled["functions"]["register-business"]["schedule"] = json!({"every": "1h"});
    assert!(!service.is_valid(&scheduled), "schedule stays reserved");
}
