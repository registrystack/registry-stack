// SPDX-License-Identifier: Apache-2.0

use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::{parse_project_json, ConstraintSource};
use registry_breg::model::{CompiledEntity, CompiledGeneratedIdentifierStrategy};
use registry_platform_canonical_json::parse_json_strict;
use serde_json::{json, Value};

fn project_value() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "generated-identifiers",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://registry.example.test"
        },
        "datasets": {"records": {}},
        "recordTypes": {"record": {
            "primaryDataset": "records",
            "route": "records",
            "mutationMode": "mutable",
            "classification": "internal",
            "fields": [
                {
                    "id": "jurisdiction",
                    "type": "string",
                    "minimumLength": 2,
                    "maximumLength": 16,
                    "required": true,
                    "classification": "internal"
                },
                {
                    "id": "registration-code",
                    "apiName": "registrationCode",
                    "type": "string",
                    "minimumLength": 10,
                    "maximumLength": 24,
                    "classification": "public",
                    "generate": {
                        "type": "sequence",
                        "prefix": "REG-",
                        "minimumDigits": 6,
                        "scope": ["jurisdiction"]
                    }
                },
                {
                    "id": "public-token",
                    "apiName": "publicToken",
                    "type": "string",
                    "minimumLength": 10,
                    "maximumLength": 10,
                    "classification": "public",
                    "generate": {
                        "type": "random",
                        "prefix": "T-",
                        "length": 8
                    }
                }
            ]
        }},
        "accessProfiles": {"editor": {
            "principalClaim": "registry_principal",
            "requiredScopes": ["records:write"],
            "permissions": {"records": [{
                "recordType": "record",
                "operations": ["create", "get"],
                "readableFields": ["jurisdiction", "registration-code", "public-token"],
                "writableFields": ["jurisdiction"],
                "rowBoundaries": "unrestricted"
            }]}
        }}
    })
}

fn compile(
    value: &Value,
) -> Result<registry_breg::CompiledRegistry, registry_breg::diagnostics::CompileFailure> {
    let bytes = serde_json::to_vec(value).expect("project serializes");
    let project = parse_project_json(&bytes)?;
    compile_project(&project, &[], CompileProfile::Authoring)
}

#[test]
fn random_identifier_accepts_only_the_optional_base32_alphabet() {
    let mut project = project_value();
    let path = "/recordTypes/record/fields/2/generate";
    project.pointer_mut(path).unwrap()["alphabet"] = json!("base32");
    let compiled = compile(&project).expect("base32 random identifiers compile");
    let generation = compiled.entities()["record"].fields["public-token"]
        .generate
        .as_ref()
        .unwrap();
    assert_eq!(
        serde_json::to_value(&generation.strategy).unwrap(),
        json!({"type": "random", "length": 8, "alphabet": "base32"})
    );

    for invalid in [
        json!("default"),
        json!("BASE32"),
        json!(""),
        json!(null),
        json!(32),
    ] {
        project.pointer_mut(path).unwrap()["alphabet"] = invalid;
        compile(&project).expect_err("only the base32 literal is accepted");
    }
    project["recordTypes"]["record"]["fields"][1]["generate"]["alphabet"] = json!("base32");
    project
        .pointer_mut(path)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("alphabet");
    compile(&project).expect_err("sequence does not accept an alphabet");
}

#[test]
fn generated_identifiers_compile_storage_authority_and_scoped_uniqueness() {
    let compiled = compile(&project_value()).expect("generated identifiers compile");
    let entity = &compiled.entities()["record"];

    let sequence = entity.fields["registration-code"]
        .generate
        .as_ref()
        .expect("sequence generation is compiled");
    assert_eq!(sequence.prefix, "REG-");
    assert_eq!(sequence.scope, vec!["jurisdiction".to_owned()]);
    assert!(matches!(
        &sequence.strategy,
        CompiledGeneratedIdentifierStrategy::Sequence { minimum_digits: 6 }
    ));
    assert!(entity.fields["registration-code"].required);

    let random = entity.fields["public-token"]
        .generate
        .as_ref()
        .expect("random generation is compiled");
    assert_eq!(random.prefix, "T-");
    assert!(random.scope.is_empty());
    assert!(matches!(
        &random.strategy,
        CompiledGeneratedIdentifierStrategy::Random {
            length: 8,
            alphabet: None
        }
    ));
    assert!(entity.fields["public-token"].required);

    assert!(matches!(
        &entity.constraints["generated:registration-code"],
        ConstraintSource::Unique { id: Some(id), fields, active_only: false, when: None }
            if id == "generated:registration-code"
                && fields == &["jurisdiction".to_owned(), "registration-code".to_owned()]
    ));
    assert!(matches!(
        &entity.constraints["generated:public-token"],
        ConstraintSource::Unique { fields, when: None, .. }
            if fields == &["public-token".to_owned()]
    ));

    let seed = compiled
        .ddl()
        .statements
        .iter()
        .find(|statement| {
            statement.id == "entity.record.field.registration-code.generated-identifiers.seed"
        })
        .expect("sequence seed statement is generated");
    assert!(seed.sql.contains("ltrim(suffix, '0')"));
    assert!(seed.sql.contains("char_length(canonical_digits) <= 19"));
    assert!(!seed.sql.contains("suffix::numeric"));
}

#[test]
fn archived_record_model_preserves_generated_identifier_constraints() {
    let compiled = compile(&project_value()).expect("generated identifiers compile");
    let effective = compiled
        .artifacts()
        .get("compiled/effective-model.json")
        .expect("the governed model is generated");
    let effective = parse_json_strict(&effective.bytes).expect("the model is strict JSON");
    let archived: CompiledEntity =
        serde_json::from_value(effective["recordTypes"]["record"].clone())
            .expect("an archived Record decodes its compiler-owned uniqueness constraints");
    assert_eq!(archived, compiled.entities()["record"]);
}

#[test]
fn archived_generated_identifier_constraints_require_the_generated_shape() {
    let compiled = compile(&project_value()).expect("generated identifiers compile");
    let archived = serde_json::to_value(&compiled.entities()["record"]).unwrap();
    let key = "generated:registration-code";
    let valid = &archived["constraints"][key];
    let with_member = |member, value| {
        let mut constraint = valid.clone();
        constraint[member] = value;
        constraint
    };
    let mut missing_id = valid.clone();
    missing_id.as_object_mut().unwrap().remove("id");
    let id_error = "generated constraint ID must match its key";
    let shape_error = "invalid generated identifier constraint";
    let local_id_error = "a local identifier matching";
    for (map_key, constraint, expected) in [
        (key, with_member("id", json!("registration-code")), id_error),
        (key, missing_id, id_error),
        (key, with_member("id", Value::Null), id_error),
        ("registration-code", valid.clone(), local_id_error),
        (
            "generated:",
            with_member("id", json!("generated:")),
            local_id_error,
        ),
        (
            "generated:bad:id",
            with_member("id", json!("generated:bad:id")),
            local_id_error,
        ),
        (
            key,
            with_member("fields", json!(["jurisdiction", "public-token"])),
            shape_error,
        ),
        (key, with_member("fields", json!([])), shape_error),
        (
            key,
            with_member("when", json!([{"type": "active-lifecycle"}])),
            shape_error,
        ),
        (key, with_member("when", Value::Null), shape_error),
        (
            key,
            with_member("extra", json!(true)),
            "unknown field `extra`",
        ),
        (
            key,
            json!({"type": "int-range", "id": key, "field": "registration-code", "minimum": 1}),
            shape_error,
        ),
    ] {
        let mut malformed = archived.clone();
        let constraints = malformed["constraints"].as_object_mut().unwrap();
        constraints.remove(key);
        constraints.insert(map_key.to_owned(), constraint);
        let error = serde_json::from_value::<CompiledEntity>(malformed).unwrap_err();
        assert!(error.to_string().contains(expected), "{map_key}: {error}");
    }

    let authored = serde_json::from_value::<ConstraintSource>(archived["constraints"][key].clone());
    assert!(
        authored.is_err(),
        "authored constraint IDs still require a LocalId"
    );
}

#[test]
fn generated_identifiers_are_read_only_in_generated_contracts() {
    let compiled = compile(&project_value()).expect("generated identifiers compile");
    let openapi = compiled
        .artifacts()
        .get("generated/openapi.json")
        .expect("OpenAPI is generated");
    let openapi = parse_json_strict(&openapi.bytes).expect("OpenAPI is strict JSON");
    let input = &openapi["components"]["schemas"]["record-create-input"];
    assert_eq!(
        input["properties"],
        json!({
            "jurisdiction": {"type": "string", "minLength": 2, "maxLength": 16}
        })
    );
    assert_eq!(input["required"], json!(["jurisdiction"]));

    let schema = compiled
        .artifacts()
        .get("generated/schemas/record.schema.json")
        .expect("read schema is generated");
    let schema = parse_json_strict(&schema.bytes).expect("record schema is strict JSON");
    assert_eq!(schema["properties"]["registrationCode"]["readOnly"], true);
    assert_eq!(schema["properties"]["publicToken"]["readOnly"], true);
    assert_eq!(
        schema["required"],
        json!(["jurisdiction", "registrationCode", "publicToken"])
    );
}

#[test]
fn patch_inventories_preserve_generated_scope_as_test_only_and_isolate_batch_create() {
    let mut project = project_value();
    let record = &mut project["recordTypes"]["record"];
    record["batch"] = json!({"maximumItems": 7, "maximumBytes": 8192});
    record["fields"].as_array_mut().unwrap().push(json!({
        "id": "patch-note", "type": "string", "maximumLength": 32,
        "classification": "internal"
    }));
    let editor = &mut project["accessProfiles"]["editor"];
    editor["permissions"]["records"][0]["operations"] = json!(["create", "get", "batch"]);
    let mut patcher = editor.clone();
    let grant = &mut patcher["permissions"]["records"][0];
    grant["operations"] = json!(["patch", "batch"]);
    grant["writableFields"] = json!(["jurisdiction", "patch-note"]);
    grant["readableFields"] = json!(["jurisdiction", "patch-note"]);
    project["accessProfiles"]["patcher"] = patcher;

    let compiled = compile(&project).expect("separate Batch grants compile");
    let document = parse_json_strict(
        &compiled
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .expect("generated OpenAPI parses");
    let direct = &document["paths"]["/v1/records/records/{record_id}"]["patch"]["requestBody"]
        ["content"]["application/json-patch+json"]["schema"];
    let batch = &document["paths"]["/v1/records/records:batch"]["post"]["requestBody"]["content"]
        ["application/json"]["schema"]["properties"]["items"];
    assert_eq!(batch["maxItems"], 7);
    let branches = batch["items"]["oneOf"].as_array().unwrap();
    let patch = branches
        .iter()
        .find(|item| item["properties"]["operation"]["const"] == "patch")
        .unwrap();
    assert_eq!(&patch["properties"]["patch"], direct);
    let create = branches
        .iter()
        .find(|item| item["properties"]["operation"]["const"] == "create")
        .unwrap();
    let schema_ref = create["properties"]["data"]["$ref"].as_str().unwrap();
    let input = document
        .pointer(schema_ref.strip_prefix('#').unwrap())
        .unwrap();
    assert!(input["properties"].get("patchNote").is_none());
    assert_eq!(input["required"], json!(["jurisdiction"]));
    let paths = direct["items"]["oneOf"].as_array().unwrap();
    for branch in paths {
        let operation = branch["properties"]["op"]["const"].as_str().unwrap();
        let paths = &branch["properties"]["path"]["enum"];
        if operation == "test" {
            assert_eq!(paths, &json!(["/data/jurisdiction", "/data/patchNote"]));
        } else {
            assert_eq!(paths, &json!(["/data/patchNote"]));
        }
    }
}

#[test]
fn generated_identifier_semantics_are_strictly_validated() {
    let cases = [
        (
            "breg.field.generate-scope-field-optional",
            json!({
                "id": "code", "type": "string", "maximumLength": 32,
                "classification": "internal",
                "generate": {"type": "sequence", "minimumDigits": 4, "scope": ["optional-scope"]}
            }),
            json!({
                "id": "optional-scope", "type": "string", "maximumLength": 8,
                "classification": "internal"
            }),
        ),
        (
            "breg.field.generate-type-unsupported",
            json!({
                "id": "code", "type": "int64", "classification": "internal",
                "generate": {"type": "sequence", "minimumDigits": 4}
            }),
            json!({
                "id": "scope", "type": "string", "maximumLength": 8,
                "required": true, "classification": "internal"
            }),
        ),
    ];
    for (expected, generated, companion) in cases {
        let mut project = project_value();
        project["recordTypes"]["record"]["fields"] = json!([companion, generated]);
        project["accessProfiles"] = json!({});
        let failure = compile(&project).expect_err(expected);
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == expected),
            "{expected}: {:?}",
            failure.diagnostics()
        );
    }
}

#[test]
fn generated_identifier_and_scope_have_an_index_safe_size_bound() {
    let mut project = project_value();
    project["recordTypes"]["record"]["fields"][0]["maximumLength"] = json!(232);
    compile(&project).expect("the combined field and scope fit the index budget");

    project["recordTypes"]["record"]["fields"][0]["maximumLength"] = json!(233);
    let failure = compile(&project).expect_err("an oversized scope is refused at compilation");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| { diagnostic.code == "breg.field.generate-index-key-too-large" }));

    let mut project = project_value();
    project["recordTypes"]["record"]["fields"][1]["generate"]["scope"] = json!([]);
    project["recordTypes"]["record"]["fields"][1]["maximumLength"] = json!(257);
    let failure = compile(&project).expect_err("an oversized retained identifier field is refused");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| { diagnostic.code == "breg.field.generate-index-key-too-large" }));

    let mut project = project_value();
    project["recordTypes"]["record"]["fields"][0]["maximumLength"] = json!(116);
    project["recordTypes"]["record"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "district", "type": "text", "maximumLength": 117,
            "required": true, "classification": "internal"
        }));
    project["recordTypes"]["record"]["fields"][1]["generate"]["scope"] =
        json!(["jurisdiction", "district"]);
    let failure = compile(&project).expect_err("aggregate scope size is bounded");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| { diagnostic.code == "breg.field.generate-index-key-too-large" }));
}

#[test]
fn generated_identifier_reader_refuses_unknown_and_duplicate_members() {
    let mut unknown = project_value();
    unknown["recordTypes"]["record"]["fields"][1]["generate"]["minimumLength"] = json!(6);
    let failure = compile(&unknown).expect_err("unknown generation member is refused");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "config.unknown-key"));

    let source = serde_json::to_vec(&project_value()).expect("project serializes");
    let text = String::from_utf8(source).expect("project JSON is UTF-8");
    let duplicate = text.replace(
        "\"scope\":[\"jurisdiction\"]",
        "\"scope\":[\"jurisdiction\",\"jurisdiction\"]",
    );
    let failure = parse_project_json(duplicate.as_bytes()).expect_err("duplicate scope is refused");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "config.duplicate-item"));
}

#[test]
fn random_generation_refuses_custom_alphabets_and_scope() {
    for (member, value, code) in [
        ("alphabet", json!("ABCDEFGH"), "config.unknown-variant"),
        ("scope", json!(["jurisdiction"]), "config.unknown-key"),
    ] {
        let mut project = project_value();
        project["recordTypes"]["record"]["fields"][2]["generate"][member] = value;
        let failure = compile(&project).expect_err(member);
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "{member}: {:?}",
            failure.diagnostics()
        );
    }
}

#[test]
fn length_diagnostics_state_the_field_bounds_each_strategy_needs() {
    // "REG-" plus max(6, 19) digits needs 23 characters; "T-" plus 8 is 10.
    let mut sequence = project_value();
    sequence["recordTypes"]["record"]["fields"][1]["maximumLength"] = json!(12);
    let mut random = project_value();
    random["recordTypes"]["record"]["fields"][2]["minimumLength"] = json!(9);
    random["recordTypes"]["record"]["fields"][2]["maximumLength"] = json!(9);
    for (case, project, expected) in [
        (
            "sequence",
            sequence,
            ["max(minimumDigits, 19)", "maximumLength at least 23"],
        ),
        (
            "random",
            random,
            ["exactly 10 characters", "maximumLength at least 10"],
        ),
    ] {
        let failure = compile(&project).expect_err(case);
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "breg.field.generate-length-outside-field")
            .unwrap_or_else(|| panic!("{case}: {:?}", failure.diagnostics()));
        for fragment in expected {
            assert!(
                diagnostic.message.contains(fragment),
                "{case}: {}",
                diagnostic.message
            );
        }
    }
}

#[test]
fn sequence_scope_fields_cannot_hold_restricted_values_or_references() {
    // The reservation ledger keeps scope values after record erasure.
    let mut restricted = project_value();
    restricted["recordTypes"]["record"]["fields"][0]["classification"] = json!("restricted");
    let mut reference = project_value();
    reference["recordTypes"]["record"]["fields"][0] = json!({
        "id": "jurisdiction", "type": "reference", "target": "record",
        "required": true, "classification": "internal"
    });
    for (case, project) in [("restricted", restricted), ("reference", reference)] {
        let failure = compile(&project).expect_err(case);
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "breg.field.generate-scope-field-sensitive"),
            "{case}: {:?}",
            failure.diagnostics()
        );
    }

    let mut public = project_value();
    public["recordTypes"]["record"]["fields"][0]["classification"] = json!("public");
    compile(&public).expect("a public scope field compiles");
}

#[test]
fn generated_fields_cannot_be_classified_above_internal() {
    // The migration seed copies retained values into the reservation ledger,
    // which keeps them after record erasure.
    for (case, field) in [(0usize, "registration-code"), (1, "public-token")] {
        let mut project = project_value();
        project["recordTypes"]["record"]["fields"][case + 1]["classification"] =
            json!("restricted");
        let failure = compile(&project).expect_err(field);
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "breg.field.generate-classification-sensitive"),
            "{field}: {:?}",
            failure.diagnostics()
        );
    }

    let mut internal = project_value();
    internal["recordTypes"]["record"]["fields"][1]["classification"] = json!("internal");
    compile(&internal).expect("an internal generated field compiles");
}

#[test]
fn generated_identifiers_cannot_be_caller_writable() {
    let mut project = project_value();
    project["accessProfiles"]["editor"]["permissions"]["records"][0]["writableFields"] =
        json!(["jurisdiction", "registration-code"]);
    let failure = compile(&project).expect_err("generated identifier write grant is refused");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| { diagnostic.code == "breg.access-profile.generated-field-writable" }));
}

#[test]
fn fixed_actions_cannot_supply_server_generated_identifiers() {
    let mut project = project_value();
    project["actions"] = json!({"create-record": {"execution": {"mode": "immediate"},
        "inputs": [],
        "plan": {"type": "fixed", "effects": [{
            "id": "record",
            "target": {"recordType": "record"},
            "operation": "create",
            "set": {
                "jurisdiction": {"value": "TH"},
                "registration-code": {"value": "REG-000001"}
            }
        }]}
    }});
    project["accessProfiles"] = json!({"operator": {
        "default": true,
        "principalClaim": "registry_principal",
        "requiredScopes": ["records:write"],
        "permissions": {"actions": [{
            "action": "create-record",
            "operations": ["invoke"],
            "targets": [{"recordType": "record", "rowBoundaries": "unrestricted"}]
        }]}
    }});

    let failure = compile(&project).expect_err("Action cannot set a generated identifier");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.effect-field-generated"));
}

#[test]
fn create_effect_bounds_include_server_generated_fields() {
    for (mode, operation) in [("immediate", "invoke"), ("proposal", "start")] {
        let mut project = project_value();
        let mut fields = Vec::new();
        let mut set = serde_json::Map::new();
        for index in 0..128 {
            let id = format!("authored-{index}");
            fields.push(json!({
                "id": id,
                "type": "string",
                "maximumLength": 1,
                "required": true,
                "classification": "internal"
            }));
            set.insert(id, json!({"value": "x"}));
        }
        fields.push(json!({
            "id": "generated",
            "type": "string",
            "maximumLength": 19,
            "classification": "internal",
            "generate": {"type": "sequence", "minimumDigits": 1}
        }));
        project["recordTypes"]["record"]["fields"] = Value::Array(fields);

        let execution = if mode == "proposal" {
            json!({
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "manual"},
                    "retention": {"mode": "retain"}
                }
            })
        } else {
            json!({"mode": "immediate"})
        };
        project["actions"] = json!({"create-record": {"execution": execution,
            "inputs": [{
                "id": "request-note",
                "type": "string",
                "maximumLength": 1,
                "classification": "internal"
            }],
            "plan": {"type": "fixed", "effects": [{
                "id": "record",
                "target": {"recordType": "record"},
                "operation": "create",
                "set": Value::Object(set)
            }]}
        }});
        project["accessProfiles"] = json!({"operator": {
            "default": true,
            "principalClaim": "registry_principal",
            "requiredScopes": ["records:write"],
            "permissions": {"actions": [{
                "action": "create-record",
                "operations": [operation],
                "targets": [{"recordType": "record", "rowBoundaries": "unrestricted"}]
            }]}
        }});

        let failure = compile(&project).expect_err("generated field exceeds create context bound");
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "breg.action.bounds-field-mutations"),
            "{mode}: {:?}",
            failure.diagnostics()
        );
    }
}

fn proposal_project() -> Value {
    let mut project = project_value();
    project["actions"] = json!({"register": {
        "execution": {"mode": "proposal", "proposal": {
            "review": {"type": "none"}, "retention": {"mode": "retain"},
            "reviewContext": {"id": "terms", "fields": {
                "terms": {"type":"changes", "recordType":"record", "fields":["jurisdiction"]}
            }}
        }},
        "inputs": [{"id":"jurisdiction", "type":"string", "minimumLength":2,
            "maximumLength":16, "required":true, "classification":"internal"}],
        "plan": {"type":"fixed", "effects": [{
            "id":"record", "target":{"recordType":"record"}, "operation":"create",
            "set":{"jurisdiction":{"fromInput":"jurisdiction"}}
        }]}
    }});
    let permissions = &mut project["accessProfiles"]["editor"]["permissions"];
    let targets = json!([{"recordType":"record","rowBoundaries":"unrestricted"}]);
    permissions["actions"] =
        json!([{"action":"register","operations":["start"],"targets":targets}]);
    permissions["proposals"] = json!([{"action":"register","party":"owner","targets":targets,
        "operations":["get","list","edit","submit","cancel"], "readableInputs":["jurisdiction"]
    }]);
    project
}

fn policy(project: &mut Value) -> &mut Value {
    &mut project["actions"]["register"]["execution"]["proposal"]
}

#[test]
fn identifier_allocation_defaults_to_submit_and_binds_timing_and_generators() {
    let mut project = proposal_project();
    let omitted = compile(&project).expect("omitted timing");
    policy(&mut project)["allocateIdentifiers"] = json!("submit");
    let submit = compile(&project).expect("explicit submit");
    assert_eq!(omitted.actions(), submit.actions());
    assert_eq!(omitted.revision(), submit.revision());
    assert!(!serde_json::to_string(submit.actions())
        .unwrap()
        .contains("allocateIdentifiers"));

    policy(&mut project)["allocateIdentifiers"] = json!("apply");
    let apply = compile(&project).expect("defer both identifiers");
    // OpenAPI and Action responses contribute to the registry digest.
    // Existing projects must not gain a new status reason by default.
    for (registry, deferred) in [(&omitted, false), (&submit, false), (&apply, true)] {
        for path in ["generated/openapi.json", "generated/action-contracts.json"] {
            let artifact = registry.artifacts().get(path).unwrap();
            let json = std::str::from_utf8(&artifact.bytes).unwrap();
            assert!(json.contains("attempts-exhausted"), "{path}");
            assert_eq!(json.contains("identifier-exhausted"), deferred, "{path}");
        }
    }
    let revision = &apply.actions().actions[0].definition_revision;
    assert_ne!(revision, &submit.actions().actions[0].definition_revision);
    let review_schema = |registry: &registry_breg::CompiledRegistry| {
        registry_breg::compiler::review_context::compile_schema(
            registry,
            &registry.actions().actions[0],
        )
        .unwrap()
        .unwrap()
        .bytes
    };
    assert_eq!(review_schema(&submit), review_schema(&apply));
    for index in [1, 2] {
        let mut changed = project.clone();
        changed["recordTypes"]["record"]["fields"][index]["generate"]["prefix"] =
            json!(if index == 1 { "ALT-" } else { "X-" });
        assert_ne!(
            revision,
            &compile(&changed).unwrap().actions().actions[0].definition_revision
        );
    }

    let mut global = project.clone();
    global["recordTypes"]["record"]["fields"][1]["generate"]
        .as_object_mut()
        .unwrap()
        .remove("scope");
    assert_ne!(
        revision,
        &compile(&global).unwrap().actions().actions[0].definition_revision
    );

    for invalid in [
        json!(null),
        json!("later"),
        json!({"registration-code": "apply"}),
    ] {
        policy(&mut project)["allocateIdentifiers"] = invalid;
        compile(&project).expect_err("only a single timing for the whole Proposal is valid");
    }
}

#[test]
fn review_changes_cannot_select_an_identifier_generated_at_apply() {
    for field in ["registration-code", "public-token"] {
        let mut project = proposal_project();
        policy(&mut project)["reviewContext"]["fields"]["terms"]["fields"] =
            json!(["jurisdiction", field]);
        compile(&project).expect("Submit freezes actual values");
        policy(&mut project)["allocateIdentifiers"] = json!("apply");
        let failure = compile(&project).expect_err("review cannot show a deferred value");
        assert!(
            failure.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == "breg.proposal.context-deferred-identifier"
                    && diagnostic.path.contains("reviewContext.fields.terms")
                    && diagnostic.message.contains(field)
                    && diagnostic.message.contains("Remove")
                    && diagnostic.message.contains("submit")
            }),
            "{failure:?}"
        );
    }
}

#[test]
fn deferred_identifiers_cannot_decide_access_before_apply() {
    for grant in ["actions", "proposals"] {
        let mut project = proposal_project();
        project["accessProfiles"]["editor"]["permissions"][grant][0]["targets"][0]
            ["rowBoundaries"] =
            json!([{"field":"registration-code","claim":"code","operator":"equals"}]);
        compile(&project).expect("Submit still checks the completed row");
        policy(&mut project)["allocateIdentifiers"] = json!("apply");
        if grant == "actions" {
            compile(&project).expect("Start reads only existing input Records");
            continue;
        }
        let failure = compile(&project).expect_err("boundary needs an unallocated number");
        assert!(
            failure.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == "breg.proposal.access-deferred-identifier"
                    && diagnostic.path.contains(grant)
                    && diagnostic.message.contains("registration-code")
            }),
            "{failure:?}"
        );
    }
}

fn disclosure_project() -> Value {
    let mut project = proposal_project();
    project["accessProfiles"]["other"] = project["accessProfiles"]["editor"].clone();
    let permissions = &mut project["accessProfiles"]["other"]["permissions"];
    permissions.as_object_mut().unwrap().remove("actions");
    permissions.as_object_mut().unwrap().remove("proposals");
    project["recordTypes"]["record"]["disclosureConditions"] = json!({"hide-code": {
        "when":{"field":"public-token","isNull":false},
        "withhold":"record","exemptProfiles":["other"]
    }});
    policy(&mut project)["allocateIdentifiers"] = json!("apply");
    project
}

fn assert_deferred_disclosure_refused(project: &Value) {
    let failure = compile(project).expect_err("an unallocated code cannot decide disclosure");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.proposal.access-deferred-identifier"
                && diagnostic.message.contains("public-token")
        }),
        "{failure:?}"
    );
}

#[test]
fn only_changes_readers_need_prospective_record_and_history_disclosure() {
    for withhold in ["history", "record"] {
        let mut project = disclosure_project();
        project["recordTypes"]["record"]["disclosureConditions"]["hide-code"]["withhold"] =
            json!(withhold);
        compile(&project).expect("a clerk who never reads changes can use completed-row rules");
        for operation in ["get-review-context", "get-task-grant-context"] {
            let mut reader = project.clone();
            if operation == "get-task-grant-context" {
                reader["accessProfiles"]["editor"]["actorKind"] = json!("service");
            }
            let grant = &mut reader["accessProfiles"]["editor"]["permissions"]["proposals"][0];
            grant["operations"]
                .as_array_mut()
                .unwrap()
                .push(json!(operation));
            grant["readableContextFields"] = json!(["terms"]);
            assert_deferred_disclosure_refused(&reader);
            policy(&mut reader)["allocateIdentifiers"] = json!("submit");
            compile(&reader).expect("Submit freezes the value for disclosure checks");
            policy(&mut reader)["allocateIdentifiers"] = json!("apply");
            reader["recordTypes"]["record"]["disclosureConditions"]["hide-code"]
                ["exemptProfiles"] = json!(["editor"]);
            compile(&reader).expect("the reader is exempt");
        }
    }
}

#[test]
fn generated_predicates_only_matter_for_fields_a_changes_projection_can_disclose() {
    let mut project = disclosure_project();
    project["recordTypes"]["record"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"note","type":"string","maximumLength":32,"classification":"internal"}));
    let condition = &mut project["recordTypes"]["record"]["disclosureConditions"]["hide-code"];
    condition["withhold"] = json!("fields");
    condition["fields"] = json!(["note"]);
    let grants = &mut project["accessProfiles"]["editor"]["permissions"];
    grants["records"][0]["readableFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("note"));
    let grant = &mut grants["proposals"][0];
    grant["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("get-review-context"));
    grant["readableContextFields"] = json!(["terms"]);
    compile(&project).expect("the reviewer sees no withheld fields");
    policy(&mut project)["reviewContext"]["fields"]["terms"]["fields"] = json!(["note"]);
    assert_deferred_disclosure_refused(&project);
}

#[test]
fn another_uploaders_file_requires_record_visibility_but_no_history_read() {
    let mut project = disclosure_project();
    policy(&mut project)["attachments"] = json!([{"id":"support","required":false,"maximumBytes":4096,
        "contentTypes":["text/plain"],"classification":"restricted"}]);
    project["accessProfiles"]["editor"]["permissions"]["proposals"][0]["writableAttachments"] =
        json!(["support"]);
    let other = &mut project["accessProfiles"]["other"]["permissions"];
    other["proposals"] = json!([{"action":"register", "operations":["get"],
        "readableAttachments":["support"],"targets":[{"recordType":"record","rowBoundaries":"unrestricted"}]}]);
    let condition = &mut project["recordTypes"]["record"]["disclosureConditions"]["hide-code"];
    condition["exemptProfiles"] = json!(["editor"]);
    condition["withhold"] = json!("history");
    compile(&project).expect("a plain download reads no history");
    project["recordTypes"]["record"]["disclosureConditions"]["hide-code"]["withhold"] =
        json!("record");
    assert_deferred_disclosure_refused(&project);
}

#[test]
fn deferred_identifiers_cannot_gate_the_reviewers_record_read() {
    let mut project = proposal_project();
    let grants = &mut project["accessProfiles"]["editor"]["permissions"];
    grants["records"][0]["rowBoundaries"] =
        json!([{"field":"registration-code","claim":"code","operator":"equals"}]);
    policy(&mut project)["allocateIdentifiers"] = json!("apply");
    compile(&project).expect("ordinary reads on completed records can use identifiers");
    let grant = &mut project["accessProfiles"]["editor"]["permissions"]["proposals"][0];
    grant["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("get-review-context"));
    grant["readableContextFields"] = json!(["terms"]);
    let failure =
        compile(&project).expect_err("changes require Record read authority before Apply");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.proposal.access-deferred-identifier"
                && diagnostic.path.contains("records")
                && diagnostic.message.contains("registration-code")
        }),
        "{failure:?}"
    );
    policy(&mut project)["allocateIdentifiers"] = json!("submit");
    compile(&project).expect("Submit makes the number available to the Record read");
}

#[test]
fn fixed_and_scripted_generated_only_creates_bind_the_automatic_grant() {
    use registry_breg::{compiler::compile_project_with_assets, contract::ModuleAssetSource};
    let mut project = proposal_project();
    let token = project["recordTypes"]["record"]["fields"][2].clone();
    project["recordTypes"]["record"]["fields"] = json!([token]);
    project["accessProfiles"]["editor"]["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("records");
    policy(&mut project)["allocateIdentifiers"] = json!("apply");
    policy(&mut project)["reviewContext"]["fields"]["terms"] =
        json!({"type":"input","input":"jurisdiction"});
    project["actions"]["register"]["plan"]["effects"][0]["set"] = json!({});
    let fixed = compile(&project).expect("generated-only fixed create");

    project["actionPlans"] = json!({"plan":{"runtime":"rhai","source":"handlers/register.rhai",
        "entrypoint":"handle","abi":"registry.action-plan/v1"}});
    project["actions"]["register"]["plan"] = json!({"type":"scripted","actionPlan":"plan",
        "inputs":["jurisdiction"], "writes":[{"id":"record", "operation":"create",
            "target":{"recordType":"record"}, "fields":[]}]
    });
    let compile_plan = |project: &Value| {
        let source = parse_project_json(&serde_json::to_vec(project).unwrap()).unwrap();
        compile_project_with_assets(
            &source,
            &[],
            &[ModuleAssetSource {
                module: None,
                path: "handlers/register.rhai".into(),
                bytes: br#"fn handle(ctx) { #{effects:[#{id:"record"}]} }"#.to_vec(),
            }],
            CompileProfile::Authoring,
        )
    };
    let scripted = compile_plan(&project).expect("generated-only scripted create");
    for compiled in [fixed, scripted] {
        let action = &compiled.actions().actions[0];
        let registry_breg::model::CompiledActionExecution::Proposal { proposal } =
            &action.execution
        else {
            panic!("expected Proposal");
        };
        let grant = proposal
            .system_apply_grant
            .as_ref()
            .expect("automatic grant");
        assert_eq!(grant.action_revision, action.definition_revision);
        assert_eq!(grant.targets.len(), 1);
        assert_eq!(grant.targets[0].fields, ["public-token".to_owned()].into());
    }
    policy(&mut project)["reviewContext"]["fields"]["terms"] =
        json!({"type":"changes", "recordType":"record", "fields":["public-token"]});
    let failure = compile_plan(&project).expect_err("the ceiling may create this record");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| { diagnostic.code == "breg.proposal.context-deferred-identifier" }),
        "{failure:?}"
    );
}
