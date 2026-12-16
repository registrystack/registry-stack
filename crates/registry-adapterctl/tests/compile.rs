// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `adapterctl compile`: the concrete OpenAPI 3.1
//! document a deployment serves, written beside the project and held
//! byte-identical by `--check`.

use registry_record::{
    RegistryRecord, RegistryRecordCollectionResponse, RegistryRecordMeta, RegistryRecordPageInfo,
    RegistryRecordSingleResponse,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const CONTRACT_PIN_PATTERN: &str = "^sha256:[0-9a-f]{64}$";

fn assert_contract_pin(parameters: &Value) {
    let pins = parameters
        .as_array()
        .expect("parameters")
        .iter()
        .filter(|parameter| parameter["in"] == "header")
        .collect::<Vec<_>>();
    assert_eq!(pins.len(), 1, "one contract pin header: {parameters}");
    assert_eq!(
        pins[0]["name"],
        registry_adapter::engine::effective_contract::PIN_HEADER
    );
    assert_eq!(pins[0]["required"], false);
    assert_eq!(
        pins[0]["schema"],
        json!({"type": "string", "pattern": CONTRACT_PIN_PATTERN})
    );
}

fn assert_write_headers(parameters: &Value) {
    let headers = parameters
        .as_array()
        .expect("parameters")
        .iter()
        .filter(|parameter| parameter["in"] == "header")
        .collect::<Vec<_>>();
    assert_eq!(
        headers.len(),
        2,
        "Idempotency-Key and contract pin headers: {parameters}"
    );
    assert_eq!(headers[0]["name"], "Idempotency-Key");
    assert_eq!(headers[0]["required"], true);
    assert_eq!(
        headers[0]["schema"],
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": registry_adapter::engine::exchange::MAX_IDEMPOTENCY_KEY_BYTES,
        })
    );
    assert_eq!(
        headers[1]["name"],
        registry_adapter::engine::effective_contract::PIN_HEADER
    );
    assert_eq!(headers[1]["required"], false);
    assert_eq!(
        headers[1]["schema"],
        json!({"type": "string", "pattern": CONTRACT_PIN_PATTERN})
    );
}

fn query_parameter_names(parameters: &Value) -> Vec<&str> {
    parameters
        .as_array()
        .expect("parameters")
        .iter()
        .filter(|parameter| parameter["in"] == "query")
        .map(|parameter| parameter["name"].as_str().expect("parameter name"))
        .collect()
}

/// The repository root, from this crate's manifest directory.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The minimal fixture project's directory.
fn minimal_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/minimal")
        .to_path_buf()
}

/// The maintained example's project file.
fn example_project() -> PathBuf {
    repo_root().join("products/adapter/examples/dhis2-tracker/project.yaml")
}

/// The maintained profile and pack the example pins.
fn example_profile() -> PathBuf {
    repo_root().join("products/adapter/profiles/breg-records/profile.yaml")
}

fn example_pack() -> PathBuf {
    repo_root().join("products/adapter/packs/dhis2-tracker/pack.yaml")
}

/// Run one invocation in JSON mode and return its exit code, its report
/// (null when stdout carried no report), and its stderr.
fn run_json(arguments: &[&str]) -> (ExitCode, Value, Vec<u8>) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut all = vec![
        OsString::from("adapterctl"),
        OsString::from("--format=json"),
    ];
    all.extend(arguments.iter().map(OsString::from));
    let exit = registry_adapterctl::main_entry_from(all, &mut stdout, &mut stderr);
    let report = serde_json::from_slice(&stdout).unwrap_or(Value::Null);
    assert_envelope(&stdout, &report, exit);
    (exit, report, stderr)
}

/// Every JSON report opens with `ok`, `command`, and `status` in that
/// order, then names its format; `ok` is true exactly when the process
/// exits zero, and a report that is not ok carries at least one
/// diagnostic naming the next step.
fn assert_envelope(stdout: &[u8], report: &Value, exit: ExitCode) {
    let text = String::from_utf8_lossy(stdout);
    let head = text
        .lines()
        .filter_map(|line| line.strip_prefix("  \""))
        .filter_map(|line| line.split_once('"').map(|(key, _)| key))
        .take(5)
        .collect::<Vec<_>>();
    assert_eq!(
        head,
        ["ok", "command", "status", "apiVersion", "kind"],
        "{text}"
    );
    assert_eq!(
        report["apiVersion"],
        "id.registrystack.org/formats/adapter/ctl-report/v1alpha1"
    );
    assert_eq!(report["kind"], "AdapterCtlReport");
    assert!(report["command"].as_str().is_some_and(|c| !c.is_empty()));
    assert!(report["status"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(report["ok"], json!(exit == ExitCode::SUCCESS), "{text}");
    if exit != ExitCode::SUCCESS {
        let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
        assert!(!diagnostics.is_empty(), "{text}");
        for diagnostic in diagnostics {
            assert!(
                diagnostic["suggestedAction"]
                    .as_str()
                    .is_some_and(|action| !action.is_empty()),
                "{text}"
            );
        }
    }
}

/// Recursively copy a fixture tree (a handful of small files).
fn copy_fs(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_fs(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Copy one fixture tree into a fresh directory and hand the copy's
/// `project.yaml` back with the directory guard that keeps it alive.
fn copied_tree(from: &Path) -> (tempfile::TempDir, String) {
    let root = tempfile::tempdir().unwrap();
    let copy = root.path().join("project");
    copy_fs(from, &copy);
    let project = copy.join("project.yaml").to_str().unwrap().to_owned();
    (root, project)
}

/// Compile a project and return the parsed document plus its bytes.
fn compile(project: &str, extra: &[&str]) -> (Value, Vec<u8>) {
    let mut arguments = vec!["compile", project];
    arguments.extend_from_slice(extra);
    let (exit, report, stderr) = run_json(&arguments);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    let output = report["output"]
        .as_str()
        .expect("the output path")
        .to_owned();
    let bytes = std::fs::read(&output).unwrap();
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    (document, bytes)
}

/// The minimal fixture project compiles: the document is written beside
/// the project, carries one concrete operation for the one bound pair,
/// the bearer scheme, and the problem schema, and nothing else.
#[test]
fn the_minimal_fixture_project_compiles() {
    let (root, project) = copied_tree(&minimal_dir());
    let (document, bytes) = compile(&project, &[]);

    let output = root.path().join("project/generated/openapi.json");
    assert_eq!(
        std::fs::read(&output).unwrap(),
        bytes,
        "the default output is <project-dir>/generated/openapi.json"
    );
    assert_eq!(document["openapi"], "3.1.0");
    assert_eq!(
        document["info"],
        json!({"title": "case-deployment", "version": "1"})
    );

    // One concrete authored operation for the one bound (operation, record
    // type) pair, beside the protected system contract route. The record
    // type is substituted into the authored path, so no template placeholder
    // remains.
    let paths = document["paths"].as_object().expect("paths");
    assert_eq!(paths.len(), 2, "{paths:?}");
    assert!(paths.contains_key(registry_adapter::engine::effective_contract::WELL_KNOWN_PATH));
    let operation = &document["paths"]["/v2/cases/case"]["get"];
    assert_eq!(operation["operationId"], "cases-get.case");
    assert_contract_pin(&operation["parameters"]);
    assert_eq!(operation["security"], json!([{"bearerAuth": []}]));
    assert_eq!(
        operation["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
            ["record"]["properties"]["national_id"],
        json!({"type": "string"})
    );

    // The profile's problem envelope becomes the shared problem schema.
    assert_eq!(
        document["components"]["schemas"]["Problem"],
        json!({
            "type": "object",
            "properties": {"code": {"type": "string"}},
            "required": ["code"],
            "additionalProperties": false,
        })
    );
    assert_eq!(
        document["components"]["securitySchemes"]["bearerAuth"],
        json!({"type": "http", "scheme": "bearer", "bearerFormat": "JWT"})
    );
}

/// The profile's problems list becomes the error responses of every
/// operation. The first problem at each status describes the shared problem
/// schema response. Two problems share 502. The facade problem defaults to
/// 500 and also describes the fixed 400 and 403 call context refusals.
#[test]
fn error_responses_come_from_the_profile_problems_list() {
    let (root, project) = copied_tree(&minimal_dir());
    let (document, _) = compile(&project, &[]);
    let _ = root;

    let responses = &document["paths"]["/v2/cases/case"]["get"]["responses"];
    let keys: Vec<&str> = responses
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["200", "400", "403", "412", "422", "500", "502", "503"]
    );
    assert_eq!(
        responses["200"]["description"],
        "The operation's response envelope for the bound record type."
    );
    for (status, description) in [
        ("400", "the facade refused the call"),
        ("403", "the facade refused the call"),
        ("422", "the request or its mapping was refused"),
        ("500", "the facade refused the call"),
        ("502", "the source could not be reached"),
    ] {
        assert_eq!(responses[status]["description"], description);
        assert_eq!(
            responses[status]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/Problem"
        );
    }
    assert_eq!(
        responses["412"]["content"]["application/problem+json"]["schema"]["$ref"],
        "#/components/schemas/ContractPreconditionProblem"
    );
    assert_eq!(
        responses["503"]["content"]["application/problem+json"]["schema"]["$ref"],
        "#/components/schemas/ContractUnavailableProblem"
    );

    // Every operation carries the error responses, not only the first.
    for (method, operation) in document["paths"]["/v2/cases/case"].as_object().unwrap() {
        assert!(
            operation["responses"]["502"]["content"]["application/problem+json"]["schema"]
                .get("$ref")
                .is_some(),
            "every operation answers the profile's problems"
        );
        assert_eq!(
            operation["responses"]["412"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ContractPreconditionProblem"
        );
        assert_eq!(
            operation["responses"]["503"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ContractUnavailableProblem"
        );
        if method == "get" {
            assert_contract_pin(&operation["parameters"]);
        } else {
            assert_write_headers(&operation["parameters"]);
        }
    }
}

/// The document is pretty-printed with sorted keys and a trailing
/// newline, so its diff is the contract review, and two runs over the
/// same project give identical bytes.
#[test]
fn two_runs_are_byte_identical_and_pretty_sorted() {
    let (root, project) = copied_tree(&minimal_dir());
    let (_, first) = compile(&project, &[]);
    let (_, second) = compile(
        &project,
        &["--output", root.path().join("again.json").to_str().unwrap()],
    );
    assert_eq!(first, second, "two runs give identical bytes");

    let text = String::from_utf8(first).unwrap();
    assert!(text.ends_with("}\n"), "the document ends with a newline");
    assert!(text.contains("\n  \"openapi\""), "two-space indent");
    let document: Value = serde_json::from_str(&text).unwrap();
    let keys: Vec<&str> = document
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(keys, sorted, "keys are written in sorted order");
    // Round-tripping through a sorted-map parser is byte-stable: the
    // text form itself is the canonical one.
    assert_eq!(
        serde_json::to_string_pretty(&document).unwrap() + "\n",
        text
    );
}

/// `--check` passes on identical bytes and refuses on a one-byte change.
#[test]
fn check_refuses_a_one_byte_change() {
    let (root, project) = copied_tree(&minimal_dir());
    let (_, bytes) = compile(&project, &[]);
    let (exit, report, _) = run_json(&["compile", &project, "--check"]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["check"], json!(true));

    let output = root.path().join("project/generated/openapi.json");
    let mut drifted = bytes.clone();
    let last = drifted.len() - 2;
    drifted[last] = b' ';
    std::fs::write(&output, drifted).unwrap();
    let (exit, report, _) = run_json(&["compile", &project, "--check"]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["diagnostics"][0]["code"], "adapterctl.compile.drift");

    // A missing file counts as drift, like the schemas gate.
    std::fs::remove_file(&output).unwrap();
    let (exit, report, _) = run_json(&["compile", &project, "--check"]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert_eq!(report["diagnostics"][0]["code"], "adapterctl.compile.drift");
}

/// A project a workspace check refuses is not compiled: the reader's and
/// the pure checks' findings refuse the run and nothing is written.
#[test]
fn a_refused_project_writes_nothing() {
    let (root, project) = copied_tree(&minimal_dir());
    let text = std::fs::read_to_string(&project).unwrap();
    std::fs::write(
        &project,
        text.replace("recordType: case", "recordType: ghost"),
    )
    .unwrap();
    let (exit, report, _) = run_json(&["compile", &project]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert_eq!(report["status"], "domain-refusal");
    assert!(report["diagnostics"]
        .as_array()
        .is_some_and(|findings| !findings.is_empty()));
    assert!(
        !root.path().join("project/generated/openapi.json").exists(),
        "a refused project writes no document"
    );
}

/// A profile operation no binding binds emits no path (the contract
/// holds only bound operations).
#[test]
fn an_unbound_profile_operation_emits_no_path() {
    let (root, project) = copied_tree(&minimal_dir());
    let text = std::fs::read_to_string(&project).unwrap();
    let unbound = text.replace("recordType: case", "recordType: case\n    x-remove: true");
    std::fs::write(&project, unbound).unwrap();
    // Removing the binding by hand: drop the whole bindings entry.
    let text = std::fs::read_to_string(&project).unwrap();
    let start = text.find("bindings:").expect("the bindings block");
    let end = text.find("accessProfiles:").expect("the access profiles");
    std::fs::write(&project, format!("{}{}", &text[..start], &text[end..])).unwrap();
    let (document, _) = compile(&project, &[]);
    let paths = document["paths"].as_object().expect("paths");
    assert_eq!(paths.len(), 1, "only the protected system route remains");
    assert!(paths.contains_key(registry_adapter::engine::effective_contract::WELL_KNOWN_PATH));
    assert!(paths.get("/v2/cases/case").is_none());
    let _ = root;
}

/// The maintained example compiles under breg-records: concrete person
/// paths, pagination parameters with the profile's names and bounds, the
/// request body on the write, unbound write operations absent, and the
/// parameterized parts typed as strings, never the stand-in consts.
#[test]
fn the_maintained_example_compiles_under_breg_records() {
    let (root, project) = copied_tree(example_project().parent().unwrap());
    let profile = example_profile().to_str().unwrap().to_owned();
    let pack = example_pack().to_str().unwrap().to_owned();
    let (document, _) = compile(&project, &["--profile", &profile, "--pack", &pack]);
    let _ = root;

    let paths = document["paths"].as_object().expect("paths");
    // `/v1/records/person` carries search (get) and create (post);
    // `/v1/records/person/{recordId}` carries get.
    assert_eq!(paths.len(), 3, "{paths:?}");
    assert!(paths.contains_key(registry_adapter::engine::effective_contract::WELL_KNOWN_PATH));
    let search = &document["paths"]["/v1/records/person"]["get"];
    assert_eq!(search["operationId"], "records-search.person");
    assert!(search.get("x-registry-adapter-readOnly").is_none());
    assert_eq!(
        query_parameter_names(&search["parameters"]),
        ["cursor", "limit"],
        "the profile's cursor and page-size names are the only query parameters"
    );
    assert_eq!(
        search["parameters"][1]["schema"],
        json!({"type": "integer", "minimum": 1, "maximum": 1000})
    );
    assert_contract_pin(&search["parameters"]);

    let get = &document["paths"]["/v1/records/person/{recordId}"]["get"];
    assert_eq!(get["operationId"], "records-get.person");
    let path_parameters = get["parameters"]
        .as_array()
        .expect("parameters")
        .iter()
        .filter(|parameter| parameter["in"] == "path")
        .collect::<Vec<_>>();
    assert_eq!(
        path_parameters,
        [&json!({
            "name": "recordId",
            "in": "path",
            "required": true,
            "schema": {"type": "string"},
        })]
    );
    assert_contract_pin(&get["parameters"]);

    let create = &document["paths"]["/v1/records/person"]["post"];
    assert_eq!(create["operationId"], "records-create.person");
    assert!(create.get("x-registry-adapter-readOnly").is_none());
    assert_write_headers(&create["parameters"]);
    assert_eq!(
        create["responses"]["404"]["content"]["application/problem+json"]["schema"]["$ref"],
        "#/components/schemas/Problem"
    );
    assert_eq!(
        create["responses"]["503"]["content"]["application/problem+json"]["schema"],
        json!({
            "anyOf": [
                {"$ref": "#/components/schemas/Problem"},
                {"$ref": "#/components/schemas/ContractUnavailableProblem"},
            ]
        })
    );
    assert_eq!(
        create["requestBody"]["content"]["application/json"]["schema"]["properties"]["data"]
            ["properties"]["domainData"]["properties"]["org_unit"],
        json!({"type": "string"})
    );
    assert_eq!(
        create["requestBody"]["content"]["application/json"]["schema"]["properties"]["data"]
            ["properties"]["recordId"],
        json!({"type": "string"})
    );
    assert_eq!(
        create["requestBody"]["content"]["application/json"]["schema"]["properties"]["data"]
            ["required"],
        json!(["domainData", "recordId"])
    );
    assert_eq!(create["requestBody"]["required"], json!(true));
    // records-create declares successStatus 201 (BReg parity): the write
    // answers 201, and no uniform 200 shadows it.
    assert!(
        create["responses"].get("201").is_some(),
        "the declared success status answers: {}",
        create["responses"]
    );
    assert!(create["responses"].get("200").is_none());

    let update = &document["paths"]["/v1/records/person/{recordId}"]["put"];
    assert_eq!(update["operationId"], "records-update.person");
    assert_write_headers(&update["parameters"]);
    assert_eq!(
        update["requestBody"]["content"]["application/json"]["schema"],
        create["requestBody"]["content"]["application/json"]["schema"]
    );

    // Partial update remains unbound and unserved.
    for (path, item) in paths {
        for method in item.as_object().unwrap().keys() {
            let id = item[method]["operationId"].as_str().unwrap();
            assert!(
                !id.starts_with("records-patch."),
                "{path} {method} carries an unbound operation"
            );
        }
        let _ = path;
    }

    // A parameterized part is a deployment value the contract cannot
    // know: the schema types it as a string, never the stand-in const.
    let meta = &document["paths"]["/v1/records/person/{recordId}"]["get"]["responses"]["200"]
        ["content"]["application/json"]["schema"]["properties"]["meta"]["properties"];
    assert_eq!(meta["registryId"], json!({"type": "string"}));
    assert_eq!(meta["datasetId"], json!({"type": "string"}));
    assert_eq!(meta["recordTypeId"], json!({"type": "string"}));
}

/// The breg-records envelope matches the `registry-record` serialization
/// goldens at the envelope level: a single response and a collection
/// response serialize to exactly the members the compiled schemas
/// declare, with the same scalar shapes.
#[test]
fn breg_records_envelopes_match_registry_record_goldens() {
    let (root, project) = copied_tree(example_project().parent().unwrap());
    let profile = example_profile().to_str().unwrap().to_owned();
    let pack = example_pack().to_str().unwrap().to_owned();
    let (document, _) = compile(&project, &["--profile", &profile, "--pack", &pack]);
    let _ = root;

    let record = RegistryRecord {
        record_id: "r-1".to_owned(),
        revision_id: "1".to_owned(),
        domain_data: BTreeMap::from([
            ("org_unit".to_owned(), json!("OqVpUaAYv2B")),
            ("tracked_entity_type".to_owned(), json!("person")),
            ("created_at".to_owned(), json!("2026-01-05T10:00:00.000")),
            ("updated_at".to_owned(), json!("2026-02-11T09:30:00.000")),
        ]),
        extensions: BTreeMap::new(),
    };
    let meta = RegistryRecordMeta {
        registry_id: "registry.example".to_owned(),
        dataset_id: "directory".to_owned(),
        record_type_id: "person".to_owned(),
        extensions: BTreeMap::new(),
    };
    let single: Value = serde_json::to_value(RegistryRecordSingleResponse {
        json_ld_context: None,
        data: record.clone(),
        meta: meta.clone(),
        extensions: BTreeMap::new(),
    })
    .unwrap();
    let collection: Value = serde_json::to_value(RegistryRecordCollectionResponse {
        json_ld_context: None,
        items: vec![record],
        page_info: RegistryRecordPageInfo {
            next_cursor: Some("cursor".to_owned()),
            extensions: BTreeMap::new(),
        },
        meta,
        extensions: BTreeMap::new(),
    })
    .unwrap();

    let schema_of = |operation: &str| {
        let mut found = Vec::new();
        for item in document["paths"].as_object().unwrap().values() {
            for op in item.as_object().unwrap().values() {
                if op["operationId"].as_str() == Some(operation) {
                    found.push(
                        op["responses"]["200"]["content"]["application/json"]["schema"].clone(),
                    );
                }
            }
        }
        assert_eq!(found.len(), 1, "one concrete {operation} operation");
        found.remove(0)
    };
    let single_schema = schema_of("records-get.person");
    let collection_schema = schema_of("records-search.person");

    // The golden's envelope members are exactly the schema's, and the
    // shared scalars carry the same shapes.
    let single_keys = |value: &Value| {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort_unstable();
        keys
    };
    assert_eq!(
        single_keys(&single_schema["properties"]),
        single_keys(&single),
        "a single response's members are the compiled schema's"
    );
    assert_eq!(
        single_keys(&collection_schema["properties"]),
        single_keys(&collection),
        "a collection response's members are the compiled schema's"
    );
    assert_eq!(
        collection_schema["properties"]["pageInfo"]["properties"]["nextCursor"],
        json!({"type": "string"})
    );
    let schema_meta = &collection_schema["properties"]["meta"]["properties"];
    let golden_meta = single["meta"].as_object().unwrap();
    for key in ["registryId", "datasetId", "recordTypeId"] {
        assert_eq!(schema_meta[key], json!({"type": "string"}));
        assert!(golden_meta[key].is_string());
    }
}

/// The compiled document keeps the shape of BReg's generated per-package
/// OpenAPI: the same version, the same bearer scheme, and likewise
/// concrete per-record-type paths.
#[test]
fn the_document_keeps_the_breg_generated_shape() {
    let breg_path = repo_root().join("products/breg/generated/minimal/generated/openapi.json");
    let breg: Value = serde_json::from_slice(&std::fs::read(&breg_path).unwrap()).unwrap();

    let (root, project) = copied_tree(example_project().parent().unwrap());
    let profile = example_profile().to_str().unwrap().to_owned();
    let pack = example_pack().to_str().unwrap().to_owned();
    let (document, _) = compile(&project, &["--profile", &profile, "--pack", &pack]);
    let _ = root;

    assert_eq!(document["openapi"], breg["openapi"]);
    assert_eq!(
        document["components"]["securitySchemes"],
        json!({"bearerAuth": breg["components"]["securitySchemes"]["bearerAuth"]}),
        "the facade publishes the bearer scheme BReg serves on record routes"
    );
    // BReg enumerates concrete record paths (`/v1/records/contacts`); the
    // adapter's paths are concrete the same way, with no `{type}`
    // template left for the record-type slot.
    assert!(breg["paths"]
        .as_object()
        .unwrap()
        .keys()
        .any(|path| path.starts_with("/v1/records/")));
    for path in document["paths"].as_object().unwrap().keys() {
        assert!(
            !path.contains("{type}"),
            "the record-type slot is concrete: {path}"
        );
    }
}

/// A second profile over its own pack compiles with its own paths,
/// envelope, and pagination names, proving the target API is
/// configuration.
#[test]
fn the_case_api_corpus_base_compiles_with_foreign_names() {
    let corpus = repo_root().join("products/adapter/fixtures/corpus/base");
    let (root, project) = copied_tree(&corpus);
    let (document, _) = compile(&project, &[]);
    let _ = root;

    let get = &document["paths"]["/v2/cases/case/{case_id}"]["get"];
    assert_eq!(get["operationId"], "cases-get.case");
    assert_eq!(
        get["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["case"]
            ["properties"]["case_type"],
        json!({"type": "string"})
    );
}

/// The second-target-profile experiment compiles: a third convention set
/// (FHIR paths, Bundle envelope, `_page_token` and `_count`) over its own
/// project.
#[test]
fn the_second_target_experiment_compiles() {
    let experiment =
        repo_root().join("products/adapter/fixtures/source-shapes/second-target-profile");
    let (root, project) = copied_tree(&experiment);
    let (document, _) = compile(&project, &[]);
    let _ = root;

    let search = &document["paths"]["/fhir/household"]["get"];
    assert_eq!(search["operationId"], "fhir-search-type.household");
    let get = &document["paths"]["/fhir/household/{record_id}"]["get"];
    assert!(get["parameters"].as_array().unwrap().iter().any(|item| {
        item["in"] == "path" && item["name"] == "record_id" && item["required"] == true
    }));
    assert_eq!(
        query_parameter_names(&search["parameters"]),
        ["_count", "_page_token"]
    );
    assert_contract_pin(&search["parameters"]);
    let count = &search["parameters"][0];
    assert_eq!(
        count["schema"],
        json!({"type": "integer", "minimum": 1, "maximum": 500})
    );
    assert_eq!(
        search["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
            ["resourceType"],
        json!({"type": "string", "const": "Bundle"})
    );
}

/// The graphql-cursor-source experiment compiles as the profile's read-only
/// POST. Its closed request body carries required typed filters and optional
/// typed pagination members; the only HTTP parameter is the contract pin.
#[test]
fn the_graphql_experiment_exposes_its_closed_post_request_body() {
    let experiment =
        repo_root().join("products/adapter/fixtures/source-shapes/graphql-cursor-source");
    let (root, project) = copied_tree(&experiment);
    // The experiment pins the shared case-api profile, which sits outside
    // its tree.
    let profile = repo_root()
        .join("products/adapter/profiles/case-api/profile.yaml")
        .to_str()
        .unwrap()
        .to_owned();
    let (document, _) = compile(&project, &["--profile", &profile]);
    let _ = root;

    assert!(document["paths"]["/v2/cases/benefit_case"]
        .get("get")
        .is_none());
    let search = &document["paths"]["/v2/cases/benefit_case"]["post"];
    assert_eq!(search["operationId"], "cases-find.benefit_case");
    assert_eq!(search["x-registry-adapter-readOnly"], json!(true));
    assert!(query_parameter_names(&search["parameters"]).is_empty());
    assert_contract_pin(&search["parameters"]);
    assert_eq!(search["requestBody"]["required"], true);
    let body = &search["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(body["additionalProperties"], false);
    assert_eq!(body["required"], json!(["query"]));
    assert_eq!(body["properties"]["maxResults"], json!({"type": "integer"}));
    assert_eq!(
        body["properties"]["pageStateToken"],
        json!({"type": "string"})
    );
    let filters = &body["properties"]["query"];
    assert_eq!(filters["additionalProperties"], false);
    assert_eq!(filters["required"], json!(["status"]));
    assert_eq!(filters["properties"]["status"], json!({"type": "string"}));
}

/// Two bindings whose concrete paths collide refuse the compile with the
/// collision diagnostic.
#[test]
fn colliding_concrete_paths_refuse() {
    let (root, project) = copied_tree(&minimal_dir());
    let text = std::fs::read_to_string(&project).unwrap();
    // A second binding of the same operation and record type under
    // another id: the same concrete path twice.
    let colliding = text.replace(
        "bindings:\n  - id: find-cases",
        "bindings:\n  - id: find-cases-again\n    operation: cases-get\n    recordType: case\n    route: fetchCases\n    maximumUpstreamCalls: 5\n  - id: find-cases",
    );
    std::fs::write(&project, colliding).unwrap();
    let (exit, report, _) = run_json(&["compile", &project]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "adapterctl.compile.path-collision"
    );
    assert!(
        !root.path().join("project/generated/openapi.json").exists(),
        "a colliding project writes no document"
    );
}

fn copied_breg_govstack(write_only: bool) -> (tempfile::TempDir, String, String) {
    let example = repo_root().join("products/adapter/examples/breg-govstack");
    let (root, project) = copied_tree(&example);
    if write_only {
        let mut text = std::fs::read_to_string(&project).unwrap();
        let start = text.find("consultation:\n").expect("Consultation block");
        let end = text.find("write:\n").expect("Write block");
        text.replace_range(start..end, "");
        text = text
            .replace(
                "    - recordType: contacts\n      create:",
                "    - recordType: contacts\n      registry: https://registry.example/registries/contacts\n      view: contact-public\n      readDataSchema: contact-public\n      create:",
            )
            .replace("id: contacts-retrieve\n    operation: retrieve", "id: contacts-writable-read\n    operation: writable-read")
            .replace(
                "  contacts-retrieve:\n    script:",
                "  contacts-writable-read:\n    script:",
            )
            .replace("operations: [retrieve]", "operations: [writable-read]");
        std::fs::write(&project, text).unwrap();
    }
    let pack = repo_root()
        .join("products/adapter/packs/breg-records/pack.yaml")
        .to_str()
        .unwrap()
        .to_owned();
    (root, project, pack)
}

fn compile_breg_govstack(write_only: bool) -> Value {
    let (_root, project, pack) = copied_breg_govstack(write_only);
    compile(&project, &["--pack", &pack]).0
}

fn assert_check_compile_refused(project: &str, pack: &str, code: &str) {
    let (check_exit, check_report, check_stderr) = run_json(&["check", project, "--pack", pack]);
    assert_eq!(check_exit, ExitCode::from(1), "{check_report}");
    assert!(check_stderr.is_empty());
    assert_eq!(check_report["diagnostics"][0]["code"], code);

    let output = Path::new(project)
        .parent()
        .expect("project directory")
        .join("refused-openapi.json");
    let (compile_exit, compile_report, compile_stderr) = run_json(&[
        "compile",
        project,
        "--pack",
        pack,
        "--output",
        output.to_str().expect("output path"),
    ]);
    assert_eq!(compile_exit, ExitCode::from(1), "{compile_report}");
    assert!(compile_stderr.is_empty());
    assert_eq!(compile_report["diagnostics"][0]["code"], code);
    assert!(
        !output.exists(),
        "a refused transform writes no compiled contract"
    );
}

fn assert_fixed_transform_refused(project: &str, pack: &str) {
    assert_check_compile_refused(project, pack, "adapter.project.transform-uncompilable");
}

fn replace_project(project: &str, from: &str, to: &str) {
    let text = std::fs::read_to_string(project).unwrap();
    assert_eq!(text.matches(from).count(), 1, "one exact mutation site");
    std::fs::write(project, text.replace(from, to)).unwrap();
}

fn copied_and_repinned_breg_pack(
    root: &tempfile::TempDir,
    project: &str,
    mutate: impl FnOnce(&Path),
) -> String {
    let source = repo_root().join("products/adapter/packs/breg-records");
    let copy = root.path().join("breg-records");
    copy_fs(&source, &copy);
    let pack = copy.join("pack.yaml");
    let original_digest =
        registry_platform_config::sha256_uri(&std::fs::read(source.join("pack.yaml")).unwrap());
    mutate(&pack);
    let changed_digest = registry_platform_config::sha256_uri(&std::fs::read(&pack).unwrap());
    replace_project(project, &original_digest, &changed_digest);
    pack.to_str().unwrap().to_owned()
}

fn assert_fixed_write_contract(document: &Value) {
    let create = &document["paths"]["/v1/collections/contacts/records"]["post"];
    assert_eq!(
        create["responses"]["201"]["description"],
        "The Record was authoritatively created."
    );
    assert!(create["responses"].get("202").is_none());
    assert!(create["responses"].get("422").is_some());
    assert!(create["responses"].get("502").is_some());

    let update = &document["paths"]["/v1/collections/contacts/records/{recordId}"]["patch"];
    assert_eq!(
        update["responses"]["204"]["description"],
        "The Record was authoritatively updated."
    );
    assert!(update["responses"].get("412").is_some());
    assert!(update["responses"].get("428").is_some());
}

#[test]
fn the_real_unified_breg_govstack_project_compiles_create_and_update() {
    assert_fixed_write_contract(&compile_breg_govstack(false));
}

#[test]
fn the_real_write_only_breg_govstack_project_uses_the_fixed_target() {
    let document = compile_breg_govstack(true);
    assert_fixed_write_contract(&document);
    let path = &document["paths"]["/v1/collections/contacts/records/{recordId}"];
    let retrieve = &path["get"];
    assert_eq!(retrieve["operationId"], "retrieveContacts");
    assert_eq!(
        retrieve["responses"]["200"]["headers"]["ETag"]["required"],
        true
    );
    assert_eq!(
        retrieve["responses"]["200"]["headers"]["ETag"]["schema"]["pattern"],
        r#"^"[\x21\x23-\x7E]{1,256}"$"#
    );
    assert_eq!(
        retrieve["x-govstack-digital-registries"],
        json!({
            "registry": "https://registry.example/registries/contacts",
            "collection": "contacts",
            "capability": "retrieve",
            "view": "contact-public"
        })
    );
    assert_eq!(
        retrieve["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["data"]
            ["$ref"],
        "#/components/schemas/contact-public"
    );
    assert_eq!(
        path["patch"]["x-govstack-digital-registries-write"]["companionRead"]["operationId"],
        retrieve["operationId"]
    );
}

#[test]
fn missing_unified_create_ingress_refuses_check_and_compile() {
    let (_root, project, pack) = copied_breg_govstack(false);
    replace_project(
        &project,
        "entrypoint: create_contact",
        "entrypoint: missing_create",
    );
    assert_fixed_transform_refused(&project, &pack);
}

#[test]
fn missing_write_only_update_ingress_refuses_check_and_compile() {
    let (_root, project, pack) = copied_breg_govstack(true);
    replace_project(
        &project,
        "entrypoint: update_contact",
        "entrypoint: missing_update",
    );
    assert_fixed_transform_refused(&project, &pack);
}

#[test]
fn missing_write_only_companion_projection_refuses_check_and_compile() {
    let (_root, project, pack) = copied_breg_govstack(true);
    replace_project(
        &project,
        "entrypoint: public_contact",
        "entrypoint: missing_public",
    );
    assert_fixed_transform_refused(&project, &pack);
}

#[test]
fn a_valid_write_only_create_project_still_checks_and_compiles() {
    let (_root, project, pack) = copied_breg_govstack(true);
    for (from, to) in [
        (
            "      update:\n        inputSchema: contact-update\n",
            "",
        ),
        (
            "  - routeTemplate: read-record\n    routeId: breg-contact-read\n    parameters:\n      record-route: contacts\n      access-profile: directory-editor\n",
            "",
        ),
        (
            "  - routeTemplate: update-record\n    routeId: breg-contact-update\n    parameters:\n      record-route: contacts\n      access-profile: directory-editor\n",
            "",
        ),
        (
            "  - id: contacts-writable-read\n    operation: writable-read\n    recordType: contacts\n    route: breg-contact-read\n",
            "",
        ),
        (
            "  - id: contacts-update\n    operation: update\n    recordType: contacts\n    route: breg-contact-update\n",
            "",
        ),
        (
            "  contacts-writable-read:\n    script: contact-transform\n    entrypoint: public_contact\n",
            "",
        ),
        (
            "  contacts-update:\n    script: contact-transform\n    entrypoint: update_contact\n",
            "",
        ),
        (
            "  - id: records-reader\n    scopes: [records.read]\n    operations: [writable-read]\n    recordTypes: [contacts]\n",
            "",
        ),
        ("operations: [create, update]", "operations: [create]"),
    ] {
        replace_project(&project, from, to);
    }

    let (check_exit, check_report, check_stderr) = run_json(&["check", &project, "--pack", &pack]);
    assert_eq!(check_exit, ExitCode::SUCCESS, "{check_report}");
    assert!(check_stderr.is_empty());
    let document = compile(&project, &["--pack", &pack]).0;
    assert!(document["paths"]["/v1/collections/contacts/records"]
        .get("post")
        .is_some());
    assert!(
        document["paths"]["/v1/collections/contacts/records/{recordId}"]
            .get("patch")
            .is_none()
    );
}

#[test]
fn a_writable_read_binding_no_update_names_refuses_check_and_compile() {
    let (_root, project, pack) = copied_breg_govstack(true);
    for (from, to) in [
        (
            "      update:\n        inputSchema: contact-update\n",
            "",
        ),
        (
            "  - routeTemplate: update-record\n    routeId: breg-contact-update\n    parameters:\n      record-route: contacts\n      access-profile: directory-editor\n",
            "",
        ),
        (
            "  - id: contacts-update\n    operation: update\n    recordType: contacts\n    route: breg-contact-update\n",
            "",
        ),
        (
            "  contacts-update:\n    script: contact-transform\n    entrypoint: update_contact\n",
            "",
        ),
        ("operations: [create, update]", "operations: [create]"),
    ] {
        replace_project(&project, from, to);
    }

    assert_check_compile_refused(&project, &pack, "adapter.project.write-binding-invalid");
    let (_, report, _) = run_json(&["check", &project, "--pack", &pack]);
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/bindings/0", "{report}");
    assert!(
        diagnostic["message"]
            .as_str()
            .is_some_and(|message| message.contains("`contacts-writable-read`")),
        "{report}"
    );
}

#[test]
fn an_extra_native_create_step_refuses_check_and_compile() {
    let (root, project, _pack) = copied_breg_govstack(false);
    let pack = copied_and_repinned_breg_pack(&root, &project, |pack| {
        let text = std::fs::read_to_string(pack).unwrap();
        let marker = "          steps:\n            - setBody:\n                rhai:\n                  file: scripts/batch-request.rhai\n                  entrypoint: create_batch";
        assert_eq!(text.matches(marker).count(), 1);
        let changed = text.replace(
            marker,
            "          steps:\n            - setHeader:\n                name: x-attempt\n                value: {constant: attempt}\n            - setBody:\n                rhai:\n                  file: scripts/batch-request.rhai\n                  entrypoint: create_batch",
        );
        std::fs::write(pack, changed).unwrap();
    });

    assert_check_compile_refused(&project, &pack, "adapter.project.write-binding-invalid");
}

#[test]
fn a_write_only_companion_with_extra_source_input_refuses_check_and_compile() {
    let (root, project, _pack) = copied_breg_govstack(true);
    let pack = copied_and_repinned_breg_pack(&root, &project, |pack| {
        let text = std::fs::read_to_string(pack).unwrap();
        let marker = "      type: read-one\n      inputs: [record-id]";
        assert_eq!(text.matches(marker).count(), 1);
        std::fs::write(
            pack,
            text.replace(
                marker,
                "      type: read-one\n      inputs: [record-id, tenant-id]",
            ),
        )
        .unwrap();
    });

    assert_check_compile_refused(
        &project,
        &pack,
        "adapter.project.consultation-input-incompatible",
    );
}

/// Rewrite a maintained example's short form into the explicit form an
/// implementer could still write: each `(from, to)` must match the stated
/// number of times, and every binding `route:` line gains the explicit
/// default budget.
fn expanded_example(text: &str, replacements: &[(&str, &str, usize)]) -> String {
    let mut text = text.to_owned();
    for (from, to, count) in replacements {
        assert_eq!(text.matches(from).count(), *count, "{from}");
        text = text.replace(from, to);
    }
    let mut budgets = 0;
    let lines = text
        .lines()
        .flat_map(|line| {
            if line.starts_with("    route: ") {
                budgets += 1;
                vec![line.to_owned(), "    maximumUpstreamCalls: 4".to_owned()]
            } else {
                vec![line.to_owned()]
            }
        })
        .collect::<Vec<_>>();
    assert!(budgets > 0, "the example declares bindings");
    assert!(
        !text.contains("maximumUpstreamCalls"),
        "the example is short"
    );
    lines.join("\n") + "\n"
}

/// The short and explicit forms of one maintained example compile to the
/// same document, byte for byte.
fn assert_short_form_compiles_as_explicit(
    example: &str,
    replacements: &[(&str, &str, usize)],
    extra: &[&str],
) {
    let directory = repo_root().join("products/adapter/examples").join(example);
    let (_short_root, short) = copied_tree(&directory);
    let (_explicit_root, explicit) = copied_tree(&directory);
    let text = std::fs::read_to_string(&short).unwrap();
    std::fs::write(&explicit, expanded_example(&text, replacements)).unwrap();

    let (_, short_bytes) = compile(&short, extra);
    let (_, explicit_bytes) = compile(&explicit, extra);
    assert_eq!(
        String::from_utf8(short_bytes).unwrap(),
        String::from_utf8(explicit_bytes).unwrap()
    );
}

#[test]
fn the_short_dhis2_consultation_example_compiles_as_its_explicit_form() {
    let pack = repo_root()
        .join("products/adapter/packs/dhis2-tracker/pack.yaml")
        .to_str()
        .unwrap()
        .to_owned();
    assert_short_form_compiles_as_explicit(
        "dhis2-consultation",
        &[
            (
                "      dataSchema: person-public\n      transform:\n        script: person-public\n        entrypoint: project_person_public\n",
                "      view: person-public\n      dataSchema: person-public\n",
                1,
            ),
            (
                "      dataSchema: person-summary\n      transform:\n        script: person-summary\n        entrypoint: project_person_summary\n",
                "      view: person-summary\n      dataSchema: person-summary\n",
                1,
            ),
            (
                "templatedRoutes:\n",
                "recordTypes:\n  - name: people\n    fields: []\n  - name: people-summary\n    fields: []\ntemplatedRoutes:\n",
                1,
            ),
            (
                "accessProfiles:\n",
                "bindingTransforms:\n  people-retrieve:\n    script: person-public\n    entrypoint: project_person_public\n  people-lookup:\n    script: person-public\n    entrypoint: project_person_public\n  people-list:\n    script: person-public\n    entrypoint: project_person_public\n  people-search:\n    script: person-public\n    entrypoint: project_person_public\n  people-summary-retrieve:\n    script: person-summary\n    entrypoint: project_person_summary\n  people-summary-lookup:\n    script: person-summary\n    entrypoint: project_person_summary\n  people-summary-list:\n    script: person-summary\n    entrypoint: project_person_summary\n  people-summary-search:\n    script: person-summary\n    entrypoint: project_person_summary\naccessProfiles:\n",
                1,
            ),
        ],
        &["--pack", &pack],
    );
}

#[test]
fn the_short_breg_govstack_example_compiles_as_its_explicit_form() {
    let pack = repo_root()
        .join("products/adapter/packs/breg-records/pack.yaml")
        .to_str()
        .unwrap()
        .to_owned();
    assert_short_form_compiles_as_explicit(
        "breg-govstack",
        &[
            (
                "      dataSchema: contact-public\n",
                "      view: contact-public\n      dataSchema: contact-public\n",
                1,
            ),
            (
                "        inputSchema: contact-update\n",
                "        inputSchema: contact-update\n        companionRead: contacts-retrieve\n",
                1,
            ),
            (
                "templatedRoutes:\n",
                "recordTypes:\n  - name: contacts\n    fields: []\ntemplatedRoutes:\n",
                1,
            ),
        ],
        &["--pack", &pack],
    );
}
