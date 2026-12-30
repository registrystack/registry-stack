// SPDX-License-Identifier: Apache-2.0
//! One JSON document over the same executable as stdio and Workspace v1.

#[path = "support/authoring.rs"]
mod authoring;

use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_registry-language-server");
const PROTOCOL: &str = "registry-authoring/v1";

fn run(root: &Path, args: &[&str], input: &Value, success: bool) -> Value {
    let mut child = authoring::isolated_server()
        .args(args)
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes());
    let output = child.wait_with_output().unwrap();
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(output.status.success(), success, "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        wire_schema().is_valid(&result),
        "wire schema mismatch: {:?}",
        result.as_object().unwrap().keys()
    );
    assert_eq!(result["protocol"], PROTOCOL);
    assert_eq!(result["build"], env!("CARGO_PKG_VERSION"));
    result
}

#[test]
fn discovery_is_offline_and_preserves_the_existing_cli() {
    let empty = tempfile::tempdir().unwrap();
    let result = run(
        empty.path(),
        &["--authoring-capabilities"],
        &Value::Null,
        true,
    );
    for operation in [
        "definition",
        "references",
        "completion",
        "hover",
        "symbols",
        "diagnostics",
        "schema",
    ] {
        assert!(result["operations"]
            .as_array()
            .unwrap()
            .contains(&json!(operation)));
    }
    let schema = result["schemas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["file"] == "registry.yaml")
        .unwrap();
    assert_eq!(
        schema["uri"],
        "https://id.registrystack.org/schemas/breg/project/project.v1.schema.json"
    );
}

#[test]
fn a_standalone_module_offers_only_its_bundled_schema() {
    let root = tempfile::tempdir().unwrap();
    let text =
        "apiVersion: id.registrystack.org/formats/breg/module/v1\nkind: BRegModule\nid: stock\n";
    std::fs::write(root.path().join("module.yaml"), text).unwrap();
    let request = json!({"protocol":PROTOCOL,"scope":"local","operation":"schema",
        "position":{"file":"module.yaml","line":2,"character":1,"version":0}});
    let disk = run(
        root.path(),
        &["--authoring-query", "module.yaml"],
        &request,
        true,
    );
    assert_eq!(disk["coverage"]["status"], "complete", "{disk}");
    assert_eq!(disk["facts"][0]["property"], "id");
    assert_eq!(disk["enabled"], json!(["schema"]));
    let mut file = source("module.yaml", text);
    file["version"] = json!(0);
    let capture = json!({"request":request,"snapshot":{"selection":"module.yaml","basis":"saved","files":[file]}});
    assert_eq!(
        run(root.path(), &["--authoring-snapshot"], &capture, true),
        disk
    );
}

#[test]
fn flow_discovery_matches_the_queries_implemented_for_a_project() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/examples/quote");
    for operation in ["symbols", "diagnostics"] {
        let request = json!({"protocol":PROTOCOL,"scope":"local","operation":operation});
        let result = run(&root, &["--authoring-query", "flow.yaml"], &request, true);
        assert_eq!(result["coverage"]["status"], "partial", "{result}");
        assert!(result["enabled"]
            .as_array()
            .unwrap()
            .contains(&json!(operation)));
        if operation == "symbols" {
            assert!(!result["locations"].as_array().unwrap().is_empty());
        }
    }
}

#[test]
fn unsupported_access_cannot_be_a_complete_empty_result() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/casework/examples/standalone-decision");
    let mut request = json!({"protocol":PROTOCOL,"scope":"local","operation":"definition",
        "position":{"file":"casework.yaml","line":26,"character":3,"version":0}});
    let args = ["--authoring-query", "casework.yaml"];
    let original = run(&root, &args, &request, true);
    assert_eq!(original["target"]["key"], "decision");
    assert!(!original["enabled"]
        .as_array()
        .unwrap()
        .contains(&json!("access")));
    request["operation"] = json!("access");
    let result = run(&root, &args, &request, true);
    assert_eq!(result["coverage"]["status"], "unavailable", "{result}");
    assert!(result["target"].is_null());
    assert_eq!(result["facts"], json!([]));
}

#[test]
fn service_symbols_include_the_service_and_its_bound_registers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/authoring");
    let request = json!({"protocol":PROTOCOL,"scope":"local","operation":"symbols"});
    let result = run(
        &root,
        &["--authoring-query", "service.yaml"],
        &request,
        true,
    );
    let locations = result["locations"].as_array().unwrap();
    for file in [
        "service.yaml",
        "licences/registry.yaml",
        "archive/registry.yaml",
    ] {
        assert!(locations.iter().any(|site| site["file"] == file), "{file}");
    }
}

#[test]
fn function_targets_resolve_only_in_the_exact_service_binding() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/platform/examples/service-previews/medical-renewal");
    let args = ["--authoring-query", "service.yaml"];
    let mut request = json!({"protocol":PROTOCOL,"scope":"local","operation":"definition",
        "target":{"product":"breg","project":"project/registry.yaml","service":"service.yaml",
                  "instance":"licences","module":null,"container":null,"kind":"register","key":"licences"}});
    for (kind, key, line) in [("action", "renew", 201), ("register", "licences", 10)] {
        request["target"]["kind"] = json!(kind);
        request["target"]["key"] = json!(key);
        let result = run(&root, &args, &request, true);
        assert_eq!(result["target"], request["target"], "{result}");
        assert_eq!(result["locations"][0]["file"], request["target"]["project"]);
        assert_eq!(result["locations"][0]["range"]["start"]["line"], line);
        assert_eq!(result["locations"][0]["target"], request["target"]);
    }
    for (field, value) in [
        ("key", "licence-registry"),
        ("instance", "other"),
        ("module", "other"),
    ] {
        let mut other = request.clone();
        other["target"][field] = json!(value);
        let result = run(&root, &args, &other, true);
        assert_eq!(result["coverage"]["status"], "unavailable", "{result}");
        assert_eq!(result["locations"], json!([]));
    }
}

#[test]
fn incompatible_tools_and_invalid_requests_give_value_free_recovery() {
    let empty = tempfile::tempdir().unwrap();
    let request = json!({"protocol": PROTOCOL,"scope":"local","operation":"symbols"});
    for (field, value, expected) in [
        ("protocol", json!("unknown-private"), "incompatible"),
        (
            "requiredCapabilities",
            json!(["unknown-private"]),
            "incompatible",
        ),
        ("root", json!("/unknown-private"), "invalid"),
        ("executable", json!("unknown-private"), "invalid"),
        (
            "snapshot",
            json!({"selection":"unknown-private"}),
            "invalid",
        ),
    ] {
        let mut invalid = request.clone();
        invalid[field] = value;
        let result = run(empty.path(), &["--authoring-query"], &invalid, false);
        assert_eq!(result["error"]["code"], expected);
        assert!(!result["error"]["recovery"].as_str().unwrap().is_empty());
        assert!(!result.to_string().contains("private"));
    }
}

#[test]
fn resolve_the_selected_register_with_no_node_or_service_runtime() {
    let case: Value = serde_json::from_str(include_str!("fixtures/authoring-v1.json")).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/authoring");
    let args = ["--authoring-query", case["selection"].as_str().unwrap()];
    let result = run(&root, &args, &case["request"], true);
    assert_eq!(result["basis"], "saved");
    assert_eq!(result["target"], case["target"]);
    let matches = result["locations"].as_array().unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["file"], case["target"]["project"]);
    assert_eq!(matches[0]["range"], case["definition"]);
    assert_eq!(matches[0]["provider"], "native");
    let mut request = case["request"].clone();
    request["operation"] = json!("references");
    request["expectedRevision"] = result["revision"].clone();
    let uses = run(&root, &args, &request, true);
    let ranges: Vec<_> = uses["locations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            assert_eq!(item["file"], case["target"]["project"]);
            &item["range"]
        })
        .collect();
    assert_eq!(json!(ranges), case["references"]);
}

fn source(path: &str, text: &str) -> Value {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use sha2::{Digest, Sha256};
    json!({"path":path,"role":"source","contentBase64":STANDARD.encode(text),
        "version":7,"sha256":Sha256::digest(text.as_bytes()).iter().map(|byte|format!("{byte:02x}")).collect::<String>()})
}

#[test]
fn module_impact_follows_shortest_dependency_paths_once_even_in_a_cycle() {
    let root = tempfile::tempdir().unwrap();
    let modules = [
        ("core", "leaf"),
        ("middle", "core"),
        ("other", "core, middle"),
        ("leaf", "middle, other"),
    ];
    let mut files = vec![source(
        "registry.yaml",
        "kind: BRegProject\nmodules: {core: {}, middle: {}, other: {}, leaf: {}}\n",
    )];
    for (name, dependencies) in modules {
        files.push(source(
            &format!("modules/{name}/module.yaml"),
            &format!("kind: BRegModule\nid: {name}\ndependencies: [{dependencies}]\n"),
        ));
    }
    let mut input = json!({
        "request":{"protocol":PROTOCOL,"scope":"local","operation":"impact",
            "position":{"file":"modules/core/module.yaml","line":1,"character":5,"version":7}},
        "snapshot":{"selection":"registry.yaml","basis":"editing","files":files}
    });
    let ask = |input: &Value| run(root.path(), &["--authoring-snapshot"], input, true);
    let result = ask(&input);
    assert_eq!(result["coverage"]["status"], "partial", "{result}");
    let paths = result["facts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|fact| {
            assert_eq!(fact["kind"], "moduleDependency");
            let path = fact["impactPath"].as_array().unwrap();
            assert_eq!(path[0], result["target"]);
            path.iter()
                .map(|id| id["key"].as_str().unwrap())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            vec!["core", "middle"],
            vec!["core", "other"],
            vec!["core", "middle", "leaf"]
        ],
        "{result}"
    );
    let leaf = &result["facts"][2]["impactPath"][2];
    input["request"] =
        json!({"protocol":PROTOCOL,"scope":"local","operation":"definition","target":leaf});
    assert_eq!(
        ask(&input)["locations"][0]["file"],
        "modules/leaf/module.yaml"
    );
}

fn draft() -> Value {
    json!({
        "request":{"protocol":PROTOCOL,"scope":"edit-01","operation":"schema",
                   "position":{"file":"registry.yaml","line":1,"character":0,"version":7}},
        "snapshot":{"selection":"registry.yaml","basis":"editing",
                    "files":[source("registry.yaml",include_str!("fixtures/authoring/licences/registry.yaml"))]}
    })
}

#[test]
fn clean_and_draft_captures_are_versioned_separately_from_content() {
    let root = tempfile::tempdir().unwrap();
    let query = |input: &Value| run(root.path(), &["--authoring-snapshot"], input, true);
    let mut input = draft();
    let edit = query(&input);
    assert_eq!(edit["coverage"]["status"], "complete");
    assert_eq!(edit["basis"], "editing");
    assert_eq!(edit["scope"], "edit-01");
    assert_eq!(edit["position"], input["request"]["position"]);
    assert_eq!(edit["revision"].as_str().unwrap().len(), 64);
    assert_eq!(
        edit["facts"][0]["uri"],
        "https://id.registrystack.org/schemas/breg/project/project.v1.schema.json"
    );
    input["request"]["expectedRevision"] = edit["revision"].clone();
    input["snapshot"]["basis"] = json!("review");
    input["snapshot"]["files"][0]["version"] = json!(8);
    let stale = query(&input);
    assert_eq!(stale["coverage"]["status"], "stale");
    assert_eq!(stale["facts"], json!([]));
    input["request"]["position"]["version"] = json!(8);
    let reviewed = query(&input);
    assert_eq!(reviewed["revision"], edit["revision"]);
    assert_eq!(reviewed["basis"], "review");
    assert_eq!(reviewed["coverage"]["status"], "complete");
    input["snapshot"]["files"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":"plans/example.rhai","role":"absent"}));
    let changed = query(&input);
    assert_ne!(changed["revision"], edit["revision"]);
    assert_eq!(changed["coverage"]["status"], "stale");
    input["request"]
        .as_object_mut()
        .unwrap()
        .remove("expectedRevision");
    input["snapshot"]["files"].as_array_mut().unwrap().reverse();
    assert_eq!(query(&input)["revision"], changed["revision"]);
    input["snapshot"]["files"][0]["role"] = json!("asset");
    assert_ne!(query(&input)["revision"], changed["revision"]);
}

#[test]
fn snapshots_reject_duplicate_paths_bad_bytes_and_invented_authority() {
    let root = tempfile::tempdir().unwrap();
    let mut duplicate = draft();
    let file = duplicate["snapshot"]["files"][0].clone();
    duplicate["snapshot"]["files"]
        .as_array_mut()
        .unwrap()
        .push(file);
    let mut tampered = draft();
    tampered["snapshot"]["files"][0]["sha256"] = json!("0".repeat(64));
    let mut corrupted = draft();
    corrupted["snapshot"]["files"][0]["contentBase64"] = json!("%%%");
    let mut mixed = draft();
    mixed["snapshot"]["files"][0]["role"] = json!("asset");
    let mut authority = draft();
    authority["request"]["grants"] = json!(["private-value"]);
    for invalid in [duplicate, tampered, corrupted, mixed, authority] {
        let out = run(root.path(), &["--authoring-snapshot"], &invalid, false);
        assert_eq!(out["error"]["code"], "invalid");
        assert!(!out.to_string().contains("private-value"));
    }
}

#[test]
fn a_snapshot_cannot_use_disk_or_disclose_unadmitted_sources() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/authoring/licences");
    let mut missing = draft();
    missing["snapshot"]["files"] = json!([]);
    let unavailable = run(&root, &["--authoring-snapshot"], &missing, true);
    assert_eq!(unavailable["coverage"]["status"], "unavailable");
    assert_eq!(unavailable["locations"], json!([]));
    for path in [
        "/outside/private",
        "../other",
        "a/./b",
        "a//b",
        "dir\\win",
        "C:/private",
        ".tool/config",
        "secrets/key.yaml",
        "a/secrets/key.yaml",
    ] {
        let mut invalid = draft();
        invalid["snapshot"]["files"]
            .as_array_mut()
            .unwrap()
            .push(source(path, "private-value"));
        let out = run(&root, &["--authoring-snapshot"], &invalid, false);
        assert!(!out.to_string().contains("private"));
    }
}

#[test]
fn cursor_rejects_the_middle_of_a_surrogate_pair_and_respects_exact_bytes() {
    let root = tempfile::tempdir().unwrap();
    let mut input = draft();
    input["snapshot"]["files"][0] = source("registry.yaml", "\u{feff}# header\r\n# 🌿\r\n");
    input["request"]["position"]["character"] = json!(3);
    let invalid = run(root.path(), &["--authoring-snapshot"], &input, false);
    assert_eq!(invalid["error"]["code"], "invalid");
    input["request"]["position"]["character"] = json!(4);
    let original = run(root.path(), &["--authoring-snapshot"], &input, true);
    input["snapshot"]["files"][0] = source("registry.yaml", "\u{feff}# header\n# 🌿\n");
    let normalized = run(root.path(), &["--authoring-snapshot"], &input, true);
    assert_ne!(original["revision"], normalized["revision"]);
}

#[test]
fn offline_bundle_resolves_only_owned_uris() {
    let root = tempfile::tempdir().unwrap();
    let bundle = run(root.path(), &["--authoring-schemas"], &Value::Null, true);
    let inventory = run(
        root.path(),
        &["--authoring-capabilities"],
        &Value::Null,
        true,
    );
    for product in ["booking", "notifications", "document-generation"] {
        let file = format!("{product}.yaml");
        let format = format!("id.registrystack.org/formats/{product}/project/v1alpha1");
        assert!(
            inventory["schemas"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| {
                    entry["product"] == product
                        && entry["file"] == file
                        && entry["format"] == format
                }),
            "missing project association for {product}"
        );
    }
    for entry in inventory["schemas"].as_array().unwrap() {
        let uri = entry["uri"].as_str().unwrap();
        assert_eq!(bundle["schemas"][uri]["$id"], uri);
        assert_eq!(
            bundle["schemas"][uri]["properties"]["apiVersion"]["const"],
            entry["format"]
        );
    }
    assert_eq!(
        bundle["schemas"].as_object().unwrap().len(),
        inventory["schemas"].as_array().unwrap().len()
    );
}

fn wire_schema() -> &'static jsonschema::JSONSchema {
    static SCHEMA: std::sync::OnceLock<jsonschema::JSONSchema> = std::sync::OnceLock::new();
    SCHEMA.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas/authoring-v1.schema.json");
        let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap()
    })
}

#[test]
fn protocol_schema_covers_each_transport_and_has_closed_requests() {
    let standalone = draft();
    assert!(wire_schema().is_valid(&standalone));
    assert!(wire_schema().is_valid(&standalone["request"]));
    for key in [
        "target",
        "selection",
        "root",
        "bindings",
        "grants",
        "facts",
        "checks",
    ] {
        let mut forged = standalone.clone();
        forged["request"][key] = json!("untrusted");
        assert!(!wire_schema().is_valid(&forged));
    }
    let mut duplicate_selector: Value =
        serde_json::from_str(include_str!("fixtures/authoring-v1.json")).unwrap();
    assert!(wire_schema().is_valid(&duplicate_selector["request"]));
    duplicate_selector["request"]["target"] = duplicate_selector["target"].clone();
    assert!(!wire_schema().is_valid(&duplicate_selector["request"]));
    duplicate_selector["request"]
        .as_object_mut()
        .unwrap()
        .remove("position");
    assert!(wire_schema().is_valid(&duplicate_selector["request"]));
}

#[test]
fn omitted_request_members_have_no_null_alias_or_duplicate_spelling() {
    let root = tempfile::tempdir().unwrap();
    for key in ["target", "expectedRevision"] {
        let mut input = draft();
        input["request"][key] = Value::Null;
        assert!(!wire_schema().is_valid(&input));
        assert_eq!(
            run(root.path(), &["--authoring-snapshot"], &input, false)["error"]["code"],
            "invalid"
        );
    }
    let mut input = draft();
    input["snapshot"]["files"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":"plan.rhai","role":"asset","contentBase64":null}));
    assert!(!wire_schema().is_valid(&input));
    assert_eq!(
        run(root.path(), &["--authoring-snapshot"], &input, false)["error"]["code"],
        "invalid"
    );
}

#[test]
fn authoring_fixture_is_a_compilable_service_declaration() {
    // Check the fixture explicitly. The native query must never invoke the planner.
    use registry_platform_config::service_compiler::{plan, Options};
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/authoring/service.yaml");
    let service = plan(&path, Options::default()).unwrap_or_else(|report| panic!("{report}"));
    assert_eq!(service.service_id().unwrap().as_str(), "search-licences");
    assert_eq!(service.products.len(), 2);
    assert_eq!(service.compiled_functions.len(), 1);
    assert!(service.compiled_functions[0].callers.public);
}

#[test]
fn host_modes_are_exclusive_and_never_accept_a_root_or_an_executable() {
    let empty = tempfile::tempdir().unwrap();
    for args in [
        &["--authoring-query", "--authoring-snapshot"][..],
        &["--authoring-snapshot", "--authoring-query"],
        &["--authoring-query", "/other/root"],
        &["--authoring-query", "../registry.yaml"],
        &["--authoring-query", "--workspace-analysis"],
        &["--authoring-query", "tool", "registry.yaml"],
    ] {
        let result = Command::new(BINARY)
            .args(args)
            .current_dir(empty.path())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "{args:?}");
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8(result.stderr).unwrap().contains("other"));
    }
}

#[test]
fn duplicated_members_are_invalid_even_when_the_values_match() {
    let mut child = authoring::isolated_server()
        .arg("--authoring-query")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(br#"{"protocol":"registry-authoring/v1","scope":"local","scope":"local","operation":"symbols"}"#).unwrap();
    let result = child.wait_with_output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    let out: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(wire_schema().is_valid(&out));
    assert_eq!(out["error"]["code"], "invalid");
}

#[test]
fn disk_and_trusted_snapshots_agree_on_a_standalone_schema() {
    let root = tempfile::tempdir().unwrap();
    let text = include_str!("fixtures/authoring/licences/registry.yaml");
    std::fs::write(root.path().join("registry.yaml"), text).unwrap();
    let mut capture = draft();
    capture["snapshot"]["basis"] = json!("saved");
    capture["snapshot"]["files"][0]["version"] = json!(0);
    capture["request"]["position"] =
        json!({"file":"registry.yaml","version":0,"line":52,"character":17});
    capture["request"]["requiredCapabilities"] = json!(["schema", "utf-16"]);
    let actual = run(
        root.path(),
        &["--authoring-query"],
        &capture["request"],
        true,
    );
    assert_eq!(actual["coverage"]["status"], "complete");
    assert_eq!(actual["facts"][0]["property"], "minimumLength");
    let snapshot = run(root.path(), &["--authoring-snapshot"], &capture, true);
    assert_eq!(actual, snapshot);
    let digest = actual["revision"].clone();
    std::fs::write(
        root.path().join("registry.yaml"),
        format!("{text}# externally edited\n"),
    )
    .unwrap();
    capture["request"]["expectedRevision"] = digest;
    let changed = run(
        root.path(),
        &["--authoring-query"],
        &capture["request"],
        true,
    );
    assert_eq!(changed["coverage"]["status"], "stale");
    assert_eq!(changed["facts"], json!([]));
    assert_eq!(
        run(root.path(), &["--authoring-snapshot"], &capture, true),
        snapshot
    );
}

#[test]
fn the_disk_selection_never_reads_a_link_to_another_source() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let path = other.path().join("file.yaml");
    std::fs::write(
        &path,
        include_str!("fixtures/authoring/licences/registry.yaml"),
    )
    .unwrap();
    std::fs::hard_link(&path, root.path().join("registry.yaml")).unwrap();
    let mut capture = draft();
    capture["request"]["position"]["version"] = json!(0);
    let result = run(
        root.path(),
        &["--authoring-query"],
        &capture["request"],
        true,
    );
    assert_eq!(result["coverage"]["status"], "unavailable");
    assert_eq!(result["facts"], json!([]));
    assert_eq!(result["revision"], "");
}

#[test]
fn versioned_service_capture_has_an_exact_known_revision_without_disk_fallback() {
    let files = [
        (
            "service.yaml",
            include_str!("fixtures/authoring/service.yaml"),
        ),
        (
            "licences/registry.yaml",
            include_str!("fixtures/authoring/licences/registry.yaml"),
        ),
        (
            "archive/registry.yaml",
            include_str!("fixtures/authoring/archive/registry.yaml"),
        ),
        (
            "functions/search-licences/index.ts",
            include_str!("fixtures/authoring/functions/search-licences/index.ts"),
        ),
    ];
    let mut sources = Vec::new();
    for (name, text) in files {
        let mut file = source(name, text);
        file["version"] = json!(0);
        sources.push(file);
    }
    let mut captured = json!({
        "request":{"protocol":PROTOCOL,"scope":"service","operation":"schema",
            "position":{"file":"licences/registry.yaml","version":0,"line":52,"character":17}},
        "snapshot":{"selection":"service.yaml","basis":"saved","files":sources}
    });
    let empty = tempfile::tempdir().unwrap();
    let saved = run(empty.path(), &["--authoring-snapshot"], &captured, true);
    assert_eq!(
        saved["revision"],
        "ff38bd47c9a450c069537d5d4d6496904e67b51a867e3554d94c9c90af49cb8a"
    );
    assert_eq!(saved["facts"][0]["property"], "minimumLength");
    captured["snapshot"]["basis"] = json!("editing");
    captured["snapshot"]["files"][2] = source(
        "archive/registry.yaml",
        &format!("{}# updated\n", files[2].1),
    );
    let updated = run(empty.path(), &["--authoring-snapshot"], &captured, true);
    assert_eq!(updated["coverage"]["status"], "complete");
    assert_eq!(updated["basis"], "editing");
    assert_ne!(updated["revision"], saved["revision"]);
    captured["request"]["expectedRevision"] = saved["revision"].clone();
    let stale = run(empty.path(), &["--authoring-snapshot"], &captured, true);
    assert_eq!(stale["coverage"]["status"], "stale");
    assert_eq!(stale["facts"], json!([]));
    captured["request"]
        .as_object_mut()
        .unwrap()
        .remove("expectedRevision");
    captured["snapshot"]["files"][1] = json!({"path":"licences/registry.yaml","role":"absent"});
    let on_disk = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/authoring");
    let withheld = run(&on_disk, &["--authoring-snapshot"], &captured, true);
    assert_eq!(withheld["coverage"]["status"], "unavailable");
    assert_eq!(withheld["facts"], json!([]));
}

#[test]
fn standalone_schema_questions_do_not_follow_other_admitted_projects() {
    let mut capture = draft();
    let sibling = source(
        "other/registry.yaml",
        include_str!("fixtures/authoring/archive/registry.yaml"),
    );
    capture["snapshot"]["files"]
        .as_array_mut()
        .unwrap()
        .push(sibling);
    capture["request"]["position"]["file"] = json!("other/registry.yaml");
    let empty = tempfile::tempdir().unwrap();
    let out = run(empty.path(), &["--authoring-snapshot"], &capture, true);
    assert_eq!(out["coverage"]["status"], "unavailable");
    assert_eq!(out["facts"], json!([]));
}

#[test]
fn a_saved_service_with_thousands_of_function_files_answers_for_one() {
    let root = tempfile::tempdir().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/authoring");
    let register = std::fs::read(fixture.join("licences/registry.yaml")).unwrap();
    let mut service = String::from(
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: directory}
products:
  breg:
    projects:
      licences: {path: .}
roles:
  searcher:
    actorKind: service
    accessProfiles: {breg: [public-search]}
functions:
",
    );
    for n in 0..2_000 {
        service.push_str(&format!(
            "  answer-{n}:\n    callers: {{public: {{}}}}\n    asService: {{role: searcher, products: [licences]}}\n"
        ));
        let folder = root.path().join(format!("functions/answer-{n}"));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("index.ts"), "export {}\n").unwrap();
    }
    std::fs::write(root.path().join("service.yaml"), service).unwrap();
    // The functions sit below the register's own folder. They are not documents
    // of the register, so they cannot use up its document budget either.
    std::fs::write(root.path().join("registry.yaml"), register).unwrap();
    let ask = |operation: &str, target: Value| {
        run(
            root.path(),
            &["--authoring-query", "service.yaml"],
            &json!({"protocol":PROTOCOL,"scope":"local","operation":operation,"target":target}),
            true,
        )
    };
    let result = ask(
        "access",
        json!({"product":"service","service":"service.yaml","project":"service.yaml",
            "kind":"function","key":"answer-1999"}),
    );
    assert_eq!(result["facts"].as_array().unwrap().len(), 1, "{result}");
    assert_eq!(result["facts"][0]["handler"], "empty");
    let result = ask(
        "definition",
        json!({"product":"breg","service":"service.yaml","project":"registry.yaml",
            "instance":"licences","container":"licence","kind":"field","key":"holder-name"}),
    );
    assert_eq!(result["locations"].as_array().unwrap().len(), 1, "{result}");
}

#[test]
fn discovery_and_the_wire_schema_state_the_same_file_limit() {
    let empty = tempfile::tempdir().unwrap();
    let result = run(
        empty.path(),
        &["--authoring-capabilities"],
        &Value::Null,
        true,
    );
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/authoring-v1.schema.json")).unwrap();
    assert_eq!(
        result["limits"]["files"],
        schema["$defs"]["snapshotQuery"]["properties"]["snapshot"]["properties"]["files"]
            ["maxItems"]
    );
}

#[test]
fn a_deeply_nested_process_still_gets_an_answer() {
    let root = tempfile::tempdir().unwrap();
    for depth in [2_000, 100_000] {
        let process = format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth));
        let answer = run(
            root.path(),
            &["--authoring-snapshot"],
            &json!({
                "request": {"protocol":PROTOCOL,"scope":"local","operation":"symbols"},
                "snapshot": {"selection":"flow.yaml","basis":"editing","files":[
                    source("flow.yaml", include_str!("../../../products/flow/examples/decision/flow.yaml")),
                    source("processes/service.bpmn", &process),
                ]},
            }),
            true,
        );
        // Like any process that Flow cannot read, it leaves a gap.
        assert_eq!(answer["coverage"]["status"], "partial", "{answer}");
        assert_eq!(answer["locations"], json!([]));
    }
}

#[test]
fn a_reference_to_a_withheld_file_name_is_a_gap_and_not_an_invalid_request() {
    for (name, withheld) in [
        ("schemas/note.key", true),
        ("Secrets/note.json", true),
        ("schemas/note.json", false),
    ] {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("document-generation.yaml");
        let text = format!(
            "kind: DocumentGenerationProject\ndocumentTypes:\n  - id: note\n    schemaFile: {name}\n"
        );
        std::fs::write(project, &text).unwrap();
        let file = root.path().join(name);
        std::fs::create_dir(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "{}").unwrap();
        let request = json!({"protocol":PROTOCOL,"requiredCapabilities":[],"scope":"local",
            "operation":"diagnostics"});
        let disk = run(
            root.path(),
            &["--authoring-query", "document-generation.yaml"],
            &request,
            true,
        );
        let mut files = vec![source("document-generation.yaml", &text)];
        if !withheld {
            files.push(json!({"path":name,"role":"asset"}));
        }
        let capture = json!({"request":request,"snapshot":{"basis":"editing",
            "selection":"document-generation.yaml","files":files}});
        let supplied = run(root.path(), &["--authoring-snapshot"], &capture, true);
        for result in [disk, supplied] {
            assert_eq!(result["diagnostics"], json!([]), "{name} {result}");
            assert_eq!(
                result["coverage"]["reasons"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("file-name-withheld")),
                withheld,
                "{name} {result}"
            );
            let status = if withheld { "partial" } else { "complete" };
            assert_eq!(result["coverage"]["status"], status, "{name} {result}");
            assert!(!result.to_string().contains(name), "{name} {result}");
        }
    }
}

#[test]
fn a_document_with_a_withheld_name_is_a_gap_and_not_an_invalid_request() {
    let root = tempfile::tempdir().unwrap();
    let text = include_str!("fixtures/authoring/licences/registry.yaml");
    std::fs::write(root.path().join("registry.yaml"), text).unwrap();
    let ask = || {
        run(
            root.path(),
            &["--authoring-query", "registry.yaml"],
            &json!({"protocol":PROTOCOL,"requiredCapabilities":[],"scope":"local",
                "operation":"symbols"}),
            true,
        )
    };
    let before = ask();
    assert!(!before["locations"].as_array().unwrap().is_empty());
    let reason = json!("file-name-withheld");
    let reasons = |result: &Value| result["coverage"]["reasons"].as_array().unwrap().clone();
    assert!(!reasons(&before).contains(&reason));

    std::fs::create_dir_all(root.path().join("modules/old.key")).unwrap();
    std::fs::write(
        root.path().join("modules/old.key/module.yaml"),
        "kind: BRegModule\nid: old\n",
    )
    .unwrap();
    let after = ask();
    assert_eq!(after["locations"], before["locations"]);
    assert_eq!(after["coverage"]["status"], "partial");
    assert!(reasons(&after).contains(&reason));
}
