// SPDX-License-Identifier: Apache-2.0

//! PublicSchema selection, native project and managed HTTP acceptance.

#![allow(
    clippy::disallowed_methods,
    reason = "the test inspects generated project files, which the public commands check independently"
)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{json, Value};

const SELECTION: &str =
    include_str!("../../../products/breg/examples/formats/issued-permission-selection.yaml");

fn bregctl() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bregctl"));
    command.env_remove("REGISTRY_STACK_POSTURE");
    command
}

fn assert_ok(output: Output) {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn init(root: &Path, selection: &str) -> std::path::PathBuf {
    let source = root.join("selection.yaml");
    let project = root.join("project");
    fs::write(&source, selection).unwrap();
    assert_ok(
        bregctl()
            .arg("init")
            .arg(&project)
            .args(["--from", "publicschema", "--selection"])
            .arg(source)
            .output()
            .unwrap(),
    );
    project
}

fn read_yaml(project: &Path, name: &str) -> Value {
    serde_norway::from_slice(&fs::read(project.join(name)).unwrap()).unwrap()
}

fn field<'a>(record: &'a Value, id: &str) -> &'a Value {
    record["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["id"] == id)
        .unwrap_or_else(|| panic!("expected field {id}"))
}

#[test]
fn issued_permission_selection_derives_a_strict_standalone_project() {
    let scratch = tempfile::tempdir().unwrap();
    let project = init(scratch.path(), SELECTION);
    assert_ok(
        bregctl()
            .args(["check", "--deny-warnings"])
            .arg(&project)
            .output()
            .unwrap(),
    );
    assert_ok(
        bregctl()
            .args(["check", "--deny-warnings"])
            .arg(&project)
            .arg("--file")
            .arg(project.join("tests/journeys.yaml"))
            .output()
            .unwrap(),
    );
    let registry = read_yaml(&project, "registry.yaml");
    let authorization = &registry["recordTypes"]["authorization"];
    let organization = &registry["recordTypes"]["organization"];
    for (record, classification) in [(authorization, "restricted"), (organization, "internal")] {
        assert_eq!(record["mutationMode"], "create-only");
        assert_eq!(field(record, "jurisdiction")["required"], true);
        assert_eq!(
            field(record, "jurisdiction")["classification"],
            classification
        );
    }
    let holder = field(authorization, "registered-subject");
    assert_eq!(holder["type"], "reference");
    assert_eq!(holder["target"], "organization");
    assert_eq!(holder["required"], true);
    assert_eq!(holder["classification"], "restricted");
    assert_eq!(
        field(authorization, "authorization-code")["classification"],
        "restricted"
    );
    assert_eq!(
        field(authorization, "authorized-activity")["classification"],
        "restricted"
    );
    assert_eq!(field(authorization, "valid-from")["type"], "date");
    assert_eq!(field(authorization, "valid-from")["required"], true);
    assert_eq!(field(authorization, "valid-to")["required"], Value::Null);
    assert_eq!(
        authorization["constraints"][0],
        json!({"type": "unique", "fields": ["jurisdiction", "authorization-code"]})
    );
    for id in ["registration-authority", "registration-jurisdiction"] {
        let uri = field(authorization, id);
        assert_eq!(uri["type"], "string");
        assert_eq!(uri["minimumLength"], 1);
        assert_eq!(uri["maximumLength"], 2048);
        assert_eq!(uri["required"], true);
    }
    let projection = &registry["manifestProjection"]["entities"][0]["fields"];
    let associations = projection.as_array().unwrap();
    assert!(associations.iter().any(|entry| {
        entry["id"] == "registered-subject"
            && entry["relationshipRole"] == "registered_subject"
            && entry["relationshipConceptUri"] == "https://publicschema.org/registered_subject"
    }));
    assert!(associations.iter().any(|entry| {
        entry["id"] == "registration-authority"
            && entry["concepts"] == json!(["https://publicschema.org/registration_authority"])
    }));
    assert_eq!(
        registry["rowBoundarySets"]["same-jurisdiction"],
        json!([{"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}])
    );
    let dev = read_yaml(&project, "dev.yaml");
    let service = read_yaml(&project, "service.yaml");
    for (profile, scope, purpose) in [
        (
            "recorder",
            "registry:permission-register:record",
            "record-issued-permission",
        ),
        (
            "reader",
            "registry:permission-register:read",
            "read-issued-permission",
        ),
    ] {
        let grant = &registry["accessProfiles"][profile];
        assert_eq!(grant["requiredScopes"], json!([scope]));
        assert_eq!(grant["requiredPurposes"], json!([purpose]));
        assert_eq!(dev["people"][profile]["purposes"]["breg"], purpose);
        assert_eq!(service["roles"][profile]["claims"], json!(["jurisdiction"]));
        assert_eq!(
            service["roles"][profile]["accessProfiles"]["breg"],
            json!([profile])
        );
    }
    assert_eq!(
        registry["accessProfiles"]["recorder"]["permissions"]["actions"][0]["targets"],
        json!([
            {"recordType": "authorization", "rowBoundaries": {"rowBoundarySet": "same-jurisdiction"}},
            {"recordType": "organization", "rowBoundaries": {"rowBoundarySet": "same-jurisdiction"}}
        ])
    );
    assert!(registry["accessProfiles"]["recorder"]["permissions"]["records"].is_null());
    assert_eq!(
        registry["accessProfiles"]["reader"]["permissions"]["records"][0]["operations"],
        json!(["get", "list"])
    );
    assert_eq!(
        registry["actions"]["record-authorization"]["execution"]["mode"],
        "immediate"
    );
    assert_eq!(
        registry["actions"]["record-authorization"]["plan"]["effects"][0]["operation"],
        "create"
    );
}

#[test]
fn ordinary_selection_keeps_the_existing_profile_and_tracks_record_classification() {
    let scratch = tempfile::tempdir().unwrap();
    let source = r#"apiVersion: id.registrystack.org/formats/breg/model-selection/v1
kind: BRegModelSelection
model: publicschema
registry: {id: directory, title: Directory}
recordTypes:
  - concept: Organization
    classification: public
    properties:
      - name: name
      - name: formation_date
"#;
    let project = init(scratch.path(), source);
    let registry = read_yaml(&project, "registry.yaml");
    let record = &registry["recordTypes"]["organization"];
    assert_eq!(record["mutationMode"], "mutable");
    assert_eq!(field(record, "name")["classification"], "public");
    assert_eq!(
        field(record, "organization-code")["classification"],
        "public"
    );
    assert_eq!(field(record, "formation-date")["required"], Value::Null);
    assert_eq!(
        record["constraints"][0],
        json!({"type": "unique", "fields": ["organization-code"]})
    );
    assert_eq!(
        registry["accessProfiles"]["operator"]["permissions"]["records"][0]["operations"],
        json!(["create", "get", "list", "patch"])
    );
}

#[test]
fn selection_refuses_invalid_property_options() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("selection.yaml");
    for (from, to, code) in [
        (
            "target: organization",
            "target: missing",
            "init.selection.property-unsupported",
        ),
        (
            "target: organization",
            "target: authorization",
            "init.selection.required-reference-cycle",
        ),
        (
            "target: organization",
            "target: organization\n        representation: uri",
            "init.selection.property-representation",
        ),
        (
            "name: authorized_activity",
            "name: authorized_activity\n        target: organization",
            "init.selection.property-target",
        ),
        (
            "name: authorized_activity",
            "name: authorized_activity\n        representation: uri",
            "init.selection.property-representation",
        ),
    ] {
        fs::write(&source, SELECTION.replace(from, to)).unwrap();
        let output = bregctl()
            .args(["--format", "json", "check", "--file"])
            .arg(&source)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|diagnostic| { diagnostic["code"] == code }),
            "{report}"
        );
    }
}

#[test]
fn issued_permission_selection_reserves_the_normalized_jurisdiction_name() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("selection.yaml");
    fs::write(
        &source,
        SELECTION.replace(
            "classification: restricted",
            "classification: restricted\n    identifierField: jurisdiction_",
        ),
    )
    .unwrap();
    let output = bregctl()
        .args(["--format", "json", "check", "--file"])
        .arg(&source)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| {
                entry["code"] == "init.selection.issued-permission-field"
                    && entry["path"] == "/recordTypes/0/identifierField"
            }),
        "{report}"
    );
}

#[test]
fn issued_permission_selection_rejects_colliding_action_names_before_writing() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("selection.yaml");
    let project = scratch.path().join("project");
    for (first, second) in [
        (
            "international-trade-authorizations-from-local-issuing-bodies",
            "international-trade-authorizations-from-local-is-12f1b69c",
        ),
        ("unit-1", "unit1"),
    ] {
        fs::write(
            &source,
            format!(
                "apiVersion: id.registrystack.org/formats/breg/model-selection/v1\n\
                 kind: BRegModelSelection\n\
                 model: publicschema\n\
                 mode: issued-permission\n\
                 registry: {{id: naming-check, title: Naming check}}\n\
                 recordTypes:\n  \
                   - {{concept: Organization, id: {first}, route: issuing-bodies, identifierField: code}}\n  \
                   - {{concept: Organization, id: {second}, route: authority-directory, identifierField: code}}\n"
            ),
        )
        .unwrap();
        let check = bregctl()
            .args(["--format", "json", "check", "--file"])
            .arg(&source)
            .output()
            .unwrap();
        let init = bregctl()
            .args(["--format", "json", "init"])
            .arg(&project)
            .args(["--from", "publicschema", "--selection"])
            .arg(&source)
            .output()
            .unwrap();
        for output in [check, init] {
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(!output.status.success(), "{report}");
            assert!(
                report["diagnostics"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| {
                        entry["code"] == "init.selection.issued-permission-action-name"
                            && entry["path"] == "/recordTypes/1/id"
                    }),
                "{report}"
            );
        }
        assert!(!project.exists());
    }
}

#[test]
fn issued_permission_selection_rejects_reserved_action_names_before_writing() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("selection.yaml");
    let project = scratch.path().join("project");
    let selection = |record_type_id: &str| {
        format!(
            "apiVersion: id.registrystack.org/formats/breg/model-selection/v1\n\
             kind: BRegModelSelection\n\
             model: publicschema\n\
             mode: issued-permission\n\
             registry: {{id: naming-check, title: Naming check}}\n\
             recordTypes:\n  \
               - {{concept: Organization, id: {record_type_id}, route: issuing-bodies, identifierField: code}}\n"
        )
    };
    fs::write(&source, selection("id")).unwrap();
    let check = bregctl()
        .args(["--format", "json", "check", "--file"])
        .arg(&source)
        .output()
        .unwrap();
    let init_refused = bregctl()
        .args(["--format", "json", "init"])
        .arg(&project)
        .args(["--from", "publicschema", "--selection"])
        .arg(&source)
        .output()
        .unwrap();
    for output in [check, init_refused] {
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(!output.status.success(), "{report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| {
                    let message = entry["message"].as_str().unwrap_or_default();
                    entry["code"] == "init.selection.issued-permission-action-name"
                        && entry["path"] == "/recordTypes/0/id"
                        && message.contains("recordId")
                        && message.contains("Choose another Record type ID.")
                }),
            "{report}"
        );
    }
    assert!(!project.exists());

    fs::write(&source, selection("id-record")).unwrap();
    assert_ok(
        bregctl()
            .args(["--format", "json", "check", "--file"])
            .arg(&source)
            .output()
            .unwrap(),
    );
    assert_ok(
        bregctl()
            .args(["--format", "json", "init"])
            .arg(&project)
            .args(["--from", "publicschema", "--selection"])
            .arg(&source)
            .output()
            .unwrap(),
    );
    assert_ok(
        bregctl()
            .args(["check", "--deny-warnings"])
            .arg(&project)
            .output()
            .unwrap(),
    );
}

#[test]
#[ignore = "requires source-built rstack and breg and Docker"]
fn generated_native_and_http_journeys_record_and_conceal_issued_permissions() {
    let scratch = tempfile::tempdir().unwrap();
    let project = init(scratch.path(), SELECTION);
    let stack = || {
        let mut command = Command::new(std::env::var_os("RSTACK_BIN").expect("set RSTACK_BIN"));
        command
            .arg("--install-root")
            .arg(scratch.path().join("install"))
            .env(
                "RSTACK_BREG_BIN",
                std::env::var_os("BREG_BIN").expect("set BREG_BIN"),
            )
            .env("RSTACK_BREGCTL_BIN", env!("CARGO_BIN_EXE_bregctl"))
            .env("RSTACK_DEV_STATE_DIR", scratch.path().join("runs"))
            .env_remove("RSTACK_DEV_DATABASE_URL")
            .env_remove("RSTACK_DEV_DATABASE_CA")
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--format", "json", "dev"]);
        command
    };
    assert_ok(stack().arg("check").arg(&project).output().unwrap());
    let started = stack()
        .args(["start", "--strict"])
        .arg(&project)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&started.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&started.stderr)));
    if let Some(run) = report["run_id"].as_str() {
        // The managed volume's project key includes this tempdir's project and
        // state paths. Remove that volume after stopping its owning run.
        let stopped = stack().args(["stop", run, "--clean"]).output().unwrap();
        let cleanup: Value = serde_json::from_slice(&stopped.stdout).unwrap();
        assert_ok(stopped);
        assert_eq!(cleanup["status"], "stopped");
        assert_eq!(cleanup["cleaned"], true);
    }
    assert_ok(started);
    assert!(report["run_id"].is_string());
    assert_eq!(report["status"], "ready");
    let scenario = &report["scenarios"][0];
    assert_eq!(scenario["id"], "issued-permissions");
    assert_eq!(scenario["result"], "passed");
    let steps = scenario["steps"].as_array().unwrap();
    for (id, status) in [
        ("read-recorded", 200),
        ("conceal-foreign", 404),
        ("refuse-foreign-jurisdiction", 403),
        ("refuse-foreign-reference", 412),
        ("readback-local", 200),
        ("readback-foreign", 200),
    ] {
        let step = steps
            .iter()
            .find(|step| step["id"] == id)
            .unwrap_or_else(|| panic!("missing journey step {id}"));
        assert_eq!(step["status"], status, "{id}");
        assert_eq!(step["result"], "passed", "{id}");
    }
}
