#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use registry_breg::compiler::module_digest_with_assets;
use registry_breg::compiler::{compile_project, module_digest, CompileProfile};
use registry_breg::contract::ModuleAssetSource;
use registry_breg::contract::{parse_module_json, parse_module_yaml, parse_project_yaml};
use registry_breg::fixtures::{
    validate_fixture_journeys, validate_schema_test_receipt_for_package,
};
use registry_breg::package::{
    load_predecessor_package, prepare_package, prepare_package_with_project_assets,
    PackageBuildRequest, PackageFileRole, PackageLoadContext, PackageMigrationPlanInput,
    PackageModuleSource, PackageSourceFile, PreparedPackage, FIXTURE_JOURNEYS_PATH,
    MAX_PACKAGE_SOURCE_FILE_BYTES,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::package::{write_sum_file, PackageLimits};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

#[path = "../../registry-breg/tests/support/sealed_release.rs"]
mod sealed_release;

#[path = "cli/history_erase.rs"]
mod history_erase_tests;

#[path = "cli/history_rebaseline.rs"]
mod history_rebaseline_tests;

#[path = "cli/reviewed_migrations.rs"]
mod reviewed_migration_tests;

#[path = "cli/module_consent.rs"]
mod module_consent_tests;

#[path = "cli/file_check.rs"]
mod file_check_tests;

#[path = "cli/model_file.rs"]
mod model_file_tests;

#[path = "cli/migration_capacity.rs"]
mod migration_capacity_tests;

#[cfg(feature = "postgres-test")]
#[path = "cli/posture.rs"]
mod posture_tests;

#[test]
fn duplicate_profile_display_warns_once_and_deny_warnings_refuses_it() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["accessProfiles"]["directory-editor"]["label"] = json!("Café");
    source["recordTypes"]["contact"]["label"] = json!("Café");
    let baseline =
        TestProject::from_registry_source(serde_norway::to_string(&source).unwrap().as_bytes());
    let accepted = bregctl(&[
        "--format",
        "json",
        "check",
        path(baseline.path()),
        "--deny-warnings",
    ]);
    assert!(accepted.status.success(), "{accepted:?}");

    let mut second = source["accessProfiles"]["directory-editor"].clone();
    second["default"] = json!(false);
    second["label"] = json!("CA\u{200b}FE\u{301}");
    source["accessProfiles"]["directory-observer"] = second;
    let project =
        TestProject::from_registry_source(serde_norway::to_string(&source).unwrap().as_bytes());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{report}");
    let warning = &diagnostics[0];
    assert_eq!(warning["code"], "breg.access-profile.duplicate-label");
    assert_eq!(warning["severity"], "warning");
    assert_eq!(warning["rank"], "hygiene");
    assert_eq!(warning["path"], "/accessProfiles/directory-observer/label");
    assert_eq!(
        warning["related"][0]["path"],
        "/accessProfiles/directory-editor/label"
    );
    let message = warning["message"].as_str().unwrap();
    assert!(message.contains("directory-editor"));
    assert!(message.contains("directory-observer"));
    assert_check_diagnostic(warning, Some("BRegProject"));
    let denied = bregctl(&[
        "--format",
        "json",
        "check",
        path(project.path()),
        "--deny-warnings",
    ]);
    assert_eq!(denied.status.code(), Some(1));
    assert_eq!(json_stdout(&denied)["diagnostics"], report["diagnostics"]);

    fs::write(
        project.path().join("check-acceptances.yaml"),
        r#"apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1
kind: PlatformCheckAcceptances
acceptances:
  - code: breg.access-profile.duplicate-label
    scope:
      file: registry.yaml
      path: /accessProfiles/directory-observer/label
    reason: These profiles intentionally share a label in this reviewed project.
"#,
    )
    .unwrap();
    let accepted = bregctl(&[
        "--format",
        "json",
        "check",
        path(project.path()),
        "--deny-warnings",
    ]);
    assert!(accepted.status.success(), "{accepted:?}");
    let accepted_report = json_stdout(&accepted);
    assert_eq!(accepted_report["diagnostics"].as_array().unwrap().len(), 1);
    let accepted_warning = &accepted_report["diagnostics"][0];
    assert_eq!(accepted_warning["severity"], "warning");
    assert_eq!(
        accepted_warning["scope"],
        json!({
            "file": "registry.yaml",
            "path": "/accessProfiles/directory-observer/label"
        })
    );
    assert_eq!(
        accepted_warning["acceptedReason"],
        "These profiles intentionally share a label in this reviewed project."
    );
    assert_eq!(accepted_warning["rank"], "hygiene");

    let explained = bregctl(&[
        "--format",
        "json",
        "explain",
        "access",
        path(project.path()),
    ]);
    assert!(explained.status.success(), "{explained:?}");
    let explained_report = json_stdout(&explained);
    let explained_warning = explained_report["diagnostics"]
        .as_array()
        .and_then(|findings| {
            findings
                .iter()
                .find(|finding| finding["code"] == "breg.access-profile.duplicate-label")
        })
        .unwrap_or_else(|| panic!("accepted warning remains visible: {explained_report}"));
    assert_eq!(
        explained_warning["acceptedReason"],
        "These profiles intentionally share a label in this reviewed project."
    );
    assert_eq!(
        explained_warning["scope"],
        json!({
            "file": "registry.yaml",
            "path": "/accessProfiles/directory-observer/label"
        })
    );

    let accepted_human = bregctl(&["check", path(project.path()), "--deny-warnings"]);
    assert!(accepted_human.status.success(), "{accepted_human:?}");
    assert!(String::from_utf8_lossy(&accepted_human.stdout)
        .ends_with("0 errors, 0 warnings, 1 accepted warning in 2 files\n"));
}

#[test]
fn cross_file_label_warnings_locate_the_second_extension_member() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/fixtures/authoring-display/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["modules"] = json!({"extension": {"version":"0.1.0"}});
    source["accessProfiles"]["directory-editor"]["label"] = json!("Reader");
    source["recordTypes"]["entry"]["hooks"][0]["label"] = json!("Notice");
    let profile = |profile_label: &str| {
        json!({"label":profile_label,
            "principalClaim":"registry_principal","requiredScopes":["directory:read"],
            "operations":["get"],"readableFields":["code"],"rowBoundaries":"unrestricted"
        })
    };
    let hook = |id: &str, hook_label: &str| {
        json!({
            "id":format!("{id}-notice"),"label":hook_label,
            "phase":"after","trigger":"created","projection":["code"],
            "handler":{"type":"url","destinationId":"entry-events"}
        })
    };
    let module = json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1",
        "kind":"BRegModule","id":"extension","version":"0.1.0",
        "extendRecordTypes":{"entry":{
            "accessProfiles":{
                "first-reader": profile("Different profile"),
                "second-reader": profile("RE\u{200b}ADER")
            },
            "hooks":[
                hook("first", "Different hook"),
                hook("second", "NO\u{200b}TICE")
            ]
        }}
    });
    let project =
        TestProject::from_registry_source(serde_norway::to_string(&source).unwrap().as_bytes());
    let module_path = project.path().join("modules/extension/module.yaml");
    fs::create_dir_all(module_path.parent().unwrap()).unwrap();
    fs::write(&module_path, serde_norway::to_string(&module).unwrap()).unwrap();
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    for (code, pointer) in [
        (
            "breg.access-profile.duplicate-label",
            "/extendRecordTypes/entry/accessProfiles/second-reader/label",
        ),
        (
            "breg.hook.duplicate-label",
            "/extendRecordTypes/entry/hooks/1/label",
        ),
    ] {
        let findings = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["code"] == code)
            .collect::<Vec<_>>();
        assert_eq!(findings.len(), 1, "{report}");
        assert_eq!(findings[0]["path"], pointer, "{report}");
        assert_eq!(
            findings[0]["source"]["file"],
            module_path.display().to_string()
        );
        assert!(findings[0]["source"]["line"]
            .as_u64()
            .is_some_and(|line| line > 1));
        assert!(findings[0]["source"]["column"]
            .as_u64()
            .is_some_and(|column| column > 0));
    }
}

#[test]
fn hook_labels_are_scoped_to_their_record_type_across_authored_files() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["recordTypes"]["contact"]["hooks"] = json!([{
        "id":"contact-notice","label":"Notice",
        "phase":"after","trigger":"created","projection":["name"]
    }]);
    for (id, route, record_label, hook_id, hook_label) in [
        (
            "archive",
            "archives",
            "Archive entry",
            "archive-created",
            "NO\u{200b}TICE",
        ),
        (
            "ledger",
            "ledgers",
            "Ledger entry",
            "ledger-created",
            "Different notice",
        ),
    ] {
        let mut record = source["recordTypes"]["contact"].clone();
        record["route"] = json!(route);
        record["label"] = json!(record_label);
        record["hooks"][0]["id"] = json!(hook_id);
        record["hooks"][0]["label"] = json!(hook_label);
        source["recordTypes"][id] = record;
    }
    let module = json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1",
        "kind":"BRegModule","id":"extension","version":"0.1.0",
        "extendRecordTypes":{"ledger": {
            "hooks":[{
                "id":"ledger-notice","label":"Notice",
                "phase":"after","trigger":"created","projection":["name"]
            }]
        }}
    });
    let module_bytes = serde_norway::to_string(&module).unwrap();
    let module_model = parse_module_yaml(module_bytes.as_bytes()).unwrap();
    source["modules"] = json!({"extension": {"version":"0.1.0","digest":module_digest(&module_model)
    }});
    let project =
        TestProject::from_registry_source(serde_norway::to_string(&source).unwrap().as_bytes());
    let module_path = project.path().join("modules/extension/module.yaml");
    fs::create_dir_all(module_path.parent().unwrap()).unwrap();
    fs::write(module_path, module_bytes).unwrap();

    for arguments in [
        vec!["--format", "json", "check", path(project.path())],
        vec![
            "--format",
            "json",
            "check",
            path(project.path()),
            "--deny-warnings",
        ],
    ] {
        let output = bregctl(&arguments);
        assert!(output.status.success(), "{output:?}");
        let report = json_stdout(&output);
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .all(|diagnostic| diagnostic["code"] != "breg.hook.duplicate-label"),
            "{report}"
        );
    }
}

#[test]
fn check_reports_native_patterns_as_unverified_until_postgres_schema_test() {
    let source = String::from_utf8(authoring_fixture().to_vec())
        .unwrap()
        .replace(
            "        maximumLength: 64",
            "        maximumLength: 64\n        pattern: '[native-pattern-expression-canary'",
        );
    let project = TestProject::from_registry_source(source.as_bytes());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let finding = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "breg.field.pattern-unverified-offline")
        .expect("offline success must identify native syntax as unverified");
    assert_eq!(finding["severity"], "warning");
    assert_check_diagnostic(finding, Some("BRegProject"));
    let pointer = finding["path"].as_str().unwrap();
    assert!(
        pointer.starts_with("/recordTypes/") && pointer.ends_with("/pattern"),
        "{finding}"
    );
    assert_eq!(
        finding["source"]["file"],
        project.path().join("registry.yaml").display().to_string()
    );
    assert!(finding["source"]["line"].as_u64().is_some(), "{finding}");
    assert!(finding["message"]
        .as_str()
        .unwrap()
        .contains("bregctl test"));
    assert!(finding["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("bregctl test"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("native-pattern-expression-canary"));

    let denied = bregctl(&[
        "--format",
        "json",
        "check",
        path(project.path()),
        "--deny-warnings",
    ]);
    assert_eq!(denied.status.code(), Some(1));
    let denied_report = json_stdout(&denied);
    assert_eq!(denied_report["ok"], false);
    let denied_finding = denied_report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.field.pattern-unverified-offline")
        .expect("denied warning remains in the refusal diagnostics");
    assert_eq!(denied_finding, finding);
}

#[test]
fn check_reports_action_input_patterns_as_unverified_until_postgres_schema_test() {
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../products/breg/examples/facility");
    let source = fs::read_to_string(fixture.join("registry.yaml"))
        .expect("facility source reads")
        .replace(
            "        typeRef: postal-code\n        required: true",
            "        typeRef: postal-code\n        pattern: '[action-pattern-expression-canary'\n        required: true",
        );
    let project = TestProject::from_registry_source(source.as_bytes());
    fs::create_dir(project.path().join("plans")).expect("plans directory is created");
    fs::copy(
        fixture.join("plans/correct-address.rhai"),
        project.path().join("plans/correct-address.rhai"),
    )
    .expect("plan source is copied");

    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let findings: Vec<_> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["code"] == "breg.action.input-pattern-unverified-offline")
        .collect();
    assert_eq!(findings.len(), 2, "one finding per patterned action input");
    for finding in findings {
        assert_eq!(finding["severity"], "warning");
        assert_check_diagnostic(finding, Some("BRegProject"));
        let pointer = finding["path"].as_str().unwrap();
        assert!(
            pointer.starts_with("/actions/") && pointer.ends_with("/pattern"),
            "{finding}"
        );
        assert_eq!(
            finding["source"]["file"],
            project.path().join("registry.yaml").display().to_string()
        );
        assert!(finding["source"]["line"].as_u64().is_some(), "{finding}");
        assert!(finding["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("bregctl test"));
    }
    assert!(!String::from_utf8_lossy(&output.stdout).contains("action-pattern-expression-canary"));
}

#[test]
fn check_places_nested_compiler_diagnostics_at_the_exact_authored_members() {
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../products/breg/examples/facility");
    let source = fs::read_to_string(fixture.join("registry.yaml"))
        .expect("facility source reads")
        .replace(
            "- id: by-operator\n        fields: [operator]",
            "- id: by-operator\n        fields: [missing-field]",
        )
        .replace(
            "- path: operators\n              readableFields: [operator-code, status, jurisdiction]",
            "- path: operators\n              readableFields: [operator-code]\n              filterableFields: [status]",
        )
        .replace(
            "readableFields: [facility, operator, jurisdiction]\n          filterableFields: [facility, operator]",
            "readableFields: [facility, jurisdiction]\n          filterableFields: [facility, operator]",
        );
    let project = TestProject::from_registry_source(source.as_bytes());
    fs::create_dir(project.path().join("plans")).expect("plans directory is created");
    fs::copy(
        fixture.join("plans/correct-address.rhai"),
        project.path().join("plans/correct-address.rhai"),
    )
    .expect("plan source is copied");

    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array");
    for (code, pointer) in [
        (
            "breg.index.fields-invalid",
            "/recordTypes/facility-assignment/indexes/1/fields",
        ),
        (
            "breg.access-profile.read-path-processing-wider-than-read",
            "/accessProfiles/facility-reader/permissions/records/1/readPaths/0/filterableFields/0",
        ),
        (
            "breg.access-profile.processing-wider-than-read",
            "/accessProfiles/facility-reader/permissions/records/2/filterableFields/1",
        ),
    ] {
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic["code"] == code)
            .unwrap_or_else(|| panic!("{code} is reported: {report:#?}"));
        assert_check_diagnostic(diagnostic, Some("BRegProject"));
        assert_eq!(diagnostic["path"], pointer, "{diagnostic:#?}");
        let field = match code {
            "breg.access-profile.read-path-processing-wider-than-read" => Some("status"),
            "breg.access-profile.processing-wider-than-read" => Some("operator"),
            _ => None,
        };
        if let Some(field) = field {
            let message = diagnostic["message"].as_str().unwrap();
            assert!(message.contains("facility-reader"), "{diagnostic}");
            assert!(message.contains(field), "{diagnostic}");
        }
        assert_eq!(
            diagnostic["source"]["file"],
            project.path().join("registry.yaml").display().to_string()
        );
        assert!(diagnostic["source"]["line"].is_u64(), "{diagnostic:#?}");
        assert!(diagnostic["source"]["column"].is_u64(), "{diagnostic:#?}");
        assert!(
            !diagnostic["message"]
                .as_str()
                .expect("message is text")
                .contains("(in "),
            "a complete source pointer does not carry an unresolved compiler path: {diagnostic:#?}"
        );
    }
    for subject in [
        "model",
        "access",
        "routes",
        "queries",
        "actions",
        "proposals",
        "events",
    ] {
        let refused = bregctl(&["--format", "json", "explain", subject, path(project.path())]);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(refused.stderr.is_empty(), "{refused:?}");
        assert_eq!(
            json_stdout(&refused)["diagnostics"],
            report["diagnostics"],
            "refused explain {subject} retains the same diagnostics and warning ranks as check"
        );
    }
}

#[test]
fn check_places_temporal_and_duplicate_api_name_errors_at_the_owning_record_and_profile() {
    let baseline = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let mut temporal = baseline.clone();
    temporal["actions"] = json!({});
    temporal["accessProfiles"]["directory-editor"]["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("actions");
    temporal["accessProfiles"]["directory-editor"]["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("proposals");
    temporal["recordTypes"]["contact"]["temporal"] =
        json!({"startField":"start-date","endField":"end-date"});
    temporal["recordTypes"]["contact"]["fields"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"id":"start-date","type":"date","required":true,"classification":"internal"}),
            json!({"id":"end-date","type":"date","required":false,"classification":"internal"}),
        ]);
    for member in ["readableFields", "writableFields"] {
        temporal["accessProfiles"]["directory-editor"]["permissions"]["records"][0][member]
            .as_array_mut()
            .unwrap()
            .extend([json!("start-date"), json!("end-date")]);
    }
    let mut optional_start = temporal.clone();
    optional_start["recordTypes"]["contact"]["fields"][3]["required"] = json!(false);
    let mut hidden_start = temporal;
    hidden_start["accessProfiles"]["directory-editor"]["permissions"]["records"][0]
        ["readableFields"]
        .as_array_mut()
        .unwrap()
        .retain(|field| field != "start-date");
    let mut duplicate_name = baseline;
    let mut second = duplicate_name["recordTypes"]["contact"].clone();
    second["route"] = json!("contact-details");
    second["apiName"] = json!("Contact");
    duplicate_name["recordTypes"]["contact-details"] = second;

    for (source, code, pointer, setting) in [
        (
            optional_start,
            "breg.field.valid-time-start-required",
            "/recordTypes/contact/fields/3/required",
            "required: true",
        ),
        (
            hidden_start,
            "breg.query.temporal-field-not-readable",
            "/accessProfiles/directory-editor/permissions/records/0/readableFields",
            "readableFields",
        ),
        (
            duplicate_name,
            "breg.record-type.api-name-invalid",
            "/recordTypes/contact-details/apiName",
            "apiName",
        ),
    ] {
        let project =
            TestProject::from_registry_source(&serde_json::to_vec_pretty(&source).unwrap());
        let output = bregctl(&["--format", "json", "check", path(project.path())]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report = json_stdout(&output);
        let diagnostic = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|diagnostic| diagnostic["code"] == code)
            .unwrap_or_else(|| panic!("{code}: {report}"));
        assert_eq!(diagnostic["path"], pointer, "{diagnostic}");
        assert_eq!(
            diagnostic["source"]["file"],
            project.path().join("registry.yaml").display().to_string()
        );
        assert!(
            !diagnostic["message"].as_str().unwrap().contains("(in "),
            "{diagnostic}"
        );
        assert!(
            diagnostic["suggestedAction"]
                .as_str()
                .unwrap()
                .contains(setting),
            "{diagnostic}"
        );
    }
}

#[test]
fn check_refuses_invalid_required_filters_with_a_next_step() {
    let baseline = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let with_required = |filterable: serde_json::Value, required: serde_json::Value| {
        let mut source = baseline.clone();
        let grant = &mut source["accessProfiles"]["directory-editor"]["permissions"]["records"][0];
        grant["filterableFields"] = filterable;
        grant["requiredFilters"] = required;
        source
    };

    for (source, code, setting) in [
        (
            with_required(json!(["jurisdiction"]), json!([{"fields": ["name"]}])),
            "breg.access-profile.required-filters-field-not-filterable",
            "filterableFields",
        ),
        (
            with_required(
                json!(["jurisdiction"]),
                json!([{"fields": ["jurisdiction"]}, {"fields": ["jurisdiction"]}]),
            ),
            "breg.access-profile.required-filters-duplicate",
            "once",
        ),
        (
            with_required(json!(["jurisdiction"]), json!([{"fields": []}])),
            "breg.access-profile.required-filters-empty",
            "remove the empty alternative",
        ),
        (
            with_required(json!(["jurisdiction"]), json!([])),
            "config.invalid-value",
            "Omit requiredFilters",
        ),
    ] {
        let project =
            TestProject::from_registry_source(&serde_json::to_vec_pretty(&source).unwrap());
        let output = bregctl(&["--format", "json", "check", path(project.path())]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report = json_stdout(&output);
        let diagnostic = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|diagnostic| diagnostic["code"] == code)
            .unwrap_or_else(|| panic!("{code}: {report}"));
        assert!(
            diagnostic["path"]
                .as_str()
                .unwrap()
                .contains("/requiredFilters"),
            "{diagnostic}"
        );
        assert!(
            diagnostic["suggestedAction"]
                .as_str()
                .unwrap()
                .contains(setting),
            "{diagnostic}"
        );
    }
}

#[test]
fn check_refuses_required_filters_on_an_exporting_grant_with_a_next_step() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let grant = &mut source["accessProfiles"]["directory-editor"]["permissions"]["records"][0];
    grant["filterableFields"] = json!(["jurisdiction"]);
    grant["requiredFilters"] = json!([{"fields": ["jurisdiction"]}]);
    grant["allowDataExport"] = json!(true);
    let project = TestProject::from_registry_source(&serde_json::to_vec_pretty(&source).unwrap());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| {
            diagnostic["code"] == "breg.access-profile.required-filters-export-unsupported"
        })
        .unwrap_or_else(|| panic!("{report}"));
    assert!(
        diagnostic["path"]
            .as_str()
            .unwrap()
            .ends_with("/permissions/records/0/allowDataExport"),
        "{diagnostic}"
    );
    assert!(
        diagnostic["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("Remove allowDataExport"),
        "{diagnostic}"
    );
}

#[test]
fn check_refuses_invalid_disclosure_conditions_with_a_next_step() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["recordTypes"]["contact"]["disclosureConditions"] = json!({"hide-contact": {
        "when": {"field": "jurisdiction", "equals": "protected"},
        "withhold": "fields",
        "fields": ["email"],
        "exemptProfiles": ["no-such-profile"]
    }});
    let project = TestProject::from_registry_source(&serde_json::to_vec_pretty(&source).unwrap());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.disclosure.exempt-profiles-invalid")
        .unwrap_or_else(|| panic!("{report}"));
    assert!(
        diagnostic["path"]
            .as_str()
            .unwrap()
            .contains("/exemptProfiles"),
        "{diagnostic}"
    );
    assert!(
        diagnostic["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("exemptProfiles"),
        "{diagnostic}"
    );
}

#[test]
fn check_refuses_a_record_condition_on_a_consent_record_with_a_next_step() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../registry-breg/tests/fixtures/consent-access.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["recordTypes"]["consent-decision"]["disclosureConditions"] = json!({"hide-withdrawn": {
        "when": {"field": "decision", "equals": "withdrawn"},
        "withhold": "record",
        "exemptProfiles": ["steward"]
    }});
    let project = TestProject::from_registry_source(&serde_json::to_vec_pretty(&source).unwrap());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.disclosure.consent-record-condition")
        .unwrap_or_else(|| panic!("{report}"));
    assert!(
        diagnostic["path"]
            .as_str()
            .unwrap()
            .ends_with("/disclosureConditions/hide-withdrawn"),
        "{diagnostic}"
    );
    assert!(
        diagnostic["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("withhold: fields"),
        "{diagnostic}"
    );
}

#[test]
fn check_refuses_a_read_hook_without_an_access_log_with_a_next_step() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let contact = &mut source["recordTypes"]["contact"];
    contact["hooks"] = json!([{
        "id": "contact-read", "phase": "after", "trigger": "read",
        "profiles": ["directory-editor"], "projection": []
    }]);
    let project = TestProject::from_registry_source(&serde_json::to_vec_pretty(&source).unwrap());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.disclosure.read-hook-access-log-required")
        .unwrap_or_else(|| panic!("{report}"));
    assert!(
        diagnostic["path"].as_str().unwrap().contains("/hooks"),
        "{diagnostic}"
    );
    assert!(
        diagnostic["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("accessLog"),
        "{diagnostic}"
    );
}

#[test]
fn check_warns_of_a_unique_withheld_field_and_accepts_it() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let contact = &mut source["recordTypes"]["contact"];
    contact["fields"].as_array_mut().unwrap().push(json!({
        "id": "phone", "type": "string", "maximumLength": 32, "classification": "internal"
    }));
    contact["constraints"] = json!([{"type": "unique", "fields": ["phone"]}]);
    contact["disclosureConditions"] = json!({"hide-phone": {
        "when": {"field": "jurisdiction", "equals": "protected"},
        "withhold": "fields",
        "fields": ["phone"],
        "exemptProfiles": ["directory-editor"]
    }});
    let grant = &mut source["accessProfiles"]["directory-editor"]["permissions"]["records"][0];
    for member in ["readableFields", "writableFields"] {
        grant[member].as_array_mut().unwrap().push(json!("phone"));
    }
    let project = TestProject::from_registry_source(&serde_json::to_vec_pretty(&source).unwrap());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let warning = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.disclosure.withheld-field-probe")
        .unwrap_or_else(|| panic!("{report}"))
        .clone();
    assert_eq!(warning["severity"], "warning", "{warning}");
    assert_eq!(warning["rank"], "widens-access", "{warning}");
    assert!(
        warning["path"]
            .as_str()
            .unwrap()
            .contains("/disclosureConditions"),
        "{warning}"
    );
    assert!(
        warning["message"].as_str().unwrap().contains("409"),
        "{warning}"
    );
    assert!(
        warning["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("accept this finding"),
        "{warning}"
    );
    let denied = bregctl(&[
        "--format",
        "json",
        "check",
        path(project.path()),
        "--deny-warnings",
    ]);
    assert_eq!(denied.status.code(), Some(1), "{denied:?}");

    fs::write(
        project.path().join("check-acceptances.yaml"),
        r#"apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1
kind: PlatformCheckAcceptances
acceptances:
  - code: breg.disclosure.withheld-field-probe
    scope:
      file: registry.yaml
      path: /recordTypes/contact/disclosureConditions/hide-phone/fields/0
    reason: Only trusted directory staff can create contacts.
"#,
    )
    .unwrap();
    let accepted = bregctl(&[
        "--format",
        "json",
        "check",
        path(project.path()),
        "--deny-warnings",
    ]);
    assert!(accepted.status.success(), "{accepted:?}");
    let accepted_report = json_stdout(&accepted);
    let accepted_warning = accepted_report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.disclosure.withheld-field-probe")
        .unwrap_or_else(|| panic!("{accepted_report}"));
    assert_eq!(
        accepted_warning["acceptedReason"],
        "Only trusted directory staff can create contacts."
    );
}

/// A `record` condition on a view's root that binds a refresh profile leaves the
/// records it matches out of the refresh, which may be intended, so the check
/// passes with a hygiene finding whose next step names both choices.
#[test]
fn check_warns_when_a_record_condition_binds_a_refresh_profile() {
    let example = fs::read(external_views_example().join("registry.yaml")).unwrap();
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(&example)
        .unwrap()
        .unwrap()
        .to_json_value();
    let licence = &mut source["recordTypes"]["licence"];
    assert!(licence.get("disclosureConditions").is_none());
    licence["disclosureConditions"] = json!({
        "hide-protected": {
            "when": {"field": "jurisdiction", "equals": "protected"},
            "withhold": "record",
            "exemptProfiles": ["fixture-editor", "staff-refresh"]
        }
    });
    let source = serde_norway::to_string(&source).unwrap();
    let project = TestProject::from_registry_source(source.as_bytes());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let warnings: Vec<_> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|diagnostic| diagnostic["code"] == "breg.disclosure.external-refresh-withheld-root")
        .collect();
    assert_eq!(warnings.len(), 1, "{report}");
    let warning = warnings[0];
    assert_eq!(warning["severity"], "warning", "{warning}");
    assert_eq!(warning["rank"], "hygiene", "{warning}");
    assert!(
        warning["path"]
            .as_str()
            .unwrap()
            .contains("/recordTypes/licence/disclosureConditions/hide-protected"),
        "{warning}"
    );
    let message = warning["message"].as_str().unwrap();
    for named in ["`projection-refresh`", "`licence-holder-indexed`"] {
        assert!(message.contains(named), "{named}: {warning}");
    }
    let next = warning["suggestedAction"].as_str().unwrap();
    for choice in ["exemptProfiles", "accept this finding"] {
        assert!(next.contains(choice), "{choice}: {warning}");
    }
    let denied = bregctl(&[
        "--format",
        "json",
        "check",
        path(project.path()),
        "--deny-warnings",
    ]);
    assert_eq!(denied.status.code(), Some(1), "{denied:?}");
}

#[test]
fn hook_projection_errors_point_to_the_second_hook_in_each_owning_file() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let hook = |id: &str, field: &str| {
        json!({
            "id":id,"phase":"after","trigger":"created","projection":[field],
            "handler":{"type":"url","destinationId":"events"}
        })
    };
    source["recordTypes"]["contact"]["hooks"] = json!([
        hook("root-first", "name"),
        hook("root-second", "no-such-field")
    ]);
    let module = json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1",
        "kind":"BRegModule","id":"events","version":"1",
        "extendRecordTypes":{"contact": {"hooks":[
            hook("module-first", "name"),hook("module-second", "no-such-field")
        ]}}
    });
    let module_bytes = serde_json::to_vec_pretty(&module).unwrap();
    source["modules"] = json!({"events": {"version":"1","digest":module_digest(&parse_module_json(&module_bytes).unwrap())}});
    let root_bytes = serde_json::to_vec_pretty(&source).unwrap();
    let project = TestProject::from_registry_source(&root_bytes);
    let module_directory = project.path().join("modules/events");
    fs::create_dir_all(&module_directory).unwrap();
    fs::write(module_directory.join("module.yaml"), &module_bytes).unwrap();

    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = json_stdout(&output);
    let diagnostics = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|diagnostic| diagnostic["code"] == "breg.event.projection-field-unknown")
        .collect::<Vec<_>>();
    assert_eq!(diagnostics.len(), 2, "{report}");
    for (file, bytes, pointer) in [
        (
            project.path().join("registry.yaml"),
            root_bytes,
            "/recordTypes/contact/hooks/1/projection/0",
        ),
        (
            module_directory.join("module.yaml"),
            module_bytes,
            "/extendRecordTypes/contact/hooks/1/projection/0",
        ),
    ] {
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic["source"]["file"] == file.display().to_string())
            .unwrap();
        assert_eq!(diagnostic["path"], pointer, "{diagnostic}");
        let authored = std::str::from_utf8(&bytes).unwrap();
        let (line, text) = authored
            .lines()
            .enumerate()
            .find(|(_, text)| text.contains("no-such-field"))
            .unwrap();
        assert_eq!(diagnostic["source"]["line"], line + 1, "{diagnostic}");
        assert_eq!(
            diagnostic["source"]["column"],
            text.find('"').unwrap() + 1,
            "{diagnostic}"
        );
        assert!(
            !diagnostic["message"].as_str().unwrap().contains("(in "),
            "{diagnostic}"
        );
    }
}

#[test]
fn check_places_record_extension_diagnostics_in_the_exact_module_blocks() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: extension-diagnostic-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://extension-diagnostic-fixture.example.test
datasets:
  test-dataset: {}
modules:
  core:
    version: "1"
"#,
    );
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).expect("module directory is created");
    fs::write(
        module_directory.join("module.yaml"),
        br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
recordTypes:
  record:
    primaryDataset: test-dataset
    route: records
    mutationMode: create-only
    fields:
      - id: code
        type: string
        maximumLength: 64
        classification: internal
extendRecordTypes:
  record:
    indexes:
      - id: by-missing
        fields: [missing]
    readPaths:
      - id: missing-link
        route: missing-link
        through: missing-association
        to: missing-target
"#,
    )
    .expect("module source is written");

    let output = bregctl(&["--format", "json", "check", path(project.path())]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array");
    for (code, pointer, line, column) in [
        (
            "breg.index.fields-invalid",
            "/extendRecordTypes/record/indexes/0/fields",
            19,
            17,
        ),
        (
            "breg.read-path.through-unknown",
            "/extendRecordTypes/record/readPaths/0/through",
            23,
            18,
        ),
    ] {
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic["code"] == code)
            .unwrap_or_else(|| panic!("{code} is reported: {report:#?}"));
        assert_check_diagnostic(diagnostic, Some("BRegModule"));
        assert_eq!(diagnostic["path"], pointer, "{diagnostic:#?}");
        assert_eq!(
            diagnostic["source"]["file"],
            module_directory.join("module.yaml").display().to_string()
        );
        assert_eq!(diagnostic["source"]["line"], line, "{diagnostic:#?}");
        assert_eq!(diagnostic["source"]["column"], column, "{diagnostic:#?}");
        assert!(
            !diagnostic["message"]
                .as_str()
                .expect("message is text")
                .contains("(in "),
            "an exact extension pointer does not carry an unresolved compiler path: {diagnostic:#?}"
        );
    }
}

#[test]
fn hook_program_errors_point_to_the_declaring_module_and_explain_names_the_stopped_stage() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: hook-diagnostic-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://hook-diagnostic-fixture.example.test
datasets:
  test-dataset: {}
modules:
  hooks:
    version: "1"
"#,
    );
    let module_directory = project.path().join("modules/hooks");
    fs::create_dir_all(module_directory.join("hooks")).expect("module asset directory is created");
    fs::write(
        module_directory.join("module.yaml"),
        br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: hooks
version: "1"
recordTypes:
  first:
    primaryDataset: test-dataset
    route: first
    mutationMode: create-only
    fields:
      - {id: code, type: string, maximumLength: 64, classification: public}
    hooks:
      - id: first-created
        phase: after
        trigger: created
        projection: [code]
        handler: {type: url, destinationId: audit}
  second:
    primaryDataset: test-dataset
    route: second
    mutationMode: create-only
    fields:
      - {id: code, type: string, maximumLength: 64, classification: public}
    hooks:
      - id: second-created
        phase: after
        trigger: created
        projection: [code]
        handler:
          type: rhai
          script: hooks/second.rhai
          abi: registry.hook-handler/v1
"#,
    )
    .expect("module source is written");
    fs::write(
        module_directory.join("hooks/second.rhai"),
        b"fn handle(ctx) { #{answer: \"none\"",
    )
    .expect("broken hook source is written");

    let checked = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report = json_stdout(&checked);
    let diagnostic = report["diagnostics"]
        .as_array()
        .expect("diagnostics is a list")
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.hook.handler-parse")
        .unwrap_or_else(|| panic!("hook parse diagnostic is reported: {report:#?}"));
    assert_eq!(
        diagnostic["path"],
        "/recordTypes/second/hooks/0/handler/script"
    );
    assert_eq!(
        diagnostic["source"]["file"],
        module_directory.join("module.yaml").display().to_string()
    );

    let explained = bregctl(&["--format", "json", "explain", "model", path(project.path())]);
    assert_eq!(explained.status.code(), Some(1), "{explained:?}");
    let refusal = json_stdout(&explained);
    let stopped = refusal["diagnostics"]
        .as_array()
        .expect("diagnostics is a list")
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.compile.later-checks-skipped")
        .unwrap_or_else(|| panic!("stopped stage is reported: {refusal:#?}"));
    let message = stopped["message"].as_str().expect("message is text");
    assert!(message.contains("source validation"), "{stopped:#?}");
    for subject in [
        "model",
        "access",
        "routes",
        "queries",
        "actions",
        "proposals",
        "events",
    ] {
        assert!(message.contains(subject), "{subject:?} in {stopped:#?}");
    }
}

#[test]
fn explain_access_names_membership_constraints_instead_of_unrestricted_rows() {
    let project = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/fixtures/organization-membership-access")
        .canonicalize()
        .unwrap();
    let output = bregctl(&["explain", "access", path(&project)]);
    assert!(output.status.success(), "{output:?}");
    let human = String::from_utf8(output.stdout).unwrap();
    let aligned = human
        .lines()
        .skip_while(|line| line.trim() != "profile member")
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with("profile "))
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(aligned.contains("row restrictions (all) governed membership required"));
    assert!(aligned.contains("membership restrictions (all)"));
    assert!(aligned.contains("membershipRecordType"));
    assert!(!aligned.contains("row restrictions (all) unrestricted"));
}

#[test]
fn check_and_package_refuse_a_client_shared_by_a_consent_gated_and_an_ungated_profile() {
    const SHARED: &str = "breg.consent.require-shared-client";
    let source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../registry-breg/tests/fixtures/consent-access.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let codes = |report: &Value| {
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|diagnostic| {
                diagnostic["code"]
                    .as_str()
                    .is_some_and(|code| code.starts_with("breg.access.consent-") || code == SHARED)
            })
            .map(|diagnostic| {
                (
                    diagnostic["code"].as_str().unwrap().to_owned(),
                    diagnostic["severity"].as_str().unwrap().to_owned(),
                )
            })
            .collect::<BTreeSet<_>>()
    };

    // An ungated reader that admits any client stays a warning.
    let any_client = TestProject::from_registry_source(include_bytes!(
        "../../registry-breg/tests/fixtures/consent-access.yaml"
    ));
    let output = bregctl(&["--format", "json", "check", path(any_client.path())]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        codes(&json_stdout(&output)),
        BTreeSet::from([(
            "breg.access.consent-ungated-client".to_owned(),
            "warning".to_owned()
        )])
    );

    // A client both profiles admit decides whether consent applies, so the
    // project does not compile.
    let mut shared = source.clone();
    shared["accessProfiles"]["steward"]["actorKind"] = json!("service");
    shared["accessProfiles"]["steward"]["requesterClients"] =
        json!(["wfp-scope", "steward-console"]);
    let project =
        TestProject::from_registry_source(serde_norway::to_string(&shared).unwrap().as_bytes());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(
        codes(&report),
        BTreeSet::from([(SHARED.to_owned(), "error".to_owned())])
    );
    let refusal = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == SHARED)
        .unwrap();
    let message = refusal["message"].as_str().unwrap();
    assert!(message.contains("wfp-scope"), "{refusal}");
    assert!(!message.contains("steward-console"), "{refusal}");
    assert!(message.contains("its own client"), "{refusal}");

    let build = project.path().join("build");
    let package = bregctl(&[
        "--format",
        "json",
        "package",
        path(project.path()),
        "--schema-fingerprint",
        &"0".repeat(64),
        "--test-receipt",
        path(&project.path().join("receipt.json")),
        "--output",
        path(&build),
    ]);
    assert_eq!(package.status.code(), Some(1), "{package:?}");
    assert!(
        codes(&json_stdout(&package)).contains(&(SHARED.to_owned(), "error".to_owned())),
        "{package:?}"
    );
    assert!(!build.exists());

    // Giving the ungated profile its own client clears both codes.
    let mut separate = source;
    separate["accessProfiles"]["steward"]["actorKind"] = json!("service");
    separate["accessProfiles"]["steward"]["requesterClients"] = json!(["steward-console"]);
    let project =
        TestProject::from_registry_source(serde_norway::to_string(&separate).unwrap().as_bytes());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(codes(&json_stdout(&output)), BTreeSet::new());
}

#[test]
fn explain_access_states_consent_gates_recipients_and_the_ungated_client() {
    let project = TestProject::from_registry_source(include_bytes!(
        "../../registry-breg/tests/fixtures/consent-access.yaml"
    ));
    let path = project.path().to_str().unwrap();
    let output = bregctl(&["explain", "access", path]);
    assert!(output.status.success(), "{output:?}");
    let human = String::from_utf8(output.stdout).unwrap();
    let aligned = human.split_whitespace().collect::<Vec<_>>().join(" ");
    for expected in [
        "warning[breg.access.consent-ungated-client]",
        "/accessProfiles/steward/permissions/records/0",
        "consent required (all) [{\"on\":\"id\",\"record\":\"consent-decision\"}]",
        "Consent:",
        "permission food-targeting over person",
        "whose scope is `food-targeting`",
        "record consent-decision",
        "scope food-targeting",
        "maximum duration 365 days",
        "readable fields district (internal), given-name (restricted)",
        "issuing actions record-consent (steward)",
        "client wfp-scope wfp: referral-network, wfp",
        "group referral-network wfp, ngo-alpha: ngo-alpha-portal, wfp-scope",
        "organization ngo-beta retired",
        "consent issuers record-consent (steward)",
        "retiredConsentScopes",
    ] {
        assert!(aligned.contains(expected), "{expected:?} in {human}");
    }

    let scenario = project.path().join("scenario.json");
    fs::write(
        &scenario,
        serde_json::to_vec(&json!({
            "recordType": "person",
            "accessProfile": "food-targeting",
            "operation": "get",
            "claims": {
                "principalClaim": "principal",
                "principal": "synthetic-caseworker",
                "scopes": ["records:read"],
                "purpose": "food-assistance",
                "actorKind": "service",
                "requesterClient": "wfp-scope"
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let output = bregctl(&[
        "explain",
        "access",
        path,
        "--scenario",
        scenario.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{output:?}");
    let human = String::from_utf8(output.stdout).unwrap();
    let aligned = human.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        aligned.contains("Synthetic profile admission: allowed"),
        "{human}"
    );
    assert!(
        aligned.contains("recipients referral-network, wfp"),
        "{human}"
    );

    fs::write(&scenario, br#"{"recordType":"person","accessProfile":"food-targeting","operation":"get","claims":{"requester":"wfp-scope"}}"#).unwrap();
    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "access",
        path,
        "--scenario",
        scenario.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let message = json_stdout(&output)["diagnostics"][0]["message"].clone();
    assert!(
        message
            .as_str()
            .unwrap()
            .contains("actorKind, requesterClient"),
        "{message}"
    );
}

#[test]
fn missing_action_script_identifies_action_and_safe_relative_path() {
    let project = TestProject::from_registry_source(include_bytes!(
        "../../../products/breg/acceptance/person-registration-rhai/registry.yaml"
    ));
    fs::create_dir(project.path().join("scripts")).unwrap();
    fs::write(
        project.path().join("scripts/register-person-with-registration.rhai"),
        include_bytes!("../../../products/breg/acceptance/person-registration-rhai/scripts/register-person-with-registration.rhai"),
    )
    .unwrap();
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostic = report["diagnostics"]
        .as_array()
        .expect("check returns structured diagnostics")
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.source.planner-asset-missing")
        .unwrap_or_else(|| panic!("the missing planner asset is reported: {report}"));
    assert_eq!(diagnostic["code"], "breg.source.planner-asset-missing");
    assert_eq!(
        diagnostic["path"],
        "/actionPlans/register-person-plan/source"
    );
    assert_eq!(
        diagnostic["source"]["file"],
        project.path().join("registry.yaml").display().to_string()
    );
    assert!(diagnostic["message"]
        .as_str()
        .unwrap()
        .contains("scripts/register-person.rhai"));
    assert_check_diagnostic(diagnostic, Some("BRegProject"));
    let skipped = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.compile.later-checks-skipped")
        .unwrap_or_else(|| panic!("the stopped compiler stage is reported: {report}"));
    assert!(skipped["message"]
        .as_str()
        .unwrap()
        .contains("Action compilation"));
    assert!(skipped["message"]
        .as_str()
        .unwrap()
        .contains("proposals, and events"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("fn handle"));
}

#[test]
fn capture_failure_shares_the_registry_warning_budget() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/acceptance/person-registration-rhai/registry.yaml"
        ))
        .expect("the acceptance project uses the supported YAML subset")
        .expect("the acceptance project is nonempty")
        .to_json_value();
    source["recipients"] = json!({
        "organizations": (0..102)
            .map(|index| json!({
                "id": format!("recipient-{index}"),
                "name": "Review",
                "contact": format!("recipient-{index}@example.test"),
                "clients": []
            }))
            .collect::<Vec<_>>(),
        "groups": []
    });
    let project = TestProject::from_registry_source(
        &serde_json::to_vec_pretty(&source).expect("project serializes"),
    );
    fs::create_dir(project.path().join("scripts")).expect("scripts directory creates");
    fs::write(
        project
            .path()
            .join("scripts/register-person-with-registration.rhai"),
        include_bytes!("../../../products/breg/acceptance/person-registration-rhai/scripts/register-person-with-registration.rhai"),
    )
    .expect("the later planner source is present");

    let output = bregctl(&["--format", "json", "check", path(project.path())]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let registry_file = project.path().join("registry.yaml").display().to_string();
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("check returns diagnostics")
        .iter()
        .filter(|diagnostic| diagnostic["source"]["file"] == registry_file)
        .collect::<Vec<_>>();
    assert_eq!(diagnostics.len(), 101, "{report}");
    let capture = diagnostics
        .iter()
        .position(|diagnostic| diagnostic["code"] == "breg.source.planner-asset-missing")
        .expect("the capture failure remains inside the file budget");
    assert!(capture < 100, "{report}");
    assert_eq!(
        diagnostics[capture]["path"],
        "/actionPlans/register-person-plan/source"
    );
    let stopped = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.compile.later-checks-skipped")
        .unwrap_or_else(|| {
            panic!("the stopped compiler stage survives the warning budget: {report}")
        });
    assert!(stopped["message"]
        .as_str()
        .unwrap()
        .contains("Action compilation"));
    assert!(
        diagnostics[..100]
            .iter()
            .filter(|diagnostic| diagnostic["code"] == "breg.recipient.duplicate-name")
            .count()
            > 90,
        "reader warnings still share the bounded report: {report}"
    );
    let overflow = diagnostics[100];
    assert_eq!(overflow["code"], "config.too-many-problems");
    assert_eq!(overflow["severity"], "warning");
    assert!(overflow["message"]
        .as_str()
        .unwrap()
        .contains("more problems in this file are not shown"));

    let human = bregctl(&["check", path(project.path())]);
    assert_eq!(human.status.code(), Some(1), "{human:?}");
    assert!(
        String::from_utf8_lossy(&human.stderr).ends_with(" in 1 file\n"),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
}

#[test]
fn capture_fallback_retains_warnings_from_documents_read_before_or_after_a_refusal() {
    let project_warning = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: fallback-project-warning
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://fallback-project-warning.example.test
datasets:
  records: {}
modules:
  core:
    version: "1"
recordTypes: {}
recipients:
  organizations:
    - {id: first, name: Review, contact: first@example.test, clients: []}
    - {id: second, name: review, contact: second@example.test, clients: []}
"#,
    );
    let module_directory = project_warning.path().join("modules/core");
    fs::create_dir_all(&module_directory).expect("module directory creates");
    fs::write(
        module_directory.join("module.yaml"),
        br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
recordTypes: invalid
"#,
    )
    .expect("invalid module writes");

    let output = bregctl(&["--format", "json", "check", path(project_warning.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(
        diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic["code"] == "breg.recipient.duplicate-name"
                    && diagnostic["source"]["file"]
                        == project_warning
                            .path()
                            .join("registry.yaml")
                            .display()
                            .to_string()
            })
            .count(),
        1,
        "the decoded project warning is retained once: {report}"
    );
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic["severity"] == "error"
            && diagnostic["source"]["file"]
                == module_directory.join("module.yaml").display().to_string()
    }));

    let module_warning = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: fallback-module-warning
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://fallback-module-warning.example.test
datasets: []
modules: {}
recordTypes: invalid
"#,
    );
    let module_directory = module_warning.path().join("modules/core");
    fs::create_dir_all(&module_directory).expect("module directory creates");
    fs::write(
        module_directory.join("module.yaml"),
        br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
recordTypes:
  first:
    label: Review
    primaryDataset: records
    route: first
    mutationMode: mutable
    fields: []
  second:
    label: review
    primaryDataset: records
    route: second
    mutationMode: mutable
    fields: []
"#,
    )
    .expect("warning module writes");

    let output = bregctl(&["--format", "json", "check", path(module_warning.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic["severity"] == "error"
            && diagnostic["source"]["file"]
                == module_warning
                    .path()
                    .join("registry.yaml")
                    .display()
                    .to_string()
    }));
    assert_eq!(
        diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic["code"] == "breg.record-type.duplicate-label"
                    && diagnostic["source"]["file"]
                        == module_directory.join("module.yaml").display().to_string()
            })
            .count(),
        1,
        "the decoded module warning is retained once: {report}"
    );
}

#[test]
fn access_review_example_explains_simulates_and_refuses_footguns_without_live_data() {
    let project = TestProject::from_registry_source(include_bytes!(
        "fixtures/retained-native/access-review/registry.yaml"
    ));
    let path = project.path().to_str().unwrap();
    let check = bregctl(&["--format", "json", "check", path, "--deny-warnings"]);
    assert!(check.status.success(), "{check:?}");
    let human = bregctl(&["explain", "access", path]);
    assert!(human.status.success());
    let text = String::from_utf8(human.stdout).unwrap();
    for expected in [
        "required scopes (all)",
        "allowed purposes (any)",
        "row restrictions (all)",
        "  record type record (internal)\n",
        "    profile district-reader\n",
        "principal claim         registry_principal",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    let scenario_path = project.path().join("scenario.json");
    for (source, expected, reason) in [
        (
            &include_bytes!("fixtures/retained-native/access-review/allowed.json")[..],
            true,
            "profile_requirements_satisfied",
        ),
        (
            &include_bytes!("fixtures/retained-native/access-review/missing-scope.json")[..],
            false,
            "required-scope-missing",
        ),
    ] {
        fs::write(&scenario_path, source).unwrap();
        let output = bregctl(&[
            "--format",
            "json",
            "explain",
            "access",
            path,
            "--scenario",
            scenario_path.to_str().unwrap(),
        ]);
        assert!(output.status.success(), "{output:?}");
        let report = json_stdout(&output);
        assert_eq!(report["explanation"]["admitted"], expected);
        assert_eq!(report["explanation"]["reason"], reason);
        assert_eq!(report["explanation"]["recordAccess"], "not-evaluated");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-reader"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-district"));
    }
    for malformed in [
        r#"{"recordType":"record","recordType":"other","secret":"private-scenario-canary"}"#,
        r#"{"unexpected":"private-scenario-canary"}"#,
    ] {
        fs::write(&scenario_path, malformed).unwrap();
        let output = bregctl(&[
            "--format",
            "json",
            "explain",
            "access",
            path,
            "--scenario",
            scenario_path.to_str().unwrap(),
        ]);
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-scenario-canary"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-scenario-canary"));
    }
    let mut source: Value = serde_norway::from_slice(include_bytes!(
        "fixtures/retained-native/access-review/registry.yaml"
    ))
    .unwrap();
    source["accessProfiles"]["district-reader"]["permissions"]["records"][0]["rowBoundaries"] =
        serde_json::json!("unrestricted");
    fs::write(
        project.path().join("registry.yaml"),
        serde_json::to_vec(&source).unwrap(),
    )
    .unwrap();
    let refused = bregctl(&["--format", "json", "check", path]);
    assert!(!refused.status.success());
    assert!(json_stdout(&refused)["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "breg.access.requirements-row-boundary-missing"));
    source["recordTypes"]["record"]
        .as_object_mut()
        .unwrap()
        .remove("accessRequirements");
    fs::write(
        project.path().join("registry.yaml"),
        serde_json::to_vec(&source).unwrap(),
    )
    .unwrap();
    assert!(bregctl(&["check", path]).status.success());
    assert!(bregctl(&["check", path, "--deny-warnings"])
        .status
        .success());
}

fn facility_package_fixture() -> (TestProject, PathBuf, String) {
    let directory = TestProject::from_registry_source(include_bytes!(
        "../../../products/breg/examples/facility/registry.yaml"
    ));
    let prepared =
        prepare_package_with_project_assets(
            PackageBuildRequest {
                from_package_digest: None,
                compiler_source_revision: "facility-registry-0.1.0".to_owned(),
                schema_fingerprint:
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                        .to_owned(),
                project: PackageSourceFile {
                    path: "source/registry.yaml".to_owned(),
                    bytes: include_bytes!("../../../products/breg/examples/facility/registry.yaml")
                        .to_vec(),
                },
                modules: Vec::new(),
                fixture_journeys: PackageSourceFile {
                    path: FIXTURE_JOURNEYS_PATH.to_owned(),
                    bytes: include_bytes!(
                        "../../../products/breg/examples/facility/tests/journeys.yaml"
                    )
                    .to_vec(),
                },
                migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
            },
            vec![PackageSourceFile {
                path: "plans/correct-address.rhai".to_owned(),
                bytes: include_bytes!(
                    "../../../products/breg/examples/facility/plans/correct-address.rhai"
                )
                .to_vec(),
            }],
        )
        .expect("facility package prepares");
    let package_digest = prepared
        .package_digest()
        .expect("facility package digest derives");
    let package = directory.path().join("package");
    prepared
        .publish_to_directory(&package)
        .expect("facility package publishes");
    (directory, package, package_digest)
}

#[test]
fn explain_access_accepts_a_verified_package_and_matches_the_project_report() {
    let (_directory, package, package_digest) = facility_package_fixture();
    let project =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../products/breg/examples/facility");
    let project_output = bregctl(&[
        "--format",
        "json",
        "explain",
        "access",
        path(&project),
        "--production",
    ]);
    assert!(project_output.status.success(), "{project_output:?}");
    let package_output = bregctl(&[
        "--format",
        "json",
        "explain",
        "access",
        "--package",
        path(&package),
    ]);
    assert!(package_output.status.success(), "{package_output:?}");

    let mut project_report = json_stdout(&project_output);
    let mut package_report = json_stdout(&package_output);
    assert_eq!(package_report["packageDigest"], package_digest);
    package_report
        .as_object_mut()
        .expect("package report is an object")
        .remove("packageDigest");
    let package_source = package.join("source/registry.yaml").display().to_string();
    // A package does not carry the project's acceptances, and an accepted
    // finding is listed apart from the others.
    for report in [&mut project_report, &mut package_report] {
        let diagnostics = report["diagnostics"].as_array_mut().unwrap();
        for diagnostic in &mut *diagnostics {
            diagnostic.as_object_mut().unwrap().remove("acceptedReason");
        }
        diagnostics.sort_by_key(|diagnostic| diagnostic["path"].to_string());
    }
    for diagnostic in project_report["diagnostics"]
        .as_array_mut()
        .expect("project diagnostics are an array")
    {
        if diagnostic.get("source").is_some() {
            diagnostic["source"]["file"] = json!(package_source);
        }
        if let Some(related) = diagnostic.get_mut("related").and_then(Value::as_array_mut) {
            for location in related {
                location["file"] = json!(package_source);
            }
        }
    }
    assert_eq!(package_report, project_report);
}

#[test]
fn explain_access_refuses_a_tampered_package_before_rendering() {
    let (_directory, package, _package_digest) = facility_package_fixture();
    fs::write(package.join("REVISION"), b"tampered\n").expect("package is tampered");

    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "access",
        "--package",
        path(&package),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "breg.package.integrity-refused"
    );
    assert!(report.get("explanation").is_none());
    assert!(report.get("packageDigest").is_none());
}

#[test]
fn explain_package_refuses_conflicting_sources_and_incompatible_options() {
    let (directory, package, _package_digest) = facility_package_fixture();
    let scenario = directory.path().join("scenario.json");
    fs::write(&scenario, b"{}").expect("scenario writes");
    for (arguments, code) in [
        (
            vec![
                "explain",
                "access",
                path(directory.path()),
                "--package",
                path(&package),
            ],
            "breg.explain.package-project-conflict",
        ),
        (
            vec!["explain", "model", "--package", path(&package)],
            "breg.explain.package-subject",
        ),
        (
            vec![
                "explain",
                "access",
                "--package",
                path(&package),
                "--production",
            ],
            "breg.explain.package-profile",
        ),
        (
            vec![
                "explain",
                "access",
                "--package",
                path(&package),
                "--scenario",
                path(&scenario),
            ],
            "breg.explain.package-scenario",
        ),
    ] {
        let mut full_arguments = vec!["--format", "json"];
        full_arguments.extend(arguments);
        let output = bregctl(&full_arguments);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report = json_stdout(&output);
        assert_eq!(report["diagnostics"][0]["code"], code, "{report}");
        assert_eq!(
            report["diagnostics"][0]["suggestedAction"],
            "correct-command-usage"
        );
    }
}

#[test]
fn access_explanation_renders_timer_writers_and_product_owned_future_effect() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: timer-explanation
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://timer-explanation.example.test
datasets:
  records: {}
recordTypes:
  entry:
    primaryDataset: records
    route: entries
    mutationMode: mutable
    classification: internal
    fields:
      - {id: active, type: boolean, classification: internal}
      - {id: activates-at, type: timestamp, classification: internal}
      - {id: note, type: string, maximumLength: 64, classification: internal}
    timers:
      - id: activate
        at: activates-at
        when: {field: active, equals: false}
        invoke: activate-entry
        input:
          entry: {fromRecordId: true}
          note: {fromField: note}
timerGrants:
  - {recordType: entry, timer: activate}
actions:
  activate-entry:
    execution: {mode: immediate}
    inputs:
      - {id: entry, type: reference, target: entry, required: true, classification: internal}
      - {id: note, type: string, maximumLength: 64, required: true, classification: internal}
    plan:
      type: fixed
      effects:
        - id: activated
          target: {fromInput: entry}
          operation: patch
          set: {active: {value: true}}
  schedule-entry:
    execution: {mode: immediate}
    inputs:
      - {id: entry, type: reference, target: entry, required: true, classification: internal}
      - {id: at, type: timestamp, required: true, classification: internal}
      - {id: note, type: string, maximumLength: 64, required: true, classification: internal}
    plan:
      type: fixed
      effects:
        - id: scheduled
          target: {fromInput: entry}
          operation: patch
          set: {activates-at: {fromInput: at}, note: {fromInput: note}}
accessProfiles:
  clerk:
    default: true
    principalClaim: registry_principal
    requiredScopes: [entry:write]
    permissions:
      records:
        - recordType: entry
          operations: [get, patch]
          readableFields: [active, activates-at, note]
          writableFields: [active, activates-at, note]
          rowBoundaries: unrestricted
      actions:
        - action: schedule-entry
          operations: [invoke]
          targets:
            - {recordType: entry, rowBoundaries: unrestricted}
          results: [scheduled]
"#,
    );
    let project_path = path(project.path());

    let json_output = bregctl(&["--format", "json", "explain", "access", project_path]);
    assert!(json_output.status.success(), "{json_output:?}");
    let report = json_stdout(&json_output);
    let explanation = &report["explanation"];
    assert_eq!(
        explanation["apiVersion"],
        "id.registrystack.org/formats/breg/access-explanation/v2"
    );
    let timer = &explanation["timers"][0];
    assert_eq!(timer["recordType"], "entry");
    assert_eq!(timer["timer"], "activate");
    assert_eq!(timer["futureEffect"]["authority"], "product-owned");
    assert_eq!(timer["futureEffect"]["recordGrantRelationship"], "none");
    assert!(timer["controlWriters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|writer| {
            writer["surface"] == "action"
                && writer["id"] == "schedule-entry"
                && writer["accessProfiles"] == json!(["clerk"])
        }));

    let human_output = bregctl(&["explain", "access", project_path]);
    assert!(human_output.status.success(), "{human_output:?}");
    let human = String::from_utf8(human_output.stdout).unwrap();
    for expected in [
        "Record timers:",
        "timer entry/activate",
        "autonomous authority",
        "product-owned",
        "direct Record grant relationship",
        "control writer schedule-entry (action)",
        "future effect patch entry",
        "future effect get entry",
    ] {
        assert!(human.contains(expected), "{expected:?} in {human}");
    }
}
const PACKAGE_INSTANCE: &str = "verify-instance";
const PACKAGE_DATABASE: &str = "verify-database";
const PACKAGE_SOURCE_REVISION: &str = "verify-compiler-source";
const PACKAGE_VALUE_CANARY: &str = "verify-path-trust-secret-sql-canary";
const VERIFY_RUNTIME_DATABASE_SECRET_CANARY: &str = "VERIFY_RUNTIME_DATABASE_SECRET_IS_NOT_OPENED";
const VERIFY_MIGRATION_DATABASE_SECRET_CANARY: &str =
    "VERIFY_MIGRATION_DATABASE_SECRET_IS_NOT_OPENED";
const SCHEMA_TEST_AUTHORED_SOURCE_CEILING_BYTES: usize = 1024 * 1024;
const PACKAGE_FIXTURE_JOURNEYS: &[u8] =
    br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: package-record-list
    steps:
      - id: list-records
        recordType: record
        accessProfile: reader
        claims: {principal: package-reader}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;
const DATA_FIXTURE_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: data-record-list
    steps:
      - id: list-records
        recordType: record
        accessProfile: operator
        claims: {principal: data-operator, scopes: [records:write]}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;

struct TestProject {
    root: PathBuf,
}

impl TestProject {
    fn asset_fixture() -> Self {
        let project = Self::from_registry_source(asset_fixture());
        // The acceptance project locks a module, so its source travels with the
        // registry document; a lock without a source is a deleted module.
        let module_directory = project.path().join("modules/asset-site-placement-core");
        fs::create_dir_all(&module_directory).expect("module directory is created");
        fs::write(module_directory.join("module.yaml"), asset_fixture_module())
            .expect("module source is copied");
        project
    }

    fn from_registry_source(source: &[u8]) -> Self {
        let temporary_parent = std::env::current_dir().expect("current directory is available");
        let root = temporary_parent.join(format!(
            "bregctl-test-{}-{}",
            std::process::id(),
            TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("test directory is created");
        fs::write(root.join("registry.yaml"), source).expect("fixture is copied");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TestProject {
    fn drop(&mut self) {
        if self.root.exists() {
            fs::remove_dir_all(&self.root).expect("test directory is removed");
        }
    }
}

struct RuntimePackageFixture {
    directory: TestProject,
    package: PathBuf,
    runtime_config: PathBuf,
    package_digest: String,
}

impl RuntimePackageFixture {
    fn production(bind: SocketAddr) -> Self {
        Self::production_with_module(bind, package_module_bytes())
    }

    fn production_with_module(bind: SocketAddr, module_bytes: Vec<u8>) -> Self {
        let directory = TestProject::from_registry_source(authoring_fixture());
        let module = parse_module_json(&module_bytes).expect("package module parses");
        let project_bytes = package_project_bytes(&module_digest(&module));
        let prepared =
            prepare_package(PackageBuildRequest {
                from_package_digest: None,
                compiler_source_revision: PACKAGE_SOURCE_REVISION.to_owned(),
                schema_fingerprint:
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                        .to_owned(),
                project: PackageSourceFile {
                    path: "source/registry.yaml".to_owned(),
                    bytes: project_bytes,
                },
                modules: vec![PackageModuleSource {
                    id: "core".to_owned(),
                    path: "source/modules/core/module.yaml".to_owned(),
                    bytes: module_bytes,
                    assets: Vec::new(),
                }],
                fixture_journeys: PackageSourceFile {
                    path: "tests/journeys.yaml".to_owned(),
                    bytes: PACKAGE_FIXTURE_JOURNEYS.to_vec(),
                },
                migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
            })
            .expect("package prepares");
        validate_fixture_journeys(PACKAGE_FIXTURE_JOURNEYS, prepared.registry())
            .expect("package fixture journeys resolve against the packaged registry");
        let package = directory.path().join("package");
        let package_digest = prepared
            .package_digest()
            .expect("the package digest derives");
        prepared
            .publish_to_directory(&package)
            .expect("package publishes");
        let runtime_config = write_runtime_config(directory.path(), &package, bind);
        Self {
            directory,
            package,
            runtime_config,
            package_digest,
        }
    }

    fn variant(&self, name: &str, from: &str, to: &str) -> PathBuf {
        let target = self.directory.path().join(format!("{name}.yaml"));
        let source = fs::read_to_string(&self.runtime_config).expect("runtime config reads");
        assert!(source.contains(from), "runtime replacement is exact");
        fs::write(&target, source.replacen(from, to, 1)).expect("runtime variant writes");
        target
    }
}

fn asset_fixture() -> &'static [u8] {
    include_bytes!("../../../products/breg/acceptance/asset-site-placement/registry.yaml")
}

fn asset_fixture_module() -> &'static [u8] {
    include_bytes!(
        "../../../products/breg/acceptance/asset-site-placement/modules/asset-site-placement-core/module.yaml"
    )
}

fn authoring_fixture() -> &'static [u8] {
    br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: cli-authoring-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://cli-authoring-fixture.example.test
datasets:
  test-dataset: {}
recordTypes:
  record:
    primaryDataset: test-dataset
    route: records
    mutationMode: create-only
    fields:
      - id: code
        type: string
        maximumLength: 64
        classification: internal
"#
}

fn action_fixture() -> &'static [u8] {
    br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: action-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://action-fixture.example.test
datasets:
  test-dataset: {}
recordTypes:
  household:
    primaryDataset: test-dataset
    route: households
    mutationMode: mutable
    fields:
      - {id: household-code, apiName: householdCode, type: string, required: true, maximumLength: 64, classification: internal}
      - {id: contact-person, apiName: contactPerson, type: reference, target: person, required: false, classification: restricted}
  person:
    primaryDataset: test-dataset
    route: people
    mutationMode: mutable
    fields:
      - {id: person-code, apiName: personCode, type: string, required: true, maximumLength: 64, classification: restricted}
      - {id: legal-name, apiName: legalName, type: string, required: true, maximumLength: 160, classification: restricted}
  group-membership:
    primaryDataset: test-dataset
    route: group-memberships
    mutationMode: create-only
    fields:
      - {id: person, type: reference, target: person, required: true, classification: restricted}
      - {id: household, type: reference, target: household, required: true, classification: restricted}
actions:
  register-household-contact:
    inputs:
      - {id: household, apiName: householdId, type: reference, target: household, required: true, classification: restricted}
      - {id: person-code, apiName: personCode, type: string, required: true, maximumLength: 64, classification: restricted}
      - {id: legal-name, apiName: legalName, type: string, required: true, maximumLength: 160, classification: restricted}
    execution: {mode: immediate}
    plan:
      type: fixed
      effects:
        - id: person
          target: {recordType: person}
          operation: create
          set:
            person-code: {fromInput: person-code}
            legal-name: {fromInput: legal-name}
        - id: membership
          target: {recordType: group-membership}
          operation: create
          set:
            person: {fromEffect: person}
            household: {fromInput: household}
        - id: household
          target: {fromInput: household}
          operation: patch
          set:
            contact-person: {fromEffect: person}
accessProfiles:
  contact-registrar:
    default: true
    principalClaim: private_claim_name
    requiredScopes: [registry:contact:register]
    requiredPurposes: [contact-registration]
    permissions:
      actions:
        - action: register-household-contact
          operations: [invoke]
          targets:
            - {recordType: household, rowBoundaries: unrestricted}
            - {recordType: person, rowBoundaries: unrestricted}
            - {recordType: group-membership, rowBoundaries: unrestricted}
          results: [person, membership, household]
  contact-auditor:
    principalClaim: other_private_claim
    requiredScopes: [registry:contact:audit]
    requiredPurposes: [contact-audit]
    permissions:
      actions:
        - action: register-household-contact
          operations: [invoke]
          targets:
            - {recordType: household, rowBoundaries: unrestricted}
            - {recordType: person, rowBoundaries: unrestricted}
            - {recordType: group-membership, rowBoundaries: unrestricted}
          results: [household]
"#
}

/// Unlike `action_fixture`, whose access profiles grant only action permissions
/// (see `explain_access_includes_action_only_grants_and_target_reach`), this project
/// grants both an entity-level operation and an action invocation, so `explain routes`
/// serves a genuinely mixed list: entity routes and action routes side by side.
fn mixed_entity_and_action_route_fixture() -> &'static [u8] {
    br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: mixed-route-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://mixed-route-fixture.example.test
datasets:
  test-dataset: {}
recordTypes:
  household:
    primaryDataset: test-dataset
    route: households
    mutationMode: mutable
    fields:
      - {id: household-code, apiName: householdCode, type: string, required: true, maximumLength: 64, classification: internal}
actions:
  archive-household:
    inputs:
      - {id: household, apiName: householdId, type: reference, target: household, required: true, classification: restricted}
      - {id: household-code, apiName: householdCode, type: string, required: true, maximumLength: 64, classification: internal}
    execution: {mode: immediate}
    plan:
      type: fixed
      effects:
        - id: household
          target: {fromInput: household}
          operation: patch
          set:
            household-code: {fromInput: household-code}
accessProfiles:
  household-reader:
    default: true
    principalClaim: registry_principal
    requiredScopes: unrestricted
    requiredPurposes: [household-read]
    permissions:
      records:
        - recordType: household
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [household-code]
          writableFields: []
  household-archiver:
    principalClaim: registry_principal
    requiredScopes: [household:archive]
    requiredPurposes: [household-archive]
    permissions:
      actions:
        - action: archive-household
          operations: [invoke]
          targets:
            - {recordType: household, rowBoundaries: unrestricted}
          results: [household]
"#
}

fn packaging_project() -> TestProject {
    let module_bytes = package_module_bytes();
    let module = parse_module_json(&module_bytes).expect("package module parses");
    let project =
        TestProject::from_registry_source(&package_project_bytes(&module_digest(&module)));
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).expect("package module directory creates");
    fs::write(module_directory.join("module.yaml"), module_bytes).expect("package module writes");
    let tests_directory = project.path().join("tests");
    fs::create_dir(&tests_directory).expect("package tests directory creates");
    fs::write(
        tests_directory.join("journeys.yaml"),
        PACKAGE_FIXTURE_JOURNEYS,
    )
    .expect("package fixture journeys write");
    project
}

fn prepare_packaging_candidate(project: &TestProject, schema_fingerprint: &str) -> PreparedPackage {
    prepare_package(packaging_request(project, schema_fingerprint))
        .expect("package candidate prepares")
}

fn packaging_request(project: &TestProject, schema_fingerprint: &str) -> PackageBuildRequest {
    let project_bytes =
        fs::read(project.path().join("registry.yaml")).expect("package project reads");
    let project_source = parse_project_yaml(&project_bytes).expect("package project parses");
    let identity = project_source
        .package
        .as_ref()
        .expect("package identity exists");
    let module_bytes =
        fs::read(project.path().join("modules/core/module.yaml")).expect("package module reads");
    let journey_bytes =
        fs::read(project.path().join(FIXTURE_JOURNEYS_PATH)).expect("package journey reads");
    PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: identity.source_revision.clone(),
        schema_fingerprint: schema_fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project_bytes,
        },
        modules: vec![PackageModuleSource {
            id: "core".to_owned(),
            path: "source/modules/core/module.yaml".to_owned(),
            bytes: module_bytes,
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: journey_bytes,
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    }
}

/// Test-only raw construction of the receipt shape emitted by a successful
/// rehearsal. Public production code only validates receipts and deliberately
/// exposes no unchecked constructor.
fn schema_test_receipt_bytes(prepared: &PreparedPackage, journey_ids: &[&str]) -> Vec<u8> {
    let manifest = prepared.manifest();
    let files = prepared.file_bytes();
    let project_bytes = files
        .get(&manifest.sources.project)
        .expect("captured project exists");
    let project = parse_project_yaml(project_bytes).expect("captured project parses");
    let project_identity = project.package.expect("captured project identity exists");
    let journeys = files
        .get(FIXTURE_JOURNEYS_PATH)
        .expect("captured journeys exist");
    let migration_plan = files
        .get("database/migration-plan.json")
        .expect("captured migration plan exists");
    let mut source_closure = Sha256::new();
    source_closure.update(b"breg-schema-test-source-closure-v2\0");
    digest_part(
        &mut source_closure,
        manifest.sources.project.as_bytes(),
        project_bytes,
    );
    for module in &manifest.sources.modules {
        let bytes = files.get(&module.path).expect("captured module exists");
        digest_part(
            &mut source_closure,
            module.id.as_bytes(),
            module.path.as_bytes(),
        );
        digest_part(&mut source_closure, module.path.as_bytes(), bytes);
    }
    digest_part(
        &mut source_closure,
        FIXTURE_JOURNEYS_PATH.as_bytes(),
        journeys,
    );
    for file in &manifest.files {
        if matches!(
            file.role,
            PackageFileRole::ReviewedMigrationDescriptor
                | PackageFileRole::ReviewedMigrationStepSql
                | PackageFileRole::ReviewedMigrationAssertionSql
                | PackageFileRole::MigrationRehearsalReceipt
                | PackageFileRole::MigrationRehearsalFixture
        ) {
            digest_part(
                &mut source_closure,
                file.path.as_bytes(),
                file.sha256.as_bytes(),
            );
        }
    }
    let mut receipt = json!({
        "apiVersion": "id.registrystack.org/formats/breg/schema-test-receipt/v2",
        "kind": "BRegSchemaTestReceipt",
        "registryRevision": prepared.registry().revision(),
        "projectSourceRevision": project_identity.source_revision,
        "compilerSourceRevision": manifest.compiler.source_revision,
        "sourceClosureSha256": prefixed_digest(source_closure.finalize().as_slice()),
        "migrationPlanSha256": sha256_prefixed(migration_plan),
        "postgresMajor": 17,
        "targetManagedSchemaFingerprint": manifest.schema_fingerprint,
        "successfulJourneyIds": journey_ids,
        "journeyFileSha256": sha256_prefixed(journeys),
    });
    if let Some(prior) = &manifest.migration_plan.from_package_digest {
        receipt
            .as_object_mut()
            .expect("receipt is an object")
            .insert("priorPackageDigest".to_owned(), json!(prior));
    }
    let bytes = canonicalize_json(&receipt).expect("test receipt canonicalizes");
    let suite = validate_fixture_journeys(journeys, prepared.registry())
        .expect("packaged journeys validate");
    validate_schema_test_receipt_for_package(&bytes, prepared, &suite)
        .expect("test receipt binds to candidate");
    bytes
}

fn digest_part(digest: &mut Sha256, name: &[u8], bytes: &[u8]) {
    digest.update((name.len() as u64).to_be_bytes());
    digest.update(name);
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    prefixed_digest(Sha256::digest(bytes).as_slice())
}

fn prefixed_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(bytes))
}

fn bregctl(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .args(arguments)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .expect("bregctl starts")
}

#[cfg(unix)]
fn bregctl_with_umask(mask: &str, arguments: &[&str]) -> Output {
    let mut command = Command::new("/bin/sh");
    #[cfg(target_os = "macos")]
    {
        let dyld = std::env::var("DYLD_LIBRARY_PATH").unwrap_or_default();
        let dyld_fallback = std::env::var("DYLD_FALLBACK_LIBRARY_PATH").unwrap_or_default();
        command.args([
            "-c",
            r#"umask "$1"; d="$2"; f="$3"; shift 3; if [ -n "$d" ]; then export DYLD_LIBRARY_PATH="$d"; fi; if [ -n "$f" ]; then export DYLD_FALLBACK_LIBRARY_PATH="$f"; fi; exec "$@""#,
            "bregctl",
            mask,
            &dyld,
            &dyld_fallback,
        ]);
    }
    #[cfg(not(target_os = "macos"))]
    command.args(["-c", r#"umask "$1"; shift; exec "$@""#, "bregctl", mask]);
    command
        .arg(env!("CARGO_BIN_EXE_bregctl"))
        .args(arguments)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .expect("bregctl starts")
}

#[test]
fn examples_review_is_not_a_command() {
    let output = bregctl(&["examples", "review", "--help"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unrecognized subcommand"),
        "{output:?}"
    );
}

#[test]
fn offline_concept_listing_and_missing_principal_claim_offer_precise_recovery() {
    let listing = bregctl(&[
        "--format",
        "json",
        "project",
        "concepts",
        "--from",
        "publicschema",
    ]);
    assert!(listing.status.success(), "{listing:?}");
    assert!(listing.stderr.is_empty());
    let report: Value = serde_json::from_slice(&listing.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert!(report["concepts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|name| name == "Person"));
    let project = TestProject::asset_fixture();
    let scenario = project.path().join("missing-claim.json");
    fs::write(&scenario, br#"{"recordType":"asset","accessProfile":"reader","operation":"get","claims":{"principal":"private-principal-canary","scopes":[]}}"#).unwrap();
    for format in ["json", "human"] {
        let output = bregctl(&[
            "--format",
            format,
            "explain",
            "access",
            project.path().to_str().unwrap(),
            "--scenario",
            scenario.to_str().unwrap(),
        ]);
        assert_eq!(output.status.code(), Some(1));
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for expected in [
            "access.scenario.invalid",
            "scenario.claims.principalClaim",
            "principalClaim",
            "directClaims",
        ] {
            assert!(text.contains(expected), "{text}");
        }
        assert!(!text.contains("private-principal-canary"));
    }
}

#[test]
fn absent_example_catalogue_names_its_authored_path_and_preparation_command() {
    let project = TestProject::asset_fixture();
    for format in ["json", "human"] {
        let output = bregctl(&[
            "--format",
            format,
            "examples",
            "list",
            project.path().to_str().unwrap(),
        ]);
        assert_eq!(output.status.code(), Some(1));
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(text.contains("examples/scenarios.json"), "{text}");
        assert!(text.contains("bregctl init"), "{text}");
        assert!(!text.contains("os error"), "{text}");
    }
}

fn package_candidate_command(
    project: &TestProject,
    schema_fingerprint: &str,
    receipt: &Path,
    output: &Path,
) -> Output {
    bregctl(&[
        "--format",
        "json",
        "package",
        path(project.path()),
        "--schema-fingerprint",
        schema_fingerprint,
        "--test-receipt",
        path(receipt),
        "--output",
        path(output),
    ])
}

fn test_candidate_command(
    project: &TestProject,
    runtime_config: &Path,
    credentials: &Path,
    output: &Path,
) -> Output {
    bregctl(&[
        "--format",
        "json",
        "test",
        path(project.path()),
        "--runtime-config",
        path(runtime_config),
        "--credentials",
        path(credentials),
        "--output",
        path(output),
    ])
}

fn test_candidate_command_with_unreachable_database(
    project: &TestProject,
    runtime_config: &Path,
    credentials: &Path,
    output: &Path,
) -> Output {
    bregctl_schema_test_with_unreachable_database(&[
        "--format",
        "json",
        "test",
        path(project.path()),
        "--runtime-config",
        path(runtime_config),
        "--credentials",
        path(credentials),
        "--output",
        path(output),
    ])
}

fn test_candidate_command_with_refused_database_secrets(
    project: &TestProject,
    runtime_config: &Path,
    credentials: &Path,
    output: &Path,
) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove(VERIFY_RUNTIME_DATABASE_SECRET_CANARY)
        .env_remove(VERIFY_MIGRATION_DATABASE_SECRET_CANARY)
        .args([
            "--format",
            "json",
            "test",
            path(project.path()),
            "--runtime-config",
            path(runtime_config),
            "--credentials",
            path(credentials),
            "--output",
            path(output),
        ])
        .output()
        .expect("bregctl starts")
}

fn json_stdout(output: &Output) -> Value {
    let report: Value = serde_json::from_slice(&output.stdout).expect("command stdout is JSON");
    let status = match output.status.code().expect("command exited normally") {
        0 => "complete",
        1 => "domain-refusal",
        2 => "usage-error",
        3 => "operational-failure",
        exit => panic!("unexpected command exit class: {exit}"),
    };
    assert_eq!(report["status"], status);
    assert_eq!(
        report["version"],
        registry_platform_buildinfo::DISPLAY_VERSION
    );
    assert!(report["diagnostics"].is_array(), "{report}");
    assert!(report.get("findings").is_none(), "{report}");
    report
}

fn assert_tool_diagnostic(diagnostic: &Value, artifact: &str, suggested_action: &str) {
    let keys = diagnostic
        .as_object()
        .expect("diagnostic is an object")
        .keys()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        keys,
        std::collections::BTreeSet::from([
            "artifact",
            "code",
            "message",
            "path",
            "severity",
            "suggestedAction",
        ])
    );
    assert_eq!(diagnostic["artifact"], artifact);
    assert_eq!(diagnostic["suggestedAction"], suggested_action);
}

/// A `bregctl check` diagnostic in the shared shape (CFG-DIAG-1): a JSON
/// pointer path, an `error` or `warning` severity, the document's kind as
/// the artifact, and a sentence the reader can act on.
fn assert_check_diagnostic(diagnostic: &Value, artifact: Option<&str>) {
    let object = diagnostic.as_object().expect("diagnostic is an object");
    for key in object.keys() {
        assert!(
            [
                "severity",
                "code",
                "artifact",
                "path",
                "message",
                "suggestedAction",
                "source",
                "related",
                "rank",
                "scope",
                "acceptedReason",
            ]
            .contains(&key.as_str()),
            "{key} in {diagnostic}"
        );
    }
    assert!(
        matches!(diagnostic["severity"].as_str(), Some("error" | "warning")),
        "{diagnostic}"
    );
    if diagnostic["severity"] == "warning" {
        assert!(
            matches!(
                diagnostic["rank"].as_str(),
                Some("widens-access" | "performance" | "hygiene")
            ),
            "{diagnostic}"
        );
    } else {
        assert!(diagnostic.get("rank").is_none(), "{diagnostic}");
    }
    let pointer = diagnostic["path"].as_str().expect("path is a string");
    assert!(
        pointer.is_empty() || pointer.starts_with('/'),
        "{diagnostic}"
    );
    assert!(
        diagnostic["suggestedAction"]
            .as_str()
            .is_some_and(|action| action.ends_with('.')),
        "{diagnostic}"
    );
    match artifact {
        Some(artifact) => assert_eq!(diagnostic["artifact"], artifact),
        None => assert!(diagnostic.get("artifact").is_none(), "{diagnostic}"),
    }
}

#[test]
fn authored_project_findings_use_the_tool_finding_schema() {
    let project = TestProject::from_registry_source(authoring_fixture());
    let output = bregctl(&[
        "--format",
        "json",
        "check",
        project.path().to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "check");
    assert_eq!(report["profile"], "authoring");
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array");
    assert!(diagnostics
        .iter()
        .any(|finding| finding["code"] == "breg.package.identity-missing"));
    for finding in diagnostics {
        assert_eq!(finding["severity"], "warning", "{finding}");
        assert_check_diagnostic(finding, Some("BRegProject"));
    }
}

#[test]
fn production_profile_refuses_missing_package_closure() {
    let project = TestProject::from_registry_source(authoring_fixture());
    let output = bregctl(&[
        "--format",
        "json",
        "check",
        project.path().to_str().expect("path is UTF-8"),
        "--production",
    ]);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    assert_eq!(report["ok"], false);
    let codes: Vec<_> = report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array")
        .iter()
        .filter_map(|diagnostic| diagnostic["code"].as_str())
        .collect();
    assert!(codes.contains(&"breg.package.identity-required"));
    for diagnostic in report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array")
    {
        assert_check_diagnostic(diagnostic, Some("BRegProject"));
    }
}

#[test]
fn generation_is_byte_stable_and_reports_the_exact_artifact_inventory() {
    let project = TestProject::asset_fixture();
    let first = project.path().join("first-output");
    let second = project.path().join("second-output");
    let first_output = bregctl(&[
        "--format",
        "json",
        "generate",
        "schemas",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        first.to_str().expect("path is UTF-8"),
    ]);
    let second_output = bregctl(&[
        "--format",
        "json",
        "generate",
        "schemas",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        second.to_str().expect("path is UTF-8"),
    ]);

    assert!(first_output.status.success(), "{first_output:?}");
    assert!(second_output.status.success(), "{second_output:?}");
    let first_tree = tree(&first);
    assert_eq!(first_tree, tree(&second));

    let report = json_stdout(&first_output);
    let paths: Vec<_> = report["artifacts"]
        .as_array()
        .expect("artifacts is an array")
        .iter()
        .filter_map(|artifact| artifact["path"].as_str())
        .collect();
    assert_eq!(
        paths,
        first_tree.keys().map(String::as_str).collect::<Vec<_>>()
    );
}

#[test]
fn init_creates_the_complete_canonical_minimal_project_that_checks_immediately() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("initialized");

    let output = bregctl(&[
        "--format",
        "json",
        "init",
        destination.to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    let files = [
        ("AGENTS.md", "text/markdown"),
        ("README.md", "text/markdown"),
        ("dev-journeys.yaml", "text/yaml"),
        ("dev.yaml", "text/yaml"),
        ("examples/inputs/contact.json", "application/json"),
        ("examples/inputs/email-update.json", "application/json"),
        ("examples/inputs/registration.json", "application/json"),
        ("examples/scenarios.json", "application/json"),
        ("registry.yaml", "text/yaml"),
        ("runtime.example.yaml", "text/yaml"),
        ("service.yaml", "text/yaml"),
        ("tests/journeys.yaml", "text/yaml"),
    ];
    for (relative, _) in files {
        assert!(
            destination.join(relative).is_file(),
            "init writes {relative}"
        );
    }
    assert_eq!(tree(&destination).len(), files.len());
    let bytes = fs::read(destination.join("registry.yaml")).unwrap();
    let registry = String::from_utf8(bytes.clone()).unwrap();
    let initialized_project = parse_project_yaml(&bytes).expect("initialized project parses");
    assert!(!initialized_project.entities.is_empty());
    assert!(!initialized_project.datasets.is_empty());
    assert!(initialized_project.modules.is_empty());
    compile_project(&initialized_project, &[], CompileProfile::Authoring)
        .expect("initialized project compiles");
    compile_project(&initialized_project, &[], CompileProfile::Production)
        .expect("the canonical project has an explicit example source identity");
    let report = json_stdout(&output);
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "init");
    let findings = report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array")
        .iter()
        .map(|finding| {
            finding["code"]
                .as_str()
                .expect("code is a string")
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert!(findings.is_empty(), "{findings:?}");
    let artifacts = report["artifacts"]
        .as_array()
        .expect("artifacts is an array")
        .iter()
        .map(|artifact| {
            (
                artifact["path"].as_str().expect("path is a string"),
                artifact["mediaType"]
                    .as_str()
                    .expect("media type is a string"),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(artifacts, files);

    let check = bregctl(&[
        "--format",
        "json",
        "check",
        destination.to_str().expect("path is UTF-8"),
        "--deny-warnings",
    ]);
    assert!(check.status.success(), "{check:?}");
    let check_report = json_stdout(&check);
    assert_eq!(check_report["ok"], true);
    let warnings = check_report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array");
    assert!(warnings.is_empty(), "{check_report}");

    let locked = bregctl(&[
        "--format",
        "json",
        "project",
        "lock",
        destination.to_str().expect("path is UTF-8"),
    ]);
    assert!(locked.status.success(), "{locked:?}");
    assert_eq!(json_stdout(&locked)["explanation"]["changed"], false);
    assert_eq!(
        fs::read_to_string(destination.join("registry.yaml")).expect("project rereads"),
        registry,
        "an immediate project lock leaves the initialized project byte-identical"
    );
}

#[test]
fn facility_starter_checks_clean_with_warnings_denied() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("facility");
    let initialized = bregctl(&[
        "init",
        "--template",
        "facility-registry",
        path(&destination),
    ]);
    assert!(initialized.status.success(), "{initialized:?}");

    let mut registry = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(&fs::read(destination.join("registry.yaml")).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    let reader = &registry["accessProfiles"]["facility-reader"];
    let records = reader["permissions"]["records"].as_array().unwrap();
    let facility = records
        .iter()
        .find(|permission| permission["recordType"] == "facility")
        .unwrap();
    assert!(facility.get("readPaths").is_none());
    let operator = records
        .iter()
        .find(|permission| permission["recordType"] == "operator")
        .unwrap();
    assert!(operator["operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|operation| operation == "get"));
    // The template writes the boundary once, as a set, and the grant refers to it.
    assert_eq!(
        operator["rowBoundaries"],
        json!({"rowBoundarySet": "same-jurisdiction"})
    );
    assert_eq!(
        registry["rowBoundarySets"]["same-jurisdiction"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let checked = bregctl(&[
        "--format",
        "json",
        "check",
        path(&destination),
        "--deny-warnings",
    ]);
    assert!(checked.status.success(), "{checked:?}");
    let report = json_stdout(&checked);
    assert_eq!(unaccepted(&report), [], "{report}");

    let registrar = &mut registry["accessProfiles"]["facility-registrar"];
    let facility_target = registrar["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|permission| permission["action"] == "register-facility")
        .unwrap()["targets"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|target| target["recordType"] == "facility")
        .unwrap();
    facility_target["rowBoundaries"] = json!("unrestricted");
    fs::write(
        destination.join("registry.yaml"),
        serde_norway::to_string(&registry).unwrap(),
    )
    .unwrap();

    let refused = bregctl(&[
        "--format",
        "json",
        "check",
        path(&destination),
        "--deny-warnings",
    ]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let refused_report = json_stdout(&refused);
    let [(code, _)] = unaccepted(&refused_report)[..] else {
        panic!("one finding is not accepted: {refused_report}");
    };
    assert_eq!(code, "breg.access.target-unrestricted-rows");
    let warning = &refused_report["diagnostics"][0];
    assert_eq!(warning["code"], code);
    assert_eq!(warning["severity"], "warning");
    assert_eq!(warning["rank"], "widens-access");

    let acceptances = destination.join("check-acceptances.yaml");
    let mut accepting: Value = serde_norway::from_slice(&fs::read(&acceptances).unwrap()).unwrap();
    accepting["acceptances"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "code": warning["code"],
            "scope": warning["scope"],
            "reason": "The facility registrar intentionally has registry-wide create authority."
        }));
    fs::write(&acceptances, serde_json::to_vec_pretty(&accepting).unwrap()).unwrap();
    let accepted = bregctl(&[
        "--format",
        "json",
        "check",
        path(&destination),
        "--deny-warnings",
    ]);
    assert!(accepted.status.success(), "{accepted:?}");
    let accepted_report = json_stdout(&accepted);
    assert_eq!(unaccepted(&accepted_report), []);
    assert_eq!(
        accepted_report["diagnostics"][0]["acceptedReason"],
        "The facility registrar intentionally has registry-wide create authority."
    );
}

#[test]
fn project_lock_writes_module_digests_and_is_idempotent() {
    let project = TestProject::from_registry_source(modular_project_without_locks());
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).expect("module directory creates");
    fs::write(
        module_directory.join("module.yaml"),
        modular_project_module(),
    )
    .expect("module source writes");
    let module = parse_module_yaml(modular_project_module()).expect("module parses");
    let expected_digest = module_digest(&module);

    let locked = bregctl(&["--format", "json", "project", "lock", path(project.path())]);

    assert!(locked.status.success(), "{locked:?}");
    assert!(locked.stderr.is_empty());
    let report = json_stdout(&locked);
    assert_eq!(report["command"], "project lock");
    assert_eq!(report["explanation"]["changed"], true);
    assert_eq!(report["explanation"]["modules"][0]["id"], "core");
    assert_eq!(report["explanation"]["modules"][0]["status"], "added");
    assert_eq!(
        report["explanation"]["modules"][0]["digest"],
        expected_digest
    );
    assert_eq!(report["artifacts"][0]["path"], "registry.yaml");
    let project_source = fs::read(project.path().join("registry.yaml")).expect("project reads");
    let parsed = parse_project_yaml(&project_source).expect("locked project parses");
    assert_eq!(parsed.modules.len(), 1);
    assert_eq!(parsed.modules[0].id, "core");
    assert_eq!(parsed.modules[0].version, "1");
    assert_eq!(
        parsed.modules[0].digest.as_deref(),
        Some(expected_digest.as_str())
    );

    let check = bregctl(&["--format", "json", "check", path(project.path())]);
    assert!(check.status.success(), "{check:?}");

    let second = bregctl(&["--format", "json", "project", "lock", path(project.path())]);
    assert!(second.status.success(), "{second:?}");
    let second_report = json_stdout(&second);
    assert_eq!(second_report["explanation"]["changed"], false);
    assert_eq!(
        second_report["explanation"]["modules"][0]["status"],
        "unchanged"
    );
    assert!(second_report.get("artifacts").is_none());

    let unchanged = bregctl(&["project", "lock", path(project.path())]);
    assert!(unchanged.status.success(), "{unchanged:?}");
    let rendered = String::from_utf8(unchanged.stdout).expect("lock report is UTF-8");
    assert!(
        rendered.starts_with("Locked the project modules.\n  revision  sha256:"),
        "a lock that wrote nothing counts no artifact: {rendered}"
    );

    let check_only = bregctl(&[
        "--format",
        "json",
        "project",
        "lock",
        path(project.path()),
        "--check",
    ]);
    assert!(check_only.status.success(), "{check_only:?}");
    assert_eq!(json_stdout(&check_only)["explanation"]["changed"], false);
}

#[test]
fn project_lock_check_refuses_stale_digest_without_rewriting() {
    let project = TestProject::from_registry_source(modular_project_without_locks());
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).expect("module directory creates");
    fs::write(
        module_directory.join("module.yaml"),
        modular_project_module(),
    )
    .expect("module source writes");
    let locked = bregctl(&["--format", "json", "project", "lock", path(project.path())]);
    assert!(locked.status.success(), "{locked:?}");
    let locked_project = fs::read(project.path().join("registry.yaml")).expect("project reads");

    fs::write(
        module_directory.join("module.yaml"),
        String::from_utf8(modular_project_module().to_vec())
            .expect("module is UTF-8")
            .replace("maximumLength: 16", "maximumLength: 17"),
    )
    .expect("module source changes");
    let stale = bregctl(&[
        "--format",
        "json",
        "project",
        "lock",
        path(project.path()),
        "--check",
    ]);

    assert_eq!(stale.status.code(), Some(1), "{stale:?}");
    assert!(stale.stderr.is_empty());
    let report = json_stdout(&stale);
    assert_eq!(report["diagnostics"][0]["code"], "breg.module.lock-stale");
    assert_tool_diagnostic(
        &report["diagnostics"][0],
        "registry-project",
        "update-module-locks",
    );
    assert_eq!(
        fs::read(project.path().join("registry.yaml")).expect("project rereads"),
        locked_project
    );
}

#[test]
fn project_lock_keeps_comments_written_inside_the_modules_block() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: modular-lock-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://modular-lock-fixture.example.test
datasets:
  test-dataset: {}
modules:
  # The core module owns the record entity.
  core:
    version: "1"
    # Refreshed by project lock after every module edit.
    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
"#,
    );
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).expect("module directory creates");
    fs::write(
        module_directory.join("module.yaml"),
        modular_project_module(),
    )
    .expect("module source writes");
    let module = parse_module_yaml(modular_project_module()).expect("module parses");
    let expected_digest = module_digest(&module);

    let locked = bregctl(&["--format", "json", "project", "lock", path(project.path())]);

    assert!(locked.status.success(), "{locked:?}");
    let report = json_stdout(&locked);
    assert_eq!(report["explanation"]["changed"], true);
    assert_eq!(report["explanation"]["modules"][0]["status"], "updated");
    let rewritten =
        fs::read_to_string(project.path().join("registry.yaml")).expect("project reads");
    assert!(
        rewritten.contains("  # The core module owns the record entity."),
        "{rewritten}"
    );
    assert!(
        rewritten.contains("    # Refreshed by project lock after every module edit."),
        "{rewritten}"
    );
    let parsed = parse_project_yaml(rewritten.as_bytes()).expect("locked project parses");
    assert_eq!(
        parsed.modules[0].digest.as_deref(),
        Some(expected_digest.as_str())
    );

    let check_only = bregctl(&[
        "--format",
        "json",
        "project",
        "lock",
        path(project.path()),
        "--check",
    ]);
    assert!(check_only.status.success(), "{check_only:?}");
    assert_eq!(json_stdout(&check_only)["explanation"]["changed"], false);
}

#[test]
fn project_lock_replaces_the_modules_block_when_a_module_is_added() {
    let project = TestProject::from_registry_source(modular_project_without_locks());
    let core_directory = project.path().join("modules/core");
    fs::create_dir_all(&core_directory).expect("module directory creates");
    fs::write(core_directory.join("module.yaml"), modular_project_module())
        .expect("module source writes");
    let locked = bregctl(&["--format", "json", "project", "lock", path(project.path())]);
    assert!(locked.status.success(), "{locked:?}");

    let extra_directory = project.path().join("modules/extra");
    fs::create_dir_all(&extra_directory).expect("module directory creates");
    fs::write(
        extra_directory.join("module.yaml"),
        modular_project_extra_module(),
    )
    .expect("module source writes");

    let relocked = bregctl(&["--format", "json", "project", "lock", path(project.path())]);

    assert!(relocked.status.success(), "{relocked:?}");
    let report = json_stdout(&relocked);
    assert_eq!(report["explanation"]["changed"], true);
    assert_eq!(report["explanation"]["modules"][0]["id"], "core");
    assert_eq!(report["explanation"]["modules"][0]["status"], "unchanged");
    assert_eq!(report["explanation"]["modules"][1]["id"], "extra");
    assert_eq!(report["explanation"]["modules"][1]["status"], "added");
    let parsed =
        parse_project_yaml(&fs::read(project.path().join("registry.yaml")).expect("project reads"))
            .expect("locked project parses");
    assert_eq!(
        parsed
            .modules
            .iter()
            .map(|lock| lock.id.as_str())
            .collect::<Vec<_>>(),
        ["core", "extra"]
    );
    let core = parse_module_yaml(modular_project_module()).expect("core module parses");
    let extra = parse_module_yaml(modular_project_extra_module()).expect("extra module parses");
    assert_eq!(
        parsed.modules[0].digest.as_deref(),
        Some(module_digest(&core).as_str())
    );
    assert_eq!(
        parsed.modules[1].digest.as_deref(),
        Some(module_digest(&extra).as_str())
    );

    let check_only = bregctl(&[
        "--format",
        "json",
        "project",
        "lock",
        path(project.path()),
        "--check",
    ]);
    assert!(check_only.status.success(), "{check_only:?}");
    assert_eq!(json_stdout(&check_only)["explanation"]["changed"], false);
}

#[test]
fn project_lock_sorts_module_locks_authored_out_of_order() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: modular-lock-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://modular-lock-fixture.example.test
datasets:
  test-dataset: {}
modules:
  extra:
    version: "1"
    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
  core:
    version: "1"
    digest: sha256:2222222222222222222222222222222222222222222222222222222222222222
"#,
    );
    for (id, source) in [
        ("core", modular_project_module()),
        ("extra", modular_project_extra_module()),
    ] {
        let directory = project.path().join("modules").join(id);
        fs::create_dir_all(&directory).expect("module directory creates");
        fs::write(directory.join("module.yaml"), source).expect("module source writes");
    }

    let locked = bregctl(&["--format", "json", "project", "lock", path(project.path())]);

    assert!(locked.status.success(), "{locked:?}");
    let parsed =
        parse_project_yaml(&fs::read(project.path().join("registry.yaml")).expect("project reads"))
            .expect("locked project parses");
    assert_eq!(
        parsed
            .modules
            .iter()
            .map(|lock| lock.id.as_str())
            .collect::<Vec<_>>(),
        ["core", "extra"],
        "a refresh sorts the lock entries so a later check has nothing left to change"
    );

    let check_only = bregctl(&[
        "--format",
        "json",
        "project",
        "lock",
        path(project.path()),
        "--check",
    ]);
    assert!(check_only.status.success(), "{check_only:?}");
    assert_eq!(json_stdout(&check_only)["explanation"]["changed"], false);
}

#[test]
fn check_refuses_a_deleted_or_renamed_module_source_like_the_lock_check() {
    for (case, break_source) in [
        (
            "breg.module.lock-source-missing",
            Box::new(|module_directory: &Path| {
                fs::remove_dir_all(module_directory).expect("module directory removes");
            }) as Box<dyn Fn(&Path)>,
        ),
        (
            "breg.source.module-id-mismatch",
            Box::new(|module_directory: &Path| {
                fs::write(
                    module_directory.join("module.yaml"),
                    String::from_utf8(modular_project_module().to_vec())
                        .expect("module is UTF-8")
                        .replace("id: core", "id: renamed"),
                )
                .expect("renamed module source writes");
            }),
        ),
    ] {
        let project = TestProject::from_registry_source(modular_project_without_locks());
        let module_directory = project.path().join("modules/core");
        fs::create_dir_all(&module_directory).expect("module directory creates");
        fs::write(
            module_directory.join("module.yaml"),
            modular_project_module(),
        )
        .expect("module source writes");
        let locked = bregctl(&["--format", "json", "project", "lock", path(project.path())]);
        assert!(locked.status.success(), "{locked:?}");

        break_source(&module_directory);

        let checked = bregctl(&["--format", "json", "check", path(project.path())]);
        let lock_checked = bregctl(&[
            "--format",
            "json",
            "project",
            "lock",
            path(project.path()),
            "--check",
        ]);

        assert_eq!(checked.status.code(), Some(1), "{case}: {checked:?}");
        assert_eq!(
            lock_checked.status.code(),
            Some(1),
            "{case}: {lock_checked:?}"
        );
        let report = json_stdout(&checked);
        assert_eq!(report["command"], "check");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["code"], case);
        // A missing module is a problem of the project's lock; a renamed one
        // is a problem of the module file.
        let artifact = if case == "breg.module.lock-source-missing" {
            "BRegProject"
        } else {
            "BRegModule"
        };
        assert_check_diagnostic(diagnostic, Some(artifact));
        // The check places the lock check's refusal in the source; the code
        // and the sentence are the lock check's own.
        let lock_diagnostic = &json_stdout(&lock_checked)["diagnostics"][0];
        assert_eq!(diagnostic["code"], lock_diagnostic["code"], "{case}");
        assert_eq!(diagnostic["message"], lock_diagnostic["message"], "{case}");
    }
}

#[test]
fn project_lock_refuses_missing_locked_source_without_rendering_values() {
    const MODULE_CANARY: &str = "missing-module-canary";
    let project = TestProject::from_registry_source(
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: modular-lock-missing
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://modular-lock-missing.example.test
datasets:
  test-dataset: {{}}
modules:
  {MODULE_CANARY}:
    version: "1"
    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
"#
        )
        .as_bytes(),
    );
    let original = fs::read(project.path().join("registry.yaml")).expect("project reads");

    let refused = bregctl(&["--format", "json", "project", "lock", path(project.path())]);

    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stderr.is_empty());
    let rendered = String::from_utf8(refused.stdout).expect("diagnostic is UTF-8");
    assert!(!rendered.contains(MODULE_CANARY));
    let report: Value = serde_json::from_str(&rendered).expect("diagnostic JSON parses");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "breg.module.lock-source-missing"
    );
    assert_eq!(
        fs::read(project.path().join("registry.yaml")).expect("project rereads"),
        original
    );
}

#[test]
fn deny_warnings_refuses_on_the_warnings_that_refused_it() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("initialized");
    assert!(bregctl(&["init", path(&destination)]).status.success());
    // Multi-valued patch authority deserves review even though it compiles.
    // The default equality boundary itself has no warning.
    let registry = destination.join("registry.yaml");
    let mut source: Value = serde_norway::from_slice(&fs::read(&registry).unwrap()).unwrap();
    // Every boundary changes together, because one claim is one kind of value.
    let permissions = &mut source["accessProfiles"]["directory-editor"]["permissions"];
    permissions["records"][0]["rowBoundaries"][0]["operator"] = json!("in");
    for list in ["actions", "proposals"] {
        for grant in permissions[list].as_array_mut().unwrap() {
            grant["targets"][0]["rowBoundaries"][0]["operator"] = json!("in");
        }
    }
    fs::write(&registry, serde_json::to_vec_pretty(&source).unwrap()).unwrap();

    let passed = bregctl(&["check", path(&destination)]);
    assert_eq!(passed.status.code(), Some(0), "{passed:?}");
    let passed = String::from_utf8(passed.stdout).expect("report is UTF-8");
    assert!(
        passed.starts_with("Authoring check passed; registry revision sha256:"),
        "{passed}"
    );

    let refused = bregctl(&["check", path(&destination), "--deny-warnings"]);

    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stdout.is_empty(), "{refused:?}");
    let rendered = String::from_utf8(refused.stderr).expect("refusal is UTF-8");
    assert!(
        rendered
            .starts_with("bregctl check refused the project: --deny-warnings refuses a warning.\n"),
        "a refusal names what refused it: {rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "\nwarning[breg.access.profile-writable-row-boundary] {}:",
            registry.display()
        )),
        "{rendered}"
    );
    assert!(
        rendered
            .lines()
            .last()
            .is_some_and(|line| line.starts_with("0 errors, 1 warning in ")),
        "{rendered}"
    );
    // The warnings are the ones the passing check reported, in its words.
    let warnings = |text: &str| text.lines().skip(1).map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(warnings(&rendered), warnings(&passed));
}

/// Every `--format json` report opens with the two members that name its
/// format, whichever writer produced it: a passing check, a refused one, a
/// single-file check, an explanation, a command line clap refused, and a
/// command that failed before it had a report of its own.
#[test]
fn every_json_report_names_the_ctl_report_format() {
    let minimal = minimal_example();
    let registry = minimal.join("registry.yaml");
    let access_review = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/retained-native/access-review");
    let scratch = TestProject::asset_fixture();
    let missing = scratch.path().join("no-such-project");
    let cases: [(&str, Vec<&str>); 6] = [
        ("a passing check", vec!["check", path(&minimal)]),
        ("a refused check", vec!["check", path(&missing)]),
        ("a file check", vec!["check", "--file", path(&registry)]),
        (
            "an explanation",
            vec!["explain", "actions", path(&access_review)],
        ),
        ("a refused command line", vec!["no-such-command"]),
        ("a failed command", vec!["examples", "list"]),
    ];
    for (name, arguments) in cases {
        let mut command = vec!["--format", "json"];
        command.extend(arguments);
        let output = bregctl(&command);
        let rendered = String::from_utf8(output.stdout.clone()).expect("report is UTF-8");
        let keys = ["ok", "command", "status", "apiVersion", "kind"];
        let positions = keys.map(|key| {
            rendered
                .find(&format!("\"{key}\":"))
                .expect("envelope member")
        });
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "{name}: {rendered}"
        );
        let report = json_stdout(&output);
        assert_eq!(
            report["ok"],
            output.status.success(),
            "{name} keeps its own members: {rendered}"
        );
        assert!(report["command"].is_string(), "{name}: {rendered}");
    }
}

/// The committed minimal example: a project and the runtime file that runs it.
fn minimal_example() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/minimal")
        .canonicalize()
        .expect("the minimal example exists")
}

/// Everything a run wrote, standard output then standard error.
fn human_output(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// The minimal example's runtime file with `edit` applied, written into a
/// scratch directory so the check reads it from a path the test chose.
fn edited_runtime_config(scratch: &TestProject, edit: impl Fn(&str) -> String) -> PathBuf {
    let source = fs::read_to_string(minimal_example().join("runtime.example.yaml"))
        .expect("the minimal runtime file reads");
    let edited = edit(&source);
    assert_ne!(edited, source, "the edit changes the runtime file");
    let runtime = scratch.path().join("runtime.yaml");
    fs::write(&runtime, edited).expect("the edited runtime file writes");
    runtime
}

#[test]
fn check_reports_posture_usage_errors() {
    let example = minimal_example();
    for (flags, code) in [
        (
            &["--production", "--posture", "development"][..],
            "platform.posture.conflict",
        ),
        (
            &["--posture", "Development"][..],
            "platform.posture.invalid-value",
        ),
    ] {
        let mut arguments = vec!["--format", "json", "check", path(&example)];
        arguments.extend_from_slice(flags);
        let output = bregctl(&arguments);
        assert_eq!(output.status.code(), Some(2));
        let report = json_stdout(&output);
        assert_eq!(report["status"], "usage-error");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["code"], code);
        if code == "platform.posture.conflict" {
            assert_eq!(
                diagnostic["message"],
                "--production and --posture development contradict each other"
            );
            assert_eq!(diagnostic["suggestedAction"], "Use one of them.");
        }
    }
}

#[test]
fn run_backed_commands_refuse_explicit_production_before_opening_state() {
    for arguments in [
        &["examples", "run", "unused", "--run-id", "invalid"][..],
        &["examples", "list", "--run-id", "invalid"][..],
        &["prepare-source", "--run-id", "invalid"][..],
    ] {
        for environment in [true, false] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bregctl"));
            command.args(["--format", "json"]).args(arguments);
            if environment {
                command.env("REGISTRY_STACK_POSTURE", "production");
            } else {
                command.env_remove("REGISTRY_STACK_POSTURE");
                command.args(["--posture", "production"]);
            }
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
            assert_eq!(
                json_stdout(&output)["diagnostics"][0]["code"],
                "platform.posture.conflict",
                "{arguments:?}, environment={environment}"
            );
        }
    }
}

#[test]
fn examples_list_opens_a_pre_rename_development_run() {
    use std::os::unix::fs::DirBuilderExt as _;

    let state = tempfile::tempdir().unwrap();
    let project = minimal_example();
    let run_id = "0123456789abcdef0123456789abcdef";
    let run = state.path().join(run_id);
    fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
    let mut snapshot = json!({
        "run_id": run_id, "project": project, "ttl_seconds": 120,
        "plan": {
            "issuer": "https://issuer.example.invalid",
            "products": [{"product": "breg", "project": ".", "audience": "fixture"}],
            "people": {},
            "scenarioFile": "dev/scenarios.yaml"
        },
        "schema_people": [],
        "casework_principals": {},
        "binaries": {}
    });
    let input = run.join("input.json");
    fs::write(&input, snapshot.to_string()).unwrap();
    fs::write(
        run.join("report.json"),
        json!({
            "status": "ready", "expires_at": 9999999999_u64,
            "products": {"breg": "http://127.0.0.1:42000"}
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        run.join("breg-runtime.yaml"),
        json!({
            "package": {"root": run.join("package")},
            "identity": {"databaseId": "fixture"},
            "authentication": {"authorityClaims": {"principal": "sub"}}
        })
        .to_string(),
    )
    .unwrap();
    let list = || {
        Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .env("RSTACK_DEV_STATE_DIR", state.path())
            .args([
                "--format",
                "json",
                "examples",
                "list",
                path(&project),
                "--run-id",
                run_id,
            ])
            .output()
            .unwrap()
    };

    let output = list();
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(report["attempts"], json!([]));
    let scenarios: Vec<_> = report["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|scenario| scenario["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        scenarios,
        ["contact", "update-contact-email", "register-contact"]
    );

    snapshot["plan"]["journeyFile"] = json!("dev-journeys.yaml");
    fs::write(&input, snapshot.to_string()).unwrap();
    let output = list();
    assert!(!output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(report["diagnostics"][0]["code"], "examples.failed");
    assert!(report["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .contains("duplicate field `journeyFile`"));
}

#[test]
fn check_package_closure_matches_the_production_shorthand() {
    let project = minimal_example();
    let checked = |flags: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .args(["--format", "json", "check", path(&project)])
            .args(flags)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap()
    };
    let shorthand = checked(&["--production"]);
    let explicit = checked(&["--posture", "production", "--require-package-closure"]);
    assert_eq!(explicit.status, shorthand.status);
    assert_eq!(json_stdout(&explicit), json_stdout(&shorthand));
    let incompatible = checked(&["--posture", "development", "--require-package-closure"]);
    assert_eq!(incompatible.status.code(), Some(2));
    assert_eq!(
        json_stdout(&incompatible)["diagnostics"][0]["code"],
        "platform.posture.conflict"
    );
}

#[test]
fn check_production_names_the_flag_in_an_environment_conflict() {
    let output = Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .args([
            "--format",
            "json",
            "check",
            path(&minimal_example()),
            "--production",
        ])
        .env("REGISTRY_STACK_POSTURE", "development")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "platform.posture.conflict"
    );
    assert!(report["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .contains("--production"));
}

#[test]
fn generate_odrl_refuses_a_runtime_selector_before_writing() {
    let scratch = tempfile::tempdir().unwrap();
    let output_path = scratch.path().join("output");
    let runtime = scratch.path().join("runtime.yaml");
    let output = bregctl(&[
        "--format",
        "json",
        "generate",
        "odrl",
        path(&minimal_example()),
        "--output",
        path(&output_path),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        json_stdout(&output)["diagnostics"][0]["code"],
        "generate.arguments"
    );
    assert!(!output_path.exists());
}

#[test]
fn generate_reports_invalid_posture_without_a_runtime_file() {
    let scratch = tempfile::tempdir().unwrap();
    let output_path = scratch.path().join("output");
    let output = bregctl(&[
        "--format",
        "json",
        "generate",
        "schemas",
        path(&minimal_example()),
        "--output",
        path(&output_path),
        "--posture",
        "invalid",
    ]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(
        json_stdout(&output)["diagnostics"][0]["code"],
        "platform.posture.invalid-value"
    );
    assert!(!output_path.exists());
}

#[test]
fn check_reports_local_key_custody_at_the_declared_severity() {
    let scratch = tempfile::tempdir().unwrap();
    let example = minimal_example();
    let runtime = scratch.path().join("runtime.yaml");
    let config = fs::read_to_string(example.join("runtime.example.yaml")).unwrap();
    let config = config.replace(
        "audit:\n",
        "audit:\n  hashKeyCustody: development-generated\n",
    );
    fs::write(&runtime, format!(
        "{config}\nfieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/data-key\n"
    )).unwrap();
    for (flags, posture, source, severity) in [
        (&[][..], "production", "default", "error"),
        (
            &["--posture", "production"][..],
            "production",
            "flag",
            "error",
        ),
        (
            &["--deny-warnings", "--posture", "development"][..],
            "development",
            "flag",
            "warning",
        ),
    ] {
        let mut arguments = vec![
            "--format",
            "json",
            "check",
            path(&example),
            "--runtime-config",
            path(&runtime),
        ];
        arguments.extend_from_slice(flags);
        let output = bregctl(&arguments);
        let report = json_stdout(&output);
        assert_eq!(
            output.status.code(),
            Some(i32::from(severity == "error")),
            "{report}"
        );
        assert_eq!(
            report["posture"],
            json!({"value": posture, "source": source})
        );
        for code in [
            "breg.posture.local-key-custody",
            "platform.posture.generated-audit-key",
        ] {
            let finding = report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .find(|finding| finding["code"] == code)
                .unwrap_or_else(|| panic!("missing {code}: {report}"));
            assert_eq!(finding["severity"], severity, "{report}");
            if severity == "error" {
                let action = finding["suggestedAction"].as_str().unwrap();
                assert!(action.contains("rstack dev"), "{action}");
                assert!(
                    action.contains("REGISTRY_STACK_POSTURE=development"),
                    "{action}"
                );
                assert!(action.contains("--posture development"), "{action}");
            }
        }
    }
}

#[test]
fn check_reads_a_runtime_configuration_beside_the_project() {
    let example = minimal_example();
    let runtime = example.join("runtime.example.yaml");

    let human = bregctl(&["check", path(&example), "--runtime-config", path(&runtime)]);
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let rendered = String::from_utf8(human.stdout).expect("report is UTF-8");
    assert!(
        rendered.starts_with("Authoring check passed; registry revision sha256:"),
        "{rendered}"
    );
    // The project, journeys, example scenarios and separately checked runtime.
    assert!(
        rendered.ends_with("\n0 errors, 0 warnings in 4 files\n"),
        "{rendered}"
    );

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&example),
        "--runtime-config",
        path(&runtime),
        "--deny-warnings",
    ]);
    assert_eq!(json.status.code(), Some(0), "{json:?}");
    let report = json_stdout(&json);
    assert_eq!(report["ok"], true);
    assert_eq!(report["status"], "complete");
    assert_eq!(report["diagnostics"], json!([]));
}

#[test]
fn check_refuses_a_runtime_configuration_in_the_reader_words() {
    let scratch = TestProject::asset_fixture();
    let runtime = edited_runtime_config(&scratch, |source| {
        source.replace("listener:\n", "unexpectedSetting: true\nlistener:\n")
    });
    let example = minimal_example();

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&example),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    let report = json_stdout(&json);
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "domain-refusal");
    assert!(report.get("registryRevision").is_none(), "{report}");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    let diagnostic = &diagnostics[0];
    assert_check_diagnostic(diagnostic, Some("BRegRuntimeConfig"));
    assert_eq!(diagnostic["severity"], "error");
    assert_eq!(diagnostic["code"], "config.unknown-key");
    assert_eq!(diagnostic["path"], "/unexpectedSetting");
    assert_eq!(diagnostic["source"]["file"], path(&runtime));
    assert!(diagnostic["source"]["line"].is_u64(), "{diagnostic}");

    let human = bregctl(&["check", path(&example), "--runtime-config", path(&runtime)]);
    assert_eq!(human.status.code(), Some(1), "{human:?}");
    assert!(human.stdout.is_empty(), "{human:?}");
    let rendered = String::from_utf8(human.stderr).expect("refusal is UTF-8");
    assert!(
        rendered.starts_with(&format!(
            "bregctl check refused the project or its runtime configuration.\n\
             error[config.unknown-key] {}:",
            runtime.display()
        )),
        "{rendered}"
    );
    assert!(
        rendered.ends_with("\n1 error, 0 warnings in 4 files\n"),
        "{rendered}"
    );
}

/// A runtime file for the minimal example with the issuer entries `entries`,
/// written into a scratch directory. It stands alone, so the check reads the
/// issuer set exactly as the test wrote it.
fn issuer_set_runtime(scratch: &TestProject, entries: &str) -> PathBuf {
    let runtime = scratch.path().join("runtime.yaml");
    fs::write(
        &runtime,
        format!(
            "apiVersion: id.registrystack.org/formats/breg/runtime/v1\n\
             kind: BRegRuntimeConfig\n\
             listener:\n  bind: 127.0.0.1:8080\n  tlsTermination: loopback-plaintext\n\
             identity:\n  environment: example\n  instanceId: local-directory\n  databaseId: local-directory-db\n\
             secretProviders:\n  file:\n    root: /var/lib/breg/secrets\n\
             database:\n  runtimeUrlRef: secret:file/runtime-database-url\n  migrationUrlRef: secret:file/migration-database-url\n  pool:\n    maximumConnections: 4\n  roles:\n    migration: breg_migration\n    runtime: breg_runtime\n\
             package:\n  root: /var/lib/breg/package\n\
             authentication:\n  oidc:\n    issuers:\n{entries}  authorityClaims:\n    principal: registry_principal\n    purpose: registry_purpose\n\
             audit:\n  hashKeyRef: secret:file/audit-key\n  path: /var/log/breg/audit.jsonl\n  retentionDays: 90\n\
             cursor:\n  secretRef: secret:file/cursor-key\n"
        ),
    )
    .expect("the runtime file writes");
    runtime
}

/// The minimal example's one issuer entry, under the id `directory`.
const DIRECTORY_ENTRY: &str = "      directory:
        issuer: https://issuer.example.com
        audience: urn:breg:local-directory
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeSeparator: \" \"
        allowedClients: [directory-client]
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
";

#[test]
fn check_lists_a_jwt_issuer_entry_as_an_explicit_production_setting() {
    let scratch = TestProject::asset_fixture();
    let runtime = issuer_set_runtime(&scratch, DIRECTORY_ENTRY);
    let example = minimal_example();

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&example),
        "--runtime-config",
        path(&runtime),
        "--deny-warnings",
    ]);
    assert_eq!(json.status.code(), Some(0), "{json:?}");
    let report = json_stdout(&json);
    assert_eq!(report["diagnostics"], json!([]), "{report}");
    let settings = report["explicitProductionSettings"]
        .as_array()
        .expect("the check lists the explicit production settings");
    assert_eq!(settings.len(), 1, "{report}");
    let setting = &settings[0];
    assert_eq!(setting["code"], "platform.posture.jwt-access-token");
    assert_eq!(setting["file"], path(&runtime));
    assert_eq!(
        setting["pointer"],
        "/authentication/oidc/issuers/directory/accessTokenType"
    );
    assert!(setting["line"].is_u64(), "{setting}");
    assert!(
        setting["summary"]
            .as_str()
            .is_some_and(|summary| !summary.is_empty()),
        "{setting}"
    );

    let human = bregctl(&["check", path(&example), "--runtime-config", path(&runtime)]);
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let rendered = human_output(&human);
    assert!(
        rendered.contains("platform.posture.jwt-access-token")
            && rendered.contains("/authentication/oidc/issuers/directory/accessTokenType"),
        "{rendered}"
    );

    let position = format!(
        "{}:{}:{}",
        path(&runtime),
        setting["line"].as_u64().unwrap(),
        setting["column"].as_u64().unwrap()
    );
    assert!(rendered.contains(&position), "{rendered}");

    let input = fs::read_to_string(&runtime).unwrap();
    fs::write(
        &runtime,
        format!("{input}metricsListener:\n  bind: 127.0.0.1:8080\n"),
    )
    .unwrap();
    let refused = bregctl(&["check", path(&example), "--runtime-config", path(&runtime)]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stdout.is_empty(), "{refused:?}");
    let rendered = String::from_utf8(refused.stderr).unwrap();
    assert!(rendered.contains(&position), "{rendered}");
    assert!(
        rendered.contains("platform.posture.jwt-access-token"),
        "{rendered}"
    );
    assert!(
        rendered.contains("breg.runtime.invalid-metrics-listener"),
        "{rendered}"
    );

    // An entry that leaves the type at at+jwt states no explicit setting,
    // and the list is still written.
    let strict = issuer_set_runtime(
        &scratch,
        &DIRECTORY_ENTRY.replace("        accessTokenType: JWT\n", ""),
    );
    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&example),
        "--runtime-config",
        path(&strict),
    ]);
    assert_eq!(json.status.code(), Some(0), "{json:?}");
    assert_eq!(json_stdout(&json)["explicitProductionSettings"], json!([]));
}

#[test]
fn check_refuses_two_issuer_entries_naming_one_issuer_at_the_second() {
    let scratch = TestProject::asset_fixture();
    let second = DIRECTORY_ENTRY
        .replace("      directory:\n", "      partners:\n")
        .replace("[directory-client]", "[partner-client]");
    let runtime = issuer_set_runtime(&scratch, &format!("{DIRECTORY_ENTRY}{second}"));
    let example = minimal_example();

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&example),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    let report = json_stdout(&json);
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    let diagnostic = &diagnostics[0];
    assert_check_diagnostic(diagnostic, Some("BRegRuntimeConfig"));
    assert_eq!(diagnostic["code"], "platform.oidc.duplicate-issuer");
    assert_eq!(
        diagnostic["path"],
        "/authentication/oidc/issuers/partners/issuer"
    );
    assert!(diagnostic["source"]["line"].is_u64(), "{diagnostic}");
    let related = diagnostic["related"].as_array().expect("related list");
    assert_eq!(related.len(), 1, "{diagnostic}");
    assert_eq!(
        related[0]["path"],
        "/authentication/oidc/issuers/directory/issuer"
    );
    assert!(related[0]["line"].is_u64(), "{diagnostic}");
    assert!(
        !report.to_string().contains("issuer.example.com"),
        "the refusal never repeats the issuer: {report}"
    );
}

fn external_views_example() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/external-views")
        .canonicalize()
        .expect("the external views example exists")
}

/// The minimal example's runtime file with one external source bound to the
/// `person-indexed` projection of the external views example, pinned to
/// `pack_digest`.
fn external_source_runtime(scratch: &TestProject, pack_digest: &str) -> PathBuf {
    let pack = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/external-projections/pack.yaml")
        .canonicalize()
        .expect("the example pack exists");
    let ca = scratch.path().join("source-ca.pem");
    fs::write(&ca, "").expect("the CA fixture writes");
    let secrets = scratch.path().join("secrets");
    let package = scratch.path().join("package");
    fs::create_dir_all(&secrets).expect("the secret root creates");
    fs::create_dir_all(&package).expect("the package root creates");
    edited_runtime_config(scratch, |source| {
        let source = source
            .replace("/var/lib/breg/secrets", &secrets.display().to_string())
            .replace("/var/lib/breg/package", &package.display().to_string());
        format!(
            "{source}externalSources:\n  person-indexed:\n    packFile: {pack}\n    packDigest: {pack_digest}\n    \
             connection:\n      id: synthetic-licensing\n      endpoints:\n        - endpoint: synthetic-registry\n          \
             baseUrl: https://source.example.test\n          tlsTrustProfile: source-ca\n          \
             credential: {{type: static-api-key, valueRef: \"secret:file/source-key\"}}\n      \
             outboundTls:\n        trustProfiles:\n          source-ca: {{caBundleFile: {ca}}}\n    \
             endpointPolicies:\n      - endpoint: synthetic-registry\n        baseUrl: https://source.example.test\n        \
             tlsTrustProfile: source-ca\n        clientIdentity: forbidden\n        authentication: {{type: static-api-key}}\n    \
             allowedFields: [given-name, family-name]\n    grantValidUntil: \"2030-01-01T00:00:00Z\"\n    \
             acquisition: {{maximumDataOperations: 8, attemptTimeoutMilliseconds: 8000, maximumResponseBytes: 262144}}\n",
            pack = pack.display(),
            ca = ca.display(),
        )
    })
}

const WRONG_PACK_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn check_names_the_pack_digest_member_of_an_external_source() {
    let scratch = TestProject::from_registry_source(b"");
    let runtime = external_source_runtime(&scratch, WRONG_PACK_DIGEST);
    let example = external_views_example();

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&example),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    let report = json_stdout(&json);
    let diagnostic = report["diagnostics"]
        .as_array()
        .expect("diagnostics list")
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.runtime.invalid-external-sources")
        .unwrap_or_else(|| panic!("{report}"));
    assert_eq!(
        diagnostic["path"],
        "/externalSources/person-indexed/packDigest"
    );
    assert_eq!(diagnostic["source"]["file"], path(&runtime));
}

#[test]
fn external_source_facts_carry_the_reason_a_binding_was_refused() {
    let scratch = TestProject::from_registry_source(b"");
    let runtime = external_source_runtime(&scratch, WRONG_PACK_DIGEST);
    let example = external_views_example();
    let output = scratch.path().join("facts.json");

    let json = bregctl(&[
        "--format",
        "json",
        "generate",
        "external-source-facts",
        path(&example),
        "--runtime-config",
        path(&runtime),
        "--output",
        path(&output),
    ]);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    assert!(!output.exists());
    let report = json_stdout(&json);
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "external-source-facts.binding");
    let message = diagnostic["message"].as_str().expect("message");
    assert!(message.contains("person-indexed"), "{message}");
    assert!(message.contains("packDigest"), "{message}");
}

#[test]
fn external_projection_has_inspect_and_purge_and_no_withdraw_or_rotate() {
    for removed in ["withdraw", "rotate"] {
        let output = bregctl(&[
            "external-projection",
            removed,
            "--runtime-config",
            "/runtime.yaml",
            "--projection",
            "holdings-indexed",
        ]);
        assert_eq!(output.status.code(), Some(2), "{removed}: {output:?}");
    }
    let help = bregctl(&["external-projection", "--help"]);
    let help = String::from_utf8(help.stdout).expect("help is UTF-8");
    assert!(help.contains("purge"), "{help}");
    assert!(help.contains("inspect"), "{help}");
    assert!(!help.contains("withdraw"), "{help}");
    assert!(!help.contains("rotate"), "{help}");
}

#[test]
fn external_projection_has_no_refresh_command() {
    let output = bregctl(&[
        "external-projection",
        "refresh",
        "--breg-url",
        "https://breg.example",
        "--plan",
        "plan",
        "--access-token-file",
        "/token",
    ]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let help = bregctl(&["external-projection", "--help"]);
    let help = String::from_utf8(help.stdout).expect("help is UTF-8");
    let commands = help
        .split("Commands:")
        .nth(1)
        .and_then(|rest| rest.split("Options:").next())
        .expect("help lists commands");
    let names: Vec<&str> = commands
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "help")
        .collect();
    assert_eq!(names, ["inspect", "purge"], "{help}");
}

/// The minimal project with its reader profile limited to the client `portal`.
fn minimal_project_limited_to_portal(scratch: &TestProject, include_record_permissions: bool) {
    let example = minimal_example();
    let mut registry = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(&fs::read(example.join("registry.yaml")).expect("the minimal registry reads"))
        .unwrap()
        .unwrap()
        .to_json_value();
    registry["accessProfiles"]["directory-editor"]["actorKind"] = json!("service");
    registry["accessProfiles"]["directory-editor"]["requesterClients"] = json!(["portal"]);
    if !include_record_permissions {
        registry["accessProfiles"]["directory-editor"]["permissions"]
            .as_object_mut()
            .unwrap()
            .remove("records");
    }
    let registry = serde_norway::to_string(&registry).expect("the edited registry encodes");
    fs::write(scratch.path().join("registry.yaml"), registry).expect("the registry writes");
}

#[test]
fn check_refuses_a_runtime_that_lists_none_of_the_clients_a_profile_names() {
    let scratch = TestProject::from_registry_source(b"");
    minimal_project_limited_to_portal(&scratch, true);
    let runtime = edited_runtime_config(&scratch, |source| {
        source.replace(
            "allowedClients: [directory-client]",
            "allowedClients: unrestricted",
        )
    });

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(scratch.path()),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    let report = json_stdout(&json);
    assert_eq!(report["ok"], false);
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    let diagnostic = &diagnostics[0];
    assert_check_diagnostic(diagnostic, Some("BRegRuntimeConfig"));
    assert_eq!(diagnostic["severity"], "error");
    assert_eq!(diagnostic["path"], "/authentication/oidc/issuers");
    assert_eq!(diagnostic["source"]["file"], path(&runtime));
    assert!(diagnostic["source"]["line"].is_u64(), "{diagnostic}");
    // The refusal names the member, never a configured client.
    assert!(!report.to_string().contains("portal"), "{report}");

    let human = bregctl(&[
        "check",
        path(scratch.path()),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(human.status.code(), Some(1), "{human:?}");
    assert!(
        human_output(&human).contains("breg.runtime.clients-unlisted"),
        "{human:?}"
    );
    assert!(!human_output(&human).contains("portal"), "{human:?}");
}

#[test]
fn check_refuses_a_requester_client_listed_only_on_the_wrong_issuer_entry() {
    let scratch = TestProject::from_registry_source(b"");
    minimal_project_limited_to_portal(&scratch, true);
    let manifest = scratch.path().join("registry.yaml");
    let mut source: serde_json::Value =
        serde_norway::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    source["accessProfiles"]["reader"] = json!({
        "principalClaim": "registry_principal",
        "requiredScopes": ["registry:directory:read"],
        "permissions": {"records": [{
            "recordType": "contact", "operations": ["get"],
            "rowBoundaries": [{"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}],
            "readableFields": ["name"]
        }]}
    });
    fs::write(manifest, serde_norway::to_string(&source).unwrap()).unwrap();

    let runtime = edited_runtime_config(&scratch, |source| {
        let start = source.find("      primary:\n").unwrap();
        let end = source.find("  authorityClaims:\n").unwrap();
        let first = &source[start..end];
        let second = first
            .replace("primary:", "partner:")
            .replace("https://issuer.example.com", "https://partner.example.com")
            .replace(
                "allowedClients: [directory-client]",
                "allowedClients: [portal]\n        accessProfiles: [reader]",
            );
        let primary = first.replace(
            "allowedClients: [directory-client]",
            "allowedClients: [directory-client]\n        accessProfiles: [directory-editor]",
        );
        format!("{}{primary}{second}{}", &source[..start], &source[end..])
    });

    let output = bregctl(&[
        "--format",
        "json",
        "check",
        path(scratch.path()),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    assert_eq!(diagnostics[0]["code"], "breg.runtime.clients-unlisted");
    assert_eq!(diagnostics[0]["path"], "/authentication/oidc/issuers");
    assert!(
        diagnostics[0]["message"]
            .as_str()
            .unwrap()
            .contains("entry that reaches its profile"),
        "{report}"
    );
    assert!(!report.to_string().contains("portal"), "{report}");
}

#[test]
fn check_refuses_unlisted_clients_on_action_and_proposal_only_profiles() {
    let scratch = TestProject::from_registry_source(b"");
    minimal_project_limited_to_portal(&scratch, false);
    let refused_runtime = edited_runtime_config(&scratch, |source| {
        source.replace(
            "allowedClients: [directory-client]",
            "allowedClients: unrestricted",
        )
    });

    let refused = bregctl(&[
        "--format",
        "json",
        "check",
        path(scratch.path()),
        "--runtime-config",
        path(&refused_runtime),
    ]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report = json_stdout(&refused);
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    assert_eq!(diagnostics[0]["code"], "breg.runtime.clients-unlisted");
    assert_eq!(diagnostics[0]["path"], "/authentication/oidc/issuers");
    assert!(!report.to_string().contains("portal"), "{report}");

    let accepted_runtime = edited_runtime_config(&scratch, |source| {
        source.replace(
            "allowedClients: [directory-client]",
            "allowedClients: [portal]",
        )
    });
    let accepted = bregctl(&[
        "check",
        path(scratch.path()),
        "--runtime-config",
        path(&accepted_runtime),
    ]);
    assert_eq!(accepted.status.code(), Some(0), "{accepted:?}");
}

#[test]
fn check_refuses_a_principal_claim_the_access_profiles_do_not_use() {
    let scratch = TestProject::from_registry_source(b"");
    let runtime = edited_runtime_config(&scratch, |source| {
        source.replace(
            "principal: registry_principal",
            "principal: other_principal",
        )
    });

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&minimal_example()),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    let report = json_stdout(&json);
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    assert_eq!(
        diagnostics[0]["path"],
        "/authentication/authorityClaims/principal"
    );
    assert!(!report.to_string().contains("other_principal"), "{report}");

    let human = bregctl(&[
        "check",
        path(&minimal_example()),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(human.status.code(), Some(1), "{human:?}");
    assert!(
        human_output(&human).contains("breg.runtime.principal-claim-mismatch"),
        "{human:?}"
    );
    assert!(
        !human_output(&human).contains("other_principal"),
        "{human:?}"
    );
}

#[test]
fn check_refuses_an_authority_claim_mapping_the_access_profiles_contradict() {
    let scratch = TestProject::from_registry_source(b"");
    let runtime = edited_runtime_config(&scratch, |source| {
        source.replace("    purpose: registry_purpose\n", "")
    });

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&minimal_example()),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    let report = json_stdout(&json);
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    assert_eq!(
        diagnostics[0]["code"],
        "breg.runtime.invalid-authority-claims"
    );
    assert_eq!(diagnostics[0]["path"], "/authentication/authorityClaims");
    assert!(
        !report.to_string().contains("registry_principal"),
        "{report}"
    );

    let human = bregctl(&[
        "check",
        path(&minimal_example()),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(human.status.code(), Some(1), "{human:?}");
    assert!(
        human_output(&human).contains("breg.runtime.invalid-authority-claims"),
        "{human:?}"
    );
    assert!(
        !human_output(&human).contains("registry_principal"),
        "{human:?}"
    );
}

#[test]
fn check_warns_of_a_wildcard_spelled_allowed_client_and_denies_it_on_request() {
    let scratch = TestProject::from_registry_source(b"");
    let runtime = edited_runtime_config(&scratch, |source| {
        source.replace(
            "allowedClients: [directory-client]",
            "allowedClients: [\"*\"]",
        )
    });
    let example = minimal_example();

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&example),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(json.status.code(), Some(0), "{json:?}");
    let report = json_stdout(&json);
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    let diagnostic = &diagnostics[0];
    assert_check_diagnostic(diagnostic, Some("BRegRuntimeConfig"));
    assert_eq!(diagnostic["severity"], "warning");
    assert_eq!(diagnostic["code"], "breg.access.wildcard-spelled-item");
    assert_eq!(
        diagnostic["path"],
        "/authentication/oidc/issuers/primary/allowedClients/0"
    );
    assert_eq!(diagnostic["source"]["file"], path(&runtime));
    assert!(diagnostic["source"]["line"].is_u64(), "{diagnostic}");

    let denied = bregctl(&[
        "check",
        path(&example),
        "--runtime-config",
        path(&runtime),
        "--deny-warnings",
    ]);
    assert_eq!(denied.status.code(), Some(1), "{denied:?}");
}

#[test]
fn check_accepts_a_runtime_that_lists_the_clients_a_profile_names() {
    let scratch = TestProject::from_registry_source(b"");
    minimal_project_limited_to_portal(&scratch, true);
    let runtime = edited_runtime_config(&scratch, |source| {
        source.replace(
            "allowedClients: [directory-client]",
            "allowedClients: [portal]",
        )
    });

    let output = bregctl(&[
        "check",
        path(scratch.path()),
        "--runtime-config",
        path(&runtime),
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn check_cannot_read_a_missing_runtime_configuration() {
    let scratch = TestProject::asset_fixture();
    let missing = scratch.path().join("missing-runtime.yaml");
    let example = minimal_example();

    let json = bregctl(&[
        "--format",
        "json",
        "check",
        path(&example),
        "--runtime-config",
        path(&missing),
    ]);
    assert_eq!(json.status.code(), Some(3), "{json:?}");
    let report = json_stdout(&json);
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "operational-failure");
    let diagnostic = &report["diagnostics"][0];
    // A file that cannot be read has no document kind to name.
    assert_check_diagnostic(diagnostic, None);
    assert_eq!(diagnostic["severity"], "error");
    assert_eq!(diagnostic["source"]["file"], path(&missing));

    let human = bregctl(&["check", path(&example), "--runtime-config", path(&missing)]);
    assert_eq!(human.status.code(), Some(3), "{human:?}");
    let rendered = String::from_utf8(human.stderr).expect("refusal is UTF-8");
    assert!(
        rendered.starts_with(
            "bregctl check could not read the project or its runtime configuration.\n"
        ),
        "{rendered}"
    );
}

#[test]
fn check_substitutes_the_environment_only_when_asked_and_never_repeats_a_value() {
    const CANARY: &str = "runtime-check-value-canary";
    let scratch = TestProject::asset_fixture();
    let runtime = edited_runtime_config(&scratch, |source| {
        source.replace("bind: 127.0.0.1:8080", "bind: ${BREG_CHECK_TEST_BIND}")
    });
    let example = minimal_example();
    let check = |environment: bool, bind: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bregctl"));
        command.env_remove("REGISTRY_STACK_POSTURE");
        command.args([
            "--format",
            "json",
            "check",
            path(&example),
            "--runtime-config",
            path(&runtime),
        ]);
        if environment {
            command.arg("--environment");
        }
        command.env_remove("BREG_CHECK_TEST_BIND");
        if let Some(bind) = bind {
            command.env("BREG_CHECK_TEST_BIND", bind);
        }
        command.output().expect("bregctl starts")
    };

    // Without --environment, the expression is checked by its syntax and
    // position only, so an unset variable is not a finding.
    let deferred = check(false, None);
    assert_eq!(deferred.status.code(), Some(0), "{deferred:?}");

    let unset = check(true, None);
    assert_eq!(unset.status.code(), Some(1), "{unset:?}");
    let diagnostic = &json_stdout(&unset)["diagnostics"][0];
    assert_check_diagnostic(diagnostic, Some("BRegRuntimeConfig"));
    assert_eq!(diagnostic["path"], "/listener/bind");
    assert!(
        diagnostic["message"]
            .as_str()
            .is_some_and(|message| message.contains("BREG_CHECK_TEST_BIND")),
        "{diagnostic}"
    );

    let invalid = check(true, Some(CANARY));
    assert_eq!(invalid.status.code(), Some(1), "{invalid:?}");
    let diagnostic = &json_stdout(&invalid)["diagnostics"][0];
    assert_check_diagnostic(diagnostic, Some("BRegRuntimeConfig"));
    assert_eq!(diagnostic["path"], "/listener/bind");
    for stream in [&invalid.stdout, &invalid.stderr] {
        assert!(
            !String::from_utf8_lossy(stream).contains(CANARY),
            "a diagnostic never repeats a substituted value: {invalid:?}"
        );
    }

    let filled = check(true, Some("127.0.0.1:9"));
    assert_eq!(filled.status.code(), Some(0), "{filled:?}");
}

/// The minimal runtime file with every block that takes a URL, a URI, or an
/// absolute path, each such member written as an expression, then `tail`. The
/// minimal project names no hook and no Evidence provider, so it refuses those
/// two blocks; `registry-breg`'s `check_matches_startup` tries their expressions.
fn runtime_config_with_deferred_locations(scratch: &TestProject, tail: &str) -> PathBuf {
    const BLOCKS: &str = r"attachmentStorage:
  type: s3
  url: ${BREG_CHECK_TEST_STORAGE}
  bucket: test-bucket
  region: us-east-1
  accessKeyIdRef: secret:file/access
  secretAccessKeyRef: secret:file/key
attachmentVerification:
  type: http
  url: ${BREG_CHECK_TEST_VERIFIER}
  policyId: scanner-rules-v1
  authorizationRef: secret:file/verifier-token
fieldEncryption:
  provider:
    type: transit
    unixSocketPath: ${BREG_CHECK_TEST_TRANSIT_SOCKET}
    mount: transit
    keyName: breg-field-dek
reviewAuthorities:
  casework:
    endpoint: ${BREG_CHECK_TEST_REVIEW_URL}
    profile: producer
    producerId: registry-producer
    recoveryDays: 7
    privateKeyJwt:
      tokenEndpoint: ${BREG_CHECK_TEST_TOKEN_URL}
      clientIdRef: secret:file/review-client-id
      clientAssertionKeyRef: secret:file/review-private-jwk
      assertionAudience: ${BREG_CHECK_TEST_TOKEN_AUDIENCE}
      resource: ${BREG_CHECK_TEST_REVIEW_RESOURCE}
      scopes: [casework:reviews:request]
taskGrantStatus:
  - sourceIssuer: ${BREG_CHECK_TEST_CASEWORK_ISSUER}
    baseUrl: ${BREG_CHECK_TEST_CASEWORK_URL}
    tokenEndpoint: ${BREG_CHECK_TEST_TOKEN_URL}
    clientAssertionAudience: ${BREG_CHECK_TEST_TOKEN_AUDIENCE}
    clientId: registry
    privateKeyRef: secret:file/casework-key
    statusResource: ${BREG_CHECK_TEST_STATUS_RESOURCE}
    statusPath: ${BREG_CHECK_TEST_STATUS_PATH}
";
    edited_runtime_config(scratch, |source| {
        let source = source
            .replace(
                "  bind: 127.0.0.1:8080\n",
                "  bind: 127.0.0.1:8080\n  publicOrigin: ${BREG_CHECK_TEST_ORIGIN}\n",
            )
            .replace(
                "        issuer: https://issuer.example.com\n",
                "        issuer: ${BREG_CHECK_TEST_ISSUER}\n        jwksSource:\n          type: uri\n          \
                 uri: ${BREG_CHECK_TEST_JWKS}\n",
            )
            .replace(
                "  path: /var/log/breg/audit.jsonl\n",
                "  path: ${BREG_CHECK_TEST_AUDIT_PATH}\n",
            );
        for expression in ["ORIGIN", "ISSUER", "JWKS", "AUDIT_PATH"] {
            assert!(
                source.contains(&format!("${{BREG_CHECK_TEST_{expression}}}")),
                "the minimal runtime file takes the {expression} expression"
            );
        }
        format!("{source}{BLOCKS}{tail}")
    })
}

/// A URL, URI, or absolute path written as an expression is read through a
/// stand-in its member and the rules about its block accept, so the check
/// goes on to everything after it.
#[test]
fn check_reads_past_every_location_written_as_an_expression() {
    let scratch = TestProject::asset_fixture();
    let example = minimal_example();
    let check = |tail: &str| {
        bregctl(&[
            "--format",
            "json",
            "check",
            path(&example),
            "--runtime-config",
            path(&runtime_config_with_deferred_locations(&scratch, tail)),
            "--deny-warnings",
        ])
    };

    let complete = check("");
    let report = json_stdout(&complete);
    assert_eq!(report["diagnostics"], json!([]), "{report}");
    assert_eq!(complete.status.code(), Some(0), "{complete:?}");

    // A refusal after the expressions is still found, whether the reader or
    // a runtime rule makes it: the check never passes a file it stopped
    // reading.
    for (tail, code, pointer) in [
        (
            "operationalTimeouts:\n  httpRequestMilliseconds: 0\n",
            "config.out-of-range",
            "/operationalTimeouts/httpRequestMilliseconds",
        ),
        (
            "metricsListener:\n  bind: 127.0.0.1:8080\n",
            "breg.runtime.invalid-metrics-listener",
            "/metricsListener",
        ),
    ] {
        let refused = check(tail);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        let report = json_stdout(&refused);
        let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
        assert_eq!(diagnostics.len(), 1, "{report}");
        assert_check_diagnostic(&diagnostics[0], Some("BRegRuntimeConfig"));
        assert_eq!(diagnostics[0]["severity"], "error");
        assert_eq!(diagnostics[0]["code"], code);
        assert_eq!(diagnostics[0]["path"], pointer);
    }
}

/// A check an expression stopped ends with a warning at the place it stopped,
/// never with a clean pass: a member that refuses its stand-in stops the
/// reader, and a rule that needs the value of an expression stops the rules.
#[test]
fn check_says_so_when_an_expression_stops_it() {
    let scratch = TestProject::asset_fixture();
    let example = minimal_example();
    let stopped_reader: fn(&str) -> String = |source| {
        source.replace(
            "allowedAlgorithm: EdDSA",
            "allowedAlgorithm: ${BREG_CHECK_TEST_ALGORITHM}",
        )
    };
    // The stand-in of a metrics listener is the address this file gives the
    // registry listener, so the rule that keeps the two apart cannot decide.
    let stopped_rules: fn(&str) -> String = |source| {
        format!(
            "{}metricsListener:\n  bind: ${{BREG_CHECK_TEST_METRICS_BIND}}\n",
            source.replace("bind: 127.0.0.1:8080", "bind: 127.0.0.1:9100")
        )
    };
    for (edit, pointer) in [
        (
            stopped_reader,
            "/authentication/oidc/issuers/primary/allowedAlgorithm",
        ),
        (stopped_rules, "/metricsListener"),
    ] {
        let runtime = edited_runtime_config(&scratch, edit);
        let check = |deny_warnings: bool| {
            let mut arguments = vec![
                "--format",
                "json",
                "check",
                path(&example),
                "--runtime-config",
                path(&runtime),
            ];
            if deny_warnings {
                arguments.push("--deny-warnings");
            }
            bregctl(&arguments)
        };

        let warned = check(false);
        assert_eq!(warned.status.code(), Some(0), "{warned:?}");
        let report = json_stdout(&warned);
        let diagnostics = report["diagnostics"].as_array().expect("diagnostics list");
        assert_eq!(diagnostics.len(), 1, "{report}");
        assert_check_diagnostic(&diagnostics[0], Some("BRegRuntimeConfig"));
        assert_eq!(diagnostics[0]["severity"], "warning");
        assert_eq!(
            diagnostics[0]["code"],
            "platform.runtime-config.check-incomplete"
        );
        assert_eq!(diagnostics[0]["path"], pointer);

        assert_eq!(check(true).status.code(), Some(1), "{pointer}");
    }
}

#[test]
fn project_acceptance_applies_after_the_runtime_warning_is_collected() {
    let scratch = TestProject::asset_fixture();
    let project = scratch.path().join("runtime-warning-project");
    let initialized = bregctl(&["init", path(&project)]);
    assert!(initialized.status.success(), "{initialized:?}");
    let runtime = project.join("runtime.example.yaml");
    let source = fs::read_to_string(&runtime).unwrap();
    let edited = source.replacen(
        "allowedAlgorithm: EdDSA",
        "allowedAlgorithm: ${BREG_CHECK_TEST_ALGORITHM}",
        1,
    );
    assert_ne!(edited, source);
    fs::write(&runtime, edited).unwrap();

    let arguments = [
        "--format",
        "json",
        "check",
        path(&project),
        "--runtime-config",
        path(&runtime),
    ];
    let warned = bregctl(&arguments);
    assert!(warned.status.success(), "{warned:?}");
    let report = json_stdout(&warned);
    let warning = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "platform.runtime-config.check-incomplete")
        .unwrap_or_else(|| panic!("the runtime warning is reported: {report}"));
    assert_eq!(
        warning["scope"],
        json!({
            "file": "runtime.example.yaml",
            "path": "/authentication/oidc/issuers/primary/allowedAlgorithm"
        })
    );

    fs::write(
        project.join("check-acceptances.yaml"),
        serde_json::to_vec_pretty(&json!({
            "apiVersion": registry_platform_yaml::CHECK_ACCEPTANCES_API_VERSION,
            "kind": registry_platform_yaml::CHECK_ACCEPTANCES_KIND,
            "acceptances": [{
                "code": warning["code"],
                "scope": warning["scope"],
                "reason": "This deployment supplies the reviewed algorithm through its environment."
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut strict_arguments = arguments.to_vec();
    strict_arguments.push("--deny-warnings");
    let accepted = bregctl(&strict_arguments);
    assert!(accepted.status.success(), "{accepted:?}");
    let report = json_stdout(&accepted);
    assert_eq!(report["diagnostics"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["diagnostics"][0]["acceptedReason"],
        "This deployment supplies the reviewed algorithm through its environment."
    );
}

/// One numbered step, read back out of the rendering: the ordinal line and the
/// continuation lines hanging under it, checked for the column the renderer
/// folds them into and rejoined into the sentence the step states.
fn numbered_step(rendered: &str, ordinal: usize) -> String {
    let prefix = format!("  {ordinal}. ");
    let mut lines = rendered
        .lines()
        .skip_while(|line| !line.starts_with(&prefix));
    let first = lines
        .next()
        .unwrap_or_else(|| panic!("step {ordinal} is not rendered: {rendered}"));
    let mut sentence = first[prefix.len()..].to_owned();
    for line in lines {
        let Some(continuation) = line.strip_prefix(&" ".repeat(prefix.len())) else {
            break;
        };
        assert!(
            !continuation.starts_with(' '),
            "a continuation of step {ordinal} left its hanging column: {line:?}"
        );
        sentence.push(' ');
        sentence.push_str(continuation);
    }
    sentence
}

#[test]
fn an_authored_claim_name_cannot_forge_a_line_of_the_access_report() {
    // The entity, field, and profile identifiers a report prints are held to
    // the closed identifier grammar, so a claim name is the authored value
    // that reaches a rendered line with nothing removed from it.
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: forged-line-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://forged-line-fixture.example.test
datasets:
  test-dataset: {}
recordTypes:
  record:
    primaryDataset: test-dataset
    route: records
    mutationMode: create-only
    fields:
      - id: code
        type: string
        maximumLength: 64
        classification: internal
accessProfiles:
  reader:
    principalClaim: "registry_principal\n  error  forged.code  forged"
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: record
          operations: [get]
          readableFields: [code]
          rowBoundaries: unrestricted
"#,
    );

    let explained = bregctl(&["explain", "access", path(project.path())]);

    assert!(explained.status.success(), "{explained:?}");
    let rendered = String::from_utf8(explained.stdout).expect("access report is UTF-8");
    assert!(
        rendered.contains(
            "      principal claim         registry_principal\\n  error  forged.code  forged\n"
        ),
        "the authored claim name stays escaped on the line it was given: {rendered}"
    );
    assert!(
        !rendered
            .lines()
            .any(|line| line.trim_start().starts_with("error  forged.code")),
        "an authored claim name forged a report line: {rendered}"
    );
    assert!(
        rendered
            .lines()
            .filter(|line| line.contains("forged.code"))
            .count()
            == 1,
        "the authored claim name reached more than one line: {rendered}"
    );
}

#[test]
fn init_from_publicschema_starter_writes_a_derived_project_that_checks_immediately() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("derived");

    let output = bregctl(&[
        "--format",
        "json",
        "init",
        path(&destination),
        "--from",
        "publicschema",
        "--selection-preset",
        "household",
    ]);

    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).expect("init reports JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "init");
    let artifacts: Vec<&str> = report["artifacts"]
        .as_array()
        .expect("artifacts")
        .iter()
        .map(|artifact| artifact["path"].as_str().expect("path"))
        .collect();
    assert_eq!(
        artifacts,
        [
            "AGENTS.md",
            "README.md",
            "dev-journeys.yaml",
            "dev.yaml",
            "model/selection.yaml",
            "registry.yaml",
            "runtime.example.yaml",
            "service.yaml",
            "tests/journeys.yaml",
        ]
    );
    for relative in &artifacts {
        assert!(
            destination.join(relative).is_file(),
            "init writes {relative}"
        );
    }
    assert!(
        !destination.join("modules").exists(),
        "a derived project locks no module"
    );
    let findings = report["diagnostics"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| {
            (
                finding["code"].as_str().expect("code"),
                finding["path"].as_str().expect("path"),
                finding["suggestedAction"]
                    .as_str()
                    .expect("suggested action"),
            )
        })
        .collect::<Vec<_>>();
    let classification_action = "Remove the field from readableFields, or confirm that the profile scopes and purposes admit only callers cleared for this classification.";
    assert_eq!(
        findings,
        [
            (
                "breg.access.profile-higher-classification",
                "recordTypes[id=group-membership].accessProfiles[id=operator].readableFields[field=person]",
                classification_action,
            ),
            (
                "breg.access.profile-higher-classification",
                "recordTypes[id=person].accessProfiles[id=operator].readableFields[field=marital-status]",
                classification_action,
            ),
        ]
    );
    let next_steps = report["nextSteps"].as_array().expect("next steps");
    assert!(next_steps.iter().any(|step| step
        .as_str()
        .is_some_and(|step| step.contains("model/selection.yaml"))));

    let registry =
        fs::read_to_string(destination.join("registry.yaml")).expect("derived project reads");
    let registry_value: Value = serde_norway::from_str(&registry).expect("derived project is YAML");
    assert_eq!(registry_value["project"]["id"], "household-registry");
    assert!(registry_value["manifestProjection"]["entities"]
        .as_array()
        .expect("manifest entities")
        .iter()
        .any(|entity| entity["conceptUri"] == "https://publicschema.org/Person"));
    assert_eq!(
        registry_value["recordTypes"]["group-membership"]["route"],
        "group-memberships"
    );
    let membership_fields = registry_value["recordTypes"]["group-membership"]["fields"]
        .as_array()
        .expect("group membership fields");
    let person_reference = membership_fields
        .iter()
        .find(|field| field["id"] == "person")
        .expect("person reference");
    assert_eq!(
        person_reference,
        &json!({
            "id": "person",
            "type": "reference",
            "target": "person",
            "classification": "restricted"
        })
    );
    assert!(!registry.contains("generic-registry"));
    let initialized_project =
        parse_project_yaml(registry.as_bytes()).expect("derived project parses");
    for profile in [CompileProfile::Authoring, CompileProfile::Production] {
        compile_project(&initialized_project, &[], profile).expect("derived project compiles");
    }

    let check = bregctl(&["--format", "json", "check", path(&destination)]);
    assert!(check.status.success(), "{check:?}");
    // Both warnings are fields the model classifies above their record type,
    // which the operator profile reads whatever its scopes and purposes.
    let check = bregctl(&[
        "--format",
        "json",
        "check",
        path(&destination),
        "--deny-warnings",
    ]);
    assert_eq!(check.status.code(), Some(1), "{check:?}");
    let denied_codes: Vec<String> = json_stdout(&check)["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .map(|diagnostic| diagnostic["code"].as_str().expect("code").to_owned())
        .collect();
    assert_eq!(
        denied_codes,
        ["breg.access.profile-higher-classification"; 2]
    );
    // The generated `.invalid` IRI runs through local development and schema
    // tests unchanged; asserting production readiness or building a package
    // for deployment refuses it until the adopter replaces it.
    let production_check = bregctl(&[
        "--format",
        "json",
        "check",
        path(&destination),
        "--production",
    ]);
    assert_eq!(
        production_check.status.code(),
        Some(1),
        "{production_check:?}"
    );
    assert_reserved_iri_refusal(&json_stdout(&production_check));
    let report = json_stdout(&production_check);
    let posture = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.posture.placeholder-identity")
        .unwrap();
    let action = posture["suggestedAction"].as_str().unwrap();
    for remedy in [
        "canonicalBaseIri",
        "--posture development",
        "REGISTRY_STACK_POSTURE=development",
    ] {
        assert!(action.contains(remedy), "{posture}");
    }
    let production_explain = bregctl(&[
        "--format",
        "json",
        "explain",
        "model",
        path(&destination),
        "--production",
    ]);
    assert_eq!(
        production_explain.status.code(),
        Some(1),
        "{production_explain:?}"
    );
    assert_reserved_iri_refusal(&json_stdout(&production_explain));
    let authoring_explain = bregctl(&["--format", "json", "explain", "model", path(&destination)]);
    assert!(authoring_explain.status.success(), "{authoring_explain:?}");
    let authoring_explain = json_stdout(&authoring_explain);
    assert_eq!(authoring_explain["ok"], true, "{authoring_explain}");
    assert!(
        !authoring_explain
            .to_string()
            .contains("breg.posture.placeholder-identity"),
        "{authoring_explain}"
    );
    let package = bregctl(&[
        "--format",
        "json",
        "package",
        path(&destination),
        "--schema-fingerprint",
        &"0".repeat(64),
        "--test-receipt",
        path(&project.path().join("receipt.json")),
        "--output",
        path(&project.path().join("build")),
    ]);
    assert_eq!(package.status.code(), Some(1), "{package:?}");
    let report = json_stdout(&package);
    assert_reserved_iri_refusal(&report);
    let text = report.to_string();
    for guidance in [
        "canonicalBaseIri",
        "rstack dev",
        "REGISTRY_STACK_POSTURE=development",
        "--posture development",
    ] {
        assert!(text.contains(guidance), "{report}");
    }
    assert!(!project.path().join("build").exists());
    // No command-line spelling packages the placeholder for deployment:
    // `rstack dev` drives the local rehearsal and package commands.
    let bypass = bregctl(&[
        "package",
        path(&destination),
        "--schema-fingerprint",
        &"0".repeat(64),
        "--test-receipt",
        path(&project.path().join("receipt.json")),
        "--output",
        path(&project.path().join("build")),
        "--local-development",
    ]);
    assert_eq!(bypass.status.code(), Some(2), "{bypass:?}");
    let stderr = String::from_utf8(bypass.stderr).expect("usage error is UTF-8");
    assert!(
        stderr.contains("unexpected argument --local-development"),
        "{stderr}"
    );
    assert!(!project.path().join("build").exists());
    let journeys =
        fs::read_to_string(destination.join("tests/journeys.yaml")).expect("derived journeys read");
    let journeys_value: Value =
        serde_norway::from_str(&journeys).expect("derived journeys are YAML");
    let steps = journeys_value["journeys"][0]["steps"]
        .as_array()
        .expect("derived journey steps");
    assert!(steps.iter().any(|step| {
        step["claims"]["scopes"] == json!(["registry:household-registry:operate"])
    }));
    let membership_create = steps
        .iter()
        .find(|step| step["id"] == "create-group-membership")
        .expect("membership create step");
    assert_eq!(
        membership_create["request"]["data"]["person"]["recordCapture"],
        "example-person"
    );
    assert!(!journeys.contains("token"));
    let selection =
        fs::read_to_string(destination.join("model/selection.yaml")).expect("selection echo reads");
    let selection: Value = serde_norway::from_str(&selection).expect("selection echo is YAML");
    assert_eq!(
        selection["apiVersion"],
        "id.registrystack.org/formats/breg/model-selection/v1"
    );
    assert_eq!(selection["kind"], "BRegModelSelection");
    assert!(selection["recordTypes"]
        .as_array()
        .expect("selected record types")
        .iter()
        .any(|record_type| record_type["concept"] == "GroupMembership"));
}

/// An initialized project whose canonical base IRI is the reserved
/// `.invalid` placeholder, with the receipt and build paths a package run names.
fn reserved_iri_package_arguments(project: &TestProject) -> (PathBuf, Vec<String>) {
    let destination = project.path().join("initialized");
    let init = bregctl(&["--format", "json", "init", path(&destination)]);
    assert!(init.status.success(), "{init:?}");
    let registry_path = destination.join("registry.yaml");
    let registry = fs::read_to_string(&registry_path).expect("registry reads");
    let authored = "canonicalBaseIri: https://directory.example.gov";
    assert_eq!(registry.matches(authored).count(), 1);
    fs::write(
        &registry_path,
        registry.replace(
            authored,
            "canonicalBaseIri: https://directory.example.invalid",
        ),
    )
    .expect("registry writes");
    let arguments = vec![
        "--format".to_owned(),
        "json".to_owned(),
        "package".to_owned(),
        path(&destination).to_owned(),
        "--schema-fingerprint".to_owned(),
        "0".repeat(64),
        "--test-receipt".to_owned(),
        path(&project.path().join("receipt.json")).to_owned(),
        "--output".to_owned(),
        path(&project.path().join("build")).to_owned(),
    ];
    (destination, arguments)
}

#[test]
fn package_refuses_reserved_canonical_iri_by_default() {
    let project = TestProject::asset_fixture();
    let (_destination, arguments) = reserved_iri_package_arguments(&project);
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let package = bregctl(&arguments);
    assert_eq!(package.status.code(), Some(1), "{package:?}");
    assert_reserved_iri_refusal(&json_stdout(&package));
    assert!(!project.path().join("build").exists());
}

#[test]
fn package_development_accepts_and_warns_about_reserved_canonical_iri() {
    let project = packaging_project();
    let registry = project.path().join("registry.yaml");
    let source = fs::read_to_string(&registry).unwrap();
    let placeholder = source.replacen(
        "https://package.example.test",
        "https://package.example.invalid",
        1,
    );
    assert_ne!(source, placeholder);
    fs::write(&registry, placeholder).unwrap();
    let fingerprint = format!("sha256:{}", "2".repeat(64));
    let candidate = prepare_packaging_candidate(&project, &fingerprint);
    let receipt = project.path().join("receipt.json");
    fs::write(
        &receipt,
        schema_test_receipt_bytes(&candidate, &["package-record-list"]),
    )
    .unwrap();
    let build = project.path().join("build");
    let package = bregctl(&[
        "--format",
        "json",
        "package",
        path(project.path()),
        "--posture",
        "development",
        "--test-receipt",
        path(&receipt),
        "--output",
        path(&build),
    ]);
    assert!(package.status.success(), "{package:?}");
    let report = json_stdout(&package);
    assert_eq!(
        report["posture"],
        json!({"value": "development", "source": "flag"})
    );
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "breg.posture.placeholder-identity"
                && item["severity"] == "warning"),
        "{report}"
    );
    assert!(build.join("package/package.json").is_file());
}

#[test]
fn startup_operators_report_runtime_and_selected_package_posture_together() {
    let project = packaging_project();
    let registry = project.path().join("registry.yaml");
    let original = fs::read_to_string(&registry).unwrap();
    let placeholder = original.replace(
        "https://package.example.test",
        "https://package.example.invalid",
    );
    assert_ne!(original, placeholder);
    fs::write(registry, placeholder).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let package = scratch.path().join("selected");
    prepare_packaging_candidate(&project, &format!("sha256:{}", "2".repeat(64)))
        .publish_to_directory(&package)
        .unwrap();
    for operation in ["doctor", "plan", "apply"] {
        let config_root = tempfile::tempdir().unwrap();
        let runtime_package = if operation == "doctor" {
            package.clone()
        } else {
            let root = config_root.path().join("different-runtime-package");
            fs::create_dir(&root).unwrap();
            root
        };
        let runtime = write_runtime_config(
            config_root.path(),
            &runtime_package,
            "127.0.0.1:1".parse().unwrap(),
        );
        let content = fs::read_to_string(&runtime).unwrap().replace(
            "audit:\n",
            "audit:\n  hashKeyCustody: development-generated\n",
        );
        fs::write(&runtime, content).unwrap();
        let mut args = vec![
            "--format",
            "json",
            operation,
            "--runtime-config",
            path(&runtime),
        ];
        if operation != "doctor" {
            args.extend(["--package", path(&package)]);
        }
        if operation == "apply" {
            args.push("--initial");
        }
        let result = bregctl(&args);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let report = json_stdout(&result);
        let diagnostics = report["diagnostics"].as_array().unwrap();
        for (code, pointer) in [
            (
                "platform.posture.generated-audit-key",
                "/audit/hashKeyCustody",
            ),
            (
                "breg.posture.placeholder-identity",
                "/project/canonicalBaseIri",
            ),
        ] {
            assert!(
                diagnostics
                    .iter()
                    .any(|item| item["code"] == code && item["path"] == pointer),
                "{report}"
            );
        }
    }
}

#[test]
fn posture_refusal_points_to_the_explicit_package_argument() {
    let project = packaging_project();
    let scratch = tempfile::tempdir().unwrap();
    let active = scratch.path().join("active");
    prepare_packaging_candidate(&project, &format!("sha256:{}", "2".repeat(64)))
        .publish_to_directory(&active)
        .unwrap();
    let candidate = scratch.path().join("candidate");
    fs::create_dir(&candidate).unwrap();
    let runtime = write_runtime_config(scratch.path(), &active, "127.0.0.1:1".parse().unwrap());
    let content = fs::read_to_string(&runtime).unwrap().replace(
        "audit:\n",
        "audit:\n  hashKeyCustody: development-generated\n",
    );
    fs::write(&runtime, content).unwrap();
    let result = bregctl(&[
        "--format",
        "json",
        "plan",
        "--runtime-config",
        path(&runtime),
        "--package",
        path(&candidate),
    ]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report = json_stdout(&result);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(
        diagnostics.iter().any(|item| {
            item["code"] == "startup.package.refused" && item["path"] == "arguments"
        }),
        "{report}"
    );
    assert!(
        diagnostics.iter().any(|item| {
            item["code"] == "platform.posture.generated-audit-key"
                && item["path"] == "/audit/hashKeyCustody"
        }),
        "{report}"
    );
}

#[test]
fn package_refuses_the_removed_local_flag() {
    let output = bregctl(&["package", ".", "--local"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unexpected argument --local"), "{stderr}");
}

fn assert_reserved_iri_refusal(report: &Value) {
    assert_eq!(report["ok"], false, "{report}");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| { diagnostic["code"] == "breg.posture.placeholder-identity" }),
        "{report}"
    );
}

#[test]
fn init_from_publicschema_derives_complete_value_lists_deterministically() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    let selection = root.join("selection.yaml");
    fs::write(
        &selection,
        r#"apiVersion: id.registrystack.org/formats/breg/model-selection/v1
kind: BRegModelSelection
model: publicschema
registry:
  id: licensed-professions
  title: Licensed professions
recordTypes:
  - concept: Person
    properties:
      - name: given_name
      - name: family_name
  - concept: ProfessionalLicense
    properties:
      - name: registered_subject
      - name: valid_from
      - name: valid_to
      - name: profession_code
  - concept: PracticeRole
    properties:
      - name: person
        target: person
      - name: profession_code
  - concept: WaterUseAuthorization
    properties:
      - name: authorized_water_quantity
"#,
    )
    .unwrap();
    let checked = bregctl(&["check", "--file", path(&selection)]);
    assert!(checked.status.success(), "{checked:?}");
    let first = root.join("first");
    let initialized = bregctl(&[
        "--format",
        "json",
        "init",
        path(&first),
        "--from",
        "publicschema",
        "--selection",
        path(&selection),
    ]);
    assert!(initialized.status.success(), "{initialized:?}");
    let report = json_stdout(&initialized);
    let registry = fs::read_to_string(first.join("registry.yaml")).unwrap();
    let source: Value = serde_norway::from_str(&registry).unwrap();
    assert!(source["manifestProjection"]["entities"]
        .as_array()
        .expect("manifest entities")
        .iter()
        .any(|entity| { entity["conceptUri"] == "https://publicschema.org/ProfessionalLicense" }));
    let practice_fields = source["recordTypes"]["practice-role"]["fields"]
        .as_array()
        .expect("practice role fields");
    let person_reference = practice_fields
        .iter()
        .find(|field| field["id"] == "person")
        .expect("person reference");
    assert_eq!(person_reference["type"], "reference");
    assert_eq!(person_reference["target"], "person");
    for (entity_id, field_id, required) in [
        (
            "professional-license",
            "profession-code",
            json!(["code_value", "code_scheme"]),
        ),
        (
            "water-use-authorization",
            "authorized-water-quantity",
            json!(["quantity_value", "unit_code", "unit_scheme"]),
        ),
    ] {
        let entity = &source["recordTypes"][entity_id];
        let field = entity["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field["id"] == field_id)
            .unwrap();
        assert_eq!(field["type"], "structured");
        assert_eq!(field["maximumBytes"], 16384);
        assert_eq!(
            field["schema"]["properties"]["values"]["items"]["required"],
            required
        );
    }
    let project = parse_project_yaml(registry.as_bytes()).unwrap();
    for profile in [CompileProfile::Authoring, CompileProfile::Production] {
        compile_project(&project, &[], profile).expect("the native project compiles");
    }
    let checked = bregctl(&["check", path(&first)]);
    assert!(checked.status.success(), "{checked:?}");
    let readme = fs::read_to_string(first.join("README.md")).unwrap();
    let pin = registry_linkml::publicschema::pin().unwrap();
    assert!(readme.contains(&pin.license));
    assert!(readme.contains(&pin.license_url));
    assert!(readme.contains(&pin.commit));
    assert!(readme.contains("inline_only: true"));

    // The echoed, pinned selection can reproduce the whole native project
    // in a fresh directory without updating or owning the first project.
    let second = root.join("second");
    let regenerated = bregctl(&[
        "init",
        path(&second),
        "--from",
        "publicschema",
        "--selection",
        path(&first.join("model/selection.yaml")),
    ]);
    assert!(regenerated.status.success(), "{regenerated:?}");
    for artifact in report["artifacts"].as_array().unwrap() {
        let relative = artifact["path"].as_str().unwrap();
        assert_eq!(
            fs::read(first.join(relative)).unwrap(),
            fs::read(second.join(relative)).unwrap(),
            "{relative}"
        );
    }
}

#[test]
fn init_from_publicschema_reporting_uses_only_authored_grants() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    let selection = root.join("selection.yaml");
    let model = r#"apiVersion: id.registrystack.org/formats/breg/model-selection/v1
kind: BRegModelSelection
model: publicschema
registry:
  id: civil-directory
  title: Civil directory
recordTypes:
  - concept: Person
    properties:
      - name: given_name
      - name: date_of_birth
"#;
    let reporting = r#"reporting:
  purpose: directory-statistics
  records:
    - recordType: person
      readableFields: [given-name]
"#;
    for (name, options) in [("operator-only", ""), ("with-reporting", reporting)] {
        let project = root.join(name);
        fs::write(&selection, format!("{model}{options}")).unwrap();
        let initialized = bregctl(&[
            "init",
            path(&project),
            "--from",
            "publicschema",
            "--selection",
            path(&selection),
        ]);
        assert!(initialized.status.success(), "{initialized:?}");
        let checked = bregctl(&["check", path(&project)]);
        assert!(checked.status.success(), "{checked:?}");
        let check_development = || {
            Command::new(env!("CARGO_BIN_EXE_bregctl"))
                .args(["rstack-dev", "check", "--json", "--", path(&project)])
                .env("REGISTRY_STACK_POSTURE", "development")
                .env("RSTACK_BREGCTL_BIN", env!("CARGO_BIN_EXE_bregctl"))
                .output()
                .unwrap()
        };
        let checked = check_development();
        assert!(checked.status.success(), "{checked:?}");
        let yaml = |file: &str| -> Value {
            serde_norway::from_slice(&fs::read(project.join(file)).unwrap()).unwrap()
        };
        let registry = yaml("registry.yaml");
        let service = yaml("service.yaml");
        let development = yaml("dev.yaml");
        assert!(development.get("products").is_none());
        assert_eq!(
            service["products"],
            json!({"breg": {"projects": {"breg": {"path": "."}}}})
        );
        assert!(registry["accessProfiles"].get("operator").is_some());
        assert_eq!(
            service["roles"]["operator"]["accessProfiles"]["breg"],
            json!(["operator"])
        );
        assert_eq!(
            development["people"]["operator"]["roles"],
            json!(["operator"])
        );
        let reader = registry["accessProfiles"].get("reader");
        let role = service["roles"].get("reader");
        let actor = development["people"].get("reader");
        if options.is_empty() {
            assert!(reader.is_none() && role.is_none() && actor.is_none());
        } else {
            let reader = reader.expect("reporting profile");
            assert_eq!(reader["requiredPurposes"], json!(["directory-statistics"]));
            assert_eq!(
                reader["permissions"]["records"],
                json!([{
                    "recordType": "person",
                    "operations": ["get", "list"],
                    "readableFields": ["given-name"],
                    "rowBoundaries": "unrestricted"
                }])
            );
            assert_eq!(role.unwrap()["accessProfiles"]["breg"], json!(["reader"]));
            assert_eq!(actor.unwrap()["roles"], json!(["reader"]));
            assert_eq!(
                yaml("model/selection.yaml")["reporting"],
                serde_norway::from_str::<Value>(reporting).unwrap()["reporting"]
            );

            let mut service = service;
            service["roles"].as_object_mut().unwrap().remove("reader");
            fs::write(
                project.join("service.yaml"),
                serde_norway::to_string(&service).unwrap(),
            )
            .unwrap();
            let refused = check_development();
            assert_eq!(refused.status.code(), Some(1), "{refused:?}");
            let diagnostic = &json_stdout(&refused)["diagnostics"][0];
            assert_eq!(diagnostic["path"], "/people/reader/roles");
            assert_eq!(
                diagnostic["message"],
                "A role is missing from service.yaml."
            );
        }
    }

    let invalid = reporting.replace("given-name", "unknown-field");
    fs::write(&selection, format!("{model}{invalid}")).unwrap();
    let destination = root.join("refused");
    let refused = bregctl(&[
        "--format",
        "json",
        "init",
        path(&destination),
        "--from",
        "publicschema",
        "--selection",
        path(&selection),
    ]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report = json_stdout(&refused);
    assert_eq!(report["diagnostics"][0]["code"], "init.selection.reporting");
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/reporting/records/0/readableFields/0"
    );
    assert!(!destination.exists());
}

#[test]
fn init_from_publicschema_reports_the_derived_project_in_the_report_shape() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("derived");

    let output = bregctl(&[
        "init",
        path(&destination),
        "--from",
        "publicschema",
        "--selection-preset",
        "household",
    ]);

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("init stdout is UTF-8");
    assert!(
        stdout.starts_with(
            "Initialized a registry project. 9 artifacts written.\n  revision  sha256:"
        ),
        "a derived project opens with the report lead sentence: {stdout}"
    );
    assert_eq!(
        stdout
            .matches("warning[breg.access.profile-higher-classification]")
            .count(),
        2,
        "each sensitive field keeps its diagnostic location: {stdout}"
    );
    for path in [
        "recordTypes[id=group-membership].accessProfiles[id=operator].readableFields[field=person]",
        "recordTypes[id=person].accessProfiles[id=operator].readableFields[field=marital-status]",
    ] {
        assert!(stdout.contains(path), "{stdout}");
    }
    assert_eq!(
        stdout
            .matches("next: Remove the field from readableFields, or confirm that the profile scopes and purposes admit only callers cleared for this classification.")
            .count(),
        2,
        "each sensitive field gives its classification recovery: {stdout}"
    );
    assert!(
        stdout.contains("\n0 errors, 2 warnings\n"),
        "the report closes with the count to act on: {stdout}"
    );
    assert!(
        numbered_step(&stdout, 5).starts_with(&format!(
            "keep {}/model/selection.yaml beside the project",
            destination.display()
        )),
        "the derived project names its selection in a numbered step: {stdout}"
    );
}

#[test]
fn init_from_publicschema_reads_a_selection_file_and_refuses_a_bad_one() {
    let project = TestProject::asset_fixture();
    let selection = project.path().join("selection.yaml");
    fs::write(
        &selection,
        b"apiVersion: id.registrystack.org/formats/breg/model-selection/v1
kind: BRegModelSelection
model: publicschema
registry:
  id: places
  title: Places
recordTypes:
  - concept: Location
    properties:
      - name: location_name
      - name: latitude
      - name: longitude
",
    )
    .expect("selection writes");
    let destination = project.path().join("places");

    let output = bregctl(&[
        "--format",
        "json",
        "init",
        path(&destination),
        "--from",
        "publicschema",
        "--selection",
        path(&selection),
    ]);

    assert!(output.status.success(), "{output:?}");
    let registry = fs::read_to_string(destination.join("registry.yaml")).expect("project reads");
    let registry: Value = serde_norway::from_str(&registry).expect("derived project is YAML");
    let location = &registry["recordTypes"]["location"];
    assert_eq!(location["route"], "locations");
    let fields = location["fields"].as_array().expect("location fields");
    let latitude = fields
        .iter()
        .find(|field| field["id"] == "latitude")
        .expect("latitude field");
    assert_eq!(
        latitude,
        &json!({
            "id": "latitude",
            "type": "decimal",
            "precision": 18,
            "scale": 6,
            "classification": "internal"
        })
    );
    assert!(fields
        .iter()
        .all(|field| field["type"] != "vocabulary-code"));

    fs::write(
        &selection,
        b"apiVersion: id.registrystack.org/formats/breg/model-selection/v1
kind: BRegModelSelection
model: publicschema
registry:
  id: places
  title: Places
recordTypes:
  - concept: Location
    properties:
      - name: altitude
",
    )
    .expect("selection rewrites");
    let refused_destination = project.path().join("places-again");
    let output = bregctl(&[
        "--format",
        "json",
        "init",
        path(&refused_destination),
        "--from",
        "publicschema",
        "--selection",
        path(&selection),
    ]);

    assert!(!output.status.success(), "{output:?}");
    assert!(
        !refused_destination.exists(),
        "a refused selection writes nothing"
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("failure reports JSON");
    assert_eq!(report["ok"], false);
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "init.selection.property-unknown");
    assert_eq!(diagnostic["artifact"], "model-selection");
    assert_eq!(diagnostic["suggestedAction"], "correct-model-selection");
    assert!(diagnostic["message"]
        .as_str()
        .expect("message")
        .contains("location_name"));
}

#[test]
fn init_from_publicschema_prints_the_reader_diagnostics_for_a_selection_an_earlier_bregctl_wrote() {
    let project = TestProject::asset_fixture();
    let selection = project.path().join("selection.yaml");
    fs::write(
        &selection,
        b"apiVersion: registry.registrystack.org/breg-model-selection/v1alpha1
kind: ModelSelection
model: publicschema
project:
  id: places
  title: Places
recordTypes:
  - concept: Location
",
    )
    .expect("selection writes");
    let destination = project.path().join("places");
    let init = |format: &[&str]| {
        let mut arguments = format.to_vec();
        arguments.extend([
            "init",
            path(&destination),
            "--from",
            "publicschema",
            "--selection",
            path(&selection),
        ]);
        bregctl(&arguments)
    };

    let output = init(&["--format", "json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "init");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
    assert_eq!(diagnostics.len(), 2, "{report}");
    assert_eq!(diagnostics[0]["code"], "config.retired-api-version");
    assert_eq!(diagnostics[0]["path"], "/apiVersion");
    assert_eq!(diagnostics[1]["code"], "config.wrong-kind");
    assert_eq!(diagnostics[1]["path"], "/kind");
    assert_eq!(diagnostics[1]["source"]["file"], path(&selection));
    assert_eq!(diagnostics[1]["source"]["line"], 2);
    assert!(!destination.exists(), "a refused selection writes nothing");

    let output = init(&[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let rendered = String::from_utf8(output.stderr).expect("refusal is UTF-8");
    assert!(
        rendered.starts_with("bregctl init refused the model selection.\n"),
        "{rendered}"
    );
    assert!(rendered.contains("config.wrong-kind"), "{rendered}");
    assert!(rendered.contains("BRegModelSelection"), "{rendered}");
    assert!(!destination.exists(), "a refused selection writes nothing");
}

#[test]
fn init_from_publicschema_without_a_terminal_names_the_two_other_ways_in() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("derived");

    let output = bregctl(&[
        "--format",
        "json",
        "init",
        path(&destination),
        "--from",
        "publicschema",
    ]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(!destination.exists());
    let report: Value = serde_json::from_slice(&output.stdout).expect("failure reports JSON");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "init.selection.missing");
    assert_eq!(diagnostic["suggestedAction"], "correct-command-usage");
    let message = diagnostic["message"].as_str().expect("message");
    assert!(message.contains("--selection <FILE>"), "{message}");
    assert!(message.contains("--selection-preset <NAME>"), "{message}");
    assert!(message.contains("`household`"), "{message}");

    let output = bregctl(&[
        "--format",
        "json",
        "init",
        path(&destination),
        "--from",
        "publicschema",
        "--selection-preset",
        "missing",
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(!destination.exists());
    let report: Value = serde_json::from_slice(&output.stdout).expect("failure reports JSON");
    assert_eq!(report["diagnostics"][0]["code"], "init.starter.unknown");
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .expect("message");
    assert!(message.contains("--selection-preset"), "{message}");
    assert!(message.contains("`household`"), "{message}");
}

#[test]
fn init_selection_flags_require_from() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("derived");

    for (flag, value) in [
        ("--selection", "selection.yaml"),
        ("--selection-preset", "household"),
    ] {
        let output = bregctl(&["init", path(&destination), flag, value]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(!destination.exists());
        let stderr = String::from_utf8(output.stderr).expect("usage error is UTF-8");
        assert!(
            stderr.contains("missing required argument --from"),
            "{stderr}"
        );
    }
}

#[test]
fn init_from_publicschema_help_names_the_shipped_selection() {
    let output = bregctl(&["init", "--help"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let help = String::from_utf8(output.stdout).expect("help is UTF-8");
    assert!(help.contains("--selection-preset <NAME>"), "{help}");
    assert!(help.contains("--selection <FILE>"), "{help}");
    assert!(help.contains("household"), "{help}");
}

/// The first line of a configuration file `init` wrote, which an editor reads
/// to find the schema the file is checked against.
fn first_line(path: &Path) -> String {
    fs::read_to_string(path)
        .expect("the initialized file reads")
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

const PROJECT_MODELINE: &str = "# yaml-language-server: $schema=https://id.registrystack.org/schemas/breg/project/project.v1.schema.json";
const RUNTIME_MODELINE: &str = "# yaml-language-server: $schema=https://id.registrystack.org/schemas/breg/runtime/runtime.v1.schema.json";

#[test]
fn init_emits_native_kind_for_editor_schema_inference() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("initialized");

    let output = bregctl(&["init", path(&destination)]);

    assert!(output.status.success(), "{output:?}");
    let source = fs::read(destination.join("registry.yaml")).unwrap();
    let parsed = parse_project_yaml(&source).expect("native kind selects its authoring schema");
    assert_eq!(parsed.kind, "BRegProject");
}

#[test]
fn init_from_a_model_opens_each_configuration_file_with_its_schema_modeline() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("derived");

    let output = bregctl(&[
        "init",
        path(&destination),
        "--from",
        "publicschema",
        "--selection-preset",
        "household",
    ]);

    assert!(output.status.success(), "{output:?}");
    for (relative, modeline) in [
        ("registry.yaml", PROJECT_MODELINE),
        ("runtime.example.yaml", RUNTIME_MODELINE),
    ] {
        assert_eq!(
            first_line(&destination.join(relative)),
            modeline,
            "{relative}"
        );
    }

    let bytes = fs::read(destination.join("registry.yaml")).expect("generated project is readable");
    let parsed =
        parse_project_yaml(&bytes).expect("generated project follows the authoring schema");
    let projection = parsed
        .manifest_projection
        .expect("the template includes a Manifest projection");
    assert_eq!(projection.public_services.len(), 1);
    assert_eq!(
        projection.public_services[0].competent_authority,
        projection.authorities[0].id
    );
}

#[test]
fn init_prints_the_next_command_and_what_the_example_leaves_open() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("initialized");
    let destination_argument = path(&destination).to_owned();

    let output = bregctl(&["init", &destination_argument]);

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("init stdout is UTF-8");
    assert_eq!(
        numbered_step(&stdout, 1),
        format!(
            "wrote the `minimal-directory` template; run 'bregctl check {destination_argument}'"
        )
    );
    assert_eq!(
        numbered_step(&stdout, 2),
        format!(
            "inspect the compiled contract with 'bregctl explain model {destination_argument}'"
        )
    );
    assert_eq!(
        numbered_step(&stdout, 3),
        format!("start the local registry with 'rstack dev start {destination_argument}'")
    );
    assert_eq!(
        numbered_step(&stdout, 4),
        "replace the example registry identity and source revision before preparing a production package"
    );
    let json_destination = project.path().join("initialized-json");
    let reported = bregctl(&["--format", "json", "init", path(&json_destination)]);
    assert!(reported.status.success(), "{reported:?}");
    let report = json_stdout(&reported);
    let steps = report["nextSteps"]
        .as_array()
        .expect("nextSteps is an array")
        .iter()
        .map(|step| step.as_str().expect("step is a string").to_owned())
        .collect::<Vec<_>>();
    assert_eq!(steps.len(), 4, "{report}");

    let checked = bregctl(&["--format", "json", "check", &destination_argument]);
    assert!(checked.status.success(), "{checked:?}");
    assert!(
        json_stdout(&checked).get("nextSteps").is_none(),
        "only init carries next steps"
    );
}

#[test]
fn init_prints_managed_next_steps_when_rstack_selects_a_generation() {
    let generation = tempfile::tempdir().unwrap();
    let init = |arguments: &[&str]| {
        let parent = tempfile::tempdir().unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .current_dir(parent.path())
            .env_remove("REGISTRY_STACK_POSTURE")
            .env("RSTACK_GENERATION_DIR", generation.path())
            .args(arguments)
            .args(["init", "contacts"])
            .output()
            .expect("bregctl starts");
        assert!(output.status.success(), "{output:?}");
        output
    };
    let expected = [
        "wrote the `minimal-directory` template; run 'rstack breg check contacts'",
        "inspect the compiled contract with 'rstack breg explain model contacts'",
        "start the local registry with 'rstack dev start contacts'",
        "replace the example registry identity and source revision before preparing a production package",
    ];
    let stdout = String::from_utf8(init(&[]).stdout).expect("init stdout is UTF-8");
    for (index, step) in expected.iter().enumerate() {
        assert_eq!(numbered_step(&stdout, index + 1), *step);
    }
    let report = json_stdout(&init(&["--format", "json"]));
    assert_eq!(report["nextSteps"], json!(expected));
}

#[test]
fn the_scaffold_links_only_documentation_pages_that_ship() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("initialized");

    let output = bregctl(&["init", path(&destination)]);
    assert!(output.status.success(), "{output:?}");

    let documentation =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/site/src/content/docs");
    let mut checked = 0usize;
    for relative in ["README.md", "registry.yaml"] {
        let content = fs::read_to_string(destination.join(relative))
            .unwrap_or_else(|error| panic!("{relative} reads: {error}"));
        for link in documentation_links(&content) {
            checked += 1;
            let (route, anchor) = match link.split_once('#') {
                Some((route, anchor)) => (route, Some(anchor)),
                None => (link.as_str(), None),
            };
            let route = route.trim_matches('/');
            let page = [
                documentation.join(format!("{route}.mdx")),
                documentation.join(format!("{route}.md")),
                documentation.join(route).join("index.mdx"),
            ]
            .into_iter()
            .find(|candidate| candidate.is_file())
            .unwrap_or_else(|| panic!("{relative} links {link}, which has no page"));
            let source = fs::read_to_string(&page).expect("documentation page reads");
            let frontmatter = source
                .split("---")
                .nth(1)
                .expect("documentation page has frontmatter");
            assert!(
                !frontmatter.contains("draft: true"),
                "{relative} links {link}, whose page is not published"
            );
            if let Some(anchor) = anchor {
                assert!(
                    source
                        .lines()
                        .filter(|line| line.starts_with('#'))
                        .any(|line| heading_slug(line) == anchor),
                    "{relative} links {link}, whose page has no such heading"
                );
            }
        }
    }
    assert!(
        checked > 0 || destination.join("registry.yaml").is_file(),
        "the scaffold names its governed source"
    );
}

/// Collects every published documentation URL a scaffold file carries.
fn documentation_links(content: &str) -> Vec<String> {
    const PREFIX: &str = "https://docs.registrystack.org/";
    let mut links = Vec::new();
    let mut rest = content;
    while let Some(start) = rest.find(PREFIX) {
        rest = &rest[start + PREFIX.len()..];
        let end = rest
            .find(|character: char| character.is_whitespace() || ">)\"'".contains(character))
            .unwrap_or(rest.len());
        links.push(rest[..end].to_owned());
        rest = &rest[end..];
    }
    links
}

/// Renders a Markdown heading the way the documentation site anchors it.
fn heading_slug(heading: &str) -> String {
    let mut slug = String::new();
    for character in heading.trim_start_matches('#').trim().chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_matches('-').to_owned()
}

#[test]
fn init_writes_a_bare_relative_destination_into_the_working_directory() {
    let project = TestProject::asset_fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json", "init", "initialized"])
        .current_dir(project.path())
        .output()
        .expect("bregctl runs");

    assert!(output.status.success(), "{output:?}");
    for relative in ["initialized/README.md", "initialized/registry.yaml"] {
        assert!(
            project.path().join(relative).is_file(),
            "init writes {relative}"
        );
    }
    assert_eq!(json_stdout(&output)["command"], "init");
}

#[cfg(unix)]
#[test]
fn init_names_a_symlinked_destination_and_its_resolved_target() {
    use std::os::unix::fs::symlink;

    let project = TestProject::asset_fixture();
    let real = project.path().join("real-destination");
    let linked = project.path().join("linked-destination");
    fs::create_dir(&real).unwrap();
    symlink(&real, &linked).unwrap();
    let output = bregctl(&["--format", "json", "init", path(&linked)]);
    assert_eq!(output.status.code(), Some(1));
    let message = json_stdout(&output)["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(message.contains(linked.to_str().unwrap()), "{message}");
    assert!(message.contains(real.to_str().unwrap()), "{message}");
}

#[test]
fn init_and_generate_missing_output_parents_have_exact_logical_diagnostics() {
    const PATH_CANARY: &str = "bregctl-missing-parent-canary";

    let project = TestProject::asset_fixture();
    let missing_parent = project.path().join(PATH_CANARY);
    let init_destination = missing_parent.join("initialized");
    let init_output = bregctl(&[
        "--format",
        "json",
        "init",
        init_destination.to_str().expect("path is UTF-8"),
    ]);
    assert_eq!(init_output.status.code(), Some(1));
    assert!(init_output.stderr.is_empty());
    assert_eq!(
        json_stdout(&init_output),
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport",
            "ok": false,
            "status": "domain-refusal",
            "version": registry_platform_buildinfo::DISPLAY_VERSION,
            "command": "init",
            "diagnostics": [{
                "severity": "error",
                "code": "output.parent.invalid",
                "artifact": "project-initialization",
                "path": "output.parent",
                "message": "the output parent directory is not available; create it, or give a destination inside a directory that exists",
                "suggestedAction": "choose-safe-output-directory"
            }]
        })
    );
    assert!(!String::from_utf8_lossy(&init_output.stdout).contains(PATH_CANARY));

    let generate_destination = missing_parent.join("generated");
    let generate_output = bregctl(&[
        "--format",
        "json",
        "generate",
        "openapi",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        generate_destination.to_str().expect("path is UTF-8"),
    ]);
    assert_eq!(generate_output.status.code(), Some(1));
    assert!(generate_output.stderr.is_empty());
    assert_eq!(
        json_stdout(&generate_output),
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport",
            "ok": false,
            "status": "domain-refusal",
            "version": registry_platform_buildinfo::DISPLAY_VERSION,
            "posture": {"value": "production", "source": "default"},
            "command": "generate",
            "diagnostics": [{
                "severity": "error",
                "code": "output.parent.invalid",
                "artifact": "generated-artifacts",
                "path": "output.parent",
                "message": "the output parent directory is not available; create it, or give a destination inside a directory that exists",
                "suggestedAction": "retry-artifact-generation"
            }]
        })
    );
    assert!(!String::from_utf8_lossy(&generate_output.stdout).contains(PATH_CANARY));
}

#[test]
fn generate_selectors_publish_only_selected_artifacts() {
    let project = TestProject::asset_fixture();
    let output_root = project.path().join("selected-output");

    let output = bregctl(&[
        "--format",
        "json",
        "generate",
        "openapi",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        output_root.to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    assert!(output_root.join("generated/openapi.json").is_file());
    assert!(!output_root.join("generated/postgres/schema.sql").exists());
    assert_eq!(
        tree(&output_root).keys().cloned().collect::<Vec<_>>(),
        vec!["generated/openapi.json"]
    );
    let report = json_stdout(&output);
    let artifacts = report["artifacts"]
        .as_array()
        .expect("artifacts is an array");
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0]["path"], "generated/openapi.json");
}

#[test]
fn unavailable_artifact_selections_name_the_selection_and_the_alternatives() {
    let project = TestProject::asset_fixture();
    let output_root = project.path().join("unknown-artifact-output");

    let unknown = bregctl(&[
        "--format",
        "json",
        "generate",
        "actoins",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        output_root.to_str().expect("path is UTF-8"),
    ]);

    assert_eq!(unknown.status.code(), Some(2), "{unknown:?}");
    let report = json_stdout(&unknown);
    assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .expect("usage message is a string");
    // The rejected selection is the operator's own token and is not repeated.
    assert!(!message.contains("actoins"), "{message}");
    assert!(message.contains("<ARTIFACT>"), "{message}");
    for selection in [
        "openapi", "schemas", "actions", "manifest", "metadata", "sql",
    ] {
        assert!(message.contains(selection), "{message}");
    }
    assert!(!output_root.exists());

    let empty = bregctl(&[
        "--format",
        "json",
        "generate",
        "actions",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        output_root.to_str().expect("path is UTF-8"),
    ]);

    assert_eq!(empty.status.code(), Some(1), "{empty:?}");
    let report = json_stdout(&empty);
    assert_eq!(report["diagnostics"][0]["code"], "artifact.selection.empty");
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .expect("selection message is a string");
    assert!(message.contains("actions"), "{message}");
    assert!(message.contains("openapi"), "{message}");
    assert!(!output_root.exists());
}

#[test]
fn action_artifact_selector_publishes_only_public_action_contracts() {
    let project = TestProject::from_registry_source(action_fixture());
    let output_root = project.path().join("action-output");

    let output = bregctl(&[
        "--format",
        "json",
        "generate",
        "actions",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        output_root.to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    assert!(!output_root.join("compiled/actions.json").exists());
    assert!(output_root
        .join("generated/action-contracts.schema.json")
        .is_file());
    let contracts: serde_json::Value = serde_json::from_slice(
        &std::fs::read(output_root.join("generated/action-contracts.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(contracts["kind"], "BRegActionContracts");
    assert_eq!(
        contracts["apiVersion"],
        "id.registrystack.org/formats/breg/action-contracts/v1"
    );
    assert!(output_root
        .join("generated/action-schemas/register-household-contact.invoke.input.schema.json")
        .is_file());
    assert!(output_root
        .join("generated/action-schemas/register-household-contact.invoke.response.schema.json")
        .is_file());
    let availability_input: Value = serde_json::from_slice(
        &fs::read(output_root.join(
            "generated/action-schemas/register-household-contact.availability.input.schema.json",
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        availability_input["$id"],
        "urn:breg:action:register-household-contact:availability-input"
    );
    assert_eq!(
        availability_input["properties"]["targetInput"]["enum"],
        json!(["householdId"])
    );
    let availability_response: Value = serde_json::from_slice(
        &fs::read(output_root.join(
            "generated/action-schemas/register-household-contact.availability.response.schema.json",
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        availability_response["$id"],
        "urn:breg:action:register-household-contact:availability-response"
    );
    assert!(output_root
        .join(
            "generated/action-schemas/register-household-contact.target-conditions.input.schema.json"
        )
        .is_file());
    assert!(output_root
        .join(
            "generated/action-schemas/register-household-contact.target-conditions.response.schema.json"
        )
        .is_file());
    assert!(!output_root.join("generated/openapi.json").exists());
    assert!(!output_root
        .join("generated/schemas/household.schema.json")
        .exists());
    assert_eq!(
        tree(&output_root).keys().cloned().collect::<Vec<_>>(),
        vec![
            "generated/action-contracts.json",
            "generated/action-contracts.schema.json",
            "generated/action-schemas/register-household-contact.availability.input.schema.json",
            "generated/action-schemas/register-household-contact.availability.response.schema.json",
            "generated/action-schemas/register-household-contact.invoke.input.schema.json",
            "generated/action-schemas/register-household-contact.invoke.response.schema.json",
            "generated/action-schemas/register-household-contact.target-conditions.input.schema.json",
            "generated/action-schemas/register-household-contact.target-conditions.response.schema.json",
        ]
    );
}

#[test]
fn schema_selector_includes_action_input_output_schemas() {
    let project = TestProject::from_registry_source(action_fixture());
    let output_root = project.path().join("schema-output");

    let output = bregctl(&[
        "--format",
        "json",
        "generate",
        "schemas",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        output_root.to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    assert!(output_root
        .join("generated/schemas/household.schema.json")
        .is_file());
    assert!(output_root
        .join("generated/action-schemas/register-household-contact.invoke.input.schema.json")
        .is_file());
    assert!(output_root
        .join("generated/action-schemas/register-household-contact.invoke.response.schema.json")
        .is_file());
    assert!(output_root
        .join("generated/action-schemas/register-household-contact.availability.input.schema.json")
        .is_file());
    assert!(output_root
        .join(
            "generated/action-schemas/register-household-contact.availability.response.schema.json"
        )
        .is_file());
}

#[test]
fn metadata_selector_publishes_action_metadata_without_private_grant_details() {
    let project = TestProject::from_registry_source(action_fixture());
    let output_root = project.path().join("metadata-output");

    let output = bregctl(&[
        "--format",
        "json",
        "generate",
        "metadata",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        output_root.to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    let metadata = fs::read_to_string(output_root.join("generated/metadata/registry.json"))
        .expect("metadata artifact reads");
    let document: Value = serde_json::from_str(&metadata).expect("metadata is JSON");
    let action = document["actions"]
        .as_array()
        .expect("metadata actions")
        .iter()
        .find(|action| action["id"] == "register-household-contact")
        .expect("fixture Action metadata");
    assert_eq!(action["inputs"][0]["apiName"], "householdId");
    assert_eq!(
        action["routes"]["availability"],
        json!({
            "inputSchema": "action-register-household-contact-availability-input",
            "method": "POST",
            "operationId": "actions.register-household-contact.availability",
            "path": "/v1/actions/register-household-contact/availability",
            "requiresIdempotencyKey": false,
            "responseSchema": "action-register-household-contact-availability-response"
        })
    );
    assert!(!metadata.contains("private_claim_name"));
    assert!(!metadata.contains("other_private_claim"));
    assert!(!metadata.contains("rowBoundaries"));
}

#[test]
fn manifest_selector_requires_the_compiled_manifest_projection() {
    let project = TestProject::asset_fixture();
    let output_root = project.path().join("manifest-output");

    let output = bregctl(&[
        "--format",
        "json",
        "generate",
        "manifest",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        output_root.to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    assert!(output_root
        .join("generated/manifest/registry-manifest.json")
        .is_file());
    assert!(output_root.join("generated/manifest/dcat.jsonld").is_file());
    let report = json_stdout(&output);
    let artifacts = report["artifacts"]
        .as_array()
        .expect("artifacts is an array");
    assert_eq!(
        artifacts
            .iter()
            .map(|artifact| artifact["path"].as_str().expect("artifact path"))
            .collect::<Vec<_>>(),
        vec![
            "generated/manifest/dcat.jsonld",
            "generated/manifest/registry-manifest.json"
        ]
    );
}

#[test]
fn module_discovery_ignores_only_regular_finder_metadata() {
    let project = TestProject::asset_fixture();
    fs::write(project.path().join("modules/.DS_Store"), b"finder metadata")
        .expect("Finder metadata writes");
    let accepted = bregctl(&[
        "--format",
        "json",
        "check",
        project.path().to_str().expect("path is UTF-8"),
    ]);
    assert!(accepted.status.success(), "{accepted:?}");

    fs::write(project.path().join("modules/notes.txt"), b"unexpected")
        .expect("unexpected entry writes");
    let refused = bregctl(&[
        "--format",
        "json",
        "check",
        project.path().to_str().expect("path is UTF-8"),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(
        json_stdout(&refused)["diagnostics"][0]["code"],
        "breg.source.modules-invalid"
    );
}

#[test]
fn metadata_selector_publishes_only_registry_metadata() {
    let project = TestProject::asset_fixture();
    let output_root = project.path().join("metadata-output");

    let output = bregctl(&[
        "--format",
        "json",
        "generate",
        "metadata",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        output_root.to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    assert!(output_root
        .join("generated/metadata/registry.json")
        .is_file());
    assert!(!output_root.join("generated/openapi.json").exists());
    assert!(!output_root.join("generated/postgres/schema.sql").exists());
    assert_eq!(
        tree(&output_root).keys().cloned().collect::<Vec<_>>(),
        vec!["generated/metadata/registry.json"]
    );
    let report = json_stdout(&output);
    let artifacts = report["artifacts"]
        .as_array()
        .expect("artifacts is an array");
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0]["path"], "generated/metadata/registry.json");
}

#[test]
fn explain_reports_are_derived_from_compiled_inventories() {
    let project = TestProject::asset_fixture();

    let routes = bregctl(&[
        "--format",
        "json",
        "explain",
        "routes",
        project.path().to_str().expect("path is UTF-8"),
    ]);
    let access = bregctl(&[
        "--format",
        "json",
        "explain",
        "access",
        project.path().to_str().expect("path is UTF-8"),
    ]);
    let model = bregctl(&[
        "--format",
        "json",
        "explain",
        "model",
        project.path().to_str().expect("path is UTF-8"),
    ]);
    let queries = bregctl(&[
        "--format",
        "json",
        "explain",
        "queries",
        project.path().to_str().expect("path is UTF-8"),
    ]);

    assert!(routes.status.success(), "{routes:?}");
    assert!(access.status.success(), "{access:?}");
    assert!(model.status.success(), "{model:?}");
    assert!(queries.status.success(), "{queries:?}");
    assert_eq!(
        json_stdout(&routes)["explanation"]["routes"][0]["recordType"],
        "asset-item"
    );
    assert_eq!(
        json_stdout(&access)["explanation"]["routes"]["entries"][0]["recordType"],
        "asset-item"
    );
    assert_eq!(
        json_stdout(&model)["explanation"]["registryId"],
        "asset-site-placement"
    );
    let queries_json = json_stdout(&queries);
    let operations = queries_json["explanation"]["operations"]
        .as_array()
        .expect("query operations are an array");
    assert!(operations
        .windows(2)
        .all(|window| window[0]["id"].as_str().expect("left id")
            <= window[1]["id"].as_str().expect("right id")));
    let planner_list = operations
        .iter()
        .find(|operation| operation["id"] == "records.asset-item.site-planner.list")
        .expect("site planner list query is explained");
    assert_eq!(planner_list["profile"], "site-planner");
    assert_eq!(planner_list["routeId"], "records.asset-item.list");
    assert_eq!(planner_list["apiFields"][0]["apiName"], "assetCode");
    assert_eq!(planner_list["apiFields"][0]["field"], "asset-code");
    assert_eq!(planner_list["apiFields"][0]["sourceKind"], "stored");
    assert_eq!(planner_list["filterable"][0]["apiName"], "assetCode");
    assert_eq!(planner_list["filterable"][0]["field"], "asset-code");
    assert_eq!(
        planner_list["filterable"][0]["operators"],
        json!([
            "equals",
            "in",
            "is-null",
            "is-not-null",
            "prefix",
            "contains"
        ])
    );
    assert_eq!(
        planner_list["filterable"][0]["wireOperators"],
        json!([
            "contains",
            "eq",
            "eq null",
            "in",
            "ne",
            "ne null",
            "startswith"
        ])
    );
    assert!(planner_list["filterable"][0]["examples"]
        .as_array()
        .expect("filter examples are an array")
        .iter()
        .any(|example| example == "$filter=assetCode eq 'example'"));
    assert!(planner_list["sortable"]
        .as_array()
        .expect("sortable is an array")
        .is_empty());
    assert_eq!(planner_list["wire"]["filter"], "$filter");
    assert_eq!(planner_list["wire"]["orderBy"], "$orderby");
    assert_eq!(planner_list["bounds"]["maximumPageSize"], 100);
    assert_eq!(planner_list["bounds"]["maximumInValues"], 100);
    assert!(!String::from_utf8(queries.stdout)
        .expect("queries JSON is UTF-8")
        .contains("registry_data"));
}

#[test]
fn explain_routes_preserves_action_free_output_shape() {
    let project = TestProject::asset_fixture();

    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "routes",
        project.path().to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    let explanation = json_stdout(&output)["explanation"].clone();
    assert_eq!(
        explanation
            .as_object()
            .expect("routes explanation is an object")
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["apiVersion", "kind", "routes"]
    );
    let routes = explanation["routes"].as_array().expect("routes are listed");
    assert!(!routes.is_empty());
    assert!(routes.iter().all(|route| route.get("actionId").is_none()));
    assert!(routes.iter().all(|route| route["type"] == "record"));
}

#[test]
fn explain_routes_includes_served_immediate_action_routes() {
    let project = TestProject::from_registry_source(action_fixture());

    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "routes",
        project.path().to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    let explanation = json_stdout(&output)["explanation"].clone();
    let all_routes = explanation["routes"].as_array().expect("routes are listed");
    assert!(!all_routes.is_empty());
    // Every route must carry a discriminator that matches which shape it actually is:
    // record routes carry recordType and no actionId, action routes carry actionId and no
    // recordType, and no route is missing both or carrying both.
    assert!(all_routes.iter().all(|route| {
        match (route.get("recordType"), route.get("actionId")) {
            (Some(_), None) => route["type"] == "record",
            (None, Some(_)) => route["type"] == "action",
            (None, None) | (Some(_), Some(_)) => false,
        }
    }));
    let action_routes = all_routes
        .iter()
        .filter(|route| route["actionId"] == "register-household-contact")
        .collect::<Vec<_>>();
    assert_eq!(action_routes.len(), 3);
    assert!(action_routes.iter().any(|route| {
        let profiles = route["accessProfiles"]
            .as_array()
            .expect("action route lists access profiles");
        route["type"] == "action"
            && route["actionRouteKind"] == "invoke"
            && route["path"] == "/v1/actions/register-household-contact"
            && route["operation"] == "invoke"
            && route["requiresIdempotencyKey"] == true
            && profiles.len() == 2
            && profiles.contains(&json!("contact-registrar"))
            && profiles.contains(&json!("contact-auditor"))
            && route["defaultAccessProfile"] == "contact-registrar"
    }));
    assert!(action_routes.iter().any(|route| {
        // Pin that `type` is a record-shape discriminator distinct from `actionRouteKind`:
        // a target-conditions route is still `type: "action"`.
        route["type"] == "action"
            && route["actionRouteKind"] == "target-conditions"
            && route["path"] == "/v1/actions/register-household-contact/target-conditions"
            && route["operation"] == "invoke"
            && route["requiresIdempotencyKey"] == false
    }));
    assert!(action_routes.iter().any(|route| {
        route["type"] == "action"
            && route["id"] == "actions.register-household-contact.availability"
            && route["actionRouteKind"] == "availability"
            && route["path"] == "/v1/actions/register-household-contact/availability"
            && route["operation"] == "invoke"
            && route["requiresIdempotencyKey"] == false
            && route["accessProfiles"] == json!(["contact-auditor", "contact-registrar"])
            && route["defaultAccessProfile"] == "contact-registrar"
    }));
    let rendered = serde_json::to_string(&explanation).expect("routes explanation serializes");
    assert!(!rendered.contains("private_claim_name"));
    assert!(!rendered.contains("other_private_claim"));
    assert!(!rendered.contains("rowBoundaries"));
}

#[test]
fn explain_routes_discriminates_mixed_entity_and_action_route_shapes() {
    let project = TestProject::from_registry_source(mixed_entity_and_action_route_fixture());

    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "routes",
        project.path().to_str().expect("path is UTF-8"),
    ]);

    assert!(output.status.success(), "{output:?}");
    let explanation = json_stdout(&output)["explanation"].clone();
    let routes = explanation["routes"].as_array().expect("routes are listed");

    // Prove the fixture actually mixes both record shapes; otherwise the assertions
    // below would pass vacuously.
    let entity_routes = routes
        .iter()
        .filter(|route| route.get("recordType").is_some())
        .count();
    let action_routes = routes
        .iter()
        .filter(|route| route.get("actionId").is_some())
        .count();
    assert!(entity_routes > 0, "expected at least one entity route");
    assert!(action_routes > 0, "expected at least one action route");
    assert_eq!(entity_routes + action_routes, routes.len());

    for route in routes {
        match (route.get("recordType"), route.get("actionId")) {
            (Some(_), None) => assert_eq!(route["type"], "record", "{route:?}"),
            (None, Some(_)) => assert_eq!(route["type"], "action", "{route:?}"),
            (None, None) => panic!("route has neither recordType nor actionId: {route:?}"),
            (Some(_), Some(_)) => panic!("route carries both recordType and actionId: {route:?}"),
        }
    }
}

#[test]
fn explain_access_includes_action_only_grants_and_target_reach() {
    let project = TestProject::from_registry_source(action_fixture());
    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "access",
        project.path().to_str().expect("path is UTF-8"),
    ]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let explanation = &report["explanation"];
    assert!(explanation["recordTypes"]
        .as_array()
        .unwrap()
        .iter()
        .all(|entity| entity["profiles"].as_array().unwrap().is_empty()));
    let action = &explanation["actions"]["actions"][0];
    assert_eq!(action["id"], "register-household-contact");
    let registrar = action["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| grant["profileId"] == "contact-registrar")
        .unwrap();
    assert_eq!(
        registrar["requiredScopes"],
        json!(["registry:contact:register"])
    );
    assert_eq!(
        registrar["requiredPurposes"],
        json!(["contact-registration"])
    );
    let routes = explanation["actions"]["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 3);
    let availability = routes
        .iter()
        .find(|route| route["id"] == "actions.register-household-contact.availability")
        .expect("availability route is included in access inspection");
    assert_eq!(availability["kind"], "availability");
    assert_eq!(
        availability["path"],
        "/v1/actions/register-household-contact/availability"
    );
    assert_eq!(availability["operation"], "invoke");
    assert_eq!(
        availability["accessProfiles"],
        json!(["contact-auditor", "contact-registrar"])
    );
    assert_eq!(availability["defaultAccessProfile"], "contact-registrar");
    assert!(explanation["claimContract"]["purposeRequired"]
        .as_bool()
        .unwrap());
    let targets = explanation["rowReach"].as_array().unwrap();
    assert_eq!(targets.len(), 6);
    assert!(targets
        .iter()
        .all(|target| target["surface"] == "action_target" && target["rows"] == "all"));
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["code"] == "breg.access.target-unrestricted-rows"));
}

#[test]
fn explain_access_human_reports_profile_gates_permissions_and_target_row_reach() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["accessProfiles"]["directory-editor"]["actorKind"] = json!("agent");
    source["accessProfiles"]["directory-editor"]["requesterClients"] = json!(["task-worker"]);
    source["accessProfiles"]["directory-editor"]["taskGrant"] =
        json!({"sourceIssuer":"https://casework.example"});
    source["accessProfiles"]["directory-editor"]["permissions"]["records"][0]["operations"] =
        json!(["get", "list"]);
    source["accessProfiles"]["directory-editor"]["permissions"]["records"][0]["writableFields"] =
        json!([]);
    let project =
        TestProject::from_registry_source(serde_norway::to_string(&source).unwrap().as_bytes());

    let output = bregctl(&["explain", "access", path(project.path())]);

    assert!(output.status.success(), "{output:?}");
    let human = String::from_utf8(output.stdout).expect("access report is UTF-8");
    let aligned = human.split_whitespace().collect::<Vec<_>>().join(" ");
    let record_profiles = human
        .split("Actions:")
        .next()
        .expect("Record profiles precede Actions");
    let aligned_record_profiles = record_profiles
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        aligned_record_profiles.contains(
            "profile directory-editor actor kind agent requester clients [\"task-worker\"]"
        ),
        "{human}"
    );
    for expected in [
        "profile directory-editor",
        "actor kind agent",
        "requester clients [\"task-worker\"]",
        "task grant source issuer https://casework.example",
        "Action profile directory-editor",
        "required scopes (all) [\"registry:directory:write\"]",
        "target contact: patch",
        "results contact-email",
        "Proposal profile directory-editor",
        "party owner",
        "readable inputs email, jurisdiction, name",
        "writable inputs all Action inputs",
        "Target row reach:",
        "surface record",
        "surface action_target",
        "surface proposal_target",
        "rows claim_bound",
    ] {
        assert!(aligned.contains(expected), "{expected:?} in {human}");
    }

    let row_reach = human
        .split("Target row reach:")
        .nth(1)
        .expect("the human report has a row-reach section");
    let mut blocks = Vec::<Vec<&str>>::new();
    for line in row_reach.lines() {
        if line.starts_with("  ") && !line.starts_with("    ") {
            blocks.push(vec![line]);
        } else if line.starts_with("    ") {
            if let Some(block) = blocks.last_mut() {
                block.push(line);
            }
        }
    }
    let blocks = blocks
        .iter()
        .map(|block| {
            block
                .join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>();
    for surface in ["record", "action_target"] {
        let block = blocks
            .iter()
            .find(|block| block.contains(&format!("surface {surface}")))
            .unwrap_or_else(|| panic!("missing {surface} block in {human}"));
        assert!(!block.contains("Proposal ownership"), "{block}");
    }
    let proposal = blocks
        .iter()
        .find(|block| block.contains("surface proposal_target"))
        .unwrap_or_else(|| panic!("missing Proposal target block in {human}"));
    assert!(proposal.contains("Proposal party owner only"), "{proposal}");
}

#[test]
fn explain_access_human_distinguishes_proposal_ownership_and_writable_inputs() {
    let source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let baseline =
        TestProject::from_registry_source(serde_norway::to_string(&source).unwrap().as_bytes());
    let baseline = bregctl(&["explain", "access", path(baseline.path())]);
    assert!(baseline.status.success(), "{baseline:?}");
    let baseline = String::from_utf8(baseline.stdout)
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(baseline.contains("party owner"), "{baseline}");
    assert!(
        baseline.contains("writable inputs all Action inputs"),
        "{baseline}"
    );

    let mut narrowed = source;
    let permission =
        &mut narrowed["accessProfiles"]["directory-editor"]["permissions"]["proposals"][0];
    permission.as_object_mut().unwrap().remove("party");
    permission["writableInputs"] = json!(["email"]);
    let narrowed =
        TestProject::from_registry_source(serde_norway::to_string(&narrowed).unwrap().as_bytes());
    let narrowed = bregctl(&["explain", "access", path(narrowed.path())]);
    assert!(narrowed.status.success(), "{narrowed:?}");
    let narrowed = String::from_utf8(narrowed.stdout)
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(narrowed.contains("party unrestricted"), "{narrowed}");
    assert!(narrowed.contains("writable inputs email"), "{narrowed}");
    assert_ne!(baseline, narrowed);
}

#[test]
fn explain_access_human_reports_attachment_and_system_apply_authority() {
    let project = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/facility")
        .canonicalize()
        .unwrap();

    let output = bregctl(&["explain", "access", path(&project)]);

    assert!(output.status.success(), "{output:?}");
    let human = String::from_utf8(output.stdout).expect("access report is UTF-8");
    let aligned = human.split_whitespace().collect::<Vec<_>>().join(" ");
    for expected in [
        "Proposal profile facility-correction-author",
        "readable attachments supporting-document",
        "writable attachments supporting-document",
        "system apply grant",
        "action correct-address",
        "patch facility",
        "writable fields address-line, city, postal-code",
        "readable fields address-line, city, postal-code",
    ] {
        assert!(aligned.contains(expected), "{expected:?} in {human}");
    }
}

#[test]
fn proposal_ownership_does_not_suppress_an_unrestricted_target_warning() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["accessProfiles"]["directory-editor"]["permissions"]["proposals"][0]["targets"][0]
        ["rowBoundaries"] = json!("unrestricted");
    let project =
        TestProject::from_registry_source(serde_norway::to_string(&source).unwrap().as_bytes());

    let output = bregctl(&["--format", "json", "check", path(project.path())]);

    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let finding = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "breg.access.target-unrestricted-rows")
        .unwrap_or_else(|| panic!("missing unrestricted target diagnostic in {report:#}"));
    assert_eq!(
        finding["path"],
        "/accessProfiles/directory-editor/permissions/proposals/0/targets/0/rowBoundaries"
    );
    assert!(
        finding["message"]
            .as_str()
            .is_some_and(|message| message.contains("Review this registry-wide target authority")),
        "{finding:#}"
    );
}

#[test]
fn explain_prints_the_rules_of_fields_inputs_and_slots_from_a_real_report() {
    let project = tempfile::tempdir().expect("project directory");
    let mut source: Value = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/conditional-documents/registry.yaml"
        ))
        .expect("the example is valid YAML")
        .expect("the example is nonempty")
        .to_json_value();
    let permit = source["recordTypes"]["licence"]["fields"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|field| field["id"] == "permit-number")
        .unwrap();
    permit["requiredWhen"] = json!({"field":"nationality-status","equals":"foreign"});
    fs::write(
        project.path().join("registry.yaml"),
        serde_json::to_vec(&source).unwrap(),
    )
    .unwrap();
    for (subject, sentences) in [
        (
            "model",
            &["permit-number is required when nationality-status is foreign"][..],
        ),
        (
            "proposals",
            &[
                "permit-number is required when nationality-status is foreign",
                "permit-number must be empty unless nationality-status is foreign",
                "attachment proof-of-identity: restricted, required, one of passport, national-id",
                "birth-certificate is required when proof-of-identity is national-id",
                "birth-certificate must be empty unless proof-of-identity is national-id",
                "residence-permit is required when nationality-status is foreign",
            ][..],
        ),
    ] {
        let output = bregctl(&["explain", subject, path(project.path())]);
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        for sentence in sentences {
            assert!(text.contains(sentence), "{subject}: {sentence}\n{text}");
        }
    }
}

#[test]
fn explain_actions_reports_the_normalized_ordered_plan() {
    let project = TestProject::from_registry_source(action_fixture());
    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "actions",
        path(project.path()),
    ]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let action = &report["explanation"]["actions"][0];
    assert_eq!(action["id"], "register-household-contact");
    assert_eq!(action["inputs"][0]["id"], "household");
    assert_eq!(action["inputs"][0]["apiName"], "householdId");
    assert_eq!(action["execution"]["mode"], "immediate");
    assert_eq!(
        action["plan"]["order"],
        json!(["person", "membership", "household"])
    );
    assert_eq!(action["plan"]["effects"][1]["dependsOn"], json!(["person"]));
    assert_eq!(
        action["plan"]["effects"][1]["mutations"][1]["value"]["kind"],
        "from-effect"
    );
    assert_eq!(
        action["plan"]["effects"][2]["target"]["binding"]["input"],
        "household"
    );
    assert!(action["revision"].as_str().unwrap().starts_with("sha256:"));
    // Served route availability stays separate; the Action includes its grants
    // so an author can inspect who may invoke it and which results each sees.
    assert!(action.get("routes").is_none());
    let permissions = action["permissions"].as_array().expect("Action grants");
    assert_eq!(permissions.len(), 2);
    for (profile, scope, results) in [
        (
            "contact-registrar",
            "registry:contact:register",
            json!(["household", "membership", "person"]),
        ),
        (
            "contact-auditor",
            "registry:contact:audit",
            json!(["household"]),
        ),
    ] {
        let permission = permissions
            .iter()
            .find(|permission| permission["profileId"] == profile)
            .expect("declared profile grant");
        assert_eq!(permission["operations"], json!(["invoke"]));
        assert_eq!(permission["requiredScopes"], json!([scope]));
        assert_eq!(permission["results"], results);
    }
}

#[test]
fn explain_actions_reports_reference_acceptance_conditions() {
    let project = fs::canonicalize(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/acceptance/person-registration-rhai"),
    )
    .expect("authored person-registration fixture resolves");
    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "actions",
        project.to_str().expect("path is UTF-8"),
    ]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let action = report["explanation"]["actions"]
        .as_array()
        .expect("actions are listed")
        .iter()
        .find(|action| action["id"] == "register-person-with-registration")
        .expect("registration action is explained");
    let requirement = &action["commitGuards"][0];
    assert_eq!(requirement["input"], "register");
    assert_eq!(requirement["recordType"], "register");
    assert_eq!(
        requirement["when"],
        serde_json::json!({"field": "active", "equals": true})
    );
    assert_eq!(action["plan"]["actionPlan"]["kind"], "rhai");
    assert!(action["plan"]["actionPlan"].get("scriptSource").is_none());
    assert!(!String::from_utf8(output.stdout)
        .expect("explanation is UTF-8")
        .contains("registry_data"));
}

#[test]
fn check_collects_project_and_module_hook_handler_assets() {
    let module_source = br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: hook-module
version: "1"
extendRecordTypes:
  record:
    hooks:
      - id: record-patched-local
        phase: after
        trigger: patched
        projection: [label]
        handler:
          type: rhai
          script: hooks/record-patched.rhai
          abi: registry.hook-handler/v1
"#;
    let module = parse_module_yaml(module_source).expect("hook module parses");
    let script = b"fn handle(ctx) { #{\"answer\": \"none\"} }\n";
    let module_assets = [ModuleAssetSource {
        module: Some(module.id.clone()),
        path: "hooks/record-patched.rhai".to_owned(),
        bytes: script.to_vec(),
    }];
    let project_source = format!(
        r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: hook-asset-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://hook-asset-fixture.example.test
datasets:
  test-dataset: {{}}
modules:
  hook-module:
    version: "1"
    digest: {}
recordTypes:
  record:
    primaryDataset: test-dataset
    route: records
    mutationMode: mutable
    fields:
      - id: label
        type: string
        maximumLength: 64
        classification: internal
    hooks:
      - id: record-created-local
        phase: after
        trigger: created
        projection: [label]
        handler:
          type: rhai
          script: hooks/record-created.rhai
          abi: registry.hook-handler/v1
"#,
        module_digest_with_assets(&module, &module_assets)
    );
    let project = TestProject::from_registry_source(project_source.as_bytes());
    fs::create_dir_all(project.path().join("hooks")).expect("project hook directory creates");
    fs::write(
        project.path().join("hooks/record-created.rhai"),
        b"fn handle(ctx) { #{\"answer\": \"none\"} }\n",
    )
    .expect("project Rhai hook writes");
    let module_directory = project.path().join("modules/hook-module");
    fs::create_dir_all(module_directory.join("hooks")).expect("module hook directory creates");
    fs::write(module_directory.join("module.yaml"), module_source)
        .expect("hook module source writes");
    fs::write(module_directory.join("hooks/record-patched.rhai"), script)
        .expect("module Rhai hook writes");

    let checked = bregctl(&[
        "--format",
        "json",
        "check",
        project.path().to_str().expect("path is UTF-8"),
    ]);

    assert!(checked.status.success(), "{checked:?}");
    assert_eq!(json_stdout(&checked)["ok"], true);
}

#[test]
fn explain_proposals_reports_fixed_mode_review_and_bounded_target_scope() {
    let project = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/facility")
        .canonicalize()
        .unwrap();
    let output = bregctl(&["--format", "json", "explain", "proposals", path(&project)]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let proposals = report["explanation"]["actions"].as_array().unwrap();
    assert_eq!(proposals.len(), 2);
    let correction = proposals
        .iter()
        .find(|a| a["id"] == "correct-address")
        .unwrap();
    let policy = &correction["execution"]["proposal"];
    assert_eq!(policy["review"]["type"], "required");
    assert_eq!(policy["review"]["authority"], "casework");
    assert_eq!(
        policy["systemApplyGrant"]["actionRevision"],
        correction["revision"]
    );
    assert_eq!(
        policy["systemApplyGrant"]["targets"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(proposals
        .iter()
        .all(|a| a["execution"]["mode"] == "proposal"));
    assert!(report["explanation"].get("requests").is_none());
}

#[test]
fn explain_query_filter_examples_match_field_types() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: typed-query-examples
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://typed-query-examples.example.test
datasets:
  test-dataset: {}
recordTypes:
  typed-record:
    primaryDataset: test-dataset
    route: typed-records
    mutationMode: create-only
    fields:
      - id: label
        type: string
        maximumLength: 64
        classification: internal
      - id: score
        type: int64
        classification: internal
      - id: enabled
        type: boolean
        classification: internal
      - id: observed-on
        type: date
        classification: internal
      - id: observed-at
        type: timestamp
        classification: internal
accessProfiles:
  reader:
    principalClaim: principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: typed-record
          rowBoundaries: unrestricted
          operations: [list]
          readableFields: [label, score, enabled, observed-on, observed-at]
          filterableFields: [label, score, enabled, observed-on, observed-at]
"#,
    );

    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "queries",
        path(project.path()),
    ]);

    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let operation = report["explanation"]["operations"]
        .as_array()
        .expect("operations are an array")
        .iter()
        .find(|operation| operation["id"] == "records.typed-record.reader.list")
        .expect("typed query operation is explained");
    assert_filter_example(operation, "label", "$filter=label eq 'example'");
    assert_filter_example(operation, "score", "$filter=score eq 1");
    assert_filter_example(operation, "score", "$filter=score ge 1");
    assert_filter_example(operation, "enabled", "$filter=enabled eq true");
    assert_filter_example(operation, "enabled", "$filter=enabled in (true,false)");
    assert_filter_example(
        operation,
        "observedOn",
        "$filter=observedOn eq '2026-01-02'",
    );
    assert_filter_example(
        operation,
        "observedOn",
        "$filter=observedOn ge '2026-01-02'",
    );
    assert_filter_example(
        operation,
        "observedAt",
        "$filter=observedAt eq '2026-01-02T03:04:05Z'",
    );
    assert_filter_example(
        operation,
        "observedAt",
        "$filter=observedAt ge '2026-01-02T03:04:05Z'",
    );
}

#[test]
fn explain_spatial_queries_maps_the_exact_profile_and_api_geometry() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: map-explanation, version: "1", defaultLanguage: en, canonicalBaseIri: https://map-explanation.example.test}
datasets:
  test-dataset: {}
recordTypes:
  service-site:
    primaryDataset: test-dataset
    route: service-sites
    mutationMode: create-only
    geojson: {geometryField: location}
    fields:
      - {id: location, apiName: position, type: crs84-point, precision: 9, classification: internal}
accessProfiles:
  map-reader:
    default: true
    principalClaim: principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: service-site
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [location]
          spatialQueries:
            bbox: {maximumLongitudeSpanDegrees: 0.5, maximumLatitudeSpanDegrees: 0.25}
  geometry-reader:
    principalClaim: principal
    requiredScopes: unrestricted
    permissions:
      records:
        - {recordType: service-site, operations: [get, list], readableFields: [location], rowBoundaries: unrestricted}
"#,
    );
    let output = bregctl(&[
        "--format",
        "json",
        "explain",
        "queries",
        path(project.path()),
    ]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    let operations = report["explanation"]["operations"].as_array().unwrap();
    let map = operations
        .iter()
        .find(|operation| operation["profile"] == "map-reader")
        .unwrap();
    assert_eq!(map["spatialQueries"]["bbox"]["apiName"], "position");
    assert_eq!(
        map["spatialQueries"]["bbox"]["maximumLatitudeSpanDegrees"],
        0.25
    );
    assert_eq!(map["spatialQueries"]["bbox"]["requiresPostgis"], true);
    assert_eq!(map["gis"]["collectionId"], "service-site.map-reader");
    assert_eq!(map["gis"]["accessProfile"], "map-reader");
    assert_eq!(
        map["gis"]["itemsPath"],
        "/v1/gis/collections/service-site.map-reader/items"
    );
    assert!(map["filterable"].as_array().unwrap().is_empty());
    let plain = operations
        .iter()
        .find(|operation| operation["profile"] == "geometry-reader")
        .unwrap();
    assert!(plain.get("gis").is_none());
    assert!(plain.get("spatialQueries").is_none());
}

#[test]
fn explain_model_reports_polygon_type_and_position_bound() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: polygon-explanation, version: "1", defaultLanguage: en, canonicalBaseIri: https://polygon-explanation.example.test}
datasets:
  test-dataset: {}
recordTypes:
  service-area:
    primaryDataset: test-dataset
    route: service-areas
    mutationMode: create-only
    geojson: {geometryField: boundary}
    fields:
      - {id: boundary, type: crs84-polygon, precision: 6, maximumPositions: 128, classification: internal}
"#,
    );
    let output = bregctl(&["--format", "json", "explain", "model", path(project.path())]);
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(
        report["explanation"]["recordTypes"][0]["fields"][0]["fieldType"],
        json!({
            "type": "crs84-polygon",
            "precision": 6,
            "maximumPositions": 128
        })
    );
    assert_eq!(
        report["explanation"]["recordTypes"][0]["geojson"]["geometryField"],
        "boundary"
    );
}

#[test]
fn check_reports_derived_sql_module_path_without_sql_values() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: derived-diagnostic-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://derived-diagnostic-fixture.example.test
datasets:
  test-dataset: {}
modules:
  core:
    version: "1"
"#,
    );
    let module_dir = project.path().join("modules/core");
    fs::create_dir_all(module_dir.join("sql")).expect("module SQL directory creates");
    fs::write(
        module_dir.join("module.yaml"),
        br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
recordTypes:
  record:
    primaryDataset: test-dataset
    route: records
    mutationMode: create-only
    fields:
      - id: code
        type: string
        maximumLength: 16
        classification: internal
    derived:
      - id: summary
        sql: sql/summary.sql
        key: id
        fields:
          - id: summary
            type: string
            maximumLength: 16
            classification: internal
    accessProfiles:
      reader:
        requiredScopes: unrestricted
        rowBoundaries: unrestricted
        principalClaim: principal
        operations: [list]
        readableFields: [code, summary]
"#,
    )
    .expect("module fixture writes");
    fs::write(
        module_dir.join("sql/summary.sql"),
        b"SELECT SQL_VALUE_CANARY FROM",
    )
    .expect("SQL fixture writes");

    let check = bregctl(&["--format", "json", "check", path(project.path())]);

    assert_eq!(check.status.code(), Some(1), "{check:?}");
    let rendered = String::from_utf8_lossy(&check.stdout);
    assert!(!rendered.contains("SQL_VALUE_CANARY"));
    assert!(!rendered.contains("SELECT"));
    let report = json_stdout(&check);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.derived.sql-invalid")
        .unwrap_or_else(|| panic!("missing derived SQL diagnostic: {report}"));
    assert_eq!(diagnostic["path"], "/recordTypes/record/derived/0/sql");
    assert_eq!(
        diagnostic["source"]["file"],
        project
            .path()
            .join("modules/core/module.yaml")
            .display()
            .to_string()
    );
    assert!(diagnostic["source"]["line"].as_u64().is_some());
    assert_check_diagnostic(diagnostic, Some("BRegModule"));
}

#[test]
fn check_positions_both_cross_file_id_collision_definitions() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: collision-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://collision-fixture.example.test
datasets:
  collision-fixture: {}
modules:
  core:
    version: "1"
recordTypes:
  case-file:
    label: Review
    primaryDataset: collision-fixture
    route: case-files
    mutationMode: mutable
    fields: []
"#,
    );
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).expect("module directory creates");
    fs::write(
        module_directory.join("module.yaml"),
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
recordTypes:
  case_file:
    label: "R{}eview"
    primaryDataset: collision-fixture
    route: archived-case-files
    mutationMode: mutable
    fields: []
"#,
            '\u{200b}'
        ),
    )
    .expect("module fixture writes");

    let check = bregctl(&["--format", "json", "check", path(project.path())]);

    assert_eq!(check.status.code(), Some(1), "{check:?}");
    let report = json_stdout(&check);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.record-type.id-collision")
        .unwrap_or_else(|| panic!("missing cross-file collision: {report}"));
    assert_eq!(diagnostic["path"], "/recordTypes/case_file");
    assert_eq!(
        diagnostic["source"]["file"],
        module_directory.join("module.yaml").display().to_string()
    );
    assert_eq!(diagnostic["source"]["line"], 7);
    assert_eq!(diagnostic["source"]["column"], 5);
    assert_eq!(diagnostic["related"].as_array().unwrap().len(), 1);
    let related = &diagnostic["related"][0];
    assert_eq!(related["path"], "/recordTypes/case-file");
    assert_eq!(
        related["file"],
        project.path().join("registry.yaml").display().to_string()
    );
    assert_eq!(related["line"], 15);
    assert_eq!(related["column"], 5);
    assert_eq!(related["message"], "the first identifier is defined here");
    assert_check_diagnostic(diagnostic, Some("BRegModule"));

    let warning = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.record-type.duplicate-label")
        .unwrap_or_else(|| panic!("missing warning beside cross-file collision: {report}"));
    assert_eq!(warning["severity"], "warning");
    assert_eq!(warning["path"], "/recordTypes/case_file/label");
    assert_eq!(
        warning["source"]["file"],
        module_directory.join("module.yaml").display().to_string()
    );
    assert_eq!(warning["source"]["line"], 7);
    assert_eq!(warning["source"]["column"], 12);
    assert_eq!(warning["related"].as_array().unwrap().len(), 1);
    let warning_related = &warning["related"][0];
    assert_eq!(warning_related["path"], "/recordTypes/case-file/label");
    assert_eq!(
        warning_related["file"],
        project.path().join("registry.yaml").display().to_string()
    );
    assert_eq!(warning_related["line"], 15);
    assert_eq!(warning_related["column"], 12);
    assert_eq!(
        warning_related["message"],
        "the first display text is defined here"
    );
    assert_check_diagnostic(warning, Some("BRegModule"));
}

#[test]
fn check_combines_cross_file_errors_and_reader_warnings_under_the_module_budget() {
    let mut registry = String::from(
        r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: collision-budget-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://collision-budget-fixture.example.test
datasets:
  records: {}
modules:
  core:
    version: "1"
recordTypes:
"#,
    );
    let mut module = String::from(
        r#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
recordTypes:
"#,
    );
    for index in 0..101 {
        registry.push_str(&format!(
            "  record-{index}:\n    primaryDataset: records\n    route: project-record-{index}\n    mutationMode: mutable\n    fields: []\n"
        ));
        module.push_str(&format!(
            "  record_{index}:\n    label: Review\n    primaryDataset: records\n    route: module-record-{index}\n    mutationMode: mutable\n    fields: []\n"
        ));
    }

    let project = TestProject::from_registry_source(registry.as_bytes());
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).unwrap();
    fs::write(module_directory.join("module.yaml"), module).unwrap();

    let check = bregctl(&["--format", "json", "check", path(project.path())]);

    assert_eq!(check.status.code(), Some(1), "{check:?}");
    let report = json_stdout(&check);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let module_file = module_directory.join("module.yaml").display().to_string();
    let module_diagnostics = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic["source"]["file"] == module_file)
        .collect::<Vec<_>>();
    assert_eq!(module_diagnostics.len(), 101, "{report}");
    assert!(module_diagnostics[..100]
        .iter()
        .any(|diagnostic| diagnostic["code"] == "breg.record-type.id-collision"));
    assert!(module_diagnostics[..100]
        .iter()
        .any(|diagnostic| diagnostic["code"] == "breg.record-type.duplicate-label"));
    assert!(module_diagnostics[..100].iter().all(|diagnostic| {
        diagnostic["source"]["file"] == module_directory.join("module.yaml").display().to_string()
    }));
    let overflow = module_diagnostics[100];
    assert_eq!(overflow["code"], "config.too-many-problems");
    assert_eq!(overflow["severity"], "error");
    assert_eq!(
        overflow["source"]["file"],
        module_directory.join("module.yaml").display().to_string()
    );
    assert_eq!(
        overflow["message"],
        "202 more problems in this file are not shown"
    );

    let human = bregctl(&["check", path(project.path())]);
    assert_eq!(human.status.code(), Some(1), "{human:?}");
    assert!(
        String::from_utf8_lossy(&human.stderr).ends_with(" in 2 files\n"),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
}

#[test]
fn check_locates_an_unsafe_display_text_reader_refusal_in_a_module_extension() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: extension-display
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://extension-display.example.test
datasets:
  records: {}
modules:
  core:
    version: "1"
recordTypes:
  entry:
    primaryDataset: records
    route: entries
    mutationMode: mutable
    fields:
      - id: code
        type: string
        maximumLength: 32
        classification: internal
"#,
    );
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).unwrap();
    let module = r#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
extendRecordTypes:
  entry:
    fields:
      - id: first-note
        type: text
        maximumLength: 128
        classification: internal
      - id: note
        type: text
        maximumLength: 128
        classification: internal
        label: "unsafe-placeholder"
"#
    .replace("unsafe-placeholder", "safe\u{202e}text");
    fs::write(module_directory.join("module.yaml"), module).unwrap();

    let check = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(check.status.code(), Some(1), "{check:?}");
    let report = json_stdout(&check);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "config.invalid-value")
        .unwrap_or_else(|| panic!("missing unsafe display-text refusal: {report}"));
    assert_eq!(
        diagnostic["path"],
        "/extendRecordTypes/entry/fields/1/label"
    );
    assert_eq!(
        diagnostic["source"]["file"],
        module_directory.join("module.yaml").display().to_string()
    );
    assert_eq!(diagnostic["source"]["line"], 16);
    assert_eq!(diagnostic["source"]["column"], 16);
    assert_check_diagnostic(diagnostic, Some("BRegModule"));
}

#[test]
fn generate_preserves_related_compiler_paths_in_json_and_human_reports() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: collision-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://collision-fixture.example.test
datasets:
  records: {}
modules:
  core:
    version: "1"
recordTypes:
  case-file:
    primaryDataset: records
    route: case-files
    mutationMode: mutable
    fields: []
"#,
    );
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).unwrap();
    fs::write(
        module_directory.join("module.yaml"),
        br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
recordTypes:
  case_file:
    primaryDataset: records
    route: archived-case-files
    mutationMode: mutable
    fields: []
"#,
    )
    .unwrap();
    let output = project.path().join("generated");

    let json = bregctl(&[
        "--format",
        "json",
        "generate",
        "openapi",
        path(project.path()),
        "--output",
        path(&output),
    ]);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    let report = json_stdout(&json);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.record-type.id-collision")
        .unwrap_or_else(|| panic!("missing compiler collision: {report}"));
    assert_eq!(diagnostic["path"], "/recordTypes/case_file");
    assert_eq!(
        diagnostic["source"],
        json!({
            "file": module_directory.join("module.yaml").display().to_string(),
            "line": 7,
            "column": 5
        })
    );
    assert_eq!(
        diagnostic["related"],
        json!([{
            "file": project.path().join("registry.yaml").display().to_string(),
            "line": 15,
            "column": 5,
            "path": "/recordTypes/case-file",
            "message": "the first identifier is defined here"
        }])
    );

    let human = bregctl(&[
        "generate",
        "openapi",
        path(project.path()),
        "--output",
        path(&output),
    ]);
    assert_eq!(human.status.code(), Some(1), "{human:?}");
    let rendered = String::from_utf8_lossy(&human.stderr);
    assert!(
        rendered.contains(&format!(
            "{}:7:5 /recordTypes/case_file",
            module_directory.join("module.yaml").display()
        )),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "note:  {}:15:5 /recordTypes/case-file",
            project.path().join("registry.yaml").display()
        )),
        "{rendered}"
    );
    assert!(
        rendered.contains("the first identifier is defined here"),
        "{rendered}"
    );
}

#[test]
fn check_positions_implicit_constraint_collisions_across_files() {
    let seed = parse_project_yaml(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: constraint-collisions
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://constraint-collisions.example.test
datasets:
  records: {}
recordTypes:
  item:
    primaryDataset: records
    route: items
    mutationMode: mutable
    fields:
      - id: code
        type: string
        maximumLength: 16
        classification: internal
    constraints:
      - type: unique
        fields: [code]
"#,
    )
    .unwrap();
    let compiled = compile_project(&seed, &[], CompileProfile::Authoring).unwrap();
    let explicit = compiled.entities()["item"]
        .constraints
        .keys()
        .next()
        .unwrap()
        .replace('-', "_");

    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: constraint-collisions
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://constraint-collisions.example.test
datasets:
  records: {}
modules:
  core:
    version: "1"
recordTypes:
  item:
    primaryDataset: records
    route: items
    mutationMode: mutable
    fields:
      - id: code
        type: string
        maximumLength: 16
        classification: internal
    constraints:
      - type: unique
        fields: [code]
"#,
    );
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).unwrap();
    fs::write(
        module_directory.join("module.yaml"),
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
extendRecordTypes:
  item:
    constraints:
      - id: {explicit}
        type: unique
        fields: [code]
"#
        ),
    )
    .unwrap();

    let check = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(check.status.code(), Some(1), "{check:?}");
    let report = json_stdout(&check);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.constraint.id-collision")
        .unwrap_or_else(|| panic!("missing constraint collision: {report}"));
    assert_eq!(
        diagnostic["path"],
        "/extendRecordTypes/item/constraints/0/id"
    );
    assert_eq!(
        diagnostic["source"]["file"],
        module_directory.join("module.yaml").display().to_string()
    );
    assert_eq!(diagnostic["source"]["line"], 8);
    assert_eq!(diagnostic["source"]["column"], 13);
    let related = &diagnostic["related"][0];
    assert_eq!(related["path"], "/recordTypes/item/constraints/0");
    assert_eq!(
        related["file"],
        project.path().join("registry.yaml").display().to_string()
    );
    assert_eq!(related["line"], 24);
    assert_eq!(related["column"], 9);
    assert_check_diagnostic(diagnostic, Some("BRegModule"));
}

#[test]
fn check_positions_both_cross_file_duplicate_label_definitions() {
    let project = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: duplicate-label-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://duplicate-label-fixture.example.test
datasets:
  duplicate-label-fixture: {}
modules:
  core:
    version: "1"
recordTypes:
  project-entry:
    label: Review
    primaryDataset: duplicate-label-fixture
    route: project-entries
    mutationMode: mutable
    fields: []
"#,
    );
    let module_directory = project.path().join("modules/core");
    fs::create_dir_all(&module_directory).expect("module directory creates");
    fs::write(
        module_directory.join("module.yaml"),
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
recordTypes:
  module-entry:
    label: R{}eview
    primaryDataset: duplicate-label-fixture
    route: module-entries
    mutationMode: mutable
    fields: []
"#,
            '\u{200b}'
        ),
    )
    .expect("module fixture writes");

    let check = bregctl(&["--format", "json", "check", path(project.path())]);

    assert!(check.status.success(), "{check:?}");
    let report = json_stdout(&check);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.record-type.duplicate-label")
        .unwrap_or_else(|| panic!("missing cross-file duplicate-label warning: {report}"));
    assert_eq!(diagnostic["path"], "/recordTypes/module-entry/label");
    assert_eq!(diagnostic["severity"], "warning");
    assert_eq!(
        diagnostic["source"]["file"],
        module_directory.join("module.yaml").display().to_string()
    );
    assert_eq!(diagnostic["source"]["line"], 7);
    assert_eq!(diagnostic["source"]["column"], 12);
    assert_eq!(diagnostic["related"].as_array().unwrap().len(), 1);
    let related = &diagnostic["related"][0];
    assert_eq!(related["path"], "/recordTypes/project-entry/label");
    assert_eq!(
        related["file"],
        project.path().join("registry.yaml").display().to_string()
    );
    assert_eq!(related["line"], 15);
    assert_eq!(related["column"], 12);
    assert_eq!(related["message"], "the first display text is defined here");
    assert_check_diagnostic(diagnostic, Some("BRegModule"));
}

#[test]
fn explain_events_is_empty_for_outbox_only_and_deterministic_for_webhooks() {
    let no_events = TestProject::asset_fixture();
    let empty = bregctl(&[
        "--format",
        "json",
        "explain",
        "events",
        no_events.path().to_str().expect("path is UTF-8"),
    ]);
    assert!(empty.status.success(), "{empty:?}");
    assert_eq!(json_stdout(&empty)["explanation"]["deliveries"], json!([]));

    let outbox_only = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: event-explain-outbox
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://event-explain-outbox.example.test
datasets:
  test-dataset: {}
recordTypes:
  case:
    primaryDataset: test-dataset
    route: cases
    mutationMode: mutable
    fields:
      - id: label
        type: string
        maximumLength: 64
        classification: public
    hooks:
      - id: case-created
        phase: after
        trigger: created
        projection: [label]
"#,
    );
    let outbox = bregctl(&[
        "--format",
        "json",
        "explain",
        "events",
        outbox_only.path().to_str().expect("path is UTF-8"),
    ]);
    assert!(outbox.status.success(), "{outbox:?}");
    assert_eq!(json_stdout(&outbox)["explanation"]["deliveries"], json!([]));

    let hook = TestProject::from_registry_source(
        br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: event-explain-webhook
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://event-explain-webhook.example.test
datasets:
  test-dataset: {}
recordTypes:
  case:
    primaryDataset: test-dataset
    route: cases
    mutationMode: mutable
    fields:
      - id: label
        type: string
        maximumLength: 64
        classification: public
    hooks:
      - id: case-created
        phase: after
        trigger: created
        projection: [label]
        handler:
          type: url
          destinationId: case-operations
"#,
    );
    let arguments = [
        "--format",
        "json",
        "explain",
        "events",
        hook.path().to_str().expect("path is UTF-8"),
    ];
    let first = bregctl(&arguments);
    let second = bregctl(&arguments);
    assert!(first.status.success(), "{first:?}");
    assert_eq!(
        first.stdout, second.stdout,
        "event explanation is byte stable"
    );
    let report = json_stdout(&first);
    assert_eq!(
        report["explanation"]["deliveries"][0]["id"],
        "events.case.case-created.webhook"
    );
    assert_eq!(
        report["explanation"]["deliveries"][0]["destinationId"],
        "case-operations"
    );
    assert_eq!(
        report["explanation"]["deliveries"][0]["owner"],
        json!({"type":"record-type","recordType":"case","trigger":"created"})
    );
    assert_eq!(report["explanation"]["deliveries"][0]["handlerType"], "url");
    assert_eq!(report["explanation"]["deliveries"][0]["phase"], "after");
    let delivery_keys = report["explanation"]["deliveries"][0]
        .as_object()
        .expect("delivery is an object")
        .keys()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        delivery_keys,
        std::collections::BTreeSet::from([
            "attemptTimeoutMs",
            "authenticationProfile",
            "classificationCeiling",
            "dataSchema",
            "dataSchemaArtifactPath",
            "dataSchemaFingerprint",
            "deadLetter",
            "deliveryMode",
            "destinationId",
            "eventId",
            "exponentialBackoffMultiplier",
            "handlerType",
            "id",
            "initialBackoffMs",
            "maximumAttempts",
            "maximumBackoffMs",
            "maximumPayloadBytes",
            "operatorReplay",
            "owner",
            "phase",
            "projectionFields",
            "retryDelaysMs",
            "retryProfile",
        ])
    );
    let rendered = String::from_utf8(first.stdout).expect("report is UTF-8");
    for forbidden in [
        "http://",
        "https://",
        "destinationUrl",
        "secretRef",
        "secretValue",
        "tlsCertificate",
    ] {
        assert!(!rendered.contains(forbidden));
    }
}

#[test]
fn package_bytes_do_not_depend_on_the_declared_posture() {
    let project = packaging_project();
    let fingerprint = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let expected = prepare_packaging_candidate(&project, fingerprint);
    let receipt = project.path().join("schema-test-receipt.json");
    fs::write(
        &receipt,
        schema_test_receipt_bytes(&expected, &["package-record-list"]),
    )
    .unwrap();

    let package = |posture, output: &Path| {
        let arguments = [
            "--format",
            "json",
            "package",
            path(project.path()),
            "--test-receipt",
            path(&receipt),
            "--output",
            path(output),
            "--posture",
            posture,
            "--revision",
            "fixture-revision",
        ];
        #[cfg(unix)]
        let result = bregctl_with_umask("0077", &arguments);
        #[cfg(not(unix))]
        let result = bregctl(&arguments);
        assert!(result.status.success(), "{result:?}");
        json_stdout(&result)
    };
    let development = project.path().join("development-package");
    let production = project.path().join("production-package");
    let development_report = package("development", &development);
    let production_report = package("production", &production);
    assert_eq!(
        development_report["packageDigest"],
        production_report["packageDigest"]
    );
    assert_eq!(tree(&development), tree(&production));
    #[cfg(unix)]
    assert_artifact_modes(&production.join("package"), 0o755, 0o644);
    assert_eq!(
        development_report["posture"],
        json!({"source": "flag", "value": "development"})
    );
    assert_eq!(
        production_report["posture"],
        json!({"source": "flag", "value": "production"})
    );
}

#[cfg(unix)]
fn assert_artifact_modes(path: &Path, directory_mode: u32, file_mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;

    let metadata = fs::symlink_metadata(path).expect("artifact metadata reads");
    let mode = metadata.permissions().mode() & 0o777;
    if metadata.is_dir() {
        assert_eq!(mode, directory_mode, "{path:?}");
        for entry in fs::read_dir(path).expect("artifact directory reads") {
            assert_artifact_modes(
                &entry.expect("entry reads").path(),
                directory_mode,
                file_mode,
            );
        }
    } else {
        assert!(metadata.is_file(), "{path:?}");
        assert_eq!(mode, file_mode, "{path:?}");
    }
}

#[cfg(unix)]
#[test]
fn development_package_verifies_under_group_writable_umask() {
    let project = packaging_project();
    let fingerprint = format!("sha256:{}", "2".repeat(64));
    let candidate = prepare_packaging_candidate(&project, &fingerprint);
    let receipt = project.path().join("schema-test-receipt.json");
    fs::write(
        &receipt,
        schema_test_receipt_bytes(&candidate, &["package-record-list"]),
    )
    .unwrap();
    let build = project.path().join("build");
    let published = bregctl_with_umask(
        "0002",
        &[
            "--format",
            "json",
            "package",
            path(project.path()),
            "--test-receipt",
            path(&receipt),
            "--output",
            path(&build),
            "--revision",
            "development-revision",
            "--posture",
            "development",
        ],
    );
    let package_report = json_stdout(&published);
    assert!(
        published.status.success(),
        "packaging failed with {:?}",
        package_report["diagnostics"][0]["code"]
    );
    assert!(published.stderr.is_empty());

    let runtime = write_runtime_config(
        project.path(),
        &build.join("package"),
        "127.0.0.1:1".parse().unwrap(),
    );
    let verified = bregctl_with_umask(
        "0002",
        &[
            "--format",
            "json",
            "verify",
            "--runtime-config",
            path(&runtime),
            "--posture",
            "development",
        ],
    );
    let report = json_stdout(&verified);
    assert!(
        verified.status.success(),
        "package verification failed with {:?}",
        report["diagnostics"][0]["code"]
    );
    assert!(verified.stderr.is_empty());
    assert_eq!(report["packageDigest"], package_report["packageDigest"]);
    assert_eq!(
        fs::read(build.join("package/REVISION")).unwrap(),
        b"development-revision\n"
    );
    assert_artifact_modes(&build, 0o700, 0o600);
}

#[test]
fn production_package_publishes_the_unsigned_package_in_one_step() {
    let project = packaging_project();
    let build = project.path().join("build");
    let fingerprint = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let expected = prepare_packaging_candidate(&project, fingerprint);
    let receipt = project.path().join("schema-test-receipt.json");
    let receipt_bytes = schema_test_receipt_bytes(&expected, &["package-record-list"]);
    fs::write(&receipt, &receipt_bytes).expect("schema-test receipt writes");

    let published = package_candidate_command(&project, fingerprint, &receipt, &build);
    assert!(published.status.success(), "{published:?}");
    assert!(published.stderr.is_empty());
    let report = json_stdout(&published);
    assert_eq!(report["command"], "package");
    assert_eq!(report["profile"], "production");
    assert_eq!(
        report["packageDigest"],
        expected
            .package_digest()
            .expect("the package digest derives")
    );
    assert_eq!(report["registryRevision"], expected.registry().revision());
    for retired in [
        "state",
        "signatureThreshold",
        "providedSignatures",
        "signingInput",
        "packageRevision",
    ] {
        assert!(report.get(retired).is_none(), "{retired} is not reported");
    }
    assert_eq!(
        fs::read(build.join("schema-test-receipt.json")).expect("reviewer receipt reads"),
        receipt_bytes
    );
    assert!(!build.join("signing-input.json").exists());
    assert!(build.join("package/package.json").is_file());
    assert!(build.join("package/SHA256SUMS").is_file());
    assert!(!build.join("package/signatures.json").exists());
    assert!(!tree(&build.join("package"))
        .keys()
        .any(|entry| entry.contains("schema-test-receipt")));
    let envelope: Value = serde_json::from_slice(
        &fs::read(build.join("package/package.json")).expect("package envelope reads"),
    )
    .expect("package envelope parses");
    assert!(envelope.get("signed").is_none());
    assert!(envelope.get("signatures").is_none());
    assert!(!envelope["manifest"]["files"]
        .as_array()
        .expect("package files are an array")
        .iter()
        .any(|entry| entry["path"] == "schema-test-receipt.json"));

    let runtime = write_runtime_config(
        project.path(),
        &build.join("package"),
        "127.0.0.1:1".parse().unwrap(),
    );
    let verified = bregctl(&[
        "--format",
        "json",
        "verify",
        "--runtime-config",
        path(&runtime),
    ]);
    assert!(verified.status.success(), "{verified:?}");
    assert_eq!(
        json_stdout(&verified)["packageDigest"],
        report["packageDigest"]
    );

    let rendered = String::from_utf8(published.stdout).expect("package report is UTF-8");
    for forbidden in [path(project.path()), PACKAGE_VALUE_CANARY] {
        assert!(!rendered.contains(forbidden));
    }
}

#[test]
fn package_refuses_missing_noncanonical_and_stale_receipts_before_output() {
    let project = packaging_project();
    let fingerprint = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let prepared = prepare_packaging_candidate(&project, fingerprint);
    let valid_receipt = schema_test_receipt_bytes(&prepared, &["package-record-list"]);
    let receipt = project.path().join("candidate-receipt.json");

    let missing_build = project.path().join("missing-receipt-build");
    let missing = package_candidate_command(&project, fingerprint, &receipt, &missing_build);
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    let missing_report = json_stdout(&missing);
    assert_eq!(
        missing_report["diagnostics"][0]["code"],
        "package.test-receipt.missing"
    );
    assert_tool_diagnostic(
        &missing_report["diagnostics"][0],
        "schema-test-receipt",
        "supply-schema-test-receipt",
    );
    assert!(!missing_build.exists());

    fs::write(&receipt, [&valid_receipt[..], b"\n"].concat()).expect("noncanonical receipt writes");
    let refused_build = project.path().join("noncanonical-receipt-build");
    let refused = package_candidate_command(&project, fingerprint, &receipt, &refused_build);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let refused_report = json_stdout(&refused);
    assert_eq!(refused_report["ok"], false);
    assert_eq!(refused_report["command"], "package");
    let refused_diagnostics = refused_report["diagnostics"]
        .as_array()
        .expect("diagnostics are a list");
    assert_eq!(refused_diagnostics.len(), 1, "{refused_report}");
    assert_eq!(refused_diagnostics[0]["code"], "breg.receipt.not-canonical");
    assert_eq!(refused_diagnostics[0]["artifact"], "BRegSchemaTestReceipt");
    assert_eq!(refused_diagnostics[0]["path"], "");
    assert_eq!(
        refused_diagnostics[0]["source"]["file"],
        path(&receipt),
        "the receipt is named as the command was given it"
    );
    assert_eq!(refused_diagnostics[0]["source"]["line"], 1);
    assert!(refused_diagnostics[0]["suggestedAction"]
        .as_str()
        .is_some_and(|action| action.contains("bregctl test")));
    assert!(!refused_build.exists());

    let missing_rendered = String::from_utf8(missing.stdout).expect("missing diagnostic is UTF-8");
    assert!(!missing_rendered.contains(path(project.path())));
    assert!(!missing_rendered.contains("candidate-receipt"));
    let refused_rendered = String::from_utf8(refused.stdout).expect("refused diagnostic is UTF-8");
    for rendered in [missing_rendered, refused_rendered] {
        assert!(!rendered.contains(PACKAGE_DATABASE));
    }
}

#[test]
fn package_receipt_is_stale_for_every_candidate_binding_change() {
    let project = packaging_project();
    let fingerprint = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let prepared = prepare_packaging_candidate(&project, fingerprint);
    let receipt = project.path().join("exact-receipt.json");
    fs::write(
        &receipt,
        schema_test_receipt_bytes(&prepared, &["package-record-list"]),
    )
    .expect("schema-test receipt writes");
    let original_project =
        fs::read(project.path().join("registry.yaml")).expect("original package project reads");
    let original_module = fs::read(project.path().join("modules/core/module.yaml"))
        .expect("original package module reads");
    let original_journeys = fs::read(project.path().join(FIXTURE_JOURNEYS_PATH))
        .expect("original package journeys read");
    let original_project_text =
        String::from_utf8(original_project.clone()).expect("project is UTF-8");
    let original_module_model =
        parse_module_json(&original_module).expect("original package module parses");
    let original_module_digest = module_digest(&original_module_model);
    let altered_module = String::from_utf8(original_module.clone())
        .expect("module is UTF-8")
        .replace("\"maximumLength\":16", "\"maximumLength\":17")
        .into_bytes();
    let altered_module_model =
        parse_module_json(&altered_module).expect("altered package module parses");
    let altered_module_digest = module_digest(&altered_module_model);
    let cases = [
        (
            "fingerprint",
            "package.test-receipt.fingerprint-mismatch",
            original_project.clone(),
            original_module.clone(),
            original_journeys.clone(),
            "sha256:4444444444444444444444444444444444444444444444444444444444444444".to_owned(),
        ),
        (
            "project",
            "package.test-receipt.candidate-mismatch",
            original_project_text
                .replace(PACKAGE_SOURCE_REVISION, "alternate-source")
                .into_bytes(),
            original_module.clone(),
            original_journeys.clone(),
            fingerprint.to_owned(),
        ),
        (
            "module",
            "package.test-receipt.candidate-mismatch",
            original_project_text
                .replace(&original_module_digest, &altered_module_digest)
                .into_bytes(),
            altered_module,
            original_journeys.clone(),
            fingerprint.to_owned(),
        ),
        (
            "journey",
            "package.test-receipt.candidate-mismatch",
            original_project.clone(),
            original_module.clone(),
            String::from_utf8(original_journeys.clone())
                .expect("journeys are UTF-8")
                .replace("package-record-list", "package-record-list-alternate")
                .into_bytes(),
            fingerprint.to_owned(),
        ),
    ];

    for (name, expected_code, project_bytes, module_bytes, journeys, fingerprint) in cases {
        fs::write(project.path().join("registry.yaml"), project_bytes)
            .expect("altered project writes");
        fs::write(
            project.path().join("modules/core/module.yaml"),
            module_bytes,
        )
        .expect("altered module writes");
        fs::write(project.path().join(FIXTURE_JOURNEYS_PATH), journeys)
            .expect("altered journeys write");
        let build = project.path().join(format!("stale-{name}-build"));
        let output = package_candidate_command(&project, &fingerprint, &receipt, &build);
        assert_eq!(output.status.code(), Some(1), "{name}: {output:?}");
        let report = json_stdout(&output);
        assert_eq!(report["diagnostics"][0]["code"], expected_code, "{name}");
        assert!(!build.exists(), "{name}");
        let rendered = String::from_utf8(output.stdout).expect("diagnostic is UTF-8");
        assert!(!rendered.contains(path(project.path())), "{name}");
    }

    // The same sources packaged as a successor of another package bind a
    // predecessor digest the receipt does not record.
    fs::write(project.path().join("registry.yaml"), &original_project)
        .expect("original project restores");
    fs::write(
        project.path().join("modules/core/module.yaml"),
        &original_module,
    )
    .expect("original module restores");
    fs::write(
        project.path().join(FIXTURE_JOURNEYS_PATH),
        &original_journeys,
    )
    .expect("original journeys restore");
    let baseline = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let successor_build = project.path().join("stale-predecessor-build");
    let successor = bregctl(&[
        "--format",
        "json",
        "package",
        path(project.path()),
        "--schema-fingerprint",
        fingerprint,
        "--baseline-package",
        path(&baseline.package),
        "--test-receipt",
        path(&receipt),
        "--output",
        path(&successor_build),
    ]);
    assert_eq!(successor.status.code(), Some(1), "{successor:?}");
    let diagnostic = &json_stdout(&successor)["diagnostics"][0];
    assert_eq!(
        diagnostic["code"],
        "package.test-receipt.candidate-mismatch"
    );
    assert_eq!(diagnostic["path"], "testReceipt.priorPackageDigest");
    assert!(!successor_build.exists());
}

#[test]
fn package_takes_the_schema_fingerprint_from_the_receipt_and_refuses_disagreement() {
    let project = packaging_project();
    let fingerprint = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let disagreeing = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
    let prepared = prepare_packaging_candidate(&project, fingerprint);
    let receipt = project.path().join("fingerprint-receipt.json");
    fs::write(
        &receipt,
        schema_test_receipt_bytes(&prepared, &["package-record-list"]),
    )
    .expect("schema-test receipt writes");
    let derived_build = project.path().join("derived-fingerprint-build");

    let derived = bregctl(&[
        "--format",
        "json",
        "package",
        path(project.path()),
        "--test-receipt",
        path(&receipt),
        "--output",
        path(&derived_build),
    ]);

    assert!(derived.status.success(), "{derived:?}");
    let report = json_stdout(&derived);
    assert_eq!(
        report["packageDigest"],
        prepared
            .package_digest()
            .expect("the package digest derives")
    );
    assert!(derived_build.join("package/package.json").is_file());
    assert!(derived_build.join("schema-test-receipt.json").is_file());

    let disagreeing_build = project.path().join("disagreeing-fingerprint-build");
    let refused = package_candidate_command(&project, disagreeing, &receipt, &disagreeing_build);

    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report = json_stdout(&refused);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "package.test-receipt.fingerprint-mismatch"
    );
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .expect("fingerprint message is a string");
    assert!(message.contains(fingerprint), "{message}");
    assert!(message.contains(disagreeing), "{message}");
    assert!(!disagreeing_build.exists());
}

#[test]
fn package_resume_requires_the_exact_receipt_evidence() {
    let project = packaging_project();
    let fingerprint = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let prepared = prepare_packaging_candidate(&project, fingerprint);
    let receipt = project.path().join("resume-receipt.json");
    let receipt_bytes = schema_test_receipt_bytes(&prepared, &["package-record-list"]);
    fs::write(&receipt, &receipt_bytes).expect("schema-test receipt writes");
    let build = project.path().join("resume-build");

    let first = package_candidate_command(&project, fingerprint, &receipt, &build);
    assert!(first.status.success(), "{first:?}");
    assert!(build.join("package/package.json").is_file());

    // A build directory that already holds a published package is never
    // written again.
    let republished = package_candidate_command(&project, fingerprint, &receipt, &build);
    assert_eq!(republished.status.code(), Some(1), "{republished:?}");
    assert_eq!(
        json_stdout(&republished)["diagnostics"][0]["code"],
        "package.output.refused"
    );

    // A run interrupted before it published leaves only the reviewer evidence,
    // and resuming it requires that exact evidence.
    fs::remove_dir_all(build.join("package")).expect("published package removes");
    fs::remove_file(build.join("schema-test-receipt.json"))
        .expect("build receipt evidence removes");
    let missing = package_candidate_command(&project, fingerprint, &receipt, &build);
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    assert_eq!(
        json_stdout(&missing)["diagnostics"][0]["code"],
        "package.test-receipt.evidence-mismatch"
    );
    assert!(!build.join("package").exists());

    fs::write(build.join("schema-test-receipt.json"), b"substituted")
        .expect("substituted receipt evidence writes");
    let substituted = package_candidate_command(&project, fingerprint, &receipt, &build);
    assert_eq!(substituted.status.code(), Some(1), "{substituted:?}");
    assert_eq!(
        json_stdout(&substituted)["diagnostics"][0]["code"],
        "package.test-receipt.evidence-mismatch"
    );
    assert!(!build.join("package").exists());

    fs::write(build.join("schema-test-receipt.json"), receipt_bytes)
        .expect("exact receipt evidence restores");
    let resumed = package_candidate_command(&project, fingerprint, &receipt, &build);
    assert!(resumed.status.success(), "{resumed:?}");
    assert_eq!(
        json_stdout(&resumed)["packageDigest"],
        json_stdout(&first)["packageDigest"]
    );
}

#[test]
fn junit_reports_a_setup_failure_as_one_setup_suite() {
    let project = packaging_project();
    let runtime = test_runtime_config(&project);
    write_test_secret(&project, "operator-token", b"aaa.bbb.ccc");
    let credentials = project.path().join("credentials.yaml");
    fs::write(
        &credentials,
        credential_source("type: bearer\n      tokenRef: secret:file/operator-token\n"),
    )
    .expect("credential fixture writes");

    for (receipt, exit, code, message) in [
        (
            project.path().join("missing/receipt.json"),
            1,
            "test.output.refused",
            "the schema-test receipt output was refused",
        ),
        (
            project.path().join("receipt.json"),
            3,
            "test.database.unreachable",
            "the schema-test database could not be reached; verify its address, network path, and availability",
        ),
    ] {
        let run = |format| {
            bregctl_schema_test_with_unreachable_database(&[
                "test",
                path(project.path()),
                "--runtime-config",
                path(&runtime),
                "--credentials",
                path(&credentials),
                "--output",
                path(&receipt),
                "--format",
                format,
            ])
        };
        let json = run("json");
        assert_eq!(json.status.code(), Some(exit));
        assert!(json.stderr.is_empty());
        assert_eq!(json_stdout(&json)["diagnostics"][0]["code"], code);

        let human = run("human");
        assert!(human.stdout.is_empty());
        assert!(String::from_utf8_lossy(&human.stderr).contains(code));
        let junit = run("junit");
        assert_eq!(junit.status.code(), json.status.code());
        assert_eq!(junit.stderr, human.stderr);
        assert_eq!(
            String::from_utf8(junit.stdout).unwrap(),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="bregctl test" tests="1" failures="1" errors="0">
  <testsuite name="setup" tests="1" failures="1" errors="0" skipped="0">
    <testcase classname="setup" name="bregctl test">
      <failure message="{message}"/>
    </testcase>
  </testsuite>
</testsuites>
"#
            )
        );
    }
}

#[test]
fn junit_is_refused_outside_test_and_for_fingerprint_only() {
    for (command, args) in [
        ("check", &["--format", "junit", "check", "."][..]),
        (
            "test",
            &[
                "test",
                ".",
                "--fingerprint-only",
                "--runtime-config",
                "/missing-runtime.yaml",
                "--format",
                "junit",
            ],
        ),
    ] {
        let output = bregctl(args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            format!(
                "error[bregctl.format.unsupported] {command} $.format: The selected BReg command does not provide a JUnit report.\n  next: Rerun bregctl {command} with --format human or --format json; only bregctl test writes JUnit.\n"
            )
        );
    }
}

#[test]
fn test_help_requires_test_inputs_and_exposes_no_package_or_apply_authority() {
    let help = bregctl(&["test", "--help"]);
    assert!(help.status.success(), "{help:?}");
    let rendered = String::from_utf8(help.stdout).expect("help is UTF-8");
    for required in ["--runtime-config", "--credentials", "--dev-run", "--output"] {
        assert!(rendered.contains(required), "help omits {required}");
    }
    for forbidden in [
        "--test-receipt",
        "--signatures",
        "--schema-fingerprint",
        "--package ",
        "--initial",
        "--backup",
        "--database-id",
        "--baseline-runtime-config",
        "--signature-threshold",
        "--signature-key-id",
    ] {
        assert!(!rendered.contains(forbidden), "help exposes {forbidden}");
    }

    let missing = bregctl(&["--format", "json", "test"]);
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
    assert_eq!(
        json_stdout(&missing)["diagnostics"][0]["code"],
        "usage.invalid"
    );

    let project = TestProject::from_registry_source(authoring_fixture());
    let rejected_schema_fingerprint = bregctl(&[
        "--format",
        "json",
        "test",
        path(project.path()),
        "--schema-fingerprint",
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "--runtime-config",
        path(&project.path().join("runtime.yaml")),
        "--credentials",
        path(&project.path().join("credentials.yaml")),
        "--output",
        path(&project.path().join("receipt.json")),
    ]);
    assert_eq!(rejected_schema_fingerprint.status.code(), Some(2));
    assert_eq!(
        json_stdout(&rejected_schema_fingerprint)["diagnostics"][0]["code"],
        "usage.invalid"
    );

    let package_reads_the_receipt_fingerprint = bregctl(&[
        "--format",
        "json",
        "package",
        path(project.path()),
        "--test-receipt",
        path(&project.path().join("receipt.json")),
        "--output",
        path(&project.path().join("build")),
    ]);
    assert_eq!(package_reads_the_receipt_fingerprint.status.code(), Some(1));
    assert_eq!(
        json_stdout(&package_reads_the_receipt_fingerprint)["diagnostics"][0]["code"],
        "package.test-receipt.missing"
    );
}

#[test]
fn test_dev_run_is_a_development_only_alternative_to_credentials() {
    let common = [
        "--format",
        "json",
        "test",
        ".",
        "--runtime-config",
        "/missing-runtime.yaml",
        "--output",
        "/missing-directory/receipt.json",
    ];
    let production = bregctl(&[common.as_slice(), &["--dev-run", "fake-run"]].concat());
    assert_eq!(
        json_stdout(&production)["diagnostics"][0]["code"],
        "test.credentials.refused",
    );
    let mixed = bregctl(
        &[
            common.as_slice(),
            &[
                "--dev-run",
                "fake-run",
                "--credentials",
                "/missing-credentials.yaml",
            ],
        ]
        .concat(),
    );
    assert_eq!(
        json_stdout(&mixed)["diagnostics"][0]["code"],
        "usage.invalid"
    );
}

#[test]
fn test_fingerprint_only_needs_only_the_runtime_configuration() {
    let help = bregctl(&["test", "--help"]);
    assert!(help.status.success(), "{help:?}");
    assert!(String::from_utf8(help.stdout)
        .expect("help is UTF-8")
        .contains("--fingerprint-only"));

    let project = TestProject::from_registry_source(authoring_fixture());
    let project_path = path(project.path());
    let runtime_config = project.path().join("runtime.yaml");
    let credentials = project.path().join("credentials.yaml");
    let output = project.path().join("receipt.json");
    let baseline = project.path().join("baseline");
    for (flag, value) in [
        ("--credentials", path(&credentials)),
        ("--output", path(&output)),
        ("--baseline-package", path(&baseline)),
    ] {
        let conflicting = bregctl(&[
            "--format",
            "json",
            "test",
            project_path,
            "--fingerprint-only",
            "--runtime-config",
            path(&runtime_config),
            flag,
            value,
        ]);
        assert_eq!(
            conflicting.status.code(),
            Some(2),
            "{flag}: {conflicting:?}"
        );
        assert_eq!(
            json_stdout(&conflicting)["diagnostics"][0]["code"],
            "usage.invalid",
            "{flag}"
        );
    }

    let without_receipt_inputs = bregctl(&[
        "--format",
        "json",
        "test",
        project_path,
        "--runtime-config",
        path(&runtime_config),
    ]);
    assert_eq!(without_receipt_inputs.status.code(), Some(2));
    assert_eq!(
        json_stdout(&without_receipt_inputs)["diagnostics"][0]["code"],
        "usage.invalid"
    );

    // Without credentials or an output, the measurement still reaches the
    // configured database; both connection secrets resolve to an address
    // where nothing listens.
    let candidate = packaging_project();
    let candidate_runtime = test_runtime_config(&candidate);
    let measured = bregctl_schema_test_with_unreachable_database(&[
        "--format",
        "json",
        "test",
        path(candidate.path()),
        "--fingerprint-only",
        "--runtime-config",
        path(&candidate_runtime),
    ]);
    assert_eq!(measured.status.code(), Some(3), "{measured:?}");
    let report = json_stdout(&measured);
    assert_eq!(report["command"], "test");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "test.database.unreachable"
    );
    assert!(!candidate.path().join("schema-test-receipt.json").exists());
}

#[test]
fn refused_fixture_journeys_name_the_journey_file_and_the_refusal() {
    let project = packaging_project();
    let runtime = test_runtime_config(&project);
    write_test_secret(&project, "operator-token", b"aaa.bbb.ccc");
    let credentials = project.path().join("journey-credentials.yaml");
    fs::write(
        &credentials,
        credential_source("type: bearer\n      tokenRef: secret:file/operator-token\n"),
    )
    .expect("credential fixture writes");
    fs::write(
        project.path().join("tests/journeys.yaml"),
        br#"apiVersion: id.registrystack.org/formats/breg/journeys/v0
kind: BRegJourneys
journeys:
  - id: package-record-list
    steps:
      - id: list-records
        recordType: record
        accessProfile: reader
        claims: {principal: package-reader}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#,
    )
    .expect("refused journey suite writes");
    let output = project.path().join("journey-receipt.json");

    let result = test_candidate_command(&project, &runtime, &credentials, &output);

    let rendered = String::from_utf8(result.stdout.clone()).expect("refusal JSON is UTF-8");
    let report: Value = serde_json::from_str(&rendered).expect("refusal JSON parses");
    assert_eq!(result.status.code(), Some(1), "{rendered}");
    assert_eq!(report["command"], "test");
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("diagnostics are a list");
    assert_eq!(diagnostics.len(), 1, "{rendered}");
    assert_eq!(diagnostics[0]["code"], "config.unsupported-api-version");
    assert_eq!(diagnostics[0]["artifact"], "BRegJourneys");
    assert_eq!(diagnostics[0]["path"], "/apiVersion");
    assert_eq!(
        diagnostics[0]["source"]["file"],
        project
            .path()
            .join("tests/journeys.yaml")
            .display()
            .to_string()
    );
    assert_eq!(diagnostics[0]["source"]["line"], 1);
    let message = diagnostics[0]["message"]
        .as_str()
        .expect("journey message is a string");
    assert!(
        message.contains("id.registrystack.org/formats/breg/journeys/v1"),
        "{message}"
    );
    assert!(!output.exists());
}

#[test]
fn refused_credentials_name_the_document_path_and_the_journey() {
    let project = packaging_project();
    let runtime = test_runtime_config(&project);
    write_test_secret(&project, "operator-token", b"aaa.bbb.ccc");
    let credentials = project.path().join("unknown-journey-credentials.yaml");
    fs::write(
        &credentials,
        r#"apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings:
  - journeyId: package-record-lists
    stepId: list-records
    credential:
      type: bearer
      tokenRef: secret:file/operator-token
"#,
    )
    .expect("credential fixture writes");
    let output = project.path().join("unknown-journey-receipt.json");

    let result = test_candidate_command(&project, &runtime, &credentials, &output);

    let rendered = String::from_utf8(result.stdout.clone()).expect("refusal JSON is UTF-8");
    let report: Value = serde_json::from_str(&rendered).expect("refusal JSON parses");
    assert_eq!(result.status.code(), Some(1), "{rendered}");
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "test");
    assert_eq!(report["diagnostics"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        report["diagnostics"][0]["code"],
        "breg.credentials.unknown-journey"
    );
    assert_eq!(report["diagnostics"][0]["path"], "/bindings/0/journeyId");
    assert_eq!(
        report["diagnostics"][0]["source"],
        json!({"file": path(&credentials), "line": 4, "column": 16})
    );
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .expect("credential message is a string");
    assert!(!message.contains("package-record-list"), "{message}");
    assert!(
        !rendered.contains("secret:file/operator-token"),
        "{rendered}"
    );
    assert!(!rendered.contains("aaa.bbb.ccc"), "{rendered}");
    assert!(!output.exists());

    let duplicate = project.path().join("duplicate-credentials.yaml");
    fs::write(
        &duplicate,
        r#"apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings:
  - journeyId: package-record-list
    stepId: list-records
    credential:
      type: bearer
      tokenRef: secret:file/operator-token
  - journeyId: package-record-list
    stepId: list-records
    credential:
      type: bearer
      tokenRef: secret:file/operator-token
"#,
    )
    .expect("credential fixture writes");
    let duplicate_output = project.path().join("duplicate-receipt.json");

    let result = test_candidate_command(&project, &runtime, &duplicate, &duplicate_output);

    let rendered = String::from_utf8(result.stdout.clone()).expect("refusal JSON is UTF-8");
    let report: Value = serde_json::from_str(&rendered).expect("refusal JSON parses");
    assert_eq!(result.status.code(), Some(1), "{rendered}");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "breg.credentials.duplicate-binding"
    );
    assert_eq!(report["diagnostics"][0]["path"], "/bindings/1");
    assert_eq!(report["diagnostics"][0]["source"]["line"], 9);
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .expect("credential message is a string");
    assert!(!message.contains("package-record-list"), "{message}");
    assert!(!message.contains("list-records"), "{message}");
    assert!(
        !rendered.contains("secret:file/operator-token"),
        "{rendered}"
    );
    assert!(!duplicate_output.exists());
}

#[test]
fn test_credentials_are_strict_secret_refs_and_preflight_before_database() {
    let project = packaging_project();
    let runtime = test_runtime_config(&project);
    write_test_secret(&project, "operator-token", b"aaa.bbb.ccc");

    let cases = [
        (
            "duplicate-field",
            "yaml.duplicate-key",
            "/apiVersion",
            r#"apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings: []
"#
            .to_owned(),
        ),
        (
            "unknown-field",
            "config.unknown-key",
            "/literal",
            r#"apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings: []
literal: aaa.bbb.ccc
"#
            .to_owned(),
        ),
        (
            "literal-token",
            "config.unknown-key",
            "/bindings/0/credential/token",
            credential_source("type: bearer\n      token: aaa.bbb.ccc\n"),
        ),
        (
            "missing-token-ref",
            "config.missing-key",
            "/bindings/0/credential",
            credential_source("type: bearer\n"),
        ),
        (
            "anonymous-credential",
            "config.unknown-variant",
            "/bindings/0/credential/type",
            credential_source("type: anonymous\n      tokenRef: secret:file/operator-token\n"),
        ),
        (
            "wrong-discriminator",
            "config.missing-key",
            "/bindings/0/credential",
            credential_source("mode: bearer\n      tokenRef: secret:file/operator-token\n"),
        ),
        (
            "literal-ref",
            "config.invalid-value",
            "/bindings/0/credential/tokenRef",
            credential_source("type: bearer\n      tokenRef: aaa.bbb.ccc\n"),
        ),
        (
            "unknown-provider",
            "config.invalid-value",
            "/bindings/0/credential/tokenRef",
            credential_source("type: bearer\n      tokenRef: secret:literal/operator-token\n"),
        ),
        (
            "missing-coverage",
            "breg.credentials.incomplete-bindings",
            "/bindings",
            r#"apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings: []
"#
            .to_owned(),
        ),
        (
            "duplicate-binding",
            "breg.credentials.duplicate-binding",
            "/bindings/1",
            r#"apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings:
  - journeyId: package-record-list
    stepId: list-records
    credential:
      type: bearer
      tokenRef: secret:file/operator-token
  - journeyId: package-record-list
    stepId: list-records
    credential:
      type: bearer
      tokenRef: secret:file/operator-token
"#
            .to_owned(),
        ),
    ];

    for (name, code, pointer, source) in cases {
        let credentials = project.path().join(format!("credentials-{name}.yaml"));
        fs::write(&credentials, source).expect("credential fixture writes");
        let output = project.path().join(format!("receipt-{name}.json"));
        let result = test_candidate_command(&project, &runtime, &credentials, &output);
        assert_credentials_document_refusal(
            result,
            &credentials,
            code,
            pointer,
            &output,
            &["aaa.bbb.ccc", "secret:file/operator-token"],
        );
    }
}

#[test]
fn test_credentials_secret_value_failures_are_preflight_and_value_free() {
    let project = packaging_project();
    let runtime = test_runtime_config(&project);
    let unresolved = "breg.credentials.unresolved-secret";
    let token_ref = "/bindings/0/credential/tokenRef";
    let cases: Vec<(&str, &str, &str, Vec<u8>)> = vec![
        (
            "utf8",
            unresolved,
            token_ref,
            vec![0xff, b'.', b'a', b'.', b'b'],
        ),
        ("empty", unresolved, token_ref, Vec::new()),
        ("oversized", unresolved, token_ref, vec![b'a'; 65 * 1024]),
        (
            "malformed-token",
            "breg.credentials.incomplete-bindings",
            "/bindings",
            b"not.a-token!".to_vec(),
        ),
    ];

    for (name, code, pointer, secret) in cases {
        let secret_name = format!("operator-token-{name}");
        write_test_secret(&project, &secret_name, &secret);
        let credentials = project
            .path()
            .join(format!("secret-credentials-{name}.yaml"));
        fs::write(
            &credentials,
            credential_source(&format!(
                "type: bearer\n      tokenRef: secret:file/{secret_name}\n"
            )),
        )
        .expect("credential fixture writes");
        let output = project.path().join(format!("secret-receipt-{name}.json"));
        let result = test_candidate_command(&project, &runtime, &credentials, &output);
        assert_credentials_document_refusal(
            result,
            &credentials,
            code,
            pointer,
            &output,
            &[&secret_name, "not.a-token!"],
        );
    }
}

#[test]
fn test_valid_credentials_reach_database_and_never_publish_partial_receipts() {
    let project = packaging_project();
    let runtime = test_runtime_config(&project);
    write_test_secret(&project, "operator-token", b"aaa.bbb.ccc");
    let credentials = project.path().join("valid-credentials.yaml");
    fs::write(
        &credentials,
        credential_source("type: bearer\n      tokenRef: secret:file/operator-token\n"),
    )
    .expect("credential fixture writes");
    let output = project.path().join("schema-test-receipt.json");
    let result =
        test_candidate_command_with_unreachable_database(&project, &runtime, &credentials, &output);

    assert_schema_test_refusal(
        result,
        3,
        "test.database.unreachable",
        "schema-test-database",
        "prepare-schema-test-database",
        &output,
        &[
            path(project.path()),
            path(&runtime),
            path(&credentials),
            "aaa.bbb.ccc",
            "secret:file/operator-token",
            "postgresql://registry_runtime@127.0.0.1:1/breg",
            "postgresql://registry_migration@127.0.0.1:1/breg",
            PACKAGE_VALUE_CANARY,
        ],
    );
    assert!(!project.path().join("package").exists());
    assert!(!project.path().join("apply").exists());
    assert!(
        fs::read_dir(project.path())
            .expect("project directory reads")
            .all(|entry| !entry
                .expect("entry reads")
                .file_name()
                .to_string_lossy()
                .starts_with(".bregctl-test-receipt-")),
        "temporary receipt files are cleaned up"
    );
}

#[test]
fn test_database_secret_refusal_is_value_free_and_never_publishes_a_receipt() {
    let project = packaging_project();
    let runtime = test_runtime_config(&project);
    write_test_secret(&project, "operator-token", b"aaa.bbb.ccc");
    let credentials = project.path().join("valid-credentials.yaml");
    fs::write(
        &credentials,
        credential_source("type: bearer\n      tokenRef: secret:file/operator-token\n"),
    )
    .expect("credential fixture writes");
    let output = project.path().join("schema-test-receipt.json");
    let result = test_candidate_command_with_refused_database_secrets(
        &project,
        &runtime,
        &credentials,
        &output,
    );

    assert_schema_test_refusal(
        result,
        1,
        "test.database.secret-refused",
        "schema-test-database",
        "correct-runtime-configuration",
        &output,
        &[
            path(project.path()),
            path(&runtime),
            path(&credentials),
            "aaa.bbb.ccc",
            "secret:file/operator-token",
            PACKAGE_VALUE_CANARY,
            VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
            VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
        ],
    );
}

#[test]
fn authoring_and_test_candidate_sources_are_read_once_and_bounded() {
    let oversized_yaml_comment = vec![b'#'; SCHEMA_TEST_AUTHORED_SOURCE_CEILING_BYTES + 1];

    let project = packaging_project();
    fs::write(
        project.path().join("registry.yaml"),
        &oversized_yaml_comment,
    )
    .expect("oversized project source writes");
    let check_project = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(check_project.status.code(), Some(1), "{check_project:?}");
    let project_report = json_stdout(&check_project);
    assert_eq!(project_report["diagnostics"][0]["code"], "yaml.too-large");
    assert_eq!(
        project_report["diagnostics"][0]["source"]["file"],
        project.path().join("registry.yaml").display().to_string()
    );
    let test_project = test_candidate_command(
        &project,
        &project.path().join("unused-runtime.yaml"),
        &project.path().join("unused-credentials.yaml"),
        &project.path().join("oversized-project-receipt.json"),
    );
    assert_schema_test_refusal(
        test_project,
        1,
        "breg.source.file-bounds",
        "registry-project",
        "correct-authoring-source",
        &project.path().join("oversized-project-receipt.json"),
        &[path(project.path()), "unused-runtime", "unused-credentials"],
    );

    let project = packaging_project();
    fs::write(
        project.path().join("modules/core/module.yaml"),
        oversized_yaml_comment,
    )
    .expect("oversized module source writes");
    let check_module = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(check_module.status.code(), Some(1), "{check_module:?}");
    let module_report = json_stdout(&check_module);
    assert_eq!(module_report["diagnostics"][0]["code"], "yaml.too-large");
    assert_eq!(
        module_report["diagnostics"][0]["source"]["file"],
        project
            .path()
            .join("modules/core/module.yaml")
            .display()
            .to_string()
    );
    let test_module = test_candidate_command(
        &project,
        &project.path().join("unused-runtime.yaml"),
        &project.path().join("unused-credentials.yaml"),
        &project.path().join("oversized-module-receipt.json"),
    );
    assert_schema_test_refusal(
        test_module,
        1,
        "breg.source.file-bounds",
        "registry-project",
        "correct-authoring-source",
        &project.path().join("oversized-module-receipt.json"),
        &[path(project.path()), "unused-runtime", "unused-credentials"],
    );
}

#[test]
fn test_output_target_is_absolute_new_and_under_existing_non_symlink_parent() {
    let project = TestProject::from_registry_source(authoring_fixture());
    let missing_parent = project.path().join("missing").join("receipt.json");
    let existing = project.path().join("existing-receipt.json");
    fs::write(&existing, b"operator-owned").expect("existing output writes");
    let credentials = project.path().join("unused-credentials.yaml");
    let runtime = project.path().join("unused-runtime.yaml");

    for output in [
        Path::new("relative-receipt.json"),
        missing_parent.as_path(),
        &existing,
    ] {
        let result = bregctl(&[
            "--format",
            "json",
            "test",
            path(project.path()),
            "--runtime-config",
            path(&runtime),
            "--credentials",
            path(&credentials),
            "--output",
            path(output),
        ]);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert_eq!(
            json_stdout(&result)["diagnostics"][0]["code"],
            "test.output.refused"
        );
    }
    assert_eq!(
        fs::read(&existing).expect("existing output remains"),
        b"operator-owned"
    );
}

#[cfg(unix)]
#[test]
fn test_output_symlink_parent_is_refused_before_candidate_or_database_work() {
    use std::os::unix::fs::symlink;

    let project = TestProject::from_registry_source(authoring_fixture());
    let real = project.path().join("real-parent");
    let linked = project.path().join("linked-parent");
    fs::create_dir(&real).expect("real parent creates");
    symlink(&real, &linked).expect("symlink parent creates");
    let output = linked.join("receipt.json");
    let result = bregctl(&[
        "--format",
        "json",
        "test",
        path(project.path()),
        "--runtime-config",
        path(&project.path().join("runtime.yaml")),
        "--credentials",
        path(&project.path().join("credentials.yaml")),
        "--output",
        path(&output),
    ]);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert_eq!(
        json_stdout(&result)["diagnostics"][0]["code"],
        "test.output.refused"
    );
    let report = json_stdout(&result);
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .expect("diagnostic message");
    assert!(message.contains(&linked.display().to_string()), "{message}");
    assert!(message.contains(&real.display().to_string()), "{message}");
    assert!(!real.join("receipt.json").exists());
}

#[cfg(unix)]
#[test]
fn test_output_symlink_is_named_with_its_target_before_candidate_or_database_work() {
    use std::os::unix::fs::symlink;

    let project = TestProject::from_registry_source(authoring_fixture());
    let live_target = project.path().join("operator-receipt.json");
    fs::write(&live_target, b"operator-owned").expect("link target writes");
    let dangling_target = project.path().join("missing-receipt.json");
    for (name, target) in [
        ("live-receipt.json", &live_target),
        ("dangling-receipt.json", &dangling_target),
    ] {
        let output = project.path().join(name);
        symlink(target, &output).expect("output symlink creates");
        let result = bregctl(&[
            "--format",
            "json",
            "test",
            path(project.path()),
            "--runtime-config",
            path(&project.path().join("runtime.yaml")),
            "--credentials",
            path(&project.path().join("credentials.yaml")),
            "--output",
            path(&output),
        ]);

        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let report = json_stdout(&result);
        assert_eq!(report["diagnostics"][0]["code"], "test.output.refused");
        let message = report["diagnostics"][0]["message"]
            .as_str()
            .expect("diagnostic message");
        assert!(message.contains(&output.display().to_string()), "{message}");
        assert!(message.contains(&target.display().to_string()), "{message}");
    }
    assert_eq!(
        fs::read(&live_target).expect("link target remains"),
        b"operator-owned"
    );
    assert!(!dangling_target.exists());
}

#[cfg(unix)]
#[test]
fn package_fixture_journey_source_is_required_regular_bounded_and_value_free() {
    use std::os::unix::fs::symlink;

    let project = packaging_project();
    let journey_path = project.path().join("tests/journeys.yaml");
    let build = project.path().join("fixture-source-build");
    let missing_receipt = project.path().join("missing-receipt.json");
    let arguments = [
        "--format",
        "json",
        "package",
        path(project.path()),
        "--schema-fingerprint",
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "--test-receipt",
        path(&missing_receipt),
        "--output",
        path(&build),
    ];

    fs::remove_file(&journey_path).expect("fixture journeys remove");
    let missing = bregctl(&arguments);
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    let missing_report = json_stdout(&missing);
    assert_eq!(
        missing_report["diagnostics"][0]["code"],
        "breg.source.fixture-journeys-missing"
    );
    assert_eq!(
        missing_report["diagnostics"][0]["path"],
        "tests/journeys.yaml"
    );

    let target = project.path().join("journey-source-canary.yaml");
    fs::write(&target, b"journey-source-value-canary").expect("symlink target writes");
    symlink(&target, &journey_path).expect("fixture journey symlink creates");
    let linked = bregctl(&arguments);
    assert_eq!(linked.status.code(), Some(1), "{linked:?}");
    let linked_report = json_stdout(&linked);
    assert_eq!(
        linked_report["diagnostics"][0]["code"],
        "breg.source.file-invalid"
    );
    assert_eq!(
        linked_report["diagnostics"][0]["path"],
        "tests/journeys.yaml"
    );
    fs::remove_file(&journey_path).expect("fixture journey symlink removes");

    fs::write(
        &journey_path,
        vec![b'x'; usize::try_from(MAX_PACKAGE_SOURCE_FILE_BYTES).unwrap() + 1],
    )
    .expect("oversized fixture journey writes");
    let oversized = bregctl(&arguments);
    assert_eq!(oversized.status.code(), Some(1), "{oversized:?}");
    let oversized_report = json_stdout(&oversized);
    assert_eq!(
        oversized_report["diagnostics"][0]["code"],
        "breg.source.file-bounds"
    );
    assert_eq!(
        oversized_report["diagnostics"][0]["path"],
        "tests/journeys.yaml"
    );

    for output in [missing, linked, oversized] {
        let rendered = String::from_utf8(output.stdout).expect("diagnostic is UTF-8");
        assert!(!rendered.contains(path(project.path())));
        assert!(!rendered.contains("journey-source-value-canary"));
    }
    assert!(!build.exists());
}

#[test]
fn package_always_uses_production_compilation_and_never_offers_a_signing_command() {
    let project = TestProject::from_registry_source(authoring_fixture());
    let build = project.path().join("build");
    let missing_receipt = project.path().join("missing-receipt.json");
    let output = bregctl(&[
        "--format",
        "json",
        "package",
        path(project.path()),
        "--schema-fingerprint",
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "--test-receipt",
        path(&missing_receipt),
        "--output",
        path(&build),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "breg.package.identity-required"));
    assert!(!build.exists());

    let help = bregctl(&["--help"]);
    let help = String::from_utf8(help.stdout).expect("help is UTF-8");
    assert!(!help
        .lines()
        .any(|line| line.trim_start().starts_with("sign")));
}

#[test]
fn apply_verifies_package_intent_before_database_authority_and_stays_value_free() {
    let relative = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        PACKAGE_VALUE_CANARY,
        "--package",
        PACKAGE_VALUE_CANARY,
    ]);
    assert_eq!(relative.status.code(), Some(1), "{relative:?}");
    assert_eq!(
        json_stdout(&relative)["diagnostics"][0]["code"],
        "apply.runtime-config.path-invalid"
    );
    assert!(!String::from_utf8_lossy(&relative.stdout).contains(PACKAGE_VALUE_CANARY));

    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let malformed_backup = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&fixture.package),
        "--initial",
        "--backup",
        PACKAGE_VALUE_CANARY,
    ]);
    assert_eq!(
        malformed_backup.status.code(),
        Some(1),
        "{malformed_backup:?}"
    );
    assert_eq!(
        json_stdout(&malformed_backup)["diagnostics"][0]["code"],
        "apply.backup-evidence.refused"
    );
    assert!(!String::from_utf8_lossy(&malformed_backup.stdout).contains(PACKAGE_VALUE_CANARY));

    let control_reference = format!("{PACKAGE_VALUE_CANARY}\u{7}");
    let long_reference = format!("{PACKAGE_VALUE_CANARY}{}", "r".repeat(512));
    for reference in [control_reference.as_str(), long_reference.as_str()] {
        let refused = bregctl(&[
            "--format",
            "json",
            "apply",
            "--runtime-config",
            path(&fixture.runtime_config),
            "--package",
            path(&fixture.package),
            "--initial",
            "--operator-reference",
            reference,
        ]);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert_eq!(
            json_stdout(&refused)["diagnostics"][0]["code"],
            "apply.operator-reference.refused"
        );
        assert!(!String::from_utf8_lossy(&refused.stdout).contains(PACKAGE_VALUE_CANARY));
        assert!(!String::from_utf8_lossy(&refused.stderr).contains(PACKAGE_VALUE_CANARY));
    }

    // A package names no place in the apply order, so whether another package
    // follows the active one is the database's answer: it reaches database
    // authority, and the refusal stays value free.
    let other = RuntimePackageFixture::production_with_module(
        "127.0.0.1:1".parse().unwrap(),
        String::from_utf8(package_module_bytes())
            .unwrap()
            .replace(r#""maximumLength":16"#, r#""maximumLength":32"#)
            .into_bytes(),
    );
    assert_ne!(other.package_digest, fixture.package_digest);
    let output = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&other.package),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "apply.database-configuration.refused"
    );
    let rendered = String::from_utf8(output.stdout).expect("apply refusal is UTF-8");
    for forbidden in [
        path(&fixture.runtime_config),
        path(&fixture.package),
        path(&other.package),
        fixture.package_digest.as_str(),
        other.package_digest.as_str(),
        PACKAGE_VALUE_CANARY,
        VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
        VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
    ] {
        assert!(!rendered.contains(forbidden));
    }

    // The active package itself is verified in full and then needs the
    // database to confirm it is active and ready, so it too reaches database
    // authority.
    let already_active = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&fixture.package),
    ]);
    assert_eq!(already_active.status.code(), Some(1), "{already_active:?}");
    assert_eq!(
        json_stdout(&already_active)["diagnostics"][0]["code"],
        "apply.database-configuration.refused"
    );
    let rendered = String::from_utf8_lossy(&already_active.stdout);
    assert!(!rendered.contains(VERIFY_RUNTIME_DATABASE_SECRET_CANARY));
    assert!(!rendered.contains(VERIFY_MIGRATION_DATABASE_SECRET_CANARY));

    let database_refusal = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&fixture.package),
        "--initial",
    ]);
    assert_eq!(
        database_refusal.status.code(),
        Some(1),
        "{database_refusal:?}"
    );
    assert_eq!(
        json_stdout(&database_refusal)["diagnostics"][0]["code"],
        "apply.database-configuration.refused"
    );
    let rendered = String::from_utf8_lossy(&database_refusal.stdout);
    assert!(!rendered.contains(VERIFY_RUNTIME_DATABASE_SECRET_CANARY));
    assert!(!rendered.contains(VERIFY_MIGRATION_DATABASE_SECRET_CANARY));
}

#[test]
fn plan_and_status_refuse_before_database_authority_and_name_the_next_command() {
    let help = bregctl(&["--help"]);
    let rendered = String::from_utf8(help.stdout).expect("top-level help is UTF-8");
    for available in ["plan", "status"] {
        assert!(
            rendered
                .lines()
                .any(|line| line.trim_start().starts_with(available)),
            "{rendered}"
        );
    }
    let plan_help = bregctl(&["plan", "--help"]);
    let plan_help = String::from_utf8(plan_help.stdout).expect("plan help is UTF-8");
    for required in [
        "--runtime-config <ABSOLUTE_FILE>",
        "--package <ABSOLUTE_DIRECTORY>",
        "--backup <BINDING_PATH=BINDING_FILE>",
        "--expected-database-id <DATABASE_ID>",
    ] {
        assert!(plan_help.contains(required), "{plan_help}");
    }
    for refused in ["--initial", "--operator-reference", "--acknowledge"] {
        assert!(!plan_help.contains(refused), "{plan_help}");
    }
    let status_help = bregctl(&["status", "--help"]);
    let status_help = String::from_utf8(status_help.stdout).expect("status help is UTF-8");
    assert!(status_help.contains("--runtime-config <ABSOLUTE_FILE>"));
    assert!(!status_help.contains("--package"));

    let relative = bregctl(&[
        "--format",
        "json",
        "plan",
        "--runtime-config",
        PACKAGE_VALUE_CANARY,
        "--package",
        PACKAGE_VALUE_CANARY,
    ]);
    assert_eq!(relative.status.code(), Some(1), "{relative:?}");
    let report = json_stdout(&relative);
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "plan");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "apply.runtime-config.path-invalid"
    );
    assert!(!String::from_utf8_lossy(&relative.stdout).contains(PACKAGE_VALUE_CANARY));

    let relative = bregctl(&[
        "--format",
        "json",
        "status",
        "--runtime-config",
        PACKAGE_VALUE_CANARY,
    ]);
    assert_eq!(relative.status.code(), Some(1), "{relative:?}");
    let report = json_stdout(&relative);
    assert_eq!(report["command"], "status");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "status.runtime-config.path-invalid"
    );

    // Both commands are read-only, yet each needs the migration credential
    // the runtime file names; this fixture's is never opened, and the
    // refusal names the fix and stays value free.
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let planned = bregctl(&[
        "--format",
        "json",
        "plan",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&fixture.package),
    ]);
    let status = bregctl(&[
        "--format",
        "json",
        "status",
        "--runtime-config",
        path(&fixture.runtime_config),
    ]);
    for (output, command, code) in [
        (&planned, "plan", "apply.database-configuration.refused"),
        (&status, "status", "status.database-configuration.refused"),
    ] {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report = json_stdout(output);
        assert_eq!(report["command"], command);
        assert_eq!(report["diagnostics"][0]["code"], code);
        let rendered = String::from_utf8_lossy(&output.stdout);
        for forbidden in [
            path(&fixture.runtime_config),
            path(&fixture.package),
            VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
            VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
        ] {
            assert!(!rendered.contains(forbidden), "{rendered}");
        }
    }

    // `status` reads only the database, so it answers without the package
    // directory. `plan` still needs it.
    let moved = fixture.package.with_extension("moved");
    fs::rename(&fixture.package, &moved).unwrap();
    for (arguments, code) in [
        (vec!["status"], "status.database-configuration.refused"),
        (
            vec!["plan", "--package", path(&moved)],
            "breg.runtime.package-root-unavailable",
        ),
    ] {
        let mut all = vec!["--format", "json"];
        all.extend(arguments);
        all.extend(["--runtime-config", path(&fixture.runtime_config)]);
        let output = bregctl(&all);
        let report = json_stdout(&output);
        assert_eq!(report["diagnostics"][0]["code"], code, "{report}");
    }
    fs::rename(&moved, &fixture.package).unwrap();

    let malformed_backup = bregctl(&[
        "--format",
        "json",
        "plan",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&fixture.package),
        "--backup",
        PACKAGE_VALUE_CANARY,
    ]);
    assert_eq!(
        malformed_backup.status.code(),
        Some(1),
        "{malformed_backup:?}"
    );
    assert_eq!(
        json_stdout(&malformed_backup)["diagnostics"][0]["code"],
        "apply.backup-evidence.refused"
    );
}

/// Runs bregctl with the fixture's migration credential set to a database
/// URL nothing listens on, so a refusal that reaches migration database
/// contact reports the connection as unavailable.
fn bregctl_with_unreachable_database(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .env(
            VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
            "postgresql://registry_migration@127.0.0.1:1/breg",
        )
        .args(arguments)
        .output()
        .expect("bregctl starts")
}

/// Schema-test opens both configured database roles. Supply both connection
/// secrets with addresses where nothing listens so the specific connection
/// refusal, rather than secret resolution, is exercised.
fn bregctl_schema_test_with_unreachable_database(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .env(
            VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
            "postgresql://registry_runtime@127.0.0.1:1/breg",
        )
        .env(
            VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
            "postgresql://registry_migration@127.0.0.1:1/breg",
        )
        .args(arguments)
        .output()
        .expect("bregctl starts")
}

#[test]
fn apply_plan_and_hook_drain_refuse_a_key_shared_with_completion() {
    use std::os::unix::fs::PermissionsExt as _;

    let mut module: Value = serde_json::from_slice(&package_module_bytes()).unwrap();
    module["recordTypes"]["record"]["hooks"] = json!([{
        "id": "record-created",
        "phase": "after",
        "trigger": "created",
        "projection": ["code"],
        "handler": {"type":"url", "destinationId":"receiver"}
    }]);
    let fixture = RuntimePackageFixture::production_with_module(
        "127.0.0.1:1".parse().unwrap(),
        canonicalize_json(&module).unwrap(),
    );
    let key = [
        uuid::Uuid::new_v4().as_bytes().as_slice(),
        uuid::Uuid::new_v4().as_bytes(),
    ]
    .concat();
    for (name, bytes) in [
        ("hook-key", key.as_slice()),
        ("completion-key", key.as_slice()),
        ("review-token", b"synthetic-review-token".as_slice()),
    ] {
        let path = fixture.directory.path().join("secrets").join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let raw = fs::read_to_string(&fixture.runtime_config).unwrap();
    fs::write(
        &fixture.runtime_config,
        format!(
            "{raw}{}",
            r#"destinations:
  hooks:
    receiver:
      origin: https://receiver.example/
      path: /events
      networkProfile: production-https
      dnsFamily: ipv4-only
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/hook-key
      classificationCeiling: internal
      deliveryCeilings:
        attemptTimeoutMilliseconds: 1000
        maximumAttempts: 1
reviewAuthorities:
  casework:
    endpoint: https://casework.example/
    profile: producer
    producerId: registry-producer
    recoveryDays: 7
    tokenRef: secret:file/review-token
    completion:
      recipientBinding: registry
      hmacSha256KeyRef: secret:file/completion-key
"#
        ),
    )
    .unwrap();

    for command in [
        vec!["hook", "drain"],
        vec!["plan", "--package", path(&fixture.package)],
        vec!["apply", "--initial", "--package", path(&fixture.package)],
    ] {
        let arguments = ["--format", "json"]
            .into_iter()
            .chain(command)
            .chain(["--runtime-config", path(&fixture.runtime_config)])
            .collect::<Vec<_>>();
        let output = bregctl_with_unreachable_database(&arguments);
        let report = json_stdout(&output);
        assert_eq!(report["diagnostics"][0]["message"], "destinations.hooks.receiver.hmacSha256KeyRef and reviewAuthorities.casework.completion.hmacSha256KeyRef resolve to the same key bytes. Give reviewAuthorities.casework.completion.hmacSha256KeyRef its own key by writing 32 new random bytes to another secret and referencing it there.");
    }
}

#[test]
fn apply_and_plan_refuse_a_package_other_than_the_expected_digest_before_database_contact() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    // A successor reads the database's activation ledger before anything
    // else an apply opens, so reaching the database is the first refusal
    // after the package checks for both commands.
    let successor = RuntimePackageFixture::production_with_module(
        "127.0.0.1:1".parse().unwrap(),
        String::from_utf8(package_module_bytes())
            .unwrap()
            .replace(r#""maximumLength":16"#, r#""maximumLength":32"#)
            .into_bytes(),
    );
    let other_digest = fixture.package_digest.as_str();
    assert_ne!(other_digest, successor.package_digest);

    for command in ["apply", "plan"] {
        let run = |expected: Option<&str>| {
            let mut arguments = vec![
                "--format",
                "json",
                command,
                "--runtime-config",
                path(&fixture.runtime_config),
                "--package",
                path(&successor.package),
            ];
            if let Some(expected) = expected {
                arguments.extend(["--expected-digest", expected]);
            }
            bregctl_with_unreachable_database(&arguments)
        };

        // Without the flag, and with the digest of the package named, the
        // command reaches the database, which nothing serves.
        for reached in [run(None), run(Some(successor.package_digest.as_str()))] {
            assert_eq!(reached.status.code(), Some(3), "{reached:?}");
            assert_eq!(
                json_stdout(&reached)["diagnostics"][0]["code"],
                "apply.database.unavailable",
                "{command}"
            );
        }

        let refused = run(Some(other_digest));
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(refused.stderr.is_empty(), "{refused:?}");
        let report = json_stdout(&refused);
        assert_eq!(report["ok"], false);
        assert_eq!(report["command"], command);
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["code"], "apply.package.digest-mismatch");
        assert_eq!(diagnostic["path"], "package");
        assert_tool_diagnostic(
            diagnostic,
            "verified-package",
            "rerun-plan-on-intended-package",
        );
        let message = diagnostic["message"].as_str().expect("message is text");
        assert!(message.contains(other_digest), "{message}");
        assert!(message.contains(&successor.package_digest), "{message}");
        let rendered = String::from_utf8_lossy(&refused.stdout);
        for forbidden in [
            path(&fixture.runtime_config),
            path(&fixture.package),
            path(&successor.package),
            VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
            VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
        ] {
            assert!(!rendered.contains(forbidden), "{rendered}");
        }
    }
}

#[test]
fn apply_initial_and_plan_bind_the_expected_database_id_before_database_contact() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());

    for command in ["apply", "plan"] {
        let run = |expected: Option<&str>| {
            let mut arguments = vec![
                "--format",
                "json",
                command,
                "--runtime-config",
                path(&fixture.runtime_config),
                "--package",
                path(&fixture.package),
            ];
            if command == "apply" {
                arguments.push("--initial");
            }
            if let Some(expected) = expected {
                arguments.extend(["--expected-database-id", expected]);
            }
            bregctl_with_unreachable_database(&arguments)
        };

        // Omitting the backwards-compatible guard, or naming the runtime
        // identity exactly, preserves the existing path to database authority.
        for reached in [run(None), run(Some(PACKAGE_DATABASE))] {
            assert_eq!(reached.status.code(), Some(3), "{reached:?}");
            assert_eq!(
                json_stdout(&reached)["diagnostics"][0]["code"],
                "apply.database.unavailable",
                "{command}"
            );
        }

        let unexpected = "other-database";
        let refused = run(Some(unexpected));
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(refused.stderr.is_empty(), "{refused:?}");
        let report = json_stdout(&refused);
        assert_eq!(report["ok"], false);
        assert_eq!(report["command"], command);
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["code"], "apply.database.expected-id-mismatch");
        assert_eq!(diagnostic["path"], "identity.databaseId");
        assert_tool_diagnostic(
            diagnostic,
            "runtime-configuration",
            "correct-runtime-configuration",
        );
        let message = diagnostic["message"].as_str().expect("message is text");
        assert!(message.contains(unexpected), "{message}");
        assert!(message.contains(PACKAGE_DATABASE), "{message}");
        assert!(message.contains("Nothing was changed"), "{message}");
        let rendered = String::from_utf8_lossy(&refused.stdout);
        for forbidden in [
            path(&fixture.runtime_config),
            path(&fixture.package),
            VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
            VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
        ] {
            assert!(!rendered.contains(forbidden), "{rendered}");
        }
    }
}

#[test]
fn apply_and_plan_refuse_malformed_expected_database_ids_as_usage() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let oversized = "d".repeat(257);
    for command in ["apply", "plan"] {
        for malformed in [
            "",
            " database",
            "database ",
            "data\nbase",
            oversized.as_str(),
        ] {
            let output = bregctl(&[
                "--format",
                "json",
                command,
                "--runtime-config",
                path(&fixture.runtime_config),
                "--package",
                path(&fixture.package),
                "--expected-database-id",
                malformed,
            ]);
            assert_eq!(output.status.code(), Some(2), "{command} {malformed:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            let report = json_stdout(&output);
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(diagnostic["code"], "usage.invalid");
            let message = diagnostic["message"].as_str().expect("message is text");
            assert!(
                message.contains("--expected-database-id")
                    && message.contains(
                        "1 to 256 bytes without surrounding whitespace or control characters"
                    ),
                "{message}"
            );
        }
    }
}

#[test]
fn apply_and_plan_take_the_expected_digest_only_as_a_sha256_label() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let digest_hex = fixture
        .package_digest
        .strip_prefix("sha256:")
        .expect("the package digest is a sha256 label");
    let uppercase = format!("sha256:{}", digest_hex.to_ascii_uppercase());
    let short = format!("sha256:{}", &digest_hex[1..]);
    let other_algorithm = format!("sha512:{digest_hex}");
    for command in ["apply", "plan"] {
        for malformed in [
            "",
            digest_hex,
            uppercase.as_str(),
            short.as_str(),
            other_algorithm.as_str(),
        ] {
            let output = bregctl(&[
                "--format",
                "json",
                command,
                "--runtime-config",
                path(&fixture.runtime_config),
                "--package",
                path(&fixture.package),
                "--expected-digest",
                malformed,
            ]);
            assert_eq!(output.status.code(), Some(2), "{command} {malformed:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            let report = json_stdout(&output);
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(
                diagnostic["code"], "usage.invalid",
                "{command} {malformed:?}"
            );
            let message = diagnostic["message"].as_str().expect("message is text");
            assert!(
                message.contains("--expected-digest")
                    && message.contains("sha256: followed by 64 lowercase hex digits"),
                "{message}"
            );
        }
    }
}

#[test]
fn plan_refuses_a_retired_activation_target() {
    assert_activation_target_refusal("plan");
}

#[test]
fn apply_refuses_a_retired_activation_target() {
    assert_activation_target_refusal("apply");
}

fn assert_activation_target_refusal(command: &str) {
    use registry_breg::package::{RETIRED_PACKAGE_API_VERSION, RETIRED_PACKAGE_PATH};

    let scratch = TestProject::from_registry_source(asset_fixture());
    let active = scratch.path().join("active");
    let secrets = scratch.path().join("empty");
    fs::create_dir(&active).unwrap();
    fs::create_dir(&secrets).unwrap();
    let runtime = edited_runtime_config(&scratch, |source| {
        source
            .replace("/var/lib/breg/package", path(&active))
            .replace("/var/lib/breg/secrets", path(&secrets))
            .replace("/var/log/breg", path(scratch.path()))
    });

    // Both headers must pass the shared envelope check before BReg reads the version.
    for (name, version, action, message) in [
        (
            "unknown",
            "registry.registrystack.org/package/v999",
            "verify-package-integrity",
            "the activation package was refused",
        ),
        (
            "retired",
            RETIRED_PACKAGE_API_VERSION,
            "correct-package-build",
            RETIRED_PACKAGE_PATH,
        ),
    ] {
        let target = scratch.path().join(name);
        fs::create_dir(&target).unwrap();
        let header = json!({"apiVersion": version});
        fs::write(
            target.join("package.json"),
            canonicalize_json(&header).unwrap(),
        )
        .unwrap();
        write_sum_file(&target, None, &PackageLimits::default(), "test package").unwrap();
        let run = |format| {
            bregctl(&[
                command,
                "--posture",
                "development",
                "--runtime-config",
                path(&runtime),
                "--package",
                path(&target),
                "--format",
                format,
            ])
        };
        let output = run("json");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stderr.is_empty());
        let report = json_stdout(&output);
        assert_eq!(report["command"], command);
        assert_eq!(report["ok"], false);
        assert_eq!(report["diagnostics"].as_array().unwrap().len(), 1);
        let diagnostic = &report["diagnostics"][0];
        assert_tool_diagnostic(diagnostic, "verified-package", action);
        assert_eq!(diagnostic["severity"], "error");
        assert_eq!(diagnostic["code"], "apply.package.refused");
        assert_eq!(diagnostic["path"], "package");
        let human = run("human");
        assert_eq!(human.status.code(), Some(1), "{human:?}");
        assert!(human.stdout.is_empty());
        let stderr = String::from_utf8(human.stderr).unwrap();
        let text = stderr.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(diagnostic["message"], message);
        assert!(text.contains(message), "{text}");
        if version == RETIRED_PACKAGE_API_VERSION {
            for step in [
                "Keep its database for reconciliation",
                "inspect the original package with the BReg release line that sealed it",
                registry_breg::package::FRESH_DATABASE_PATH,
            ] {
                assert!(text.contains(step), "{text}");
            }
        } else {
            assert!(!text.contains(RETIRED_PACKAGE_API_VERSION), "{text}");
        }
    }
}

#[test]
fn apply_refuses_a_stale_shared_envelope_before_database_authority() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    fs::write(fixture.package.join("SHA256SUMS"), b"stale\n").expect("shared sum file is replaced");

    let refused = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&fixture.package),
        "--initial",
    ]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert_eq!(
        json_stdout(&refused)["diagnostics"][0]["code"],
        "apply.package.refused"
    );
    let rendered = String::from_utf8(refused.stdout).expect("diagnostic is UTF-8");
    assert!(!rendered.contains(VERIFY_RUNTIME_DATABASE_SECRET_CANARY));
    assert!(!rendered.contains(VERIFY_MIGRATION_DATABASE_SECRET_CANARY));
}

#[test]
fn apply_requires_safe_field_encryption_custody_before_database_authority() {
    let fixture = RuntimePackageFixture::production_with_module(
        "127.0.0.1:1".parse().unwrap(),
        encrypted_package_module_bytes(),
    );
    let missing_provider = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&fixture.package),
        "--initial",
    ]);
    assert_eq!(
        missing_provider.status.code(),
        Some(1),
        "{missing_provider:?}"
    );
    assert_eq!(
        json_stdout(&missing_provider)["diagnostics"][0]["code"],
        "apply.field-encryption.configuration-refused"
    );

    let local_file_runtime = fixture.directory.path().join("local-file-runtime.yaml");
    let runtime = fs::read_to_string(&fixture.runtime_config).expect("runtime config reads");
    fs::write(
        &local_file_runtime,
        format!(
            "{runtime}\nfieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/field-encryption-dek\n"
        ),
    )
    .expect("runtime variant writes");
    let unsafe_custody = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        path(&local_file_runtime),
        "--package",
        path(&fixture.package),
        "--initial",
    ]);
    assert_eq!(unsafe_custody.status.code(), Some(1), "{unsafe_custody:?}");
    assert_eq!(
        json_stdout(&unsafe_custody)["diagnostics"][0]["code"],
        "breg.posture.local-key-custody"
    );
    let rendered = String::from_utf8(unsafe_custody.stdout).expect("apply refusal is UTF-8");
    assert!(!rendered.contains("field-encryption-dek"));
    assert!(!rendered.contains("VERIFY_MIGRATION_DATABASE_SECRET_IS_NOT_OPENED"));
}

#[test]
fn migration_reconcile_verifies_intent_before_database_authority_and_stays_value_free() {
    let relative = bregctl(&[
        "--format",
        "json",
        "migration",
        "reconcile",
        "--runtime-config",
        PACKAGE_VALUE_CANARY,
        "--package",
        PACKAGE_VALUE_CANARY,
        "--operator-reference",
        "change-1",
    ]);
    assert_eq!(relative.status.code(), Some(1), "{relative:?}");
    assert_eq!(
        json_stdout(&relative)["diagnostics"][0]["code"],
        "migration.reconcile.runtime-config.path-invalid"
    );
    assert!(!String::from_utf8_lossy(&relative.stdout).contains(PACKAGE_VALUE_CANARY));

    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let relative_package = bregctl(&[
        "--format",
        "json",
        "migration",
        "reconcile",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        PACKAGE_VALUE_CANARY,
        "--operator-reference",
        "change-1",
    ]);
    assert_eq!(
        relative_package.status.code(),
        Some(1),
        "{relative_package:?}"
    );
    assert_eq!(
        json_stdout(&relative_package)["diagnostics"][0]["code"],
        "migration.reconcile.package.path-invalid"
    );

    let empty_reference = bregctl(&[
        "--format",
        "json",
        "migration",
        "reconcile",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&fixture.package),
        "--operator-reference",
        "",
    ]);
    assert_eq!(
        empty_reference.status.code(),
        Some(1),
        "{empty_reference:?}"
    );
    assert_eq!(
        json_stdout(&empty_reference)["diagnostics"][0]["code"],
        "migration.reconcile.operator-reference.refused"
    );

    // The active package is never its own successor, so the pinned target is
    // refused before any database secret is resolved.
    let output = bregctl(&[
        "--format",
        "json",
        "migration",
        "reconcile",
        "--runtime-config",
        path(&fixture.runtime_config),
        "--package",
        path(&fixture.package),
        "--operator-reference",
        "change-1",
        "--apply",
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "migration.reconcile.package.refused"
    );
    assert_tool_diagnostic(
        &report["diagnostics"][0],
        "verified-package",
        "verify-package-binding",
    );
    let rendered = String::from_utf8(output.stdout).expect("reconcile refusal is UTF-8");
    for forbidden in [
        path(&fixture.runtime_config),
        path(&fixture.package),
        PACKAGE_VALUE_CANARY,
        VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
        VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
    ] {
        assert!(!rendered.contains(forbidden));
    }
}

#[test]
fn apply_and_migration_reconcile_enforce_shared_operator_reference_grammar() {
    const GUIDANCE: [&str; 6] = [
        "--operator-reference",
        "starting with an ASCII letter or digit",
        "1 to 64 ASCII characters",
        ". _ : / # -",
        "OPS-1042",
        "free text",
    ];
    const CANARY: &str = "op-ref-canary-7f3a";

    let fixture =
        RuntimePackageFixture::production(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 1)));
    let missing_config = fixture
        .runtime_config
        .with_file_name("missing-runtime.yaml");
    let missing_package = fixture.package.with_file_name("missing-package");
    let mismatched_digest = format!("sha256:{}", "0".repeat(64));
    assert_ne!(fixture.package_digest, mismatched_digest);

    let invoke =
        |format: &str, command: &[&str], config: &Path, pkg: &Path, extra: &[&str], value: &str| {
            let attached = format!("--operator-reference={value}");
            let mut args = vec!["--format", format];
            args.extend_from_slice(command);
            args.extend(["--runtime-config", path(config), "--package", path(pkg)]);
            args.extend_from_slice(extra);
            if value.starts_with('-') {
                args.push(attached.as_str());
            } else {
                args.extend(["--operator-reference", value]);
            }
            bregctl(&args)
        };

    let max_valid = format!("A.b_c:d/e#f-{}", "9".repeat(64 - 12));
    assert_eq!(max_valid.len(), 64);
    for (command, extra, expected_code) in [
        (
            &["apply", "--initial"][..],
            &["--expected-digest", mismatched_digest.as_str()][..],
            "apply.package.digest-mismatch",
        ),
        (
            &["migration", "reconcile"][..],
            &[][..],
            "migration.reconcile.package.refused",
        ),
    ] {
        let output = invoke(
            "json",
            command,
            &fixture.runtime_config,
            &fixture.package,
            extra,
            &max_valid,
        );
        assert_eq!(output.status.code(), Some(1), "{expected_code}: {output:?}");
        assert!(output.stderr.is_empty(), "{expected_code}: {output:?}");
        assert_eq!(
            json_stdout(&output)["diagnostics"][0]["code"],
            expected_code
        );
    }

    let over_max = format!("A{CANARY}{}", "9".repeat(64 - CANARY.len()));
    assert_eq!(over_max.len(), 65);
    let invalid_cases = [
        ("65-char", over_max),
        ("internal-space", format!("change {CANARY}")),
        ("lead-hyphen", format!("-{CANARY}")),
        ("lead-space", format!(" {CANARY}")),
        ("non-ascii", format!("{CANARY}-é")),
    ];

    for (command, expected_code) in [
        (
            &["apply", "--initial"][..],
            "apply.operator-reference.refused",
        ),
        (
            &[
                "apply",
                "--unattended",
                "--expected-digest",
                mismatched_digest.as_str(),
            ],
            "apply.operator-reference.refused",
        ),
        (
            &["migration", "reconcile"][..],
            "migration.reconcile.operator-reference.refused",
        ),
    ] {
        for (case, value) in &invalid_cases {
            let output = invoke(
                "json",
                command,
                &missing_config,
                &missing_package,
                &[],
                value,
            );
            assert_eq!(output.status.code(), Some(1), "{expected_code} {case}");
            assert!(output.stderr.is_empty(), "{expected_code} {case}");
            let report = json_stdout(&output);
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(diagnostic["code"], expected_code, "{case}");
            assert_eq!(diagnostic["path"], "operatorReference", "{case}");
            let message = diagnostic["message"].as_str().expect("message text");
            assert!(
                GUIDANCE.iter().all(|part| message.contains(part)),
                "{expected_code} {case}: {message}"
            );
            assert!(!message.contains(';'), "{expected_code} {case}: {message}");
            assert!(
                !message.replace(". _ : / # -", "").contains(':'),
                "{expected_code} {case}: {message}"
            );
            if expected_code == "apply.operator-reference.refused" {
                for fragment in ["keyed", "hash", "apply again", "Nothing was changed"] {
                    assert!(
                        message.contains(fragment),
                        "{expected_code} {case} missing {fragment}: {message}"
                    );
                }
            }
            assert!(
                !String::from_utf8_lossy(&output.stdout).contains(CANARY),
                "{expected_code} {case}"
            );
            if matches!(*case, "65-char" | "internal-space") {
                let human = invoke(
                    "human",
                    command,
                    &missing_config,
                    &missing_package,
                    &[],
                    value,
                );
                assert_eq!(human.status.code(), Some(1), "{expected_code} {case}");
                assert!(human.stdout.is_empty(), "{expected_code} {case}");
                let stderr = String::from_utf8_lossy(&human.stderr);
                let normalized_stderr = stderr.split_whitespace().collect::<Vec<_>>().join(" ");
                assert!(
                    GUIDANCE.iter().all(|part| normalized_stderr.contains(part))
                        && !stderr.contains(CANARY),
                    "{expected_code} {case} (human): {stderr}"
                );
            }
        }
    }

    // Reconcile, timer, and import-authority share the exact same grammar
    // diagnostic message while apply keeps its distinct keyed-audit guidance.
    let invalid_reference = format!("change {CANARY}");
    let reconcile_output = invoke(
        "json",
        &["migration", "reconcile"],
        &missing_config,
        &missing_package,
        &[],
        &invalid_reference,
    );
    let reconcile_message = json_stdout(&reconcile_output)["diagnostics"][0]["message"]
        .as_str()
        .expect("reconcile message")
        .to_owned();
    let timer_output = bregctl(&[
        "--format",
        "json",
        "timer",
        "retry",
        "--runtime-config",
        path(&missing_config),
        "--occurrence-id",
        "00000000-0000-4000-8000-000000000001",
        "--expected-attempt-count",
        "0",
        "--operator-reference",
        &invalid_reference,
        "--reason",
        "retry after outage",
    ]);
    assert_eq!(timer_output.status.code(), Some(1));
    assert_eq!(
        json_stdout(&timer_output)["diagnostics"][0]["message"].as_str(),
        Some(reconcile_message.as_str())
    );
    let import_output = bregctl(&[
        "--format",
        "json",
        "import-authority",
        "open",
        "--runtime-config",
        path(&missing_config),
        "--record-type",
        "widget",
        "--profile",
        "loader",
        "--max-items",
        "10",
        "--operator-reference",
        &invalid_reference,
        "--reason",
        "approved bulk load",
    ]);
    assert_eq!(import_output.status.code(), Some(1));
    assert_eq!(
        json_stdout(&import_output)["diagnostics"][0]["message"].as_str(),
        Some(reconcile_message.as_str())
    );
}

#[test]
fn field_encryption_preflight_refuses_a_package_that_does_not_succeed_the_active_package() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let preflight = |package: &Path| {
        bregctl(&[
            "--format",
            "json",
            "field-encryption",
            "preflight",
            "--runtime-config",
            path(&fixture.runtime_config),
            "--package",
            path(package),
        ])
    };

    // The counts describe the state an apply starts from, so a package built
    // from any other predecessor is refused before its plan is read.
    let unbound = publish_unchanged_successor(
        &fixture,
        "unbound-successor",
        "sha256:4444444444444444444444444444444444444444444444444444444444444444",
    );
    let output = preflight(&unbound);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "field-encryption.preflight.package.refused"
    );
    assert_tool_diagnostic(
        &report["diagnostics"][0],
        "verified-package",
        "verify-package-binding",
    );

    // The active package is never its own successor.
    let output = preflight(&fixture.package);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        json_stdout(&output)["diagnostics"][0]["code"],
        "field-encryption.preflight.package.refused"
    );

    // The same package built from the active package passes the binding and
    // stops only because it plans no backfill.
    let bound = publish_unchanged_successor(&fixture, "bound-successor", &fixture.package_digest);
    let output = preflight(&bound);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        json_stdout(&output)["diagnostics"][0]["code"],
        "field-encryption.preflight.plan.no-backfill"
    );
}

#[test]
fn field_encryption_preflight_reports_the_release_that_sealed_the_active_package() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let active = fixture.directory.path().join("future-package");
    copy_package(&fixture.package, &active);
    rewrite_package_manifest(&active, |manifest| {
        manifest["compiler"]["release"] = json!("999.0.0");
        manifest["files"][0]["role"] = json!("future_file_role");
    });
    let config = fixture.variant("future-package", path(&fixture.package), path(&active));
    let output = bregctl(&[
        "--format",
        "json",
        "field-encryption",
        "preflight",
        "--runtime-config",
        path(&config),
        "--package",
        path(&fixture.package),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(
        diagnostic["code"],
        "field-encryption.preflight.predecessor-package.refused"
    );
    assert!(diagnostic["message"]
        .as_str()
        .unwrap()
        .contains("v999.0.0, a later release than this one"));
    assert_tool_diagnostic(diagnostic, "verified-package", "verify-package-integrity");
}

/// Publishes the fixture's registry again as a successor that names
/// `from_package_digest` as its predecessor and changes nothing else.
fn publish_unchanged_successor(
    fixture: &RuntimePackageFixture,
    name: &str,
    from_package_digest: &str,
) -> PathBuf {
    let module_bytes = package_module_bytes();
    let module = parse_module_json(&module_bytes).expect("package module parses");
    let project_bytes = package_project_bytes(&module_digest(&module));
    let request = |from_package_digest: Option<String>, migration_plan| PackageBuildRequest {
        from_package_digest,
        compiler_source_revision: PACKAGE_SOURCE_REVISION.to_owned(),
        schema_fingerprint:
            "sha256:2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project_bytes.clone(),
        },
        modules: vec![PackageModuleSource {
            id: "core".to_owned(),
            path: "source/modules/core/module.yaml".to_owned(),
            bytes: module_bytes.clone(),
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: PACKAGE_FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan,
    };
    let prior_registry =
        prepare_package(request(None, PackageMigrationPlanInput::InitialCompiledDdl))
            .expect("prior package prepares")
            .registry()
            .clone();
    let package = fixture.directory.path().join(name);
    prepare_package(request(
        Some(from_package_digest.to_owned()),
        PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(prior_registry),
        },
    ))
    .expect("successor package prepares")
    .publish_to_directory(&package)
    .expect("successor package publishes");
    package
}

#[test]
fn verify_is_runtime_bound_deterministic_and_listener_free() {
    let occupied = TcpListener::bind("127.0.0.1:0").expect("listener proof binds one local port");
    let fixture = RuntimePackageFixture::production(
        occupied
            .local_addr()
            .expect("listener proof address is available"),
    );
    let arguments = [
        "--format",
        "json",
        "verify",
        "--runtime-config",
        path(&fixture.runtime_config),
    ];
    let first = bregctl(&arguments);
    let second = bregctl(&arguments);

    assert!(first.status.success(), "{first:?}");
    assert!(first.stderr.is_empty());
    assert_eq!(first.stdout, second.stdout, "verify output is byte stable");
    let report = json_stdout(&first);
    assert_eq!(
        report,
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport",
            "ok": true,
            "status": "complete",
            "version": registry_platform_buildinfo::DISPLAY_VERSION,
            "diagnostics": [],
            "posture": {"value": "production", "source": "default"},
            "command": "verify",
            "assurance": "runtime-bound",
            "packageDigest": fixture.package_digest,
            "registry": {
                "id": "verify-registry",
                "version": "1",
                "revision": report["registry"]["revision"],
            },
            "inventory": {
                "modules": 1,
                "entities": 1,
                "routes": 2,
                "accessEntries": 2,
                "queries": 1,
                "eventDeliveries": 0,
                "ddlStatements": report["inventory"]["ddlStatements"],
                "generatedArtifacts": report["inventory"]["generatedArtifacts"],
            }
        })
    );
    assert!(report["inventory"]["ddlStatements"].as_u64().unwrap() > 0);
    assert!(report["inventory"]["generatedArtifacts"].as_u64().unwrap() > 0);
    let rendered = String::from_utf8(first.stdout).expect("verify JSON is UTF-8");
    for forbidden in [
        PACKAGE_VALUE_CANARY,
        path(&fixture.runtime_config),
        path(&fixture.package),
        "oidc-is-not-opened.invalid",
        VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
        VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
    ] {
        assert!(!rendered.contains(forbidden));
    }

    let human = bregctl(&["verify", "--runtime-config", path(&fixture.runtime_config)]);
    assert!(human.status.success(), "{human:?}");
    assert!(human.stderr.is_empty());
    let human = String::from_utf8(human.stdout).expect("verify human report is UTF-8");
    assert!(human.starts_with(
        "Verified the package against the runtime it is bound to.\n  assurance            runtime-bound\n"
    ));
    assert!(human.contains(&format!(
        "package digest       {}\n",
        fixture.package_digest
    )));
    assert!(human.contains("registry id          verify-registry\n"));
    assert!(!human.contains(path(&fixture.runtime_config)));
}

#[test]
fn migration_explain_is_runtime_bound_deterministic_and_listener_free() {
    let occupied = TcpListener::bind("127.0.0.1:0").expect("listener proof binds one local port");
    let fixture = RuntimePackageFixture::production(
        occupied
            .local_addr()
            .expect("listener proof address is available"),
    );
    let arguments = [
        "--format",
        "json",
        "migration",
        "explain",
        "--runtime-config",
        path(&fixture.runtime_config),
    ];
    let first = bregctl(&arguments);
    let second = bregctl(&arguments);

    assert!(first.status.success(), "{first:?}");
    assert!(first.stderr.is_empty());
    assert_eq!(first.stdout, second.stdout, "report output is byte stable");
    let report = json_stdout(&first);
    assert!(report["plan"]["generatedStatementCount"]
        .as_u64()
        .is_some_and(|count| count > 0));
    assert_eq!(
        report,
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport",
            "ok": true,
            "status": "complete",
            "version": registry_platform_buildinfo::DISPLAY_VERSION,
            "diagnostics": [],
            "posture": {"value": "production", "source": "default"},
            "command": "migration explain",
            "assurance": "runtime-bound",
            "packageDigest": fixture.package_digest,
            "plan": {
                "planKind": "initial",
                "hasPredecessor": false,
                "hasPriorBaseline": false,
                "changeCount": 0,
                "changeCounts": {
                    "compatibleAdditive": 0,
                    "dataBackfillRequired": 0,
                    "accessOrDisclosureChange": 0,
                    "destructiveOrIrreversible": 0,
                    "unsupported": 0,
                },
                "generatedStatementCount": report["plan"]["generatedStatementCount"],
                "reviewedMigrations": [],
            }
        })
    );
    let rendered = String::from_utf8(first.stdout).expect("migration JSON is UTF-8");
    for forbidden in [
        PACKAGE_VALUE_CANARY,
        path(&fixture.runtime_config),
        path(&fixture.package),
        "CREATE TABLE",
        "signature",
    ] {
        assert!(!rendered.contains(forbidden));
    }

    let human = bregctl(&[
        "migration",
        "explain",
        "--runtime-config",
        path(&fixture.runtime_config),
    ]);
    assert!(human.status.success(), "{human:?}");
    assert!(human.stderr.is_empty());
    let human = String::from_utf8(human.stdout).expect("migration report is UTF-8");
    assert!(human.starts_with(
        "Explained the migration plan. 0 changes, 0 reviewed migrations.\n  assurance                            runtime-bound\n"
    ));
    assert!(human.contains("plan kind                            initial\n"));
    assert!(human.contains("change count                         0\n"));
    assert!(human.contains("reviewed migration count             0\n"));
    assert!(!human.contains(path(&fixture.runtime_config)));
}

#[test]
fn retired_package_flags_are_refused_as_unknown_arguments() {
    for (command, flag, value) in [
        ("package", "--database-id", "db-1"),
        ("test", "--database-id", "db-1"),
        ("package", "--baseline-runtime-config", "/runtime.yaml"),
        ("test", "--baseline-runtime-config", "/runtime.yaml"),
        ("package", "--signature-threshold", "1"),
        ("package", "--signature-key-id", "key-1"),
        ("package", "--signatures", "/signatures.json"),
    ] {
        for arguments in [
            vec![command, PACKAGE_VALUE_CANARY, flag, value],
            vec![command, PACKAGE_VALUE_CANARY, flag],
        ] {
            let output = bregctl(&arguments);
            assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
            let stderr = String::from_utf8(output.stderr).expect("usage error is UTF-8");
            assert!(
                stderr.contains(&format!("unexpected argument {flag}")),
                "{arguments:?}: {stderr}"
            );
            assert!(!stderr.contains("is removed"), "{arguments:?}: {stderr}");
        }
    }
    let output = bregctl(&[
        "package",
        PACKAGE_VALUE_CANARY,
        "--reviewed-migrations",
        "/review",
        "--test-receipt",
        "/receipt.json",
        "--output",
        "/build",
    ]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("usage error is UTF-8");
    assert!(stderr.contains("--baseline-package"), "{stderr}");
}

#[test]
fn lifecycle_parser_surfaces_are_exact_and_value_free() {
    let help = bregctl(&["--help"]);
    assert!(help.status.success());
    let rendered = String::from_utf8(help.stdout).expect("top-level help is UTF-8");
    for available in ["package", "apply", "verify", "migration", "data", "hook"] {
        assert!(rendered
            .lines()
            .any(|line| line.trim_start().starts_with(available)));
    }

    for arguments in [
        vec!["verify", "--help"],
        vec!["migration", "explain", "--help"],
        vec!["data", "validate", "--help"],
        vec!["data", "import", "--help"],
        vec!["data", "export", "--help"],
    ] {
        let output = bregctl(&arguments);
        assert!(output.status.success(), "{output:?}");
        let help = String::from_utf8(output.stdout).expect("command help is UTF-8");
        if arguments.first() == Some(&"data") {
            assert!(help.contains("--package <ABSOLUTE_DIRECTORY>"));
            assert!(!help.contains("runtime-config"));
            assert!(!help.contains("database"));
        } else {
            assert!(help.contains("--runtime-config <ABSOLUTE_FILE>"));
        }
    }
    let migration_help = bregctl(&["migration", "--help"]);
    let migration_help = String::from_utf8(migration_help.stdout).expect("migration help is UTF-8");
    for available in ["explain", "reconcile"] {
        assert!(migration_help
            .lines()
            .any(|line| line.trim_start().starts_with(available)));
    }
    let reconcile_help = bregctl(&["migration", "reconcile", "--help"]);
    assert!(reconcile_help.status.success(), "{reconcile_help:?}");
    let reconcile_help =
        String::from_utf8(reconcile_help.stdout).expect("migration reconcile help is UTF-8");
    for required in [
        "--runtime-config <ABSOLUTE_FILE>",
        "--package <ABSOLUTE_DIRECTORY>",
        "--operator-reference <REFERENCE>",
        "--apply",
    ] {
        assert!(reconcile_help.contains(required), "{reconcile_help}");
    }
    let package_help = bregctl(&["package", "--help"]);
    let package_help = String::from_utf8(package_help.stdout).expect("package help is UTF-8");
    for required in [
        "--baseline-package <ABSOLUTE_DIRECTORY>",
        "--schema-fingerprint <SHA256>",
        "--test-receipt <ABSOLUTE_FILE>",
        "--output <DIRECTORY>",
        "The package is the promotable unit `bregctl apply` activates",
        "`caseworkctl package` is a different verb",
    ] {
        assert!(package_help.contains(required), "{package_help}");
    }
    for retired in [
        "--database-id",
        "--baseline-runtime-config",
        "--signature-threshold",
        "--signature-key-id",
        "--signatures",
    ] {
        assert!(!package_help.contains(retired), "{package_help}");
    }
    let apply_help = bregctl(&["apply", "--help"]);
    let apply_help = String::from_utf8(apply_help.stdout).expect("apply help is UTF-8");
    for required in [
        "--runtime-config <ABSOLUTE_FILE>",
        "--package <ABSOLUTE_DIRECTORY>",
        "--initial",
        "--backup <BINDING_PATH=BINDING_FILE>",
        "--accept-blocked <COUNT>",
        "--unattended",
    ] {
        assert!(apply_help.contains(required));
    }
    // Each of these is a person's decision, so none goes with an apply that
    // runs with no person present.
    let digest = format!("sha256:{}", "0".repeat(64));
    for decision in [
        &["--initial"][..],
        &["--backup", "migrations/backup.json=/backup.json"],
        &["--accept-blocked", "0"],
    ] {
        let mut arguments = vec![
            "--format",
            "json",
            "apply",
            "--runtime-config",
            "/runtime.yaml",
            "--package",
            "/package",
            "--unattended",
            "--operator-reference",
            "pipeline-run-4711",
            "--expected-digest",
            &digest,
        ];
        arguments.extend(decision);
        let output = bregctl(&arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
        let message = json_stdout(&output)["diagnostics"][0]["message"].to_string();
        assert!(message.contains("conflicting use of"), "{message}");
    }

    for arguments in [
        vec!["--format", "json", "package", PACKAGE_VALUE_CANARY],
        vec![
            "--format",
            "json",
            "apply",
            "--runtime-config",
            PACKAGE_VALUE_CANARY,
        ],
        vec!["--format", "json", "verify"],
        vec![
            "--format",
            "json",
            "verify",
            "--runtime-config",
            PACKAGE_VALUE_CANARY,
            "--package",
            PACKAGE_VALUE_CANARY,
        ],
        vec!["--format", "json", "migration"],
        vec![
            "--format",
            "json",
            "migration",
            "reconcile",
            "--runtime-config",
            PACKAGE_VALUE_CANARY,
        ],
        vec![
            "--format",
            "json",
            "migration",
            "explain",
            "--runtime-config",
            PACKAGE_VALUE_CANARY,
            "--package",
            PACKAGE_VALUE_CANARY,
        ],
        vec!["--format", "json", "data"],
        vec![
            "--format",
            "json",
            "data",
            "validate",
            "--runtime-config",
            PACKAGE_VALUE_CANARY,
        ],
    ] {
        let output = bregctl(&arguments);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stderr.is_empty());
        let rendered = String::from_utf8(output.stdout).expect("usage refusal is UTF-8");
        assert!(!rendered.contains(PACKAGE_VALUE_CANARY));
        assert_eq!(
            serde_json::from_str::<Value>(&rendered).unwrap()["diagnostics"][0]["code"],
            "usage.invalid"
        );
    }
}

/// Nobody watches an apply that runs with no person present, so the command
/// line names the job for the audit journal and the package that is meant.
/// The refusal comes before the runtime file or the package is opened.
#[test]
fn an_unattended_apply_requires_its_operator_reference_and_expected_digest() {
    const CANARY: &str = "pipeline-run-canary-4711";
    const REFERENCE: &str = "--operator-reference <REFERENCE>";
    const DIGEST: &str = "--expected-digest <SHA256_DIGEST>";

    let directory = tempfile::tempdir().expect("temporary directory");
    let runtime = directory.path().join("missing-runtime.yaml");
    let package = directory.path().join("missing-package");
    let digest = format!("sha256:{}", "0".repeat(64));
    let reference = ["--operator-reference", CANARY];
    let expected = ["--expected-digest", digest.as_str()];
    let apply = |format: &str, options: &[&[&str]]| {
        let mut arguments = vec!["--format", format, "apply"];
        arguments.extend(["--runtime-config", path(&runtime)]);
        arguments.extend(["--package", path(&package)]);
        arguments.extend(options.concat());
        bregctl(&arguments)
    };
    let unattended = ["--unattended"];

    for (options, missing) in [
        (vec![&unattended[..], &expected], REFERENCE.to_owned()),
        (vec![&unattended[..], &reference], DIGEST.to_owned()),
        (vec![&unattended[..]], format!("{REFERENCE}, {DIGEST}")),
    ] {
        let machine = apply("json", &options);
        assert_eq!(machine.status.code(), Some(2), "{machine:?}");
        assert!(machine.stderr.is_empty(), "{machine:?}");
        let report = json_stdout(&machine);
        assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
        let message = report["diagnostics"][0]["message"].as_str().unwrap();
        assert_eq!(
            message.lines().next(),
            Some(format!("missing required argument {missing}").as_str())
        );
        assert!(!message.contains(CANARY), "{message}");

        let human = apply("human", &options);
        assert_eq!(human.status.code(), Some(2), "{human:?}");
        let stderr = String::from_utf8(human.stderr).expect("usage error is UTF-8");
        assert!(
            stderr.starts_with(&format!("error: missing required argument {missing}\n")),
            "{stderr}"
        );
        assert!(!stderr.contains(CANARY), "{stderr}");
    }

    // With both, and without the option, the command line is complete: the
    // refusal is about the runtime file, which does not exist.
    for options in [
        vec![&unattended[..], &reference, &expected],
        vec![&reference[..]],
        vec![&expected[..]],
        vec![],
    ] {
        let output = apply("json", &options);
        assert_eq!(output.status.code(), Some(3), "{options:?}: {output:?}");
        assert_eq!(
            json_stdout(&output)["diagnostics"][0]["code"],
            "platform.runtime-config.unavailable"
        );
    }
}

#[test]
fn runtime_bound_package_refusals_are_exact_and_value_free_for_both_commands() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());

    for (prefix, command) in [
        ("verify", vec!["verify"]),
        ("migration.explain", vec!["migration", "explain"]),
    ] {
        let mut arguments = vec!["--format", "json"];
        arguments.extend(command);
        arguments.extend(["--runtime-config", PACKAGE_VALUE_CANARY]);
        assert_inspection_refusal(
            &arguments,
            &format!("{prefix}.runtime-config.path-invalid"),
            "runtime-configuration",
            "correct-runtime-configuration",
            &[PACKAGE_VALUE_CANARY],
        );
    }

    let wrong_pin = fixture.variant(
        PACKAGE_VALUE_CANARY,
        &format!("  root: {}", path(&fixture.package)),
        &format!(
            "  root: {}\n  expectedDigest: sha256:{}",
            path(&fixture.package),
            "0".repeat(64)
        ),
    );
    for (prefix, command) in [
        ("verify", vec!["verify"]),
        ("migration.explain", vec!["migration", "explain"]),
    ] {
        let mut arguments = vec!["--format", "json"];
        arguments.extend(command);
        arguments.extend(["--runtime-config", path(&wrong_pin)]);
        assert_inspection_refusal(
            &arguments,
            &format!("{prefix}.package.integrity-refused"),
            "verified-package",
            "verify-package-integrity",
            &[
                PACKAGE_VALUE_CANARY,
                path(&wrong_pin),
                path(&fixture.package),
            ],
        );
    }
}

#[test]
fn apply_names_both_digests_when_the_active_package_misses_its_pin() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let pinned = format!("sha256:{}", "0".repeat(64));
    let wrong_pin = fixture.variant(
        "wrong-pin",
        &format!("  root: {}", path(&fixture.package)),
        &format!(
            "  root: {}\n  expectedDigest: {pinned}",
            path(&fixture.package)
        ),
    );
    let successor = RuntimePackageFixture::production_with_module(
        "127.0.0.1:1".parse().unwrap(),
        String::from_utf8(package_module_bytes())
            .unwrap()
            .replace(r#""maximumLength":16"#, r#""maximumLength":32"#)
            .into_bytes(),
    );

    let output = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        path(&wrong_pin),
        "--package",
        path(&successor.package),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "apply.package.refused");
    assert_eq!(diagnostic["path"], "package.root");
    assert_eq!(diagnostic["suggestedAction"], "verify-package-integrity");
    assert_eq!(
        diagnostic["message"],
        format!(
            "package.expectedDigest is {pinned} but the package at package.root is {}; deploy the pinned package or update package.expectedDigest",
            fixture.package_digest
        )
    );
    let rendered = String::from_utf8(output.stdout).expect("apply refusal is UTF-8");
    for forbidden in [
        path(&wrong_pin),
        path(&fixture.package),
        path(&successor.package),
        VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
        VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
    ] {
        assert!(!rendered.contains(forbidden));
    }
}

/// `apply` against an unsupported active package reports its recovery path
/// under the active package's own code and path before reaching the database.
/// `plan` reads the
/// database's recorded state before it loads the active package, so its
/// refusals are covered where a database is reachable and by the
/// `lifecycle_failure` unit tests for each route.
fn assert_apply_over_previous_release_active_package_refuses(
    active: &Path,
    code: &str,
    action: &str,
    recovery: &[&str],
) -> String {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let runtime = fixture.variant(
        "previous-release-active",
        &format!("  root: {}", path(&fixture.package)),
        &format!("  root: {}", active.display()),
    );
    let successor = RuntimePackageFixture::production_with_module(
        "127.0.0.1:1".parse().unwrap(),
        String::from_utf8(package_module_bytes())
            .unwrap()
            .replace(r#""maximumLength":16"#, r#""maximumLength":32"#)
            .into_bytes(),
    );

    let output = bregctl(&[
        "--format",
        "json",
        "apply",
        "--runtime-config",
        path(&runtime),
        "--package",
        path(&successor.package),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], code, "{report}");
    assert_eq!(diagnostic["path"], "package.root");
    assert_eq!(diagnostic["suggestedAction"], action);
    let message = diagnostic["message"].as_str().expect("message is text");
    for guidance in recovery {
        assert!(message.contains(guidance), "{message}");
    }
    assert!(!message.contains("--baseline-package"), "{message}");
    message.to_owned()
}

fn historical_package(fixture_name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../registry-breg/tests/fixtures")
        .join(fixture_name)
        .join("package")
        .canonicalize()
        .expect("the historical package directory resolves")
}

fn copy_package(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("copy directory creates");
    for entry in fs::read_dir(from).expect("package directory reads") {
        let entry = entry.expect("package entry reads");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("entry type reads").is_dir() {
            copy_package(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("package file copies");
            set_owner_writable(&target);
        }
    }
}

/// Rewrites the manifest of a copied package, then sums the files again so
/// the copy closes.
fn rewrite_package_manifest(root: &Path, rewrite: impl FnOnce(&mut Value)) {
    let manifest_path = root.join("package.json");
    let mut envelope: Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("manifest reads"))
            .expect("manifest parses");
    rewrite(&mut envelope["manifest"]);
    fs::write(
        &manifest_path,
        canonicalize_json(&envelope).expect("manifest canonicalizes"),
    )
    .expect("manifest writes");
    fs::remove_file(root.join("SHA256SUMS")).expect("sum file removes");
    write_sum_file(
        root,
        None,
        &PackageLimits {
            max_files: 4096,
            max_file_bytes: 64 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_depth: 16,
            max_path_bytes: 512,
        },
        "test package",
    )
    .expect("the rewritten package closes");
}

/// A copy of a historical list-form package with the Record timer feature,
/// as v0.45 and v0.46 wrote it.
fn historical_list_form_package_with_record_timers(fixture_name: &str, parent: &Path) -> PathBuf {
    let root = parent.join(fixture_name);
    copy_package(&historical_package(fixture_name), &root);
    rewrite_package_manifest(&root, |manifest| {
        manifest["engineFeatures"] = json!([
            "statistical_release_store",
            "caller_scoped_idempotency",
            "record_timer_store"
        ]);
    });
    root
}

/// A copy of a package built by this release whose route inventory names each
/// Record type `entityId`, as v0.41.0 and earlier wrote it. Its stored sources
/// and engine features are current, so only its generated files are refused.
fn current_package_naming_entity_id(package: &Path, parent: &Path) -> PathBuf {
    let root = parent.join("entity-id-active");
    copy_package(package, &root);
    let inventory = "inventories/routes.json";
    let mut routes: Value =
        serde_json::from_slice(&fs::read(root.join(inventory)).expect("route inventory reads"))
            .expect("route inventory parses");
    let mut renamed_routes = 0;
    for route in routes["routes"].as_array_mut().expect("routes are listed") {
        if let Some(record_type) = route.as_object_mut().unwrap().remove("recordType") {
            route["entityId"] = record_type;
            renamed_routes += 1;
        }
    }
    assert_ne!(renamed_routes, 0, "the inventory names Record types");
    // The package reader accepts only canonical bytes, so key order follows.
    let renamed = canonicalize_json(&routes).expect("route inventory canonicalizes");
    fs::write(root.join(inventory), &renamed).expect("route inventory writes");
    rewrite_package_manifest(&root, |manifest| {
        let entry = manifest["files"]
            .as_array_mut()
            .expect("manifest lists files")
            .iter_mut()
            .find(|entry| entry["path"] == inventory)
            .expect("manifest lists the route inventory");
        entry["sha256"] = json!(sha256_prefixed(&renamed));
        entry["size"] = json!(renamed.len());
    });
    root
}

#[test]
fn apply_over_a_pre_timer_store_active_package_names_the_release_and_fresh_database_path() {
    assert_apply_over_previous_release_active_package_refuses(
        &historical_package("pre-record-timer-store-package"),
        "apply.package.engine-upgrade-required",
        "correct-package-build",
        &[
            "v0.44.x",
            "v0.45.0",
            registry_breg::package::FRESH_DATABASE_PATH,
        ],
    );
}

#[test]
fn apply_over_a_pre_release_entity_id_active_package_names_the_engine_upgrade() {
    assert_apply_over_previous_release_active_package_refuses(
        &historical_package("entity-id-package"),
        "apply.package.engine-upgrade-required",
        "correct-package-build",
        &["v0.44.x", registry_breg::package::FRESH_DATABASE_PATH],
    );
}

#[test]
fn apply_over_an_active_package_with_list_form_sources_names_the_fresh_database_path() {
    let parent = tempfile::tempdir().expect("temporary directory creates");
    let active = historical_list_form_package_with_record_timers(
        "pre-record-timer-store-package",
        parent.path(),
    );
    let message = assert_apply_over_previous_release_active_package_refuses(
        &active,
        "apply.package.predecessor-sources-refused",
        "correct-package-build",
        &[
            "release line that sealed it",
            "v0.45.x or v0.46.x",
            "v0.47.0",
            registry_breg::package::FRESH_DATABASE_PATH,
        ],
    );
    assert!(!message.contains("v0.52"), "{message}");
}

#[test]
fn apply_over_a_v052_active_package_names_the_alpha_release_line() {
    assert_apply_over_previous_release_active_package_refuses(
        &historical_package("v0.52.0-notification-predecessor"),
        "apply.package.predecessor-unreadable",
        "verify-package-integrity",
        &["v1alpha1", "v0.52.x for packages sealed on that line"],
    );
}

#[test]
fn apply_over_an_active_package_naming_entity_id_names_the_fresh_database_path() {
    let parent = tempfile::tempdir().expect("temporary directory creates");
    let current = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let active = current_package_naming_entity_id(&current.package, parent.path());
    assert_apply_over_previous_release_active_package_refuses(
        &active,
        "apply.package.entity-id-refused",
        "correct-package-build",
        &["v0.41.0", registry_breg::package::FRESH_DATABASE_PATH],
    );
}

/// Run one operator command against a runtime file whose
/// `package.expectedDigest` pins another package than the one at
/// `package.root`, and require the refusal to name both digests under the
/// command's package code before any database is reached.
fn assert_operator_command_names_both_digests_of_a_package_pin_mismatch(
    command: &[&str],
    arguments: &[&str],
    code: &str,
) {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let pinned = format!("sha256:{}", "0".repeat(64));
    let wrong_pin = fixture.variant(
        "wrong-pin",
        &format!("  root: {}", path(&fixture.package)),
        &format!(
            "  root: {}\n  expectedDigest: {pinned}",
            path(&fixture.package)
        ),
    );
    let mut invocation = vec!["--format", "json"];
    invocation.extend_from_slice(command);
    invocation.extend_from_slice(&["--runtime-config", path(&wrong_pin)]);
    invocation.extend_from_slice(arguments);

    let output = bregctl(&invocation);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], code, "{report}");
    assert_eq!(diagnostic["path"], "package");
    assert_tool_diagnostic(diagnostic, "verified-package", "verify-package-integrity");
    assert_eq!(
        diagnostic["message"],
        format!(
            "package.expectedDigest is {pinned} but the package at package.root is {}; deploy the pinned package or update package.expectedDigest",
            fixture.package_digest
        )
    );
    let rendered = String::from_utf8(output.stdout).expect("operator refusal is UTF-8");
    for forbidden in [
        path(&wrong_pin),
        path(&fixture.package),
        VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
        VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
    ] {
        assert!(!rendered.contains(forbidden));
    }
}

#[test]
fn webhook_operations_name_both_digests_when_the_active_package_misses_its_pin() {
    for command in ["list", "drain"] {
        assert_operator_command_names_both_digests_of_a_package_pin_mismatch(
            &["hook", command],
            &[],
            "hook.package.refused",
        );
    }
}

#[test]
fn proposal_retention_names_both_digests_when_the_active_package_misses_its_pin() {
    assert_operator_command_names_both_digests_of_a_package_pin_mismatch(
        &["proposal-retention", "list"],
        &[],
        "proposal-retention.package.refused",
    );
}

#[test]
fn import_authority_names_both_digests_when_the_active_package_misses_its_pin() {
    assert_operator_command_names_both_digests_of_a_package_pin_mismatch(
        &["import-authority", "list"],
        &[],
        "import-authority.package.refused",
    );
}

#[test]
fn evidence_retention_names_both_digests_when_the_active_package_misses_its_pin() {
    assert_retention_pin_mismatch("evidence-retention");
}

#[test]
fn idempotency_retention_names_both_digests_when_the_active_package_misses_its_pin() {
    assert_retention_pin_mismatch("idempotency-retention");
}

fn assert_retention_pin_mismatch(command: &str) {
    for apply in [false, true] {
        let mut arguments = vec!["--before", "2020-01-01T00:00:00Z"];
        if apply {
            arguments.push("--apply");
        }
        assert_operator_command_names_both_digests_of_a_package_pin_mismatch(
            &[command, "erase-expired"],
            &arguments,
            &format!("{command}.package.refused"),
        );
    }
}

#[test]
fn external_projection_operations_name_both_digests_when_the_active_package_misses_its_pin() {
    for (command, apply) in [("inspect", false), ("purge", false), ("purge", true)] {
        let mut arguments = vec!["--projection", "holdings-indexed"];
        if command == "purge" {
            arguments.extend(["--posture", "production"]);
        }
        if apply {
            arguments.push("--apply");
        }
        assert_operator_command_names_both_digests_of_a_package_pin_mismatch(
            &["external-projection", command],
            &arguments,
            "external-projection.package.refused",
        );
    }
}

/// The database prerequisites of `bregctl external-projection` carry the
/// codes `status` and `apply` use for the same failures, never the doctor's
/// unusable-binding warning.
#[test]
fn external_projection_operations_report_database_prerequisites_with_the_shared_codes() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    for (command, apply) in [("inspect", false), ("purge", false), ("purge", true)] {
        let mut arguments = vec![
            "--format",
            "json",
            "external-projection",
            command,
            "--runtime-config",
            path(&fixture.runtime_config),
            "--projection",
            "holdings-indexed",
        ];
        if apply {
            arguments.push("--apply");
        }
        // The runtime file names connection secrets nothing provides.
        let refused = bregctl(&arguments);
        // The secrets name an address nothing listens on.
        let unreachable = Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .env(
                VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
                "postgresql://registry_runtime@127.0.0.1:1/breg",
            )
            .env(
                VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
                "postgresql://registry_migration@127.0.0.1:1/breg",
            )
            .args(&arguments)
            .output()
            .expect("bregctl starts");
        for (output, exit, code) in [
            (
                &refused,
                1,
                "external-projection.database-configuration.refused",
            ),
            (&unreachable, 3, "external-projection.database.unavailable"),
        ] {
            assert_eq!(output.status.code(), Some(exit), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            let report = json_stdout(output);
            assert_eq!(report["ok"], false);
            assert_eq!(report["command"], format!("external-projection {command}"));
            assert_eq!(report["diagnostics"].as_array().unwrap().len(), 1);
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(diagnostic["code"], code);
            assert_eq!(diagnostic["path"], "database");
            assert_tool_diagnostic(
                diagnostic,
                "database-migration",
                "verify-migration-authority",
            );
            let rendered = String::from_utf8_lossy(&output.stdout);
            for forbidden in [
                path(&fixture.runtime_config),
                path(&fixture.package),
                VERIFY_RUNTIME_DATABASE_SECRET_CANARY,
                VERIFY_MIGRATION_DATABASE_SECRET_CANARY,
                "127.0.0.1",
            ] {
                assert!(!rendered.contains(forbidden), "{rendered}");
            }
        }
    }
}

#[test]
fn canonical_package_tampering_is_refused_without_rendering_package_values() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let manifest = fixture.package.join("package.json");
    let mut bytes = fs::read(&manifest).expect("package manifest reads");
    bytes.push(b'\n');
    set_owner_writable(&manifest);
    fs::write(&manifest, bytes).expect("package manifest tampers");
    set_owner_read_only(&manifest);

    for (prefix, command) in [
        ("verify", vec!["verify"]),
        ("migration.explain", vec!["migration", "explain"]),
    ] {
        let mut arguments = vec!["--format", "json"];
        arguments.extend(command);
        arguments.extend(["--runtime-config", path(&fixture.runtime_config)]);
        assert_inspection_refusal(
            &arguments,
            &format!("{prefix}.package.integrity-refused"),
            "verified-package",
            "verify-package-integrity",
            &[
                PACKAGE_VALUE_CANARY,
                path(&fixture.runtime_config),
                path(&fixture.package),
            ],
        );
    }
}

#[test]
fn a_directory_without_the_shared_envelope_is_refused_as_not_a_package() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    strip_shared_package_envelope(&fixture.package);

    for (prefix, command) in [
        ("verify", vec!["verify"]),
        ("migration.explain", vec!["migration", "explain"]),
    ] {
        let mut arguments = vec!["--format", "json"];
        arguments.extend(command);
        arguments.extend(["--runtime-config", path(&fixture.runtime_config)]);
        assert_inspection_refusal(
            &arguments,
            &format!("{prefix}.package.integrity-refused"),
            "verified-package",
            "verify-package-integrity",
            &[path(&fixture.runtime_config), path(&fixture.package)],
        );
        let report = json_stdout(&bregctl(&arguments));
        let message = report["diagnostics"][0]["message"]
            .as_str()
            .expect("refusal message is a string");
        assert!(message.contains("SHA256SUMS"), "{message}");
        assert!(message.contains("bregctl package"), "{message}");
    }
}

#[cfg(unix)]
#[test]
fn unsafe_package_permissions_are_refused_without_rendering_paths() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let manifest = fixture.package.join("package.json");
    set_group_writable(&manifest);
    for (prefix, command) in [
        ("verify", vec!["verify"]),
        ("migration.explain", vec!["migration", "explain"]),
    ] {
        let mut arguments = vec!["--format", "json"];
        arguments.extend(command);
        arguments.extend(["--runtime-config", path(&fixture.runtime_config)]);
        assert_inspection_refusal(
            &arguments,
            &format!("{prefix}.package.permissions-refused"),
            "verified-package",
            "verify-package-permissions",
            &[path(&fixture.runtime_config), path(&fixture.package)],
        );
    }
}

#[test]
fn unknown_source_is_refused_without_echoing_source_values() {
    const SOURCE_VALUE_CANARY: &str = "bregctl-source-value-canary";

    let project = TestProject::asset_fixture();
    let mut source: Value = serde_norway::from_slice(asset_fixture()).unwrap();
    source["unexpectedSetting"] = json!(SOURCE_VALUE_CANARY);
    fs::write(
        project.path().join("registry.yaml"),
        serde_json::to_vec_pretty(&source).unwrap(),
    )
    .expect("unknown source is written");

    let output = bregctl(&[
        "--format",
        "json",
        "check",
        project.path().to_str().expect("path is UTF-8"),
    ]);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stdout).contains(SOURCE_VALUE_CANARY));
    let report = json_stdout(&output);
    assert_eq!(report["diagnostics"][0]["code"], "config.unknown-key");
    assert_eq!(report["diagnostics"][0]["path"], "/unexpectedSetting");
    assert!(report["diagnostics"][0]["source"]["line"]
        .as_u64()
        .is_some());
    assert_check_diagnostic(&report["diagnostics"][0], Some("BRegProject"));
}

#[test]
fn json_usage_errors_are_machine_readable_and_value_free() {
    const ARGUMENT_CANARY: &str = "bregctl-argument-canary";

    let output = bregctl(&["--format", "json", "check", ARGUMENT_CANARY, "--unknown"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stdout).contains(ARGUMENT_CANARY));
    let report = json_stdout(&output);
    assert_eq!(report["command"], "usage");
    assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .expect("usage message is a string");
    assert!(message.contains("--unknown"), "{message}");
    assert!(!message.contains('\u{1b}'), "{message}");
    assert_tool_diagnostic(
        &report["diagnostics"][0],
        "command-arguments",
        "correct-command-usage",
    );
}

#[test]
fn usage_errors_never_repeat_a_rejected_operator_reference() {
    const REFERENCE_CANARY: &str = "bregctl-operator-reference-canary";
    let attached = format!("--operator-reference={REFERENCE_CANARY}");
    let option_shaped = format!("--{REFERENCE_CANARY}");

    for arguments in [
        // A command that takes no operator reference refuses the attached value.
        vec!["check", "/project", attached.as_str()],
        // A value shaped like a long option is refused as an unknown argument.
        vec![
            "apply",
            "--package",
            "/package",
            "--operator-reference",
            option_shaped.as_str(),
        ],
        // An unquoted reference whose second word is shaped like a long option.
        vec![
            "apply",
            "--package",
            "/package",
            "--operator-reference",
            "change",
            option_shaped.as_str(),
        ],
        // An unquoted reference of two words leaves the second one unexpected.
        vec![
            "apply",
            "--package",
            "/package",
            "--operator-reference",
            "change",
            REFERENCE_CANARY,
        ],
    ] {
        for machine in [false, true] {
            let mut invocation = Vec::new();
            if machine {
                invocation.extend(["--format", "json"]);
            }
            invocation.extend(arguments.iter().copied());
            let output = bregctl(&invocation);

            assert_eq!(output.status.code(), Some(2), "{invocation:?}: {output:?}");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !stdout.contains(REFERENCE_CANARY) && !stderr.contains(REFERENCE_CANARY),
                "{invocation:?} repeated the operator reference: {stdout}{stderr}"
            );
            let rendered = if machine {
                assert!(output.stderr.is_empty(), "{stderr}");
                let report = json_stdout(&output);
                assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
                report["diagnostics"][0]["message"]
                    .as_str()
                    .expect("usage message is a string")
                    .to_owned()
            } else {
                assert!(output.stdout.is_empty(), "{stdout}");
                stderr.into_owned()
            };
            assert!(rendered.contains("unexpected argument"), "{rendered}");
        }
    }
}

#[test]
fn human_usage_errors_name_the_offending_argument() {
    let unknown_flag = bregctl(&["check", "--unknwon"]);

    assert_eq!(unknown_flag.status.code(), Some(2));
    assert!(unknown_flag.stdout.is_empty());
    let rendered = String::from_utf8_lossy(&unknown_flag.stderr).into_owned();
    assert!(rendered.contains("--unknwon"), "{rendered}");

    let missing_argument = bregctl(&["check"]);

    assert_eq!(missing_argument.status.code(), Some(2));
    assert!(missing_argument.stdout.is_empty());
    let rendered = String::from_utf8_lossy(&missing_argument.stderr).into_owned();
    assert!(
        rendered.contains("<PROJECT|--package <DIRECTORY>|--file <FILE>>"),
        "{rendered}"
    );
}

#[test]
fn data_validate_uses_a_closed_package_plan_and_value_free_usage() {
    const DATA_CANARY: &str = "bregctl-data-value-canary";

    let (directory, package) = data_package_fixture();
    let input = directory.path().join("input.jsonl");
    let input_bytes = r#"{"operation":"create","data":{"code":"AA"}}"#.to_owned() + "\n";
    fs::write(&input, &input_bytes).expect("data input writes");

    let output = bregctl(&[
        "--format",
        "json",
        "data",
        "validate",
        "--package",
        path(&package),
        "--record-type",
        "record",
        "--profile",
        "operator",
        "--operation",
        "create",
        "--input",
        path(&input),
    ]);

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("AA"));
    let report = json_stdout(&output);
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "data validate");
    assert_eq!(report["recordType"], "record");
    assert_eq!(report["profileId"], "operator");
    assert_eq!(report["operation"], "create");
    assert_eq!(report["itemCount"], 1);
    assert_eq!(report["chunkCount"], 1);
    // The digest an operator pins with `import-authority open --input-sha256`.
    assert_eq!(
        report["inputDigest"],
        hex(Sha256::digest(input_bytes.as_bytes()).as_slice())
    );

    let refused = bregctl(&[
        "--format",
        "json",
        "data",
        "validate",
        "--runtime-config",
        DATA_CANARY,
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stderr.is_empty());
    let rendered = String::from_utf8(refused.stdout).expect("usage response is UTF-8");
    assert!(!rendered.contains(DATA_CANARY));
    assert_eq!(
        serde_json::from_str::<Value>(&rendered).unwrap()["diagnostics"][0]["code"],
        "usage.invalid"
    );
}

#[test]
fn data_export_prints_the_reader_diagnostics_for_a_checkpoint_an_earlier_bregctl_wrote() {
    let (directory, package) = data_package_fixture();
    let token = directory.path().join("access-token");
    fs::write(&token, "data-token-canary\n").expect("token writes");
    let output_file = directory.path().join("records.jsonl");
    fs::write(&output_file, b"").expect("export output writes");
    let checkpoint = directory.path().join("records.checkpoint.json");
    fs::write(
        &checkpoint,
        br#"{"apiVersion":"registry.registrystack.org/v1alpha1","kind":"RegistryDataExportCheckpoint"}"#,
    )
    .expect("earlier checkpoint writes");
    let export = |format: &[&str]| {
        let mut arguments = format.to_vec();
        arguments.extend([
            "data",
            "export",
            "--package",
            path(&package),
            "--breg-url",
            "http://127.0.0.1:1",
            "--access-token-file",
            path(&token),
            "--record-type",
            "record",
            "--profile",
            "operator",
            "--field",
            "code",
            "--output",
            path(&output_file),
            "--checkpoint",
            path(&checkpoint),
        ]);
        bregctl(&arguments)
    };

    let output = export(&["--format", "json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "data export");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
    let wrong_kind = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == "config.wrong-kind")
        .expect("the earlier kind is refused");
    assert_eq!(wrong_kind["source"]["file"], path(&checkpoint));
    assert_eq!(wrong_kind["source"]["line"], 1);

    let output = export(&[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    let rendered = String::from_utf8(output.stderr).expect("refusal is UTF-8");
    assert!(
        rendered.starts_with("bregctl data export refused the data export checkpoint.\n"),
        "{rendered}"
    );
    assert!(rendered.contains("config.wrong-kind"), "{rendered}");
    assert!(!rendered.contains("data-token-canary"));
}

#[cfg(unix)]
#[test]
fn generation_refuses_a_broken_symlink_destination_without_publishing_output() {
    use std::os::unix::fs::symlink;

    let project = TestProject::asset_fixture();
    let destination = project.path().join("linked-output");
    symlink("not-present", &destination).expect("broken output symlink is created");
    let output = bregctl(&[
        "--format",
        "json",
        "generate",
        "openapi",
        project.path().to_str().expect("path is UTF-8"),
        "--output",
        destination.to_str().expect("path is UTF-8"),
    ]);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let report = json_stdout(&output);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "output.destination.invalid"
    );
    assert_tool_diagnostic(
        &report["diagnostics"][0],
        "generated-artifacts",
        "retry-artifact-generation",
    );
    assert!(fs::symlink_metadata(destination)
        .expect("symlink remains intact")
        .file_type()
        .is_symlink());
}

fn package_project_bytes(module_digest: &str) -> Vec<u8> {
    format!(
        r#"{{"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"verify-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://package.example.test"}},"package":{{"sourceRevision":"{PACKAGE_SOURCE_REVISION}"}},"datasets":{{"verify-registry": {{}}}},"manifestProjection":{{"accessProfile":"reader","classificationCeiling":"restricted","catalog":{{"baseUrl":"https://package.example.test","title":"Verify Registry Catalog","publisher":{{"id":"verify-registry-authority","name":"Verify Publisher"}}}},"authorities":[{{"id":"verify-registry-authority","name":"Verify Publisher"}}],"publicServices":[{{"id":"verify-registry-service","title":"Verify Registry Catalog","competentAuthority":"verify-registry-authority"}}],"datasets":[{{"id":"verify-registry","title":"Verify Registry Dataset","owner":"Verify Publisher","status":"active"}}],"dataServices":[{{"id":"verify-registry-data-service","title":"Verify Registry Catalog","endpointUrl":"https://package.example.test","servesDatasets":["verify-registry"]}}]}},"modules":{{"core":{{"version":"1","digest":"{module_digest}"}}}}}}"#
    )
    .into_bytes()
}

fn modular_project_without_locks() -> &'static [u8] {
    br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: modular-lock-fixture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://modular-lock-fixture.example.test
datasets:
  test-dataset: {}
"#
}

fn modular_project_extra_module() -> &'static [u8] {
    br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: extra
version: "1"
recordTypes:
  extra-record:
    primaryDataset: test-dataset
    route: extra-records
    mutationMode: create-only
    fields:
      - id: code
        type: string
        maximumLength: 16
        classification: internal
    accessProfiles:
      reader:
        requiredScopes: unrestricted
        rowBoundaries: unrestricted
        principalClaim: principal
        operations: [get, list]
        readableFields: [code]
"#
}

fn modular_project_module() -> &'static [u8] {
    br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: core
version: "1"
recordTypes:
  record:
    primaryDataset: test-dataset
    route: records
    mutationMode: create-only
    fields:
      - id: code
        type: string
        maximumLength: 16
        classification: internal
    accessProfiles:
      reader:
        requiredScopes: unrestricted
        rowBoundaries: unrestricted
        principalClaim: principal
        operations: [get, list]
        readableFields: [code]
"#
}

fn package_module_bytes() -> Vec<u8> {
    br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{"record": {"primaryDataset":"verify-registry","route":"records","mutationMode":"create-only","fields":[{"id":"code","type":"string","maximumLength":16,"classification":"internal"}],"accessProfiles":{"reader": {"principalClaim":"principal","operations":["get","list"],"readableFields":["code"], "requiredScopes":"unrestricted","rowBoundaries":"unrestricted"}}}}}"#
        .to_vec()
}

fn encrypted_package_module_bytes() -> Vec<u8> {
    br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{"record": {"primaryDataset":"verify-registry","route":"records","mutationMode":"create-only","fields":[{"id":"code","type":"string","maximumLength":16,"classification":"restricted","encrypted":true}],"accessProfiles":{"reader": {"principalClaim":"principal","operations":["get","list"],"readableFields":["code"], "requiredScopes":"unrestricted","rowBoundaries":"unrestricted"}}}}}"#
        .to_vec()
}

fn data_package_fixture() -> (TestProject, PathBuf) {
    let module_bytes = br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{"record": {"primaryDataset":"data-registry","route":"records","mutationMode":"create-only","batch":{"maximumItems":2,"maximumBytes":400},"fields":[{"id":"code","type":"string","minimumLength":2,"maximumLength":16,"required":true,"classification":"internal"}],"accessProfiles":{"operator": {"principalClaim":"principal","operations":["create","batch","list"],"readableFields":["code"],"writableFields":["code"],"allowDataExport":true, "requiredScopes":["records:write"],"rowBoundaries":"unrestricted"}}}}}"#.to_vec();
    let module = parse_module_json(&module_bytes).expect("data module parses");
    let module_digest = module_digest(&module);
    let project = TestProject::from_registry_source(
        format!(
            r#"{{"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"data-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://data.example.test"}},"package":{{"sourceRevision":"data-source"}},"datasets":{{"data-registry": {{}}}},"manifestProjection":{{"accessProfile":"operator","classificationCeiling":"restricted","catalog":{{"baseUrl":"https://data.example.test","title":"Data Registry Catalog","publisher":{{"id":"data-registry-authority","name":"Data Publisher"}}}},"authorities":[{{"id":"data-registry-authority","name":"Data Publisher"}}],"publicServices":[{{"id":"data-registry-service","title":"Data Registry Catalog","competentAuthority":"data-registry-authority"}}],"datasets":[{{"id":"data-registry","title":"Data Registry Dataset","owner":"Data Publisher","status":"active"}}],"dataServices":[{{"id":"data-registry-data-service","title":"Data Registry Catalog","endpointUrl":"https://data.example.test","servesDatasets":["data-registry"]}}]}},"modules":{{"core":{{"version":"1","digest":"{module_digest}"}}}}}}"#
        )
        .as_bytes(),
    );
    let package = project.path().join("data-package");
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "data-source".to_owned(),
        schema_fingerprint:
            "sha256:3333333333333333333333333333333333333333333333333333333333333333".to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: fs::read(project.path().join("registry.yaml")).expect("data project reads"),
        },
        modules: vec![PackageModuleSource {
            id: "core".to_owned(),
            path: "source/modules/core/module.yaml".to_owned(),
            bytes: module_bytes,
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: DATA_FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .expect("data package prepares");
    validate_fixture_journeys(DATA_FIXTURE_JOURNEYS, prepared.registry())
        .expect("data fixture journeys resolve against the packaged registry");
    prepared
        .publish_to_directory(&package)
        .expect("data package publishes");
    (project, package)
}

fn write_runtime_config(parent: &Path, package: &Path, bind: SocketAddr) -> PathBuf {
    let secret_root = parent.join("secrets");
    fs::create_dir_all(&secret_root).expect("secret root creates");
    let path = parent.join("runtime.yaml");
    let audit_path = secret_root
        .with_file_name("audit")
        .join("audit.jsonl")
        .display()
        .to_string();
    fs::write(
        &path,
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: {bind}
  tlsTermination: loopback-plaintext
identity:
  environment: production
  instanceId: {PACKAGE_INSTANCE}
  databaseId: {PACKAGE_DATABASE}

secretProviders:
  environment: {{}}
  file:
    root: {secret_root}
database:
  runtimeUrlRef: secret:env/{VERIFY_RUNTIME_DATABASE_SECRET_CANARY}
  migrationUrlRef: secret:env/{VERIFY_MIGRATION_DATABASE_SECRET_CANARY}
  pool:
    maximumConnections: 1
    waitTimeoutMilliseconds: 1000
    createTimeoutMilliseconds: 1000
    recycleTimeoutMilliseconds: 1000
  roles:
    migration: registry_migration
    runtime: registry_runtime
package:
  root: {package}
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://oidc-is-not-opened.invalid
        audience: urn:breg:verify
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [verify-client]
        maximumTokenLifetimeSeconds: 300
        leewayMilliseconds: 60000
        jwksCache:
          cacheTtlSeconds: 600
          negativeCacheTtlSeconds: 60
          refreshCooldownSeconds: 30
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 1
          outageToleranceSeconds: 900
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit:
  hashKeyRef: secret:file/{PACKAGE_VALUE_CANARY}
  path: {audit_path}
  retentionDays: 90
cursor:
  secretRef: secret:file/{PACKAGE_VALUE_CANARY}
  maximumAgeSeconds: 300
operationalTimeouts:
  httpRequestMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
  recordLockMilliseconds: 5000
  migrationLockMilliseconds: 30000
  migrationStatementMilliseconds: 60000
"#,
            secret_root = secret_root.display(),
            package = package.display(),
        ),
    )
    .expect("runtime configuration writes");
    path
}

fn test_runtime_config(project: &TestProject) -> PathBuf {
    let package_root = project.path().join("runtime-package-root");
    fs::create_dir(&package_root).expect("runtime package root creates");
    write_runtime_config(
        project.path(),
        &package_root,
        "127.0.0.1:1".parse().expect("loopback address parses"),
    )
}

fn credential_source(credential: &str) -> String {
    format!(
        r#"apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings:
  - journeyId: package-record-list
    stepId: list-records
    credential:
      {credential}"#
    )
}

fn write_test_secret(project: &TestProject, name: &str, bytes: &[u8]) {
    let path = project.path().join("secrets").join(name);
    fs::write(&path, bytes).expect("test secret writes");
    set_owner_read_only(&path);
}

fn assert_schema_test_refusal(
    output: Output,
    expected_exit: i32,
    expected_code: &str,
    artifact: &str,
    action: &str,
    receipt: &Path,
    forbidden: &[&str],
) {
    assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");
    assert!(output.stderr.is_empty());
    assert!(!receipt.exists(), "receipt was not published on refusal");
    let rendered = String::from_utf8(output.stdout).expect("refusal JSON is UTF-8");
    for canary in forbidden {
        assert!(!rendered.contains(canary), "refusal leaked {canary}");
    }
    let report: Value = serde_json::from_str(&rendered).expect("refusal JSON parses");
    assert_eq!(report["command"], "test");
    assert_eq!(
        report["status"],
        match expected_exit {
            1 => "domain-refusal",
            3 => "operational-failure",
            exit => panic!("unsupported refusal exit in test helper: {exit}"),
        }
    );
    assert_eq!(report["diagnostics"][0]["code"], expected_code);
    assert_tool_diagnostic(&report["diagnostics"][0], artifact, action);
}

/// A refused credentials file is reported in the reader's diagnostic shape,
/// naming the file as given and never a value it holds (CFG-SEC-3).
fn assert_credentials_document_refusal(
    output: Output,
    credentials: &Path,
    expected_code: &str,
    expected_pointer: &str,
    receipt: &Path,
    forbidden: &[&str],
) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty());
    assert!(!receipt.exists(), "receipt was not published on refusal");
    let rendered = String::from_utf8(output.stdout).expect("refusal JSON is UTF-8");
    for canary in forbidden {
        assert!(!rendered.contains(canary), "refusal leaked {canary}");
    }
    let report: Value = serde_json::from_str(&rendered).expect("refusal JSON parses");
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "test");
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("refusal diagnostics are a list");
    assert!(
        diagnostics.iter().any(|diagnostic| {
            diagnostic["code"] == expected_code && diagnostic["path"] == expected_pointer
        }),
        "{rendered}"
    );
    for diagnostic in diagnostics {
        assert_eq!(diagnostic["artifact"], "BRegSchemaTestCredentials");
        assert_eq!(diagnostic["source"]["file"], path(credentials));
        assert!(diagnostic["source"]["line"].is_u64(), "{rendered}");
        assert!(
            diagnostic["suggestedAction"]
                .as_str()
                .is_some_and(|action| !action.is_empty()),
            "{rendered}"
        );
    }
}

fn assert_inspection_refusal(
    arguments: &[&str],
    expected_code: &str,
    artifact: &str,
    action: &str,
    forbidden: &[&str],
) {
    let output = bregctl(arguments);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty());
    let rendered = String::from_utf8(output.stdout).expect("refusal JSON is UTF-8");
    for canary in forbidden {
        assert!(!rendered.contains(canary), "refusal leaked {canary}");
    }
    let report: Value = serde_json::from_str(&rendered).expect("refusal JSON parses");
    assert_eq!(report["diagnostics"][0]["code"], expected_code);
    assert_tool_diagnostic(&report["diagnostics"][0], artifact, action);
}

fn assert_filter_example(operation: &Value, api_name: &str, example: &str) {
    let field = operation["filterable"]
        .as_array()
        .expect("filterable is an array")
        .iter()
        .find(|field| field["apiName"] == api_name)
        .unwrap_or_else(|| panic!("{api_name} filter field is present"));
    assert!(field["examples"]
        .as_array()
        .expect("examples is an array")
        .iter()
        .any(|candidate| candidate == example));
}

fn path(path: &Path) -> &str {
    path.to_str().expect("test path is UTF-8")
}

fn strip_shared_package_envelope(root: &Path) {
    fs::remove_file(root.join("SHA256SUMS")).expect("shared package checksum file removes");
    let revision = root.join("REVISION");
    if revision.exists() {
        fs::remove_file(revision).expect("shared package revision file removes");
    }
}

#[cfg(unix)]
fn set_owner_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("test package file becomes owner-writable");
}

#[cfg(not(unix))]
fn set_owner_writable(_path: &Path) {}

#[cfg(unix)]
fn set_owner_read_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, fs::Permissions::from_mode(0o400))
        .expect("test package file becomes read-only");
}

#[cfg(not(unix))]
fn set_owner_read_only(_path: &Path) {}

#[cfg(unix)]
fn set_group_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .expect("test package file becomes group-writable");
}

fn hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;

        write!(&mut encoded, "{byte:02x}").expect("hex writes to String");
    }
    encoded
}

fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    collect_tree(root, root, &mut files);
    files
}

fn collect_tree(root: &Path, directory: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
    for entry in fs::read_dir(directory).expect("directory is readable") {
        let entry = entry.expect("directory entry is readable");
        let path = entry.path();
        if path.is_dir() {
            collect_tree(root, &path, files);
        } else {
            files.insert(
                path.strip_prefix(root)
                    .expect("generated path is under root")
                    .to_str()
                    .expect("generated path is UTF-8")
                    .replace(std::path::MAIN_SEPARATOR, "/"),
                fs::read(&path).expect("generated artifact is readable"),
            );
        }
    }
}

#[test]
fn runtime_bound_inspections_render_development_findings() {
    let fixture = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let scratch = tempfile::tempdir().unwrap();
    let runtime = scratch.path().join("runtime.yaml");
    let content = fs::read_to_string(&fixture.runtime_config).unwrap();
    let development = content.replace(
        "audit:\n",
        "audit:\n  hashKeyCustody: development-generated\n",
    );
    assert_ne!(development, content);
    fs::write(&runtime, development).unwrap();
    let project = packaging_project();
    for command in [
        &["verify"][..],
        &["migration", "explain"][..],
        &["diff", path(project.path())][..],
    ] {
        let mut args = vec!["--format", "json"];
        args.extend_from_slice(command);
        args.extend_from_slice(&[
            "--runtime-config",
            path(&runtime),
            "--posture",
            "development",
        ]);
        let output = bregctl(&args);
        assert!(output.status.success(), "{output:?}");
        let report = json_stdout(&output);
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| {
                    item["code"] == "platform.posture.generated-audit-key"
                        && item["path"] == "/audit/hashKeyCustody"
                }),
            "{report}"
        );
        let human = bregctl(&args[2..]);
        assert!(human.status.success(), "{human:?}");
        assert!(String::from_utf8_lossy(&human.stdout).contains("/audit/hashKeyCustody"));
    }

    let identity_project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/fixtures/generic-operator-workflows");
    for (artifact_kind, source) in [
        ("external-source-facts", project.path()),
        ("identity-facts", identity_project.as_path()),
    ] {
        for format in ["json", "human"] {
            let artifact = scratch
                .path()
                .join(format!("{artifact_kind}-{format}.json"));
            let output = bregctl(&[
                "--format",
                format,
                "generate",
                artifact_kind,
                path(source),
                "--output",
                path(&artifact),
                "--runtime-config",
                path(&runtime),
                "--posture",
                "development",
            ]);
            assert!(output.status.success(), "{output:?}");
            assert!(artifact.is_file());
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(
                stdout.contains("platform.posture.generated-audit-key"),
                "{stdout}"
            );
            assert!(stdout.contains("/audit/hashKeyCustody"), "{stdout}");
        }
    }
}

#[test]
fn runtime_operators_preserve_all_production_posture_refusals() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = scratch.path().join("runtime.yaml");
    let content = fs::read_to_string(minimal_example().join("runtime.example.yaml")).unwrap();
    let content = content.replace(
        "audit:\n",
        "audit:\n  hashKeyCustody: development-generated\n",
    );
    fs::write(&runtime, format!("{content}\nfieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/dek\n")).unwrap();
    for command in [
        &["hook", "drain"][..],
        &[
            "hook",
            "replay",
            "--event-id",
            "00000000-0000-4000-8000-000000000001",
            "--delivery-id",
            "delivery",
            "--expected-generation",
            "1",
        ][..],
        &[
            "hook",
            "discard",
            "--event-id",
            "00000000-0000-4000-8000-000000000001",
            "--delivery-id",
            "delivery",
            "--expected-generation",
            "1",
        ][..],
        &["hook", "list"][..],
        &["proposal-retention", "list"][..],
        &[
            "idempotency-retention",
            "erase-expired",
            "--before",
            "2020-01-01T00:00:00Z",
        ][..],
    ] {
        let mut args = vec!["--format", "json"];
        args.extend_from_slice(command);
        args.extend_from_slice(&["--runtime-config", path(&runtime)]);
        let output = bregctl(&args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report = json_stdout(&output);
        let diagnostics = report["diagnostics"].as_array().unwrap();
        for (code, pointer) in [
            (
                "platform.posture.generated-audit-key",
                "/audit/hashKeyCustody",
            ),
            (
                "breg.posture.local-key-custody",
                "/fieldEncryption/provider",
            ),
        ] {
            let diagnostic = diagnostics
                .iter()
                .find(|item| item["code"] == code)
                .unwrap_or_else(|| panic!("{code}: {report}"));
            assert_eq!(diagnostic["path"], pointer, "{report}");
        }
    }
}

#[cfg(unix)]
#[test]
fn direct_predecessor_reads_follow_the_declared_posture() {
    use std::os::unix::fs::PermissionsExt;
    let project = packaging_project();
    let baseline = RuntimePackageFixture::production("127.0.0.1:1".parse().unwrap());
    let manifest = baseline.package.join("package.json");
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o664)).unwrap();
    let output = project.path().join("build");
    let receipt = project.path().join("receipt.json");
    let prepared = prepare_packaging_candidate(
        &project,
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    );
    fs::write(
        &receipt,
        schema_test_receipt_bytes(&prepared, &["package-record-list"]),
    )
    .unwrap();
    for (posture, code) in [
        ("production", "package.baseline.permissions-refused"),
        ("development", "package.test-receipt.candidate-mismatch"),
    ] {
        let result = bregctl(&[
            "--format",
            "json",
            "package",
            path(project.path()),
            "--baseline-package",
            path(&baseline.package),
            "--output",
            path(&output),
            "--test-receipt",
            path(&receipt),
            "--posture",
            posture,
        ]);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let report = json_stdout(&result);
        assert_eq!(report["diagnostics"][0]["code"], code, "{report}");
        assert!(!output.exists());
    }

    for (command, arguments) in [
        (
            &["test"][..],
            vec!["--credentials", path(&receipt), "--output", path(&output)],
        ),
        (
            &["migration", "draft"][..],
            vec![
                "--module",
                "core",
                "--id",
                "posture",
                "--output",
                path(&output),
            ],
        ),
    ] {
        let mut args = vec!["--format", "json"];
        args.extend_from_slice(command);
        args.extend([
            path(project.path()),
            "--baseline-package",
            path(&baseline.package),
            "--runtime-config",
            path(&baseline.runtime_config),
            "--posture",
            "production",
        ]);
        args.extend(arguments);
        let refused = bregctl(&args);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        let report = json_stdout(&refused);
        assert_eq!(
            report["diagnostics"][0]["code"], "package.baseline.permissions-refused",
            "{report}"
        );
        assert!(!output.exists());
    }
}

#[test]
fn check_places_lookup_permission_errors_at_exact_authored_pointers_lines_and_columns() {
    let project_yaml = |profiles: &str| {
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {{id: lookup-check-fixture, version: "1", defaultLanguage: en, canonicalBaseIri: https://lookup-check-fixture.example.test}}
package: {{sourceRevision: lookup-check-rev}}
datasets: {{test-dataset: {{}}}}
recordTypes:
  entry:
    primaryDataset: test-dataset
    route: entries
    mutationMode: mutable
    classification: internal
    fields:
      - {{id: code, type: string, maximumLength: 32, classification: internal}}
      - {{id: district, type: string, maximumLength: 32, classification: internal}}
    constraints: [{{type: unique, fields: [code]}}]
    lookups:
      - {{id: by-code, fields: [code]}}
      - {{id: by-code-and-district, fields: [code, district]}}
accessProfiles:
  writer:
    principalClaim: registry_principal
    requiredScopes: [entry:write]
    requiredPurposes: [administration]
    permissions:
      records:
        - {{recordType: entry, operations: [create], writableFields: [code, district], rowBoundaries: unrestricted}}
{profiles}"#
        )
    };
    let profile_yaml = |id: &str, operations: &str, extra: &str| {
        format!(
            r#"  {id}:
    principalClaim: registry_principal
    requiredScopes: [entry:read]
    requiredPurposes: [administration]
    permissions:
      records:
        - recordType: entry
          operations: [{operations}]
          rowBoundaries: unrestricted
{extra}"#
        )
    };

    // Valid controls: request, verified-claim, and intentional unreadable lookup
    // fields (omitted readableFields) all pass --deny-warnings with 0 diagnostics.
    for extra in [
        "          readableFields: [code, district]\n          lookups: [{selector: by-code, valueOrigin: request}]\n",
        "          readableFields: [code, district]\n          lookups: [{selector: by-code-and-district, valueOrigin: verified-claim, claimMapping: {code: caller_code, district: caller_district}}]\n",
        "          lookups: [{selector: by-code, valueOrigin: request}]\n",
    ] {
        let source = project_yaml(&profile_yaml("reader", "lookup", extra));
        let project = TestProject::from_registry_source(source.as_bytes());
        let output = bregctl(&["--format", "json", "check", path(project.path()), "--deny-warnings"]);
        assert!(output.status.success(), "{output:?}\n{source}");
        assert_eq!(json_stdout(&output)["diagnostics"], json!([]));
    }

    let invalid_yaml = project_yaml(
        &[
            profile_yaml("empty-grant", "lookup", "          readableFields: [code]\n          lookups: []\n"),
            profile_yaml("omitted-grant", "lookup", "          readableFields: [code]\n"),
            profile_yaml(
                "no-lookup-op",
                "get",
                "          readableFields: [code]\n          lookups: [{selector: by-code, valueOrigin: request}]\n",
            ),
            profile_yaml(
                "bad-entries",
                "lookup",
                "          readableFields: [code, district]\n          lookups:\n            - {selector: by-code, valueOrigin: request}\n            - {selector: by-code, valueOrigin: request}\n            - {selector: missing-selector, valueOrigin: request}\n            - {selector: by-code, valueOrigin: request, claimMapping: {code: caller_code}}\n            - {selector: by-code-and-district, valueOrigin: verified-claim, claimMapping: {code: caller_code}}\n            - {selector: by-code, valueOrigin: verified-claim}\n",
            ),
        ]
        .concat(),
    );
    let doc = registry_breg::contract::read_project_yaml("registry.yaml", invalid_yaml.as_bytes())
        .expect("project YAML parses")
        .document;
    let project = TestProject::from_registry_source(invalid_yaml.as_bytes());
    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let expected_file = project.path().join("registry.yaml").display().to_string();

    for (code, pointer, complete) in [
        (
            "breg.access-profile.lookup-grants-required",
            "/accessProfiles/empty-grant/permissions/records/0/lookups",
            true,
        ),
        (
            "breg.access-profile.lookup-grants-required",
            "/accessProfiles/omitted-grant/permissions/records/0",
            false,
        ),
        (
            "breg.access-profile.lookup-operation-required",
            "/accessProfiles/no-lookup-op/permissions/records/0/lookups",
            true,
        ),
        (
            "breg.access-profile.lookup-duplicate",
            "/accessProfiles/bad-entries/permissions/records/0/lookups/1/selector",
            true,
        ),
        (
            "breg.access-profile.lookup-selector-unknown",
            "/accessProfiles/bad-entries/permissions/records/0/lookups/2/selector",
            true,
        ),
        (
            "breg.access-profile.lookup-claim-mapping-unavailable",
            "/accessProfiles/bad-entries/permissions/records/0/lookups/3/claimMapping",
            true,
        ),
        (
            "breg.access-profile.lookup-claim-mapping-invalid",
            "/accessProfiles/bad-entries/permissions/records/0/lookups/4/claimMapping",
            true,
        ),
        (
            "breg.access-profile.lookup-claim-mapping-invalid",
            "/accessProfiles/bad-entries/permissions/records/0/lookups/5",
            false,
        ),
    ] {
        let diagnostic = diagnostics
            .iter()
            .find(|d| d["code"] == code && d["path"] == pointer)
            .unwrap_or_else(|| panic!("expected {code} at {pointer} in {report:#?}"));
        assert_check_diagnostic(diagnostic, Some("BRegProject"));
        assert_eq!(
            diagnostic["source"]["file"], expected_file,
            "{diagnostic:#?}"
        );
        let span = doc
            .span_of(pointer)
            .expect("pointer exists in project YAML");
        assert_eq!(
            diagnostic["source"]["line"], span.start.line,
            "{diagnostic:#?}"
        );
        assert_eq!(
            diagnostic["source"]["column"], span.start.column,
            "{diagnostic:#?}"
        );
        assert!(!diagnostic["suggestedAction"]
            .as_str()
            .unwrap()
            .starts_with("Correct the source"));
        assert_eq!(
            !diagnostic["message"].as_str().unwrap().contains("(in "),
            complete,
            "{diagnostic:#?}"
        );
    }
}

#[test]
fn check_places_module_lookup_errors_in_module_even_when_project_shares_profile_id() {
    let project_yaml = r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: lookup-module-ambiguity, version: "1", defaultLanguage: en, canonicalBaseIri: https://lookup-module-ambiguity.example.test}
datasets: {test-dataset: {}}
modules: {ext: {version: "1"}}
recordTypes:
  other:
    primaryDataset: test-dataset
    route: others
    mutationMode: mutable
    classification: internal
    fields: [{id: code, type: string, maximumLength: 32, classification: internal}]
    lookups: [{id: by-code, fields: [code]}]
    accessProfiles:
      inline-lookup: {principalClaim: registry_principal, requiredScopes: [entry:read], requiredPurposes: [administration], operations: [lookup], readableFields: [code], rowBoundaries: unrestricted, lookups: []}
  second:
    primaryDataset: test-dataset
    route: seconds
    mutationMode: mutable
    classification: internal
    fields: [{id: code, type: string, maximumLength: 32, classification: internal}]
    lookups: [{id: by-code, fields: [code]}]
accessProfiles:
  shared:
    principalClaim: registry_principal
    requiredScopes: [entry:read]
    requiredPurposes: [administration]
    permissions:
      records:
        - {recordType: other, operations: [get], readableFields: [code], rowBoundaries: unrestricted}
"#;
    let module_yaml = r#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: ext
version: "1"
recordTypes:
  entry:
    primaryDataset: test-dataset
    route: entries
    mutationMode: mutable
    classification: internal
    fields: [{id: code, type: string, maximumLength: 32, classification: internal}]
    lookups: [{id: by-code, fields: [code]}]
    accessProfiles:
      shared: {principalClaim: registry_principal, requiredScopes: [entry:read], requiredPurposes: [administration], operations: [lookup], readableFields: [code], rowBoundaries: unrestricted}
extendRecordTypes:
  entry:
    accessProfiles:
      ext-same: {principalClaim: registry_principal, requiredScopes: [entry:read], requiredPurposes: [administration], operations: [lookup], readableFields: [code], rowBoundaries: unrestricted}
  second:
    accessProfiles:
      shared: {principalClaim: registry_principal, requiredScopes: [entry:read], requiredPurposes: [administration], operations: [lookup], readableFields: [code], rowBoundaries: unrestricted}
  other:
    accessProfiles:
      ext-empty: {principalClaim: registry_principal, requiredScopes: [entry:read], requiredPurposes: [administration], operations: [lookup], readableFields: [code], rowBoundaries: unrestricted, lookups: []}
"#;

    let project_doc =
        registry_breg::contract::read_project_yaml("registry.yaml", project_yaml.as_bytes())
            .expect("project YAML parses")
            .document;
    let module_doc =
        registry_breg::contract::read_module_yaml("module.yaml", module_yaml.as_bytes())
            .expect("module YAML parses")
            .document;
    let project = TestProject::from_registry_source(project_yaml.as_bytes());
    let module_directory = project.path().join("modules/ext");
    fs::create_dir_all(&module_directory).expect("module directory is created");
    let module_file = module_directory.join("module.yaml");
    fs::write(&module_file, module_yaml).expect("module source is written");

    let output = bregctl(&["--format", "json", "check", path(project.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let project_file = project.path().join("registry.yaml").display().to_string();
    let module_file_str = module_file.display().to_string();

    for (artifact, file, doc, pointer, complete) in [
        (
            "BRegProject",
            &project_file,
            &project_doc,
            "/recordTypes/other/accessProfiles/inline-lookup/lookups",
            true,
        ),
        (
            "BRegModule",
            &module_file_str,
            &module_doc,
            "/recordTypes/entry/accessProfiles/shared",
            false,
        ),
        (
            "BRegModule",
            &module_file_str,
            &module_doc,
            "/extendRecordTypes/entry/accessProfiles/ext-same",
            false,
        ),
        (
            "BRegModule",
            &module_file_str,
            &module_doc,
            "/extendRecordTypes/second/accessProfiles/shared",
            false,
        ),
        (
            "BRegModule",
            &module_file_str,
            &module_doc,
            "/extendRecordTypes/other/accessProfiles/ext-empty/lookups",
            true,
        ),
    ] {
        let diagnostic = diagnostics
            .iter()
            .find(|d| {
                d["code"] == "breg.access-profile.lookup-grants-required" && d["path"] == pointer
            })
            .unwrap_or_else(|| {
                panic!("expected lookup-grants-required at {pointer} in {report:#?}")
            });
        assert_check_diagnostic(diagnostic, Some(artifact));
        assert_eq!(diagnostic["source"]["file"], *file, "{diagnostic:#?}");
        let span = doc.span_of(pointer).expect("pointer exists in YAML");
        assert_eq!(
            diagnostic["source"]["line"], span.start.line,
            "{diagnostic:#?}"
        );
        assert_eq!(
            diagnostic["source"]["column"], span.start.column,
            "{diagnostic:#?}"
        );
        assert_eq!(
            !diagnostic["message"].as_str().unwrap().contains("(in "),
            complete,
            "{diagnostic:#?}"
        );
    }
}

#[test]
fn explain_access_reports_unreadable_lookup_selector_fields_for_projects_modules_and_packages() {
    let module_yaml = r#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: ext
version: "1"
recordTypes:
  mod-entry:
    primaryDataset: test-dataset
    route: mod-entries
    mutationMode: mutable
    classification: internal
    fields:
      - {id: code, type: string, maximumLength: 32, classification: internal}
      - {id: district, type: string, maximumLength: 32, classification: internal}
    constraints: [{type: unique, fields: [code]}, {type: unique, fields: [district]}]
    lookups:
      - {id: by-code, fields: [code]}
      - {id: by-district, fields: [district]}
    accessProfiles:
      mod-reader:
        principalClaim: registry_principal
        requiredScopes: [entry:read]
        requiredPurposes: [administration]
        operations: [lookup]
        rowBoundaries: unrestricted
        lookups:
          - {selector: by-code, valueOrigin: request}
extendRecordTypes:
  mod-entry:
    accessProfiles:
      ext-same:
        principalClaim: registry_principal
        requiredScopes: [entry:read]
        requiredPurposes: [administration]
        operations: [lookup]
        readableFields: [district]
        rowBoundaries: unrestricted
        lookups:
          - {selector: by-district, valueOrigin: request}
          - {selector: by-code, valueOrigin: verified-claim, claimMapping: {code: caller_code}}
"#;
    let module_digest = module_digest(
        &registry_breg::parse_module_yaml(module_yaml.as_bytes()).expect("module parses"),
    );
    let project_yaml = format!(
        r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {{id: lookup-explain-fixture, version: "1", defaultLanguage: en, canonicalBaseIri: https://lookup-explain-fixture.example.gov}}
package: {{sourceRevision: lookup-explain-rev}}
datasets: {{test-dataset: {{}}}}
modules: {{ext: {{version: "1", digest: "{module_digest}"}}}}
recordTypes:
  other:
    primaryDataset: test-dataset
    route: others
    mutationMode: mutable
    classification: internal
    fields: [{{id: tag, type: string, maximumLength: 32, classification: internal}}]
  entry:
    primaryDataset: test-dataset
    route: entries
    mutationMode: mutable
    classification: internal
    fields:
      - {{id: code, type: string, maximumLength: 32, classification: internal}}
      - {{id: district, type: string, maximumLength: 32, classification: internal}}
    constraints: [{{type: unique, fields: [code]}}, {{type: unique, fields: [district]}}]
    lookups:
      - {{id: by-code, fields: [code]}}
      - {{id: by-district, fields: [district]}}
      - {{id: by-code-and-district, fields: [code, district]}}
accessProfiles:
  writer:
    principalClaim: registry_principal
    requiredScopes: [entry:write]
    requiredPurposes: [administration]
    permissions:
      records:
        - {{recordType: other, operations: [create], writableFields: [tag], rowBoundaries: unrestricted}}
        - {{recordType: entry, operations: [create], writableFields: [code, district], rowBoundaries: unrestricted}}
        - {{recordType: mod-entry, operations: [create], writableFields: [code, district], rowBoundaries: unrestricted}}
  readable-reader:
    principalClaim: registry_principal
    requiredScopes: [entry:read]
    requiredPurposes: [administration]
    permissions:
      records:
        - recordType: entry
          operations: [lookup]
          readableFields: [code, district]
          rowBoundaries: unrestricted
          lookups:
            - {{selector: by-code, valueOrigin: request}}
            - {{selector: by-code-and-district, valueOrigin: verified-claim, claimMapping: {{code: caller_code, district: caller_district}}}}
  mixed-reader:
    principalClaim: registry_principal
    requiredScopes: [entry:read]
    requiredPurposes: [administration]
    permissions:
      records:
        - {{recordType: other, operations: [get], readableFields: [tag], rowBoundaries: unrestricted}}
        - recordType: entry
          operations: [lookup]
          readableFields: [district]
          rowBoundaries: unrestricted
          lookups:
            - {{selector: by-district, valueOrigin: request}}
            - {{selector: by-code-and-district, valueOrigin: verified-claim, claimMapping: {{code: caller_code, district: caller_district}}}}
  omitted-reader:
    principalClaim: registry_principal
    requiredScopes: [entry:read]
    requiredPurposes: [administration]
    permissions:
      records:
        - recordType: entry
          operations: [lookup]
          rowBoundaries: unrestricted
          lookups:
            - {{selector: by-code, valueOrigin: request}}
"#
    );

    let project = TestProject::from_registry_source(project_yaml.as_bytes());
    let module_dir = project.path().join("modules/ext");
    fs::create_dir_all(&module_dir).expect("module directory created");
    fs::write(module_dir.join("module.yaml"), module_yaml).expect("module file written");

    // Existing check and --deny-warnings stay clean (no error or warning).
    let checked = bregctl(&[
        "--format",
        "json",
        "check",
        path(project.path()),
        "--deny-warnings",
    ]);
    assert!(checked.status.success(), "{checked:?}");
    assert_eq!(json_stdout(&checked)["diagnostics"], json!([]));

    let find_profile = |report: &Value, record_type: &str, profile_id: &str| {
        report["explanation"]["recordTypes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entity| entity["recordType"] == record_type)
            .unwrap()["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|profile| profile["id"] == profile_id)
            .unwrap()
            .clone()
    };
    let cases = [
        (
            "entry",
            "mixed-reader",
            "by-code-and-district",
            1usize,
            "verified-claim",
            "registry.yaml",
            "/accessProfiles/mixed-reader/permissions/records/1/lookups/1",
        ),
        (
            "entry",
            "omitted-reader",
            "by-code",
            0,
            "request",
            "registry.yaml",
            "/accessProfiles/omitted-reader/permissions/records/0/lookups/0",
        ),
        (
            "mod-entry",
            "mod-reader",
            "by-code",
            0,
            "request",
            "modules/ext/module.yaml",
            "/recordTypes/mod-entry/accessProfiles/mod-reader/lookups/0",
        ),
        (
            "mod-entry",
            "ext-same",
            "by-code",
            1,
            "verified-claim",
            "modules/ext/module.yaml",
            "/extendRecordTypes/mod-entry/accessProfiles/ext-same/lookups/1",
        ),
    ];

    let prepared =
        prepare_package_with_project_assets(
            PackageBuildRequest {
                from_package_digest: None,
                compiler_source_revision: "lookup-explain-rev".to_owned(),
                schema_fingerprint:
                    "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                        .to_owned(),
                project: PackageSourceFile {
                    path: "source/registry.yaml".to_owned(),
                    bytes: project_yaml.as_bytes().to_vec(),
                },
                modules: vec![PackageModuleSource {
                    id: "ext".to_owned(),
                    path: "source/modules/ext/module.yaml".to_owned(),
                    bytes: module_yaml.as_bytes().to_vec(),
                    assets: Vec::new(),
                }],
                fixture_journeys: PackageSourceFile {
                    path: FIXTURE_JOURNEYS_PATH.to_owned(),
                    bytes: PACKAGE_FIXTURE_JOURNEYS.to_vec(),
                },
                migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
            },
            Vec::new(),
        )
        .expect("lookup package prepares");
    let package = project.path().join("package");
    prepared
        .publish_to_directory(&package)
        .expect("lookup package publishes");

    for (with_source, json_args, human_args) in [
        (
            true,
            vec![
                "--format",
                "json",
                "explain",
                "access",
                path(project.path()),
            ],
            vec!["explain", "access", path(project.path())],
        ),
        (
            false,
            vec![
                "--format",
                "json",
                "explain",
                "access",
                "--package",
                path(&package),
            ],
            vec!["explain", "access", "--package", path(&package)],
        ),
    ] {
        let json_output = bregctl(&json_args);
        assert!(json_output.status.success(), "{json_output:?}");
        let report = json_stdout(&json_output);
        assert_eq!(report["diagnostics"], json!([]));
        assert!(find_profile(&report, "entry", "readable-reader")
            .get("unreadableLookupSelectorFields")
            .is_none());

        let human_output = bregctl(&human_args);
        assert!(human_output.status.success(), "{human_output:?}");
        let human = String::from_utf8(human_output.stdout).expect("UTF-8 stdout");
        let aligned = human.split_whitespace().collect::<Vec<_>>().join(" ");

        for (record_type, profile_id, selector, lookup_index, value_origin, file, pointer) in cases
        {
            let mut expected_note = json!({
                "recordType": record_type,
                "profile": profile_id,
                "selector": selector,
                "lookupIndex": lookup_index,
                "valueOrigin": value_origin,
                "unreadableFields": ["code"],
            });
            let suffix = if with_source {
                expected_note["source"] = json!({"file": file, "pointer": pointer});
                format!("; {file} {pointer}")
            } else {
                String::new()
            };
            assert_eq!(
                find_profile(&report, record_type, profile_id)["unreadableLookupSelectorFields"],
                json!([expected_note]),
                "with_source={with_source} {record_type}.{profile_id}"
            );
            let expected_line = format!(
                "unreadable lookup fields lookups[{lookup_index}] selector {selector} ({value_origin}) on record type {record_type} profile {profile_id}: selector field code is not in readableFields (not returned in domainData{suffix})"
            );
            assert!(
                aligned.contains(&expected_line),
                "missing {expected_line:?} in {human}"
            );
        }

        for line in human
            .lines()
            .filter(|line| line.contains("unreadable lookup fields"))
        {
            assert!(!line.contains("readable-reader"), "{line}");
            assert!(!line.to_ascii_lowercase().contains("add "), "{line}");
            assert!(!line.to_ascii_lowercase().contains("grant "), "{line}");
            assert!(!line.to_ascii_lowercase().contains("warning"), "{line}");
            if !with_source {
                assert!(!line.contains("registry.yaml"), "{line}");
                assert!(!line.contains("module.yaml"), "{line}");
            }
        }
    }
}

#[test]
fn every_way_to_init_writes_the_same_agent_rules() {
    let project = TestProject::asset_fixture();
    let model = project.path().join("office.json");
    fs::write(
        &model,
        r#"{"title":"Office","type":"object","properties":{"label":{"type":"string"}},"required":["label"]}"#,
    )
    .unwrap();
    let mut rules = Vec::new();
    for (name, options) in [
        ("plain", &[][..]),
        ("template", &["--template", "facility-registry"]),
        (
            "publicschema",
            &["--from", "publicschema", "--selection-preset", "household"],
        ),
        ("model", &["--from", path(&model)]),
    ] {
        let destination = project.path().join(name);
        let mut arguments = vec!["--format", "json", "init", path(&destination)];
        arguments.extend_from_slice(options);
        let output = bregctl(&arguments);
        assert!(output.status.success(), "{name}: {output:?}");
        rules.push(fs::read_to_string(destination.join("AGENTS.md")).expect(name));
        for start in ["service.yaml", "registry.yaml"] {
            assert!(rules[0].contains(&format!("`{start}`")), "{start} is named");
            assert!(destination.join(start).is_file(), "{name}: {start}");
        }
        assert!(
            json_stdout(&output)["artifacts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|artifact| artifact["path"] == "AGENTS.md"),
            "{name}: the report names every file init wrote"
        );
    }
    assert!(rules.iter().all(|text| *text == rules[0]), "{rules:?}");
    assert!(rules[0].starts_with("<!-- BEGIN:bregctl-agent-rules -->\n"));
    assert!(rules[0].ends_with("<!-- END:bregctl-agent-rules -->\n"));
}

#[test]
fn init_beside_a_service_says_how_to_join_it() {
    let service = tempfile::tempdir().unwrap();
    fs::write(service.path().join("service.yaml"), "").unwrap();
    for (name, options) in [
        ("plain", &[][..]),
        (
            "publicschema",
            &["--from", "publicschema", "--selection-preset", "household"],
        ),
    ] {
        let init = |destination: &Path| {
            let mut arguments = vec!["--format", "json", "init", path(destination)];
            arguments.extend_from_slice(options);
            bregctl(&arguments)
        };
        let created = init(&service.path().join(name));
        assert!(created.status.success(), "{created:?}");
        let report = json_stdout(&created);
        let entry = format!("`breg: {{projects: {{{name}: {{path: {name}}}}}}}` under `products`");
        assert!(
            report["nextSteps"]
                .as_array()
                .unwrap()
                .iter()
                .any(|step| step.as_str().unwrap().contains(&entry)),
            "{report:#}"
        );

        let refused = init(service.path());
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        let message = json_stdout(&refused)["diagnostics"][0]["message"].to_string();
        assert!(
            message.contains("run init with a new directory inside"),
            "{message}"
        );
    }
}

#[test]
fn init_leaves_an_existing_folder_and_its_agent_rules_alone() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("existing");
    fs::create_dir(&destination).unwrap();
    fs::write(destination.join("AGENTS.md"), "Our own rules.\n").unwrap();

    for options in [
        &[][..],
        &["--template", "facility-registry"],
        &["--from", "publicschema", "--selection-preset", "household"],
    ] {
        let mut arguments = vec!["--format", "json", "init", path(&destination)];
        arguments.extend_from_slice(options);
        let output = bregctl(&arguments);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(
            json_stdout(&output)["diagnostics"][0]["code"],
            "output.destination.invalid"
        );
        assert_eq!(tree(&destination).len(), 1);
        assert_eq!(
            fs::read_to_string(destination.join("AGENTS.md")).unwrap(),
            "Our own rules.\n"
        );
    }
}

#[test]
fn agent_rules_change_neither_the_revision_nor_the_package() {
    let project = packaging_project();
    let fingerprint = format!("sha256:{}", "2".repeat(64));
    let candidate = prepare_packaging_candidate(&project, &fingerprint);
    let receipt = project.path().join("receipt.json");
    fs::write(
        &receipt,
        schema_test_receipt_bytes(&candidate, &["package-record-list"]),
    )
    .unwrap();
    let checked = || {
        let output = bregctl(&["--format", "json", "check", path(project.path())]);
        assert!(output.status.success(), "{output:?}");
        json_stdout(&output)
    };
    let packaged = |name: &str| {
        let build = project.path().join(name);
        let output = bregctl(&[
            "--format",
            "json",
            "package",
            path(project.path()),
            "--test-receipt",
            path(&receipt),
            "--output",
            path(&build),
        ]);
        assert!(output.status.success(), "{output:?}");
        tree(&build)
    };

    let check_without = checked();
    let package_without = packaged("without");
    fs::write(project.path().join("AGENTS.md"), "Any rules.\n").unwrap();

    assert!(check_without["revision"].is_string(), "{check_without}");
    assert_eq!(checked(), check_without);
    assert_eq!(packaged("with"), package_without);
}

/// A facility starter in `scratch`, with each named file edited.
fn edited_facility_starter(scratch: &TestProject, edits: &[(&str, &str, &str)]) -> PathBuf {
    let project = scratch.path().join("facility-starter");
    let initialized = bregctl(&["init", path(&project), "--template", "facility-registry"]);
    assert!(initialized.status.success(), "{initialized:?}");
    for (file, from, to) in edits {
        let source = fs::read_to_string(project.join(file)).unwrap();
        let edited = source.replacen(from, to, 1);
        assert_ne!(edited, source, "{file} holds {from:?}");
        fs::write(project.join(file), edited).unwrap();
    }
    project
}

fn codes_and_paths(report: &Value) -> Vec<(&str, &str)> {
    codes_and_paths_where(report, |_| true)
}

/// The diagnostics the project's `check-acceptances.yaml` does not accept.
fn unaccepted(report: &Value) -> Vec<(&str, &str)> {
    codes_and_paths_where(report, |diagnostic| {
        diagnostic.get("acceptedReason").is_none()
    })
}

fn codes_and_paths_where(report: &Value, kept: impl Fn(&Value) -> bool) -> Vec<(&str, &str)> {
    report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|diagnostic| kept(diagnostic))
        .map(|diagnostic| {
            (
                diagnostic["code"].as_str().unwrap(),
                diagnostic["path"].as_str().unwrap(),
            )
        })
        .collect()
}

#[test]
fn one_check_reports_every_format_mistake_of_a_starter() {
    let scratch = TestProject::asset_fixture();
    let project = edited_facility_starter(
        &scratch,
        &[
            ("registry.yaml", "version: 0.1.0", "version: 5"),
            (
                "registry.yaml",
                "    route: operators\n",
                "    rout: operators\n",
            ),
            (
                "registry.yaml",
                "      mode: immediate\n",
                "      mode: at-once\n",
            ),
            (
                "registry.yaml",
                "operations: [create, get, list, patch]",
                "operations: create",
            ),
        ],
    );
    let output = bregctl(&["--format", "json", "check", path(&project)]);
    assert_eq!(output.status.code(), Some(1));
    let report = json_stdout(&output);
    assert_eq!(
        codes_and_paths(&report),
        [
            ("config.expected-string", "/project/version"),
            ("config.missing-key", "/recordTypes/operator"),
            ("config.unknown-key", "/recordTypes/operator/rout"),
            (
                "config.unknown-variant",
                "/actions/register-facility/execution/mode"
            ),
            (
                "config.invalid-type",
                "/accessProfiles/operator-editor/permissions/records/0/operations"
            ),
        ],
        "{report}"
    );
}

/// The example scenarios are held to the project offline: `examples run`
/// would refuse each of these steps against a running registry.
#[test]
fn a_project_check_holds_each_scenario_step_to_the_project() {
    let scratch = TestProject::asset_fixture();
    let project = edited_facility_starter(
        &scratch,
        &[
            (
                "examples/scenarios.json",
                "\"assignment\": \"assignment\"",
                "\"assignments\": \"assignment\"",
            ),
            (
                "examples/scenarios.json",
                "\"accessProfile\": \"operator-editor\"",
                "\"accessProfile\": \"facility-reader\"",
            ),
            (
                "examples/scenarios.json",
                "\"recordType\": \"facility-assignment\"",
                "\"recordType\": \"facility-assignments\"",
            ),
            (
                "examples/scenarios.json",
                "\"accessProfile\": \"facility-correction-applier\"",
                "\"accessProfile\": \"facility-correction-author\"",
            ),
            (
                "examples/scenarios.json",
                "\"action\": \"correct-address\"",
                "\"action\": \"correct-adress\"",
            ),
        ],
    );
    let output = bregctl(&["--format", "json", "check", path(&project)]);
    assert_eq!(output.status.code(), Some(1));
    let report = json_stdout(&output);
    assert_eq!(
        unaccepted(&report),
        [
            "/scenarios/0/steps/0",
            "/scenarios/0/steps/1",
            "/scenarios/0/steps/3",
            "/scenarios/1/steps/5",
            "/scenarios/2/steps/0",
        ]
        .map(|step| ("breg.examples.step-not-granted", step)),
        "{report}"
    );
}

/// `captureResults` names no Record type, so the check takes it from the effect
/// of the Action.
#[test]
fn a_project_check_compares_a_captured_result_with_the_step_that_reads_it() {
    let scratch = TestProject::asset_fixture();
    let project = edited_facility_starter(
        &scratch,
        &[(
            "examples/scenarios.json",
            "\"record\": \"facility\"",
            "\"record\": \"assignment\"",
        )],
    );
    let output = bregctl(&["--format", "json", "check", path(&project)]);
    assert_eq!(output.status.code(), Some(1));
    let report = json_stdout(&output);
    assert_eq!(
        unaccepted(&report),
        [(
            "breg.examples.capture-mismatch",
            "/scenarios/0/steps/2/record"
        )],
        "{report}"
    );
}

fn not_granted(report: &Value) -> Vec<(&str, &str)> {
    codes_and_paths_where(report, |diagnostic| {
        diagnostic["code"] == "breg.examples.step-not-granted"
    })
}

/// Only a module brings SQL files, so a derived field in `registry.yaml` is
/// refused whatever its SQL says. The way out the message names works.
#[test]
fn a_derived_field_in_the_project_file_is_sent_to_a_module() {
    let scratch = TestProject::asset_fixture();
    let project = scratch.path().join("restored-definitions");
    copy_package(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/fixtures/restored-definitions"),
        &project,
    );
    let refusal = |expected: &str| {
        let report = json_stdout(&bregctl(&["--format", "json", "check", path(&project)]));
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|diagnostic| diagnostic["code"] == expected)
            .unwrap_or_else(|| panic!("no {expected}: {report}"))
            .clone()
    };
    let module = project.join("modules/contact-priority");
    let in_module = fs::read_to_string(module.join("module.yaml")).unwrap();
    let derived = &in_module[in_module.find("    derived:").unwrap()..];
    let registry = fs::read_to_string(project.join("registry.yaml")).unwrap();
    let lock = &registry[registry.find("modules:\n").unwrap()..registry.find("datasets:").unwrap()];
    let without_module = registry.replace(lock, "");
    fs::write(
        project.join("registry.yaml"),
        without_module.replace(
            "    disclosureConditions:",
            &format!("{derived}    disclosureConditions:"),
        ),
    )
    .unwrap();
    fs::create_dir(project.join("sql")).unwrap();
    fs::copy(
        module.join("sql/contact-priority.sql"),
        project.join("sql/contact-priority.sql"),
    )
    .unwrap();
    let modules = scratch.path().join("modules-aside");
    fs::rename(project.join("modules"), &modules).unwrap();

    let diagnostic = refusal("breg.derived.sql-asset-missing");
    assert_eq!(
        diagnostic["message"],
        "a derived field cannot stand in registry.yaml, because only a module brings SQL files; move it to a module, for example under `extendRecordTypes`, with the SQL file below that module's directory, then run `bregctl project lock`"
    );
    assert_eq!(diagnostic["path"], "/recordTypes/contact/derived/0/sql");

    fs::rename(&modules, project.join("modules")).unwrap();
    fs::write(project.join("registry.yaml"), without_module).unwrap();
    let locked = bregctl(&["project", "lock", path(&project)]);
    assert!(locked.status.success(), "{locked:?}");
    let checked = bregctl(&["check", path(&project)]);
    assert!(checked.status.success(), "{checked:?}");

    // A module that names a file it does not have is another mistake.
    fs::remove_file(module.join("sql/contact-priority.sql")).unwrap();
    let diagnostic = refusal("breg.source.module-asset-missing");
    assert!(
        !diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("registry.yaml"),
        "{diagnostic}"
    );
}

/// `check` prints the sentence of the compiler, not one for every SQL mistake.
#[test]
fn a_refused_derived_sql_file_keeps_the_reason_of_the_compiler() {
    let scratch = TestProject::asset_fixture();
    let project = scratch.path().join("restored-definitions");
    copy_package(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/fixtures/restored-definitions"),
        &project,
    );
    let sql = project.join("modules/contact-priority/sql/contact-priority.sql");
    let limited = format!(
        "{}ORDER BY contact.id LIMIT 1\n",
        fs::read_to_string(&sql).unwrap()
    );
    fs::write(sql, limited).unwrap();
    let report = json_stdout(&bregctl(&["--format", "json", "check", path(&project)]));
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.derived.sql-invalid")
        .unwrap_or_else(|| panic!("{report}"));
    assert!(
        diagnostic["message"]
            .as_str()
            .unwrap()
            .starts_with("derived SQL cannot apply LIMIT or OFFSET to the rows it returns"),
        "{diagnostic}"
    );
}

/// A step that expects a refusal asks for what the profile is not granted.
/// `examples run` sends it as soon as the profile can read some Proposal.
#[test]
fn a_project_check_accepts_a_step_that_expects_a_refusal() {
    let scratch = TestProject::asset_fixture();
    let refused = |project: &Path, step: usize, profile: &str| {
        let file = project.join("examples/scenarios.json");
        let mut catalogue: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        let step = &mut catalogue["scenarios"][1]["steps"][step];
        step["accessProfile"] = json!(profile);
        step["expect"] = json!({"status": 404, "problemCode": "resource.not-found"});
        fs::write(file, serde_json::to_vec_pretty(&catalogue).unwrap()).unwrap();
    };
    let project = edited_facility_starter(
        &scratch,
        &[(
            "registry.yaml",
            "        - action: deactivate-facility
          operations: [get, list, apply]
          targets:
            - recordType: facility
              rowBoundaries:
                rowBoundarySet: same-jurisdiction
",
            "",
        )],
    );
    for step in 2..=5 {
        refused(&project, step, "facility-correction-applier");
    }
    let report = json_stdout(&bregctl(&["--format", "json", "check", path(&project)]));
    assert_eq!(not_granted(&report), [], "{report}");

    refused(&project, 2, "facility-reader");
    let report = json_stdout(&bregctl(&["--format", "json", "check", path(&project)]));
    assert_eq!(
        not_granted(&report),
        [("breg.examples.step-not-granted", "/scenarios/1/steps/2")],
        "{report}"
    );
}

/// `examples run` finds the history of a Record through the route that `get`
/// opens, so a history step needs both operations.
#[test]
fn a_project_check_holds_a_history_step_to_get_as_well() {
    let granted = "          operations: [get, list]
          readableFields: [operator-code, status, jurisdiction]
";
    for (operations, expected) in [
        ("get, revisions", vec![]),
        (
            "revisions",
            vec![("breg.examples.step-not-granted", "/scenarios/0/steps/2")],
        ),
    ] {
        let scratch = TestProject::asset_fixture();
        let project = edited_facility_starter(
            &scratch,
            &[(
                "registry.yaml",
                granted,
                &format!(
                    "          operations: [{operations}]
          revisionAccess: true
          readableFields: [operator-code, status, jurisdiction]
"
                ),
            )],
        );
        let file = project.join("examples/scenarios.json");
        let mut catalogue: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        let step = &mut catalogue["scenarios"][0]["steps"][2];
        step["operation"] = json!("history");
        step["recordType"] = json!("operator");
        step["record"] = json!("operator");
        fs::write(file, serde_json::to_vec_pretty(&catalogue).unwrap()).unwrap();
        let report = json_stdout(&bregctl(&["--format", "json", "check", path(&project)]));
        assert_eq!(not_granted(&report), expected, "{report}");
    }
}

#[test]
fn a_starter_accepts_that_its_requester_may_apply_a_proposal() {
    let scratch = TestProject::asset_fixture();
    let project = edited_facility_starter(&scratch, &[]);
    let check = || {
        bregctl(&[
            "--format",
            "json",
            "check",
            path(&project),
            "--deny-warnings",
        ])
    };
    let accepted = check();
    assert!(accepted.status.success(), "{accepted:?}");
    let report = json_stdout(&accepted);
    let expected = [(
        "breg.proposal.initiator-not-excluded",
        "/actions/deactivate-facility/execution/proposal/review",
    )];
    assert_eq!(codes_and_paths(&report), expected, "{report}");
    assert!(report["diagnostics"][0]["acceptedReason"].is_string());

    fs::remove_file(project.join("check-acceptances.yaml")).unwrap();
    let warned = check();
    assert_eq!(warned.status.code(), Some(1), "{warned:?}");
    let report = json_stdout(&warned);
    assert_eq!(codes_and_paths(&report), expected, "{report}");
    assert_eq!(report["diagnostics"][0]["severity"], "warning");
    let action = report["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap();
    for named in [
        "excludeInitiator: true",
        "sign-in must state a person",
        "check-acceptances.yaml",
    ] {
        assert!(action.contains(named), "{action}");
    }
}

#[test]
fn a_project_check_reads_the_example_scenarios() {
    let scratch = TestProject::asset_fixture();
    let project = edited_facility_starter(
        &scratch,
        &[(
            "examples/scenarios.json",
            "\"kind\": \"BRegExampleScenarios\"",
            "\"kind\": \"BRegExampleScenario\"",
        )],
    );
    let output = bregctl(&["--format", "json", "check", path(&project)]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_stdout(&output);
    let [(code, path)] = unaccepted(&report)[..] else {
        panic!("the scenarios refusal alone is reported: {report}");
    };
    assert_eq!((code, path), ("config.wrong-kind", "/kind"));
}
