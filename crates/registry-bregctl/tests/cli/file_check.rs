// SPDX-License-Identifier: Apache-2.0
//! `bregctl check --file`: one BReg tool file checked offline, by its kind.

use super::*;

fn repository(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate sits two directories below the repository root")
        .join(relative)
}

fn check_file(file: &Path, arguments: &[&str]) -> Output {
    let mut command = vec!["check", "--file", path(file)];
    command.extend_from_slice(arguments);
    bregctl(&command)
}

fn json_report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{error}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn codes(report: &Value) -> Vec<&str> {
    report["diagnostics"]
        .as_array()
        .expect("the report lists diagnostics")
        .iter()
        .map(|diagnostic| diagnostic["code"].as_str().expect("a code"))
        .collect()
}

#[test]
fn semantic_file_findings_share_the_reader_report_budget() {
    let scratch = scratch();
    let file = scratch.path().join("scenarios.json");
    let step_ids = (0..100)
        .map(|value| {
            let separators = format!("{value:07b}")
                .chars()
                .map(|bit| if bit == '0' { '-' } else { '_' })
                .collect::<Vec<_>>();
            let mut id = String::from("x");
            for separator in separators {
                id.push(separator);
                id.push('x');
            }
            id
        })
        .collect::<Vec<_>>();
    let steps = step_ids
        .into_iter()
        .map(|id| {
            json!({
                "id":id,
                "operation":"get",
                "recordType":"entry",
                "client":"reader",
                "accessProfile":"reader",
                "record":"entry"
            })
        })
        .collect::<Vec<_>>();
    fs::write(
        &file,
        serde_json::to_vec_pretty(&json!({
            "apiVersion":"id.registrystack.org/formats/breg/example-scenarios/v1alpha1",
            "kind":"BRegExampleScenarios",
            "scenarios":[{
                "id":"read",
                "description":"",
                "input":"../outside.json",
                "steps":steps
            }, {
                "id":"make",
                "description":"Make the entry the other scenario reads.",
                "input":"examples/inputs/entry.json",
                "steps":[{
                    "id":"make",
                    "operation":"create",
                    "recordType":"entry",
                    "client":"writer",
                    "accessProfile":"writer",
                    "input":"entry",
                    "capture":"entry"
                }]
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let output = check_file(&file, &["--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 101);
    assert_eq!(
        diagnostics.last().unwrap()["code"],
        "config.too-many-problems"
    );
    assert_eq!(
        diagnostics.last().unwrap()["message"],
        "1 more problem in this file is not shown"
    );
}

/// A scratch directory under the test's working directory, removed on drop.
fn scratch() -> TestProject {
    TestProject::from_registry_source(b"")
}

#[test]
fn offline_checks_name_the_stable_format_for_retired_breg_headers() {
    for (name, kind, file_name) in [
        ("module", "BRegModule", "modules/core/module.yaml"),
        ("runtime", "BRegRuntimeConfig", "standalone-runtime.yaml"),
        ("model-selection", "BRegModelSelection", "selection.yaml"),
        ("project", "BRegProject", "registry.yaml"),
    ] {
        let project = TestProject::from_registry_source(include_bytes!(
            "../../../../products/breg/examples/minimal/registry.yaml"
        ));
        let file = project.path().join(file_name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let version = format!("id.registrystack.org/formats/breg/{name}/v1");
        fs::write(
            &file,
            format!("apiVersion: {version}alpha1\nkind: {kind}\n"),
        )
        .unwrap();
        let mut arguments = vec!["--format", "json", "check"];
        match name {
            "runtime" => arguments.extend([path(project.path()), "--runtime-config", path(&file)]),
            "model-selection" => arguments.extend(["--file", path(&file)]),
            _ => arguments.push(path(project.path())),
        }
        let output = bregctl(&arguments);
        let report = json_report(&output);
        assert_eq!(output.status.code(), Some(1), "{report}");
        let diagnostics = diagnostics_about(&report, &file);
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic["code"] == "config.retired-api-version")
            .unwrap_or_else(|| panic!("retirement for {name} is missing: {report}"));
        assert_eq!(diagnostic["path"], "/apiVersion");
        assert_eq!(diagnostic["source"]["line"], 1);
        assert!(diagnostic["suggestedAction"]
            .as_str()
            .unwrap()
            .contains(&version));
    }
}

#[test]
fn every_registered_tool_example_checks_without_a_diagnostic() {
    let project = repository("products/breg/acceptance/asset-site-placement");
    for example in [
        "products/breg/examples/formats/schema-test-receipt.json",
        "products/breg/examples/formats/credentials.yaml",
        "products/breg/examples/formats/import.checkpoint.json",
        "products/breg/examples/formats/export.checkpoint.json",
        "products/breg/examples/formats/import.checkpoint.json.state",
        "products/breg/examples/formats/reviewed-migrations/modules/asset-site-placement-core/migrations/read-maintenance-note/descriptor.json",
        "products/breg/examples/formats/reviewed-migrations/modules/asset-site-placement-core/migrations/read-maintenance-note/rehearsal.json",
        "products/breg/examples/formats/retire-legacy-field-binding.json",
        "crates/registry-linkml/publicschema/starters/household.yaml",
        "crates/registry-bregctl/tests/fixtures/retained-native/example-catalog/examples/scenarios.json",
    ] {
        let output = check_file(&repository(example), &["--format", "json", "--deny-warnings"]);
        let report = json_report(&output);
        assert_eq!(output.status.code(), Some(0), "{example}: {report}");
        assert_eq!(report["diagnostics"], json!([]), "{example}: {report}");
        assert_eq!(report["ok"], true, "{example}");
    }

    let journeys = repository("products/breg/acceptance/asset-site-placement/tests/journeys.yaml");
    let output = bregctl(&[
        "check",
        path(&project),
        "--file",
        path(&journeys),
        "--format",
        "json",
        "--deny-warnings",
    ]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert_eq!(report["diagnostics"], json!([]), "{report}");
}

#[test]
fn check_acceptance_reason_refuses_an_authored_expression() {
    let scratch = scratch();
    let file = scratch
        .path()
        .canonicalize()
        .unwrap()
        .join("check-acceptances.yaml");
    fs::write(
        &file,
        r#"apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1
kind: PlatformCheckAcceptances
acceptances:
  - code: breg.access.target-unrestricted-rows
    scope: {file: registry.yaml, path: /accessProfiles/reader}
    reason: ${CHECK_ACCEPTANCE_REASON_CANARY}
"#,
    )
    .unwrap();

    let output = check_file(&file, &["--format", "json"]);
    assert_eq!(output.status.code(), Some(1));
    let report = json_report(&output);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "config.substitution-not-allowed"
    );
    assert_eq!(report["diagnostics"][0]["path"], "/acceptances/0/reason");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CHECK_ACCEPTANCE_REASON_CANARY"));
}

#[test]
fn model_selection_effective_ids_refuse_separator_collisions_at_authored_sources() {
    let scratch = scratch();
    for (name, record_types, primary, related) in [
        (
            "explicit-second",
            "  - concept: GroupMembership\n  - concept: Person\n    id: group_membership\n",
            ("/recordTypes/1/id", 10, 9),
            ("/recordTypes/0", 8, 5),
        ),
        (
            "implicit-second",
            "  - concept: Person\n    id: group_membership\n  - concept: GroupMembership\n",
            ("/recordTypes/1", 10, 5),
            ("/recordTypes/0/id", 9, 9),
        ),
    ] {
        let file = scratch.path().join(format!("{name}.yaml"));
        fs::write(
            &file,
            format!(
                "apiVersion: id.registrystack.org/formats/breg/model-selection/v1\n\
                 kind: BRegModelSelection\n\
                 model: publicschema\n\
                 registry:\n\
                 \x20 id: example\n\
                 \x20 title: Example\n\
                 recordTypes:\n{record_types}"
            ),
        )
        .unwrap();

        let output = check_file(&file, &["--format", "json"]);
        let report = json_report(&output);
        assert_eq!(output.status.code(), Some(1), "{report}");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(
            diagnostic["code"],
            "init.selection.record-type-id-collision"
        );
        assert_eq!(diagnostic["path"], primary.0);
        assert_eq!(diagnostic["source"]["file"], path(&file));
        assert_eq!(diagnostic["source"]["line"], primary.1);
        assert_eq!(diagnostic["source"]["column"], primary.2);
        assert_eq!(diagnostic["related"][0]["path"], related.0);
        assert_eq!(diagnostic["related"][0]["file"], path(&file));
        assert_eq!(diagnostic["related"][0]["line"], related.1);
        assert_eq!(diagnostic["related"][0]["column"], related.2);

        let destination = scratch.path().join(format!("generated-{name}"));
        let output = bregctl(&[
            "--format",
            "json",
            "init",
            path(&destination),
            "--from",
            "publicschema",
            "--selection",
            path(&file),
        ]);
        let report = json_report(&output);
        assert_eq!(output.status.code(), Some(1), "{report}");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "init.selection.record-type-id-collision"
        );
        assert!(
            !destination.exists(),
            "a refused selection writes no project"
        );
    }

    let file = scratch.path().join("field-identifiers.yaml");
    fs::write(
        &file,
        "apiVersion: id.registrystack.org/formats/breg/model-selection/v1\n\
         kind: BRegModelSelection\n\
         model: publicschema\n\
         registry:\n\
         \x20 id: example\n\
         \x20 title: Example\n\
         recordTypes:\n\
         \x20 - concept: Person\n\
         \x20   identifierField: given_name\n\
         \x20   properties:\n\
         \x20     - name: given_name\n",
    )
    .unwrap();
    let output = check_file(&file, &["--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "init.selection.field-name-collision");
    assert_eq!(diagnostic["path"], "/recordTypes/0/properties/0");
    assert_eq!(diagnostic["source"]["line"], 11);
    assert_eq!(diagnostic["source"]["column"], 9);
    assert_eq!(
        diagnostic["related"][0]["path"],
        "/recordTypes/0/identifierField"
    );
    assert_eq!(diagnostic["related"][0]["line"], 9);
    assert_eq!(diagnostic["related"][0]["column"], 22);
}

#[test]
fn a_warning_passes_unless_warnings_are_denied_in_both_output_forms() {
    let journeys = repository("products/breg/acceptance/asset-site-placement/tests/journeys.yaml");

    let output = check_file(&journeys, &["--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert_eq!(report["ok"], true);
    assert_eq!(codes(&report), ["breg.check.project-not-read"]);
    assert_eq!(report["diagnostics"][0]["severity"], "warning");

    let output = check_file(&journeys, &[]);
    assert_eq!(output.status.code(), Some(0));
    let human = String::from_utf8_lossy(&output.stdout);
    assert!(human.starts_with("Check passed.\n"), "{human}");
    assert!(
        human.contains("warning[breg.check.project-not-read]"),
        "{human}"
    );
    assert!(human.contains("0 errors, 1 warning in 1 file"), "{human}");

    let output = check_file(&journeys, &["--deny-warnings"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let human = String::from_utf8_lossy(&output.stderr);
    assert!(
        human.starts_with("bregctl check refused the file: --deny-warnings refuses a warning.\n"),
        "{human}"
    );

    let output = check_file(&journeys, &["--format", "json", "--deny-warnings"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(report["ok"], false);
}

#[test]
fn a_refusal_is_positioned_and_named_in_both_output_forms() {
    let scratch = scratch();
    let credentials = scratch.path().join("credentials.yaml");
    let example = fs::read_to_string(repository(
        "products/breg/examples/formats/credentials.yaml",
    ))
    .unwrap();
    fs::write(
        &credentials,
        example.replacen("stepId: planner-gets-asset", "stepId: create-asset", 1),
    )
    .unwrap();

    let output = check_file(&credentials, &["--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(codes(&report), ["breg.credentials.duplicate-binding"]);
    assert_eq!(report["diagnostics"][0]["path"], "/bindings/1");
    assert_eq!(report["diagnostics"][0]["source"]["line"], 12);

    let output = check_file(&credentials, &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let human = String::from_utf8_lossy(&output.stderr);
    assert!(
        human.starts_with("bregctl check refused the file.\n"),
        "{human}"
    );
    assert!(
        human.contains("error[breg.credentials.duplicate-binding]"),
        "{human}"
    );

    // A file of another product's kind is refused by the shared reader.
    let output = check_file(
        &repository("products/breg/acceptance/asset-site-placement/registry.yaml"),
        &["--format", "json"],
    );
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(codes(&report), ["config.wrong-kind"]);
}

#[test]
fn usage_errors_exit_two_and_an_unreadable_file_exits_three() {
    let journeys = repository("products/breg/acceptance/asset-site-placement/tests/journeys.yaml");
    for arguments in [
        vec![
            "check",
            "--file",
            path(&journeys),
            "--package",
            "build/package",
        ],
        vec!["check", "--file", path(&journeys), "--production"],
    ] {
        let output = bregctl(&arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(output.stdout.is_empty());
    }

    let scratch = scratch();
    let output = check_file(&scratch.path().join("absent.yaml"), &["--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(3), "{report}");
    assert_eq!(codes(&report), ["breg.check.file-unreadable"]);

    // The bounded reader refuses a parent-directory component, so the
    // refusal names that fix too.
    let output = check_file(
        &repository("crates/../products/breg/examples/formats/credentials.yaml"),
        &["--format", "json"],
    );
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(3), "{report}");
    assert!(
        report["diagnostics"][0]["suggestedAction"]
            .as_str()
            .is_some_and(|action| action.contains("no `..`")),
        "{report}"
    );
}

/// CFG-YAML-6: a file over the shared bound is refused by the shared reader,
/// however far over it is.
#[test]
fn an_oversize_file_is_refused_by_the_shared_reader() {
    let scratch = scratch();
    let file = scratch.path().join("credentials.yaml");
    for size in [1_048_577, 3 * 1_048_576] {
        fs::write(&file, "#\n".repeat(size / 2 + 1)).unwrap();
        let output = check_file(&file, &["--format", "json"]);
        let report = json_report(&output);
        assert_eq!(output.status.code(), Some(1), "{size}: {report}");
        assert_eq!(codes(&report), ["yaml.too-large"], "{size}");
    }
}

/// CFG-SEC-2: authoring refuses substitution, while command output keeps literal expressions.
#[test]
fn an_expression_is_refused_in_a_file_read_as_written_and_kept_in_a_written_one() {
    let scratch = scratch();
    let credentials = scratch.path().join("credentials.yaml");
    let example = fs::read_to_string(repository(
        "products/breg/examples/formats/credentials.yaml",
    ))
    .unwrap();
    fs::write(
        &credentials,
        example.replacen(
            "journeyId: asset-and-site-caller-surfaces",
            "journeyId: \"${JOURNEY}\"",
            1,
        ),
    )
    .unwrap();
    let output = check_file(&credentials, &["--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(codes(&report), ["config.substitution-not-allowed"]);
    assert_eq!(report["diagnostics"][0]["path"], "/bindings/0/journeyId");
    assert!(report["diagnostics"][0]["suggestedAction"]
        .as_str()
        .is_some_and(|action| action.contains("secret reference")));

    let checkpoint = scratch.path().join("export.checkpoint.json");
    let example = fs::read_to_string(repository(
        "products/breg/examples/formats/export.checkpoint.json",
    ))
    .unwrap();
    let literal = example.replace("eyJhZnRlciI6IjUwIn0", "${CURSOR}");
    assert_ne!(literal, example);
    fs::write(&checkpoint, &literal).unwrap();
    let output = check_file(&checkpoint, &["--format", "json"]);
    let report = json_report(&output);
    assert!(output.status.success(), "{report}");
    assert!(codes(&report).is_empty(), "{report}");
    assert_eq!(fs::read_to_string(&checkpoint).unwrap(), literal);
}

/// An explicit native project with journeys for reader checks.
fn generic_fixture() -> (TestProject, PathBuf) {
    let scratch = scratch();
    let project = scratch.path().join("project");
    fs::create_dir_all(project.join("modules/record-notes")).unwrap();
    fs::create_dir(project.join("tests")).unwrap();
    let module =
        include_bytes!("../../../../products/breg/fixtures/generic-operator-workflows/modules/record-notes/module.yaml");
    let source = include_bytes!(
        "../../../../products/breg/fixtures/generic-operator-workflows/registry.yaml"
    );
    fs::write(project.join("registry.yaml"), source).unwrap();
    fs::write(project.join("modules/record-notes/module.yaml"), module).unwrap();
    fs::write(
        project.join("tests/journeys.yaml"),
        include_bytes!(
            "../../../../products/breg/fixtures/generic-operator-workflows/tests/journeys.yaml"
        ),
    )
    .unwrap();
    (scratch, project)
}

/// The diagnostics a report holds about `file`.
fn diagnostics_about(report: &Value, file: &Path) -> Vec<Value> {
    report["diagnostics"]
        .as_array()
        .expect("the report lists diagnostics")
        .iter()
        .filter(|diagnostic| diagnostic["source"]["file"] == path(file))
        .cloned()
        .collect()
}

#[test]
fn mandate_check_refusals_name_the_settings_to_correct() {
    let mut source: Value = serde_norway::from_str(include_str!(
        "../../../../products/breg/fixtures/organization-membership-access/registry.yaml"
    ))
    .unwrap();
    let member = &mut source["accessProfiles"]["member"];
    member["actorKind"] = json!("human");
    member["requireAccessReason"] = json!(true);
    member["permissions"]["mandateChecks"] = json!(["missing", "organization", "membership"]);
    let project =
        TestProject::from_registry_source(serde_norway::to_string(&source).unwrap().as_bytes());
    let output = bregctl(&["check", path(project.path()), "--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    let diagnostics = diagnostics_about(&report, &project.path().join("registry.yaml"));
    let mut missing = Vec::new();
    for (condition, setting) in [
        ("mandate-check-actor-kind", "actorKind: service"),
        ("permission-record-type-unknown", "recordTypes"),
        ("mandate-check-not-membership", "membership"),
        ("mandate-check-principal-claim", "membership.profiles"),
        ("mandate-check-principal-claim", "principalClaim: sub"),
        ("access-reason-operation-unsupported", "mandateChecks"),
    ] {
        let code = format!("breg.access-profile.{condition}");
        let finding = diagnostics
            .iter()
            .find(|diagnostic| diagnostic["code"] == code)
            .unwrap_or_else(|| panic!("missing {code}: {report}"));
        let action = finding["suggestedAction"].as_str().unwrap();
        if !action.contains(setting) {
            missing.push((condition, setting, action));
        }
    }
    assert!(missing.is_empty(), "{missing:#?}");
}

#[test]
fn acting_for_refusals_name_the_settings_to_correct() {
    let mut source: Value = serde_norway::from_str(include_str!(
        "../../../../products/breg/fixtures/organization-membership-access/registry.yaml"
    ))
    .unwrap();
    let member = &mut source["accessProfiles"]["member"];
    member["actorKind"] = json!("human");
    member["permissions"]["records"][0]["actingFor"] = json!({"sourceLabel": "   "});
    member["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "organization",
            "operations": ["get"],
            "readableFields": ["name"],
            "rowBoundaries": "unrestricted",
        }));
    let project =
        TestProject::from_registry_source(serde_norway::to_string(&source).unwrap().as_bytes());
    let output = bregctl(&["check", path(project.path()), "--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    let diagnostics = diagnostics_about(&report, &project.path().join("registry.yaml"));
    let mut missing = Vec::new();
    for (code, setting) in [
        (
            "breg.access-profile.acting-for-not-service",
            "actorKind: service",
        ),
        (
            "breg.access-profile.acting-for-clients-required",
            "requesterClients",
        ),
        (
            "breg.access-profile.acting-for-principal-claim",
            "membership.profiles",
        ),
        (
            "breg.access-profile.acting-for-principal-claim",
            "principalClaim: sub",
        ),
        ("breg.access-profile.acting-for-unbounded", "actingFor"),
        ("breg.access-profile.acting-for-unbounded", "party: owner"),
        ("breg.access-profile.acting-for-unbounded", "targets"),
        ("breg.access-profile.acting-for-unbounded", "rowBoundaries"),
        (
            "breg.access-profile.acting-for-unbounded",
            "one Record type",
        ),
        (
            "breg.access-profile.acting-for-unbounded",
            "separate profile",
        ),
        (
            "breg.acting-for.source-label-invalid",
            "actingFor.sourceLabel",
        ),
        ("breg.acting-for.source-label-invalid", "nonblank"),
        ("breg.acting-for.source-label-invalid", "256 UTF-8 bytes"),
    ] {
        let finding = diagnostics
            .iter()
            .find(|diagnostic| diagnostic["code"] == code)
            .unwrap_or_else(|| panic!("missing {code}: {report}"));
        let action = finding["suggestedAction"].as_str().unwrap();
        if !action.contains(setting) {
            missing.push((code, setting, action));
        }
    }
    assert!(missing.is_empty(), "{missing:#?}");
}

/// CFG-CHECK-2: project and file checks agree on a malformed journey.
#[test]
fn a_project_check_reads_the_journeys_it_holds() {
    let (_scratch, project) = generic_fixture();
    let output = bregctl(&["check", path(&project)]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let human = String::from_utf8_lossy(&output.stdout);
    assert!(human.contains("0 errors, 1 warning in 3 files"), "{human}");

    let file = project.join("tests/journeys.yaml");
    let written = fs::read_to_string(&file).unwrap();
    fs::write(&file, format!("{written}unexpected: true\n")).unwrap();
    let alone = bregctl(&[
        "check",
        path(&project),
        "--file",
        path(&file),
        "--format",
        "json",
    ]);
    let expected = diagnostics_about(&json_report(&alone), &file);
    assert_eq!(expected.len(), 1, "{expected:?}");
    assert_eq!(expected[0]["code"], "config.unknown-key");

    let output = bregctl(&["check", path(&project), "--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(report["ok"], false, "{report}");
    assert_eq!(diagnostics_about(&report, &file), expected, "{report}");
}

/// CFG-ID-4: a journey that names an access profile the project does not
/// declare is refused by the project check, as `check PROJECT --file` refuses
/// it.
#[test]
fn a_project_check_resolves_the_journeys_against_the_project() {
    let (_scratch, project) = generic_fixture();
    let file = project.join("tests/journeys.yaml");
    let written = fs::read_to_string(&file).unwrap();
    let edited = written.replacen(
        "accessProfile: operator",
        "accessProfile: absent-profile",
        1,
    );
    assert_ne!(edited, written);
    fs::write(&file, edited).unwrap();

    let alone = bregctl(&[
        "check",
        path(&project),
        "--file",
        path(&file),
        "--format",
        "json",
    ]);
    let expected = diagnostics_about(&json_report(&alone), &file);
    assert_eq!(expected.len(), 1, "{expected:?}");
    assert!(
        expected[0]["code"]
            .as_str()
            .is_some_and(|code| code.starts_with("breg.journeys.")),
        "{expected:?}"
    );

    let output = bregctl(&["check", path(&project), "--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(diagnostics_about(&report, &file), expected, "{report}");
}

/// A refused reference points at the member to edit, with its cause and fix,
/// and a member of the rstack dev journeys format says where this one holds it.
#[test]
fn a_refused_journey_member_is_located_and_explained() {
    let (_scratch, project) = generic_fixture();
    let file = project.join("tests/journeys.yaml");
    let written = fs::read_to_string(&file).unwrap();
    for (from, to, code, pointer, cause) in [
        (
            "accessProfile: operator",
            "accessProfile: absent-profile",
            "breg.journeys.access-profile-unknown",
            "/journeys/0/steps/0/accessProfile",
            "`operator`",
        ),
        (
            "outcome: success",
            "outcome: success\n          absentFields: [note]",
            "config.unknown-key",
            "/journeys/0/steps/0/expect/absentFields",
            "no member lists absent fields",
        ),
    ] {
        let edited = written.replacen(from, to, 1);
        assert_ne!(edited, written);
        let line = edited
            .lines()
            .position(|line| line.contains(to.lines().last().unwrap()))
            .unwrap()
            + 1;
        fs::write(&file, edited).unwrap();
        let output = bregctl(&["check", path(&project), "--format", "json"]);
        let report = json_report(&output);
        assert_eq!(output.status.code(), Some(1), "{report}");
        let diagnostics = diagnostics_about(&report, &file);
        assert_eq!(diagnostics.len(), 1, "{report}");
        assert_eq!(diagnostics[0]["code"], code, "{report}");
        assert_eq!(diagnostics[0]["path"], pointer, "{report}");
        assert_eq!(diagnostics[0]["source"]["line"], line, "{report}");
        assert!(diagnostics[0].to_string().contains(cause), "{report}");
        assert!(!report.to_string().contains("absent-profile"), "{report}");
    }
}

/// CFG-CHECK-2: every `.yaml` and `.yml` file under `tests/` is read and
/// identified by its envelope. A second journeys document is checked, a file
/// whose kind is not a BReg tool file's is refused instead of skipped, and a
/// file that is not YAML is left alone.
#[test]
fn a_project_check_reads_every_yaml_file_under_tests() {
    let (_scratch, project) = generic_fixture();
    let journeys = fs::read_to_string(project.join("tests/journeys.yaml")).unwrap();
    fs::write(project.join("tests/README.md"), "Notes.\n").unwrap();
    fs::write(project.join("tests/more-journeys.yml"), &journeys).unwrap();
    let output = bregctl(&["check", path(&project)]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let human = String::from_utf8_lossy(&output.stdout);
    assert!(human.contains("0 errors, 1 warning in 4 files"), "{human}");

    let second = project.join("tests/more-journeys.yml");
    fs::write(&second, format!("{journeys}unexpected: true\n")).unwrap();
    let other = project.join("tests/other.yaml");
    fs::write(
        &other,
        "apiVersion: example.invalid/formats/other/v1\nkind: OtherDocument\n",
    )
    .unwrap();

    let output = bregctl(&["check", path(&project), "--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    for file in [&second, &other] {
        let expected = diagnostics_about(
            &json_report(&bregctl(&[
                "check",
                path(&project),
                "--file",
                path(file),
                "--format",
                "json",
            ])),
            file,
        );
        assert!(!expected.is_empty(), "{}", file.display());
        assert_eq!(diagnostics_about(&report, file), expected, "{report}");
    }
}

/// CFG-DIAG-5: a refused `registry.yaml` does not hide what is wrong with
/// the journeys beside it.
#[test]
fn a_project_check_reads_the_journeys_of_a_project_it_refuses() {
    let (_scratch, project) = generic_fixture();
    for relative in ["registry.yaml", "tests/journeys.yaml"] {
        let file = project.join(relative);
        let written = fs::read_to_string(&file).unwrap();
        fs::write(&file, format!("{written}unexpected: true\n")).unwrap();
    }
    let output = bregctl(&["check", path(&project), "--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    for relative in ["registry.yaml", "tests/journeys.yaml"] {
        let found = diagnostics_about(&report, &project.join(relative));
        assert_eq!(found.len(), 1, "{relative}: {report}");
        assert_eq!(found[0]["code"], "config.unknown-key", "{relative}");
    }
}

/// CFG-CHECK-2: the check never skips a YAML file silently. It reads the
/// files directly under `tests/`, so a directory there is named with a
/// warning, and a `tests` that cannot be listed is an error.
#[test]
fn a_project_check_names_what_it_does_not_read_under_tests() {
    let (_scratch, project) = generic_fixture();
    let nested = project.join("tests/more");
    fs::create_dir(&nested).unwrap();
    fs::copy(project.join("tests/journeys.yaml"), nested.join("j.yaml")).unwrap();

    let output = bregctl(&["check", path(&project), "--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(0), "{report}");
    let found = diagnostics_about(&report, &nested);
    assert_eq!(found.len(), 1, "{report}");
    assert_eq!(found[0]["code"], "breg.check.unread-directory");
    assert_eq!(found[0]["severity"], "warning");
    let denied = bregctl(&["check", path(&project), "--deny-warnings"]);
    assert_eq!(denied.status.code(), Some(1), "{denied:?}");

    fs::remove_dir_all(project.join("tests")).unwrap();
    fs::write(project.join("tests"), "not a directory\n").unwrap();
    let output = bregctl(&["check", path(&project), "--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    let found = diagnostics_about(&report, &project.join("tests"));
    assert_eq!(found.len(), 1, "{report}");
    assert_eq!(found[0]["code"], "breg.check.directory-unreadable");
    assert_eq!(found[0]["severity"], "error");
}

#[test]
fn project_check_refuses_retired_development_input() {
    let (_scratch, project) = generic_fixture();
    let retired = project.join("dev-clients.yaml");
    fs::write(&retired, "unparseable: [").unwrap();
    let output = bregctl(&["check", path(&project), "--format", "json"]);
    let report = json_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    let diagnostics = diagnostics_about(&report, &retired);
    assert_eq!(diagnostics.len(), 1, "{report}");
    let direct = check_file(&retired, &["--format", "json"]);
    assert_eq!(direct.status.code(), Some(1));
    assert_eq!(
        diagnostics_about(&json_report(&direct), &retired),
        diagnostics
    );
    let diagnostic = diagnostics[0].to_string();
    for expected in [
        "dev.yaml",
        "people",
        "bindings",
        "seeds",
        "destinations.hooks",
        "evidenceProviders",
        "reviewAuthorities",
        "taskGrantStatus",
        "secretProviders",
        "issuer",
    ] {
        assert!(diagnostic.contains(expected), "{diagnostic}");
    }
}

#[test]
fn retired_dev_clients_kind_is_refused_under_any_filename() {
    let (_scratch, project) = generic_fixture();
    let renamed = project.join("tests/legacy-clients.yaml");
    fs::write(
        &renamed,
        "apiVersion: id.registrystack.org/formats/breg/dev-clients/v1alpha1\nkind: BRegDevClients\n",
    )
    .unwrap();

    for output in [
        check_file(&renamed, &["--format", "json"]),
        bregctl(&["check", path(&project), "--format", "json"]),
    ] {
        let report = json_report(&output);
        assert_eq!(output.status.code(), Some(1), "{report}");
        let diagnostics = diagnostics_about(&report, &renamed);
        assert_eq!(diagnostics.len(), 1, "{report}");
        assert_eq!(
            diagnostics[0]["code"],
            "breg.check.retired-development-file"
        );
        let text = diagnostics[0].to_string();
        for expected in [
            "dev.yaml",
            "destinations.hooks",
            "evidenceProviders",
            "reviewAuthorities",
            "taskGrantStatus",
            "secretProviders",
            "issuer",
        ] {
            assert!(text.contains(expected), "{text}");
        }
    }
}

#[test]
fn unreadable_dev_clients_paths_fail_as_unreadable_before_retirement_refusal() {
    let (_scratch, project) = generic_fixture();
    let missing = project.join("dev-clients.yaml");
    let target = project.join("target-clients.yaml");
    fs::write(&target, "unparseable: [").unwrap();
    let symlink_dir = project.join("links");
    fs::create_dir(&symlink_dir).unwrap();
    let symlink = symlink_dir.join("dev-clients.yaml");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &symlink).unwrap();
    let parent_traversal = project.join("links/../dev-clients.yaml");

    for candidate in [&missing, &symlink, &parent_traversal] {
        let output = check_file(candidate, &["--format", "json"]);
        let report = json_report(&output);
        assert_eq!(output.status.code(), Some(3), "{candidate:?}: {report}");
        assert_eq!(
            report["diagnostics"][0]["code"], "breg.check.file-unreadable",
            "{candidate:?}: {report}"
        );
    }
}
