// SPDX-License-Identifier: Apache-2.0

//! Compare an independent expected document with the library, CLI preview
//! and (for Consultation) the pinned project running an intercepted Retrieve.

use registry_adapter_transform::{AdapterMapping, Budget, TransformPlan};
use registry_platform_yaml::Reader;
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn example(file: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples")
        .join(file);
    Reader::new(file)
        .scan(&fs::read(path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn write(root: &Path, file: &str, value: &Value) {
    fs::write(root.join(file), serde_json::to_vec(value).unwrap()).unwrap();
}

fn run(root: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_adapterctl"))
        .current_dir(root)
        .arg("--format=json")
        .args(args)
        .args(["--pack", "pack.yaml"])
        .output()
        .unwrap();
    assert!(
        output.stderr.is_empty(),
        "{args:?} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "{args:?} {report}");
    assert_eq!(report["ok"], true, "{args:?} {report}");
    if let Some(diagnostics) = report.get("diagnostics") {
        assert_eq!(diagnostics, &json!([]), "{args:?} {report}");
    }
    report
}

struct Example {
    model: Value,
    schema: Value,
    source: Value,
    expected: Value,
}

fn district() -> Example {
    let file = |name: &str| example(&format!("transform/district/{name}"));
    Example {
        model: file("district.mapping.yaml"),
        schema: file("district.schema.json"),
        source: json!({"pupils":file("pupils.json"),"schools":file("schools.json"),
            "enrollments":file("enrollments.json")}),
        expected: file("expected.json"),
    }
}

#[test]
fn district_document_survives_consultation_without_losing_join_coverage() {
    let mut district = district();
    let mut duplicate = district.source.clone();
    duplicate["enrollments"][2]["id"] = json!("E1");
    let mut uncovered = district.source.clone();
    uncovered["enrollments"][2]["schoolId"] = json!("unknown");
    district.compare(&[
        (duplicate, "mapping.duplicate", "pupils[].enrollments"),
        (uncovered.clone(), "mapping.relationship", "campus"),
    ]);
    // If the inner join may drop an enrolment, the outer join must still
    // account for every enrolment via a reachable pupil.
    district.model["joins"][1]
        .as_object_mut()
        .unwrap()
        .remove("requireAll");
    district.compare(&[(uncovered, "mapping.relationship", "registrations")]);
}

#[test]
fn school_consultation_checks_the_last_enrolment_and_the_selected_pupil() {
    let mut school = Example {
        model: example("transform/school/school.mapping.yaml"),
        schema: example("transform/school/school.schema.json"),
        source: example("transform/school/input.json"),
        expected: example("transform/school/expected.json"),
    };
    let mut extra = school.source.clone();
    extra["orgs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"sourcedId":"S2","name":"Bay","type":"school"}));
    extra["enrollments"].as_array_mut().unwrap().push(json!({
        "user":{"sourcedId":"U1"},"school":{"sourcedId":"S2"},"role":"student"
    }));
    let mut bad_role = extra.clone();
    bad_role["enrollments"][1]["role"] = json!("Student");
    let mut other_pupil = extra.clone();
    other_pupil["enrollments"][1]["user"]["sourcedId"] = json!("U2");
    school.compare(&[
        (bad_role, "mapping.unmapped", "schools[].role"),
        (other_pupil, "mapping.relationship", "schools"),
    ]);
    school.model["joins"][0]["requireAll"] = json!("left");
    extra["enrollments"][1]["school"]["sourcedId"] = json!("unknown");
    school.compare(&[(extra, "mapping.relationship", "campus")]);
}

#[test]
fn optional_scalar_paths_reject_malformed_parents_and_filter_rows_across_consumers() {
    let mut mapping = example("pupil-consultation/pupil.mapping.yaml");
    mapping["assignments"] = json!([
        {"target":"role","from":"role"},
        {"target":"nickname","from":"person.name","whenMissing":"omit"},
        {"target":"number","from":r#"ids[type = "student"].id"#,"whenMissing":"omit"}
    ]);
    let mut schema = example("pupil-consultation/schemas/pupil.schema.json");
    schema["properties"] = json!({
        "role":{"type":"string"}, "nickname":{"type":"string"}, "number":{"type":"string"}
    });
    schema["required"] = json!(["role"]);
    let case = Example {
        model: mapping,
        schema,
        source: json!({"role":"student","person":{"name":null}}),
        expected: json!({"role":"student"}),
    };
    case.compare(&[
        (
            json!({"role":"student","person":7}),
            "mapping.conversion",
            "nickname",
        ),
        (
            json!({"role":"student","ids":[{}]}),
            "mapping.conversion",
            "number",
        ),
    ]);
}

#[test]
fn nested_selectors_and_code_tables_agree_on_every_preview_target() {
    let mut case = district();
    let assignments =
        &mut case.model["assignments"][0]["each"]["assignments"][2]["each"]["assignments"];
    assignments.as_array_mut().unwrap().push(json!({
        "target":"role","from":r#"roles[type = "active"].code"#,"codeMap":"roles"
    }));
    let item =
        &mut case.schema["properties"]["pupils"]["items"]["properties"]["enrollments"]["items"];
    item["properties"]["role"] = json!({"type":"string","enum":["P"]});
    item["required"].as_array_mut().unwrap().push(json!("role"));
    for row in case.source["enrollments"].as_array_mut().unwrap() {
        row["roles"] = json!([{"type":"past","code":"ignored"},{"type":"active","code":"student"}]);
    }
    for pupil in case.expected["pupils"].as_array_mut().unwrap() {
        for row in pupil["enrollments"].as_array_mut().unwrap() {
            row["role"] = json!("P");
        }
    }
    let mut unmapped = case.source.clone();
    unmapped["enrollments"][2]["roles"][1]["code"] = json!("Student");
    let mut ambiguous = case.source.clone();
    ambiguous["enrollments"][2]["roles"][0]["type"] = json!("active");
    let field = "pupils[].enrollments[].role";
    let refused = [
        (unmapped, "mapping.unmapped", field),
        (ambiguous, "mapping.duplicate", field),
    ];
    case.model["mapping"] = example("pupil-consultation/pupil.mapping.yaml")["mapping"].clone();
    case.compare(&refused);
    case.model["mapping"]["target"] = json!("evidence");
    case.compare(&refused);
    case.model["mapping"]["target"] = json!("ingestion");
    case.model["mapping"]["ingestionMode"] = json!("immediate");
    case.compare(&refused);
    case.model["mapping"]["ingestionMode"] = json!("proposal");
    case.expected = json!({"startInput":{"input":case.expected},"submitBody":{}});
    case.compare(&refused);
}

impl Example {
    fn compare(&self, refusals: &[(Value, &str, &str)]) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for folder in ["scripts", "schemas", "outputs"] {
            fs::create_dir(root.join(folder)).unwrap();
        }
        let model: AdapterMapping = serde_json::from_value(self.model.clone()).unwrap();
        // Project lock rewrites digests in block YAML. Omit the unused table
        // for the district document, preserving the pack's script inventory.
        let mut pack =
            include_str!("../../../products/adapter/examples/pupil-consultation/pack.yaml")
                .to_owned();
        let tables = if model.code_map_ids().is_empty() {
            pack.replace_range(
                pack.find("codeMaps:").unwrap()..pack.find("scripts:").unwrap(),
                "",
            );
            Vec::new()
        } else {
            serde_json::from_value(example("pupil-consultation/pack.yaml")["codeMaps"].clone())
                .unwrap()
        };
        let plan = TransformPlan::compile(&model, &self.schema, &tables).unwrap();
        assert_eq!(
            plan.apply(&self.source, Budget::default()).unwrap(),
            self.expected
        );
        for (source, code, field) in refusals {
            let error = plan.apply(source, Budget::default()).unwrap_err();
            assert_eq!((error.code, error.target.as_str()), (*code, *field));
        }
        fs::write(root.join("pack.yaml"), pack).unwrap();
        write(root, "schemas/pupil.schema.json", &self.schema);
        let mut hosted = self.model.clone();
        let header = &mut hosted["mapping"];
        if header["target"] == "document" {
            header["target"] = json!("consultation");
        }
        header["script"] = json!("scripts/pupil.rhai");
        header["entrypoint"] = json!("project_pupil");
        header["targetSchema"] = json!("schemas/pupil.schema.json");
        write(root, "pupil.mapping.yaml", &hosted);
        self.preview(root, refusals);
        if hosted["mapping"]["target"] == "consultation" {
            self.replay(root, refusals);
        }
    }

    fn preview(&self, root: &Path, refusals: &[(Value, &str, &str)]) {
        write(root, "good.json", &self.source);
        write(root, "outputs/good.json", &self.expected);
        let mut expected = example("pupil-consultation/preview/expected.yaml");
        expected["samples"]
            .as_object_mut()
            .unwrap()
            .remove("bad-role");
        let names: Vec<_> = (0..refusals.len())
            .map(|i| format!("bad-{i}.json"))
            .collect();
        let mut args = vec![
            "mapping",
            "preview",
            "pupil.mapping.yaml",
            "--input",
            "good.json",
        ];
        for (i, (source, _, field)) in refusals.iter().enumerate() {
            write(root, &names[i], source);
            expected["samples"][format!("bad-{i}")] = json!({"type":"refused","target":field});
            args.extend(["--input", &names[i]]);
        }
        write(root, "expected.yaml", &expected);
        let preview = run(root, &args);
        assert_eq!(preview["accepted"], 1);
        assert_eq!(preview["refused"], refusals.len());
        assert_eq!(preview["mismatched"], 0);
        assert_eq!(preview["results"][0]["matched"], true);
        assert_eq!(preview["results"][0]["output"], self.expected);
        for (i, (_, code, field)) in refusals.iter().enumerate() {
            let result = &preview["results"][i + 1];
            assert_eq!(result["outcome"], "refused");
            assert_eq!(result["failure"], *code);
            assert_eq!(result["field"], *field);
            assert_eq!(result["matched"], true);
            assert!(result.get("output").is_none());
        }
    }

    fn replay(&self, root: &Path, refusals: &[(Value, &str, &str)]) {
        let pupil = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/examples/pupil-consultation");
        for file in ["project.yaml", "scripts/check-key.rhai"] {
            fs::copy(pupil.join(file), root.join(file)).unwrap();
        }
        run(root, &["mapping", "generate", "pupil.mapping.yaml"]);
        run(root, &["project", "lock", "project.yaml"]);
        let mut fixture = example("pupil-consultation/fixtures/retrieve.yaml");
        let entry = |source: &Value, expected: Value| {
            let mut entry = fixture["entries"][0].clone();
            entry["upstream"][0]["response"]["body"]["items"] =
                json!([{"key":"U1","value":source}]);
            entry["expected"] = expected;
            entry
        };
        let mut entries = vec![entry(
            &self.source,
            json!({
                "type":"response","status":200,
                "headers":{"cache-control":"no-store","content-type":"application/json"},
                "body":{"recordId":"U1","data":self.expected}
            }),
        )];
        for (source, _, _) in refusals {
            entries.push(entry(
                source,
                json!({"type":"problem","class":"script",
                "code":"https://govstack.global/problems/digital-registries/internal-error"}),
            ));
        }
        fixture["entries"] = Value::Array(entries);
        write(root, "retrieve.yaml", &fixture);
        let replay = run(
            root,
            &[
                "fixtures",
                "replay",
                "project.yaml",
                "--fixtures",
                "retrieve.yaml",
            ],
        );
        assert_eq!(replay["entries"], 1 + refusals.len());
        assert_eq!(replay["upstreamExchanges"], 1 + refusals.len());
    }
}
