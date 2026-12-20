// SPDX-License-Identifier: Apache-2.0

//! Exercise the source-built binary in a directory with no deployment artifacts.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use registry_adapter_transform::{
    parse_exact_json, AdapterMapping, Budget, TransformPlan, ADAPTER_MAPPING_FORMAT,
    MAXIMUM_DOCUMENT_BYTES,
};
use registry_platform_yaml::{Expect, Reader};
use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};

const MODEL: &str = "config/district.mapping.yaml";
const DATASETS: &[&str] = &[
    "--dataset",
    "schools=schools.json",
    "--dataset",
    "pupils=pupils.json",
    "--dataset",
    "enrollments=enrollments.json",
];

fn invoke(dir: &Path, args: &[&str]) -> Output {
    let result = Command::new(env!("CARGO_BIN_EXE_registry-transform"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    for stream in [&result.stdout, &result.stderr] {
        let text = String::from_utf8_lossy(stream);
        for marker in ["DO_NOT_PRINT", "Fjord", "E3", "9007199254740993"] {
            assert!(!text.contains(marker));
        }
    }
    result
}

fn success(dir: &Path, args: &[&str]) -> String {
    let output = invoke(dir, args);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("experimental"));
    assert!(report.contains("identity="));
    report
}

fn refused(dir: &Path, args: &[&str], class: &str) -> String {
    let before = fs::read_dir(dir).unwrap().count();
    let output = invoke(dir, args);
    assert_eq!(
        output.status.code(),
        Some(match class {
            "usage" => 2,
            "output" => 3,
            _ => 1,
        }),
        "{output:?}"
    );
    assert!(output.stdout.is_empty());
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(
        message.contains(&format!("error[adapter.transform.{class}]")),
        "{message}"
    );
    assert_eq!(before, fs::read_dir(dir).unwrap().count());
    assert!(!dir.join("result.json").exists());
    message
}

fn district() -> TempDir {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/transform/district");
    fs::create_dir(dir.join("config")).unwrap();
    for name in ["district.mapping.yaml", "district.schema.json"] {
        fs::copy(source.join(name), dir.join("config").join(name)).unwrap();
    }
    for dataset in [
        "pupils.json",
        "enrollments.json",
        "schools.json",
        "expected.json",
    ] {
        fs::copy(source.join(dataset), dir.join(dataset)).unwrap();
    }
    tmp
}

fn read(dir: &Path, name: &str) -> Value {
    parse_exact_json(&fs::read(dir.join(name)).unwrap()).unwrap()
}

fn plan(dir: &Path) -> TransformPlan {
    let model = Reader::new(MODEL)
        .decode::<AdapterMapping>(
            &fs::read(dir.join(MODEL)).unwrap(),
            &Expect::one(&ADAPTER_MAPPING_FORMAT),
        )
        .unwrap()
        .value;
    TransformPlan::compile(&model, &read(dir, "config/district.schema.json"), &[]).unwrap()
}

fn assembled(dir: &Path) -> Value {
    let input = json!({
        "pupils": read(dir, "pupils.json"),
        "enrollments": read(dir, "enrollments.json"),
        "schools": read(dir, "schools.json"),
    });
    fs::write(dir.join("assembled.json"), input.to_string()).unwrap();
    input
}

#[test]
fn library_and_both_input_modes_produce_the_same_validated_document_and_identity() {
    let tmp = district();
    let dir = tmp.path();
    let plan = plan(dir);
    let expected = read(dir, "expected.json");
    assert_eq!(
        plan.apply(&assembled(dir), Budget::default()).unwrap(),
        expected
    );

    let checked = success(dir, &["check", MODEL, "--deny-warnings"]);
    assert!(checked.contains(plan.identity()));
    let root = success(
        dir,
        &[
            "run",
            MODEL,
            "--input",
            "assembled.json",
            "--output",
            "whole.json",
        ],
    );
    let split = success(
        dir,
        &[&["run", MODEL, "--output", "split.json"], DATASETS].concat(),
    );
    assert_eq!(checked, root);
    assert_eq!(checked, split);
    assert_eq!(expected, read(dir, "whole.json"));
    assert_eq!(expected, read(dir, "split.json"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.join("split.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn both_modes_report_only_the_library_category_and_compiled_target_on_refusal() {
    let tmp = district();
    let dir = tmp.path();
    let mut schools = read(dir, "schools.json");
    schools[1]["id"] = json!("DO_NOT_PRINT");
    fs::write(dir.join("schools.json"), schools.to_string()).unwrap();
    let refusal = plan(dir)
        .apply(&assembled(dir), Budget::default())
        .unwrap_err();
    let prefix = ["run", MODEL, "--output", "result.json"];
    for mode in [DATASETS, &["--input", "assembled.json"]] {
        let error = refused(dir, &[&prefix, mode].concat(), "mapping");
        assert!(error.contains(&format!("category={}", refusal.code)));
        assert!(error.contains(&format!("target={}", refusal.target)));
    }
}

#[test]
fn datasets_must_be_exactly_the_named_arrays_and_cannot_mix_with_input() {
    let tmp = district();
    let dir = tmp.path();
    let prefix = ["run", MODEL, "--output", "result.json"];
    refused(dir, &prefix, "usage");
    refused(
        dir,
        &[&prefix, DATASETS, &["--input", "DO_NOT_PRINT"]].concat(),
        "usage",
    );
    refused(
        dir,
        &[&prefix, DATASETS, &["--DO_NOT_PRINT"]].concat(),
        "usage",
    );
    refused(dir, &[&prefix[..], &DATASETS[..4]].concat(), "input");
    for extra in [
        "schools=schools.json",
        "DO_NOT_PRINT=pupils.json",
        "DO_NOT_PRINT",
        "=file",
    ] {
        refused(
            dir,
            &[&prefix, DATASETS, &["--dataset", extra]].concat(),
            "input",
        );
    }
    fs::write(dir.join("pupils.json"), r#"{"DO_NOT_PRINT":true}"#).unwrap();
    refused(dir, &[&prefix, DATASETS].concat(), "input");
}

#[test]
fn output_collisions_do_not_replace_or_leave_temporary_files() {
    let tmp = district();
    let dir = tmp.path();
    let prior = fs::read(dir.join("pupils.json")).unwrap();
    for output in [
        "pupils.json",
        "config",
        "absent/result.json",
        "result.json/",
        "result.json/.",
        "https://DO_NOT_PRINT/result.json",
    ] {
        refused(
            dir,
            &[&["run", MODEL, "--output", output], DATASETS].concat(),
            "output",
        );
    }
    assert_eq!(prior, fs::read(dir.join("pupils.json")).unwrap());
}

#[test]
fn a_busy_output_slot_is_preserved_and_a_different_name_still_works() {
    let tmp = scalar();
    let dir = tmp.path();
    let slot = dir.join(".registry-transform-result.json.tmp");
    fs::write(&slot, "unrelated").unwrap();
    let message = refused(dir, RUN, "output");
    assert!(message.contains(".registry-transform-*.tmp"), "{message}");
    assert!(message.contains("new output name"), "{message}");
    assert!(!message.contains("result.json"));
    let long_name = format!("{}.json", "r".repeat(240));
    let mut retry = RUN.to_vec();
    *retry.last_mut().unwrap() = &long_name;
    success(dir, &retry);
    assert_eq!(read(dir, &long_name), read(dir, "value.json"));
    assert_eq!(fs::read(slot).unwrap(), b"unrelated");
}

#[test]
fn a_broken_review_report_pipe_never_leaves_a_published_or_temporary_file() {
    let tmp = scalar();
    let dir = tmp.path();
    let before = fs::read_dir(dir).unwrap().count();
    for args in [RUN, &["check", ROLE]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let result = Command::new(env!("CARGO_BIN_EXE_registry-transform"))
            .current_dir(dir)
            .args(args)
            .stdout(writer)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(3));
        assert!(!dir.join("result.json").exists());
        assert_eq!(fs::read_dir(dir).unwrap().count(), before);
        let diagnostic = String::from_utf8(result.stderr).unwrap();
        assert!(diagnostic.contains("error[adapter.transform.report]"));
        assert!(!diagnostic.contains("DO_NOT_PRINT"));
        assert!(!diagnostic.contains("internal-error"));
    }
}

#[test]
fn only_one_of_two_writers_can_publish_the_same_name() {
    let tmp = scalar();
    let dir = tmp.path();
    let before = fs::read_dir(dir).unwrap().count();
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(dir, RUN));
        let second = invoke(dir, RUN);
        (first.join().unwrap(), second)
    });
    let (winner, loser) = if first.status.success() {
        (first, second)
    } else {
        (second, first)
    };
    assert!(winner.status.success());
    assert!(winner.stdout.starts_with(b"experimental identity="));
    assert_eq!(loser.status.code(), Some(3));
    assert!(loser.stdout.is_empty());
    assert!(String::from_utf8(loser.stderr)
        .unwrap()
        .contains("adapter.transform.output"));
    assert_eq!(read(dir, "result.json"), read(dir, "value.json"));
    assert_eq!(fs::read_dir(dir).unwrap().count(), before + 1);
}

#[test]
fn malformed_lossy_oversized_or_nonregular_input_never_publishes() {
    let tmp = district();
    let dir = tmp.path();
    let args = [&["run", MODEL, "--output", "result.json"], DATASETS].concat();
    for invalid in [
        r#"[{"id":"DO_NOT_PRINT","\u0069d":"U1"}]"#,
        r#"[{"x":0.10000000000000001}]"#,
        r#"[{"x":18446744073709551615}]"#,
        r#"[{"x":18446744073709551616}]"#,
        r#"["DO_NOT_PRINT"] extra"#,
    ] {
        fs::write(dir.join("schools.json"), invalid).unwrap();
        refused(dir, &args, "input");
    }
    fs::write(
        dir.join("schools.json"),
        vec![b' '; MAXIMUM_DOCUMENT_BYTES + 1],
    )
    .unwrap();
    refused(dir, &args, "budget");
    for path in [
        "config",
        "//DO_NOT_PRINT/share",
        "https://DO_NOT_PRINT/input",
    ] {
        refused(
            dir,
            &["run", MODEL, "--input", path, "--output", "result.json"],
            "input",
        );
    }
}

const SCALAR: &str = r#"apiVersion: id.registrystack.org/formats/adapter/mapping/v1alpha1
kind: AdapterMapping
mapping:
  id: role
  target: consultation
  targetSchema: role.schema.json
  script: not-generated.rhai
  entrypoint: transform_role
assignments:
  - { target: role, from: role }
"#;

const ROLE_SCHEMA: &str = r#"{
    "$id":"https://fiction.example/schemas/role/1/schema.json",
    "type":"object", "required":["role"], "additionalProperties":false,
    "properties":{"role":{"type":"string"}}
}"#;
const ROLE: &str = "role.mapping.yaml";
const RUN: &[&str] = &[
    "run",
    ROLE,
    "--input",
    "value.json",
    "--output",
    "result.json",
];

fn scalar() -> TempDir {
    let tmp = tempdir().unwrap();
    fs::write(tmp.path().join(ROLE), SCALAR).unwrap();
    fs::write(tmp.path().join("role.schema.json"), ROLE_SCHEMA).unwrap();
    fs::write(tmp.path().join("value.json"), r#"{"role":"DO_NOT_PRINT"}"#).unwrap();
    tmp
}

#[test]
fn an_optional_plain_selector_rejects_malformed_or_oversized_input_before_publication() {
    let tmp = scalar();
    let dir = tmp.path();
    let model = format!(
        "{SCALAR}  - {{ target: nickname, from: person.name, whenMissing: omit }}\n  - {{ target: number, from: 'ids[type = \"student\"].id', whenMissing: omit }}\n"
    );
    fs::write(dir.join(ROLE), model).unwrap();
    let mut schema = read(dir, "role.schema.json");
    for field in ["nickname", "number"] {
        schema["properties"][field] = json!({"type":"string"});
    }
    fs::write(dir.join("role.schema.json"), schema.to_string()).unwrap();
    success(dir, &["check", ROLE]);
    let input = dir.join("value.json");
    fs::write(&input, r#"{"role":"student","person":7}"#).unwrap();
    assert!(refused(dir, RUN, "mapping").contains("category=mapping.conversion target=nickname"));
    let too_many = json!({"role":"student","ids":vec![json!({"type":"other"});101]});
    fs::write(input, too_many.to_string()).unwrap();
    refused(dir, RUN, "budget");
}

#[test]
fn existing_hosts_need_no_generated_script_and_proposal_wraps_only_once() {
    for target in [
        "consultation",
        "evidence",
        "ingestion\n  ingestionMode: immediate",
        "ingestion\n  ingestionMode: proposal",
    ] {
        let tmp = scalar();
        let dir = tmp.path();
        fs::write(dir.join(ROLE), SCALAR.replace("consultation", target)).unwrap();
        assert_eq!(success(dir, &["check", ROLE]), success(dir, RUN));
        let value = json!({"role":"DO_NOT_PRINT"});
        let expected = if target.ends_with("proposal") {
            json!({"startInput":{"input":value},"submitBody":{}})
        } else {
            value
        };
        assert_eq!(expected, read(dir, "result.json"));
    }
}

#[test]
fn an_integer_beyond_binary64_precision_survives_an_offline_run() {
    let tmp = scalar();
    let dir = tmp.path();
    fs::write(
        dir.join("role.schema.json"),
        ROLE_SCHEMA.replace(r#""string""#, r#""integer","maximum":18446744073709551615"#),
    )
    .unwrap();
    fs::write(dir.join("value.json"), r#"{"role":9007199254740993}"#).unwrap();
    success(dir, RUN);
    assert_eq!(
        read(dir, "result.json"),
        json!({"role":9007199254740993u64})
    );
}

#[test]
fn check_and_run_have_the_same_closed_configuration_boundary() {
    let tmp = scalar();
    let dir = tmp.path();
    for invalid in [
        SCALAR.replace("consultation", "source-request"),
        SCALAR.replace("role.schema.json", "../DO_NOT_PRINT.json"),
        SCALAR.replace("role.schema.json", "https://DO_NOT_PRINT/schema.json"),
        SCALAR.replace("from: role", "from: role, from: DO_NOT_PRINT"),
        SCALAR.replace("from: role", "unknown: DO_NOT_PRINT"),
        SCALAR.replace("from: role", "from: '${DO_NOT_PRINT}'"),
        SCALAR.replace("target: role", "target: undeclared"),
    ] {
        fs::write(dir.join(ROLE), invalid).unwrap();
        assert_eq!(
            refused(dir, &["check", ROLE], "config"),
            refused(dir, RUN, "config")
        );
    }
    fs::write(dir.join(ROLE), SCALAR).unwrap();
    for invalid in [
        ROLE_SCHEMA.replace("\"string\"", "\"string\",\"type\":\"string\""),
        ROLE_SCHEMA.replace(
            "\"string\"",
            "\"string\",\"$ref\":\"https://DO_NOT_PRINT/schema\"",
        ),
    ] {
        fs::write(dir.join("role.schema.json"), invalid).unwrap();
        refused(dir, &["check", ROLE], "config");
    }
}

#[cfg(unix)]
#[test]
fn schema_cannot_escape_through_a_directory_symlink() {
    let tmp = scalar();
    let elsewhere = scalar();
    let dir = tmp.path();
    std::os::unix::fs::symlink(elsewhere.path(), dir.join("schemas")).unwrap();
    fs::write(
        dir.join(ROLE),
        SCALAR.replace("role.schema.json", "schemas/role.schema.json"),
    )
    .unwrap();
    refused(dir, &["check", ROLE], "config");
}

#[test]
fn reviewed_pack_supplies_the_table_and_its_identity() {
    let tmp = scalar();
    let dir = tmp.path();
    let model = SCALAR.replace("from: role", "from: role, codeMap: roles");
    fs::write(dir.join(ROLE), model).unwrap();
    refused(dir, &["check", ROLE], "config");
    let check = ["check", ROLE, "--pack", "pack.yaml"];
    let pack = r#"apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1
kind: AdapterPack
id: roles
version: "1"
testedVersions: ["1.0"]
endpoints: []
routeTemplates: []
codeMaps:
  - id: roles
    entries: {DO_NOT_PRINT: pupil}
capabilities: {}
"#;
    let mut bounded = read(dir, "role.schema.json");
    bounded["properties"]["role"]["maxLength"] = json!(5);
    fs::write(dir.join("role.schema.json"), bounded.to_string()).unwrap();
    fs::write(
        dir.join("pack.yaml"),
        pack.replace("pupil}", "pupil, teacher: TEACHER}"),
    )
    .unwrap();
    for args in [&check[..], &[RUN, &["--pack", "pack.yaml"]].concat()] {
        let message = refused(dir, args, "config");
        assert!(message.contains("adapter.mapping.invalid-plan"));
        assert!(!message.contains("TEACHER"));
    }
    fs::write(dir.join("role.schema.json"), ROLE_SCHEMA).unwrap();
    for invalid in [
        pack.replace("id: roles\n    entries", "id: unknown\n    entries"),
        pack.replace("pupil", "[pupil]"),
    ] {
        fs::write(dir.join("pack.yaml"), invalid).unwrap();
        refused(dir, &check, "config");
    }
    fs::write(dir.join("pack.yaml"), pack).unwrap();
    let checked = success(dir, &check);
    assert_eq!(
        checked,
        success(dir, &[RUN, &["--pack", "pack.yaml"]].concat())
    );
    assert_eq!(read(dir, "result.json"), json!({"role":"pupil"}));
    fs::write(dir.join("pack.yaml"), pack.replace("pupil", "teacher")).unwrap();
    assert_ne!(checked, success(dir, &check));
}

#[test]
fn late_schema_rejection_preserves_the_output_directory() {
    let tmp = district();
    let dir = tmp.path();
    let mut schools = read(dir, "schools.json");
    schools[1]["name"] = json!(17);
    fs::write(dir.join("schools.json"), schools.to_string()).unwrap();
    refused(
        dir,
        &[&["run", MODEL, "--output", "result.json"], DATASETS].concat(),
        "mapping",
    );
}

#[test]
fn model_errors_locate_the_assignment_without_quoting_bad_values() {
    let tmp = scalar();
    let dir = tmp.path();
    fs::write(
        dir.join(ROLE),
        SCALAR.replace("from: role", "from: 'DO_NOT_PRINT('"),
    )
    .unwrap();
    let diagnostic = refused(dir, &["check", ROLE], "config");
    assert!(diagnostic.contains("AdapterMapping:10:"), "{diagnostic}");
}

#[test]
fn assembled_input_uses_the_exact_dataset_set_and_split_files_share_one_bound() {
    let tmp = district();
    let dir = tmp.path();
    let mut root = assembled(dir);
    root["DO_NOT_PRINT"] = json!([]);
    fs::write(dir.join("assembled.json"), root.to_string()).unwrap();
    let prefix = ["run", MODEL, "--output", "result.json"];
    refused(
        dir,
        &[&prefix[..], &["--input", "assembled.json"]].concat(),
        "input",
    );
    fs::write(
        dir.join("schools.json"),
        format!("[]{}", " ".repeat(MAXIMUM_DOCUMENT_BYTES - 2)),
    )
    .unwrap();
    refused(dir, &[&prefix, DATASETS].concat(), "budget");
    // Checks do not depend on the data files.
    let report = success(dir, &["check", MODEL]);
    for capability in ["document", "joins", "each"] {
        assert!(report.contains(capability), "{report}");
    }
}

#[test]
fn standalone_reads_the_same_parent_and_children_as_a_consultation() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/adapter/examples");
    let school = examples.join("transform/school");
    let model = school.join("school.mapping.yaml");
    let pack = examples.join("pupil-consultation/pack.yaml");
    let input = school.join("input.json");
    let args = [
        "run",
        model.to_str().unwrap(),
        "--pack",
        pack.to_str().unwrap(),
        "--input",
        input.to_str().unwrap(),
        "--output",
        "report.json",
    ];
    success(dir, &args);
    assert_eq!(read(dir, "report.json"), read(&school, "expected.json"));
}

#[test]
fn published_document_examples_match_exactly_and_a_bad_final_row_leaves_no_file() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/adapter/examples");
    for (name, final_field, error) in [
        ("site", "/contacts/1/name", "contacts[].name"),
        ("household", "/members/1/clinicId", "facility"),
        ("graph", "/organisations/0/level", "schools[].kind"),
    ] {
        let temp = tempdir().unwrap();
        let source = examples.join("transform").join(name);
        let model = source.join(format!("{name}.mapping.yaml"));
        let dir = temp.path();
        let args = [
            "run",
            model.to_str().unwrap(),
            "--input",
            "snapshot.json",
            "--output",
            "result.json",
        ];
        let mut input = read(&source, "input.json");
        let path = dir.join("snapshot.json");
        fs::write(&path, input.to_string()).unwrap();
        success(dir, &args);
        let expected = if name == "graph" {
            read(&examples, "offline-graph/mapped.json")
        } else {
            read(&source, "expected.json")
        };
        assert_eq!(read(dir, "result.json"), expected);
        let fresh = tempdir().unwrap();
        *input.pointer_mut(final_field).unwrap() = if name == "household" {
            json!("DO_NOT_PRINT")
        } else {
            Value::Null
        };
        fs::write(fresh.path().join("snapshot.json"), input.to_string()).unwrap();
        let refusal = refused(fresh.path(), &args, "mapping");
        assert!(refusal.contains(error), "{refusal}");
    }
}

#[test]
fn root_values_and_named_dataset_members_must_be_objects() {
    let tmp = scalar();
    for invalid in ["null", "[]", "1", r#""DO_NOT_PRINT""#] {
        fs::write(tmp.path().join("value.json"), invalid).unwrap();
        refused(tmp.path(), RUN, "input");
    }
    let tmp = district();
    let dir = tmp.path();
    fs::write(dir.join("schools.json"), r#"[{"id":"s1"},null]"#).unwrap();
    refused(
        dir,
        &[&["run", MODEL, "--output", "result.json"][..], DATASETS].concat(),
        "input",
    );
}
