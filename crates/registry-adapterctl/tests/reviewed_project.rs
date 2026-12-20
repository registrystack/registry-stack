// SPDX-License-Identifier: Apache-2.0

//! Start without a generated projection. These assertions deliberately
//! compare independent fixtures across approval and deployment boundaries.

use serde_json::Value;
use std::{fs, path::Path, process::Command};

const PREVIEW: &[&str] = &[
    "mapping",
    "preview",
    "pupil.mapping.yaml",
    "--input",
    "preview/good.json",
    "--input",
    "preview/bad-role.json",
];
const CHECK: &[&str] = &["check", "project.yaml", "--deny-warnings"];
const LOCK: &[&str] = &["project", "lock", "project.yaml"];
const COMPILE: &[&str] = &["compile", "project.yaml"];
const REPLAY: &[&str] = &[
    "fixtures",
    "replay",
    "project.yaml",
    "--fixtures",
    "fixtures/retrieve.yaml",
];
const SCRIPT: &str = "scripts/pupil.rhai";

fn example(generated: bool) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/pupil-consultation");
    for file in [
        "pupil.mapping.yaml",
        "project.yaml",
        "pack.yaml",
        "schemas/pupil.schema.json",
        "scripts/check-key.rhai",
        "fixtures/retrieve.yaml",
        "preview/expected.yaml",
        "preview/outputs/good.json",
        "preview/good.json",
        "preview/bad-role.json",
        SCRIPT,
    ] {
        if file == SCRIPT && !generated {
            continue;
        }
        let target = root.path().join(file);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(source.join(file), target).unwrap();
    }
    root
}

fn run(root: &Path, args: &[&str], expected: Option<&str>) -> Value {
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
    assert_eq!(
        output.status.code(),
        Some(i32::from(expected.is_some())),
        "{args:?} {report}"
    );
    if let Some(code) = expected {
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == code),
            "{args:?} {report}"
        );
    } else {
        assert_eq!(report["ok"], true, "{args:?} {report}");
        if let Some(findings) = report.get("diagnostics") {
            assert_eq!(findings, &serde_json::json!([]), "{args:?} {report}");
        }
    }
    report
}

fn edit(root: &Path, file: &str, before: &str, after: &str) {
    let path = root.join(file);
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains(before), "{file}");
    fs::write(path, text.replacen(before, after, 1)).unwrap();
}

fn assert_unused_tables(report: &Value, expected: &[&str]) {
    let unused = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "adapter.pack.code-map-unreferenced")
        .map(|d| d["path"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(unused, expected, "{report}");
}

#[cfg(unix)]
#[test]
fn bound_check_uses_the_pinned_model_even_if_the_script_directory_is_a_link() {
    let dir = example(true);
    let root = dir.path();
    fs::create_dir(root.join("sub")).unwrap();
    fs::rename(root.join("scripts"), root.join("sub/scripts")).unwrap();
    std::os::unix::fs::symlink("sub/scripts", root.join("scripts")).unwrap();
    for args in [LOCK, CHECK, COMPILE, REPLAY] {
        run(root, args, None);
    }
}

#[test]
fn invalid_artifact_paths_are_not_reported_as_digest_mismatches() {
    for (file, pointer) in [
        (SCRIPT, "/artifacts/scripts/0/file"),
        ("pupil.mapping.yaml", "/artifacts/scripts/0/mapping/file"),
        ("schemas/pupil.schema.json", "/artifacts/schemas/0/file"),
    ] {
        let dir = example(true);
        let root = dir.path();
        edit(root, "project.yaml", file, &format!("scripts/../{file}"));
        let original = fs::read(root.join("project.yaml")).unwrap();
        for args in [LOCK, CHECK, COMPILE, REPLAY] {
            let code = "adapter.project.artifact-path";
            let report = run(root, args, Some(code));
            let diagnostics = report["diagnostics"].as_array().unwrap();
            assert_eq!(
                diagnostics
                    .iter()
                    .filter(|d| d["code"] == code && d["path"] == pointer)
                    .count(),
                1,
                "{args:?} {file} {report}"
            );
            assert!(
                diagnostics
                    .iter()
                    .all(|d| d["code"] != "adapter.project.digest-pin-required"),
                "{args:?} {file} {report}"
            );
            assert_eq!(fs::read(root.join("project.yaml")).unwrap(), original);
        }
    }
}

#[test]
fn project_lock_preserves_a_commented_mapping_header() {
    relock_pupil_mapping(false);
}

#[test]
fn project_lock_handles_mapping_as_the_first_script_member() {
    relock_pupil_mapping(true);
}

fn relock_pupil_mapping(mapping_first: bool) {
    let dir = example(true);
    let root = dir.path();
    let digest =
        |file: &str| registry_platform_config::sha256_uri(&fs::read(root.join(file)).unwrap());
    let model = "pupil.mapping.yaml";
    let old_model = digest(model);
    let old_script = digest(SCRIPT);
    for file in [model, "project.yaml"] {
        edit(
            root,
            file,
            "entrypoint: project_pupil",
            "entrypoint: project_student",
        );
    }
    run(root, &["mapping", "generate", model], None);
    let new_model = digest(model);
    let new_script = digest(SCRIPT);
    assert_ne!(old_model, new_model);
    assert_ne!(old_script, new_script);

    let path = root.join("project.yaml");
    let project = fs::read_to_string(&path).unwrap();
    let (prefix, inventory) = project.split_once("    - id: pupil\n").unwrap();
    let (_, suffix) = inventory.split_once("  schemas:\n").unwrap();
    let script = format!("id: pupil\n      file: {SCRIPT}\n      digest: {old_script} # generated");
    let comment = if mapping_first { "" } else { " # review" };
    let mapping =
        format!("mapping:{comment}\n        file: {model}\n        digest: {old_model} # model");
    let entry = if mapping_first {
        format!("{mapping}\n      {script}")
    } else {
        format!("{script}\n      {mapping}")
    };
    let authored = format!("{prefix}    - {entry}\n  schemas:\n{suffix}");
    fs::write(&path, &authored).unwrap();
    let expected = authored
        .replace(&old_model, &new_model)
        .replace(&old_script, &new_script);
    for status in ["updated", "unchanged"] {
        assert_eq!(run(root, LOCK, None)["inventory"], status);
        assert_eq!(fs::read_to_string(&path).unwrap(), expected);
    }
    run(root, CHECK, None);
}

#[test]
fn project_lock_refuses_a_flow_mapping_without_writing() {
    let dir = example(true);
    let root = dir.path();
    let model = "pupil.mapping.yaml";
    let pin = registry_platform_config::sha256_uri(&fs::read(root.join(model)).unwrap());
    edit(
        root,
        "project.yaml",
        &format!("mapping:\n        file: {model}\n        digest: {pin}"),
        &format!("mapping: {{ file: {model}, digest: {pin} }}"),
    );
    edit(
        root,
        model,
        "kind: AdapterMapping",
        "kind: AdapterMapping # reviewed",
    );
    let path = root.join("project.yaml");
    let before = fs::read(&path).unwrap();
    let report = run(root, LOCK, Some("adapterctl.project-lock-layout"));
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/artifacts/scripts/0/mapping/digest"
    );
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn project_lock_refuses_oversized_artifacts_without_repinning_anything() {
    for (file, limit) in [
        (
            "pupil.mapping.yaml",
            registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES,
        ),
        ("schemas/pupil.schema.json", 256 * 1024),
        (
            SCRIPT,
            registry_adapter_core::MAXIMUM_GENERATED_SCRIPT_BYTES,
        ),
    ] {
        let dir = example(true);
        let root = dir.path();
        let before = fs::read(root.join("project.yaml")).unwrap();
        fs::write(root.join(file), vec![b' '; limit + 1]).unwrap();
        for args in [LOCK, CHECK] {
            let report = run(root, args, Some("adapter.project.digest-pin-required"));
            assert!(
                report.to_string().contains("over its authoring bound"),
                "{report}"
            );
            assert_eq!(fs::read(root.join("project.yaml")).unwrap(), before);
        }
    }
}

#[test]
fn a_table_change_requires_new_approval_even_if_every_script_byte_is_unchanged() {
    let dir = example(false);
    let root = dir.path();
    // Both values fit the type and enum. This makes a wrong code detectable
    // only by exact comparison and the reviewed pack pin.
    edit(
        root,
        "schemas/pupil.schema.json",
        r#"["P"]"#,
        r#"["P", "Q"]"#,
    );
    // Every artifact digest, including the nested model, must be refreshed.
    edit(
        root,
        "pupil.mapping.yaml",
        "kind: AdapterMapping",
        "kind: AdapterMapping # reviewed",
    );
    run(root, &["mapping", "check", "pupil.mapping.yaml"], None);
    let preview = run(root, PREVIEW, None);
    assert_eq!(preview["accepted"], 1);
    assert_eq!(preview["refused"], 1);
    assert!(!root.join(SCRIPT).exists());
    run(root, &["mapping", "generate", "pupil.mapping.yaml"], None);
    let bytes = fs::read(root.join(SCRIPT)).unwrap();
    run(root, LOCK, None);
    let project = fs::read(root.join("project.yaml")).unwrap();
    run(root, LOCK, None);
    assert_eq!(fs::read(root.join("project.yaml")).unwrap(), project);
    for args in [CHECK, COMPILE, REPLAY] {
        run(root, args, None);
    }
    edit(root, "pack.yaml", "student: P", "student: Q");
    run(root, PREVIEW, Some("adapterctl.mapping-preview-mismatch"));
    for args in [CHECK, COMPILE, REPLAY] {
        let report = run(root, args, Some("adapter.project.pin-digest-mismatch"));
        assert_unused_tables(&report, &[]);
    }
    edit(
        root,
        "preview/outputs/good.json",
        r#""role": "P""#,
        r#""role": "Q""#,
    );
    edit(root, "fixtures/retrieve.yaml", "role: P", "role: Q");
    run(root, PREVIEW, None);
    run(root, LOCK, None);
    assert_ne!(fs::read(root.join("project.yaml")).unwrap(), project);
    for args in [CHECK, COMPILE, REPLAY] {
        run(root, args, None);
    }
    assert_eq!(fs::read(root.join(SCRIPT)).unwrap(), bytes);
}

#[test]
fn a_stale_pin_defers_table_usage_but_keeps_structural_errors() {
    let dir = example(true);
    let root = dir.path();
    edit(root, "pack.yaml", "student: P", "student: [P]");
    for args in [CHECK, COMPILE, REPLAY] {
        let report = run(root, args, Some("adapter.pack.code-map-entry-not-scalar"));
        assert_unused_tables(&report, &[]);
    }
}

#[test]
fn a_missing_transform_cannot_hide_an_unused_table_in_a_mixed_project() {
    let dir = example(true);
    let root = dir.path();
    edit(
        root,
        "pack.yaml",
        "codeMaps:",
        "codeMaps:\n  - id: unused\n    entries: { other: Q }",
    );
    run(root, LOCK, None);
    edit(
        root,
        "project.yaml",
        "  collections:",
        "  collections:\n    - recordType: teachers\n      registry: https://registry.example/registries/teachers\n      dataSchema: pupil",
    );
    edit(
        root,
        "project.yaml",
        "bindings:",
        "bindings:\n  - id: teacher-retrieve\n    operation: retrieve\n    recordType: teachers\n    route: pupil-read",
    );
    let report = run(root, CHECK, Some("adapter.project.transform-uncompilable"));
    assert_unused_tables(&report, &["/codeMaps/0"]);
}

#[test]
fn only_selected_verified_models_can_claim_a_table() {
    let dir = example(true);
    let root = dir.path();
    edit(
        root,
        "pack.yaml",
        "codeMaps:",
        "codeMaps:\n  - id: unused\n    entries: { other: Q }",
    );
    edit(
        root,
        "pupil.mapping.yaml",
        "codeMap: roles",
        "codeMap: roles # codeMap: unused",
    );
    run(root, LOCK, None);
    for args in [CHECK, COMPILE, REPLAY] {
        let report = run(root, args, Some("adapter.pack.code-map-unreferenced"));
        assert_unused_tables(&report, &["/codeMaps/0"]);
    }
    // An inventoried model with no binding also cannot claim its table.
    let dir = example(true);
    let root = dir.path();
    edit(
        root,
        "project.yaml",
        "      transform:\n        script: pupil\n        entrypoint: project_pupil\n",
        "",
    );
    run(root, CHECK, Some("adapter.pack.code-map-unreferenced"));

    let dir = example(true);
    let root = dir.path();
    let text = fs::read_to_string(root.join("project.yaml")).unwrap();
    let start = text.find("      mapping:\n").unwrap();
    let end = text.find("  schemas:\n").unwrap();
    fs::write(
        root.join("project.yaml"),
        format!("{}{}", &text[..start], &text[end..]),
    )
    .unwrap();
    run(root, CHECK, Some("adapter.pack.code-map-unreferenced"));
    // Removing the unused table resolves that error, but leaves a script
    // calling a projection helper without the checked native plan.
    edit(
        root,
        "pack.yaml",
        "codeMaps:\n  - id: roles\n    entries:\n      student: P\n",
        "",
    );
    run(root, LOCK, None);
    run(root, CHECK, Some("adapter.project.transform-uncompilable"));
}

#[test]
fn re_pinning_edited_code_cannot_make_it_the_generated_mapping() {
    for strip in [false, true] {
        let dir = example(true);
        let root = dir.path();
        if strip {
            let text = fs::read_to_string(root.join(SCRIPT)).unwrap();
            fs::write(
                root.join(SCRIPT),
                text.split_inclusive('\n').skip(3).collect::<String>(),
            )
            .unwrap();
            run(root, LOCK, None);
        } else {
            edit(
                root,
                "project.yaml",
                "entrypoint: project_pupil",
                "entrypoint: project_person",
            );
        }
        for args in [CHECK, COMPILE, REPLAY] {
            let report = run(root, args, Some("adapter.project.transform-uncompilable"));
            assert_unused_tables(&report, &[]);
        }
    }
}

#[cfg(unix)]
#[test]
fn example_check_judges_every_top_level_sample_and_skips_output_directories() {
    let dir = example(true);
    let root = dir.path();
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/scripts/preview-samples.sh");
    let preview = || {
        Command::new("bash")
            .current_dir(root)
            .env(
                "REGISTRY_CARGO_RUNTIME_LIBRARY_PATH",
                std::env::var_os("DYLD_FALLBACK_LIBRARY_PATH").unwrap_or_default(),
            )
            .arg(&script)
            .args([
                env!("CARGO_BIN_EXE_adapterctl"),
                "pupil.mapping.yaml",
                "preview",
                "--pack",
                "pack.yaml",
            ])
            .output()
            .unwrap()
    };
    let first = preview();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    fs::copy(
        root.join("preview/good.json"),
        root.join("preview/third.json"),
    )
    .unwrap();
    edit(
        root,
        "preview/expected.yaml",
        "samples:",
        "samples:\n  third:\n    type: refused\n    target: role",
    );
    let result = preview();
    assert_eq!(result.status.code(), Some(1));
    let report = String::from_utf8_lossy(&result.stdout).to_string()
        + &String::from_utf8_lossy(&result.stderr);
    assert!(
        report.contains("adapterctl.mapping-preview-mismatch") && report.contains("third"),
        "{report}"
    );
    assert!(
        !report.contains("0007") && !report.contains("L-02"),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn project_lock_and_check_agree_on_the_resolved_model_directory() {
    for (file, inside) in [
        ("pupil.mapping.yaml", false),
        ("scripts/pupil.rhai", false),
        ("schemas/pupil.schema.json", false),
        ("schemas/pupil.schema.json", true),
    ] {
        let dir = example(true);
        let root = dir.path();
        let bundle = root.join("bundle");
        let outside = tempfile::tempdir().unwrap();
        for entry in ["pupil.mapping.yaml", SCRIPT, "schemas/pupil.schema.json"] {
            let target = bundle.join(entry);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::rename(root.join(entry), target).unwrap();
            edit(
                root,
                "project.yaml",
                &format!("file: {entry}"),
                &format!("file: bundle/{entry}"),
            );
        }
        // All tests keep exactly the original contents and digest. Only
        // the destination of the filesystem link changes.
        let destination = if inside {
            bundle.join("owned.json")
        } else if file == "pupil.mapping.yaml" {
            outside.path().join("external.yaml")
        } else {
            root.join("outside-model")
        };
        fs::rename(bundle.join(file), &destination).unwrap();
        std::os::unix::fs::symlink(&destination, bundle.join(file)).unwrap();
        let before = fs::read(root.join("project.yaml")).unwrap();
        for args in [LOCK, CHECK] {
            run(
                root,
                args,
                (!inside).then_some("adapter.project.digest-pin-required"),
            );
        }
        assert_eq!(before, fs::read(root.join("project.yaml")).unwrap());
    }
}
