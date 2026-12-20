// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `adapterctl job lock`: the digest pins of a job's
//! mapping script (and, on request, its pack) are rewritten in place from the
//! bytes of the files beside the job, and a refusal leaves the job document
//! byte for byte as it was.

use serde_json::{json, Value};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const STALE: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const SHIPPED_MAPPING_PIN: &str =
    "sha256:6b7f1cbbccd57459e15f5ece6282b3ca96946f0525759adcf6acbcc925496da6";
const SHIPPED_PACK_PIN: &str =
    "sha256:eac80ff68c6ae0f69e3c76175689250c957bef580c14d36546835de17a594fc8";

fn products() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/adapter")
}

fn copy_tree(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A copy of the Kobo job example and of the Kobo pack it pins.
fn workspace() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    copy_tree(&products().join("examples/kobotoolbox-job"), root.path());
    std::fs::create_dir_all(root.path().join("pack")).unwrap();
    copy_tree(
        &products().join("packs/kobotoolbox"),
        &root.path().join("pack"),
    );
    root
}

fn path(root: &tempfile::TempDir, name: &str) -> String {
    root.path().join(name).to_str().unwrap().to_owned()
}

fn run_json(arguments: &[&str]) -> (ExitCode, Value) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut all = vec![
        OsString::from("adapterctl"),
        OsString::from("--format=json"),
    ];
    all.extend(arguments.iter().map(OsString::from));
    let exit = registry_adapterctl::main_entry_from(all, &mut stdout, &mut stderr);
    let report = serde_json::from_slice(&stdout).unwrap_or(Value::Null);
    assert_eq!(
        exit == ExitCode::SUCCESS,
        report["ok"] == json!(true),
        "ok must track the exit code: {report}"
    );
    assert_eq!(
        report["version"],
        registry_platform_buildinfo::DISPLAY_VERSION,
        "{report}"
    );
    (exit, report)
}

fn codes(report: &Value) -> Vec<String> {
    report["diagnostics"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|d| d["code"].as_str().unwrap_or_default().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn stale_job(root: &tempfile::TempDir) -> String {
    let job = path(root, "job.yaml");
    let text = std::fs::read_to_string(&job).unwrap();
    assert!(text.contains(SHIPPED_MAPPING_PIN));
    std::fs::write(&job, text.replace(SHIPPED_MAPPING_PIN, STALE)).unwrap();
    job
}

fn job_check(root: &tempfile::TempDir, extra: &[&str]) -> (ExitCode, Value) {
    std::env::set_var("KOBO_TOKEN", "check-contracts");
    let pack = path(root, "pack/pack.yaml");
    let job = path(root, "job.yaml");
    let runtime = path(root, "job-runtime.example.yaml");
    let profile = path(root, "profile.yaml");
    let project = path(root, "project.yaml");
    let mut arguments = vec![
        "job",
        "check",
        pack.as_str(),
        job.as_str(),
        "--runtime-config",
        runtime.as_str(),
        "--profile",
        profile.as_str(),
        "--project-file",
        project.as_str(),
    ];
    arguments.extend_from_slice(extra);
    run_json(&arguments)
}

#[test]
fn job_lock_refuses_oversized_artifacts_without_repinning_anything() {
    let root = workspace();
    let job = stale_job(&root);
    let pins=format!("    model:\n      file: model.yaml\n      digest: {STALE}\n    schema:\n      file: schema.json\n      digest: {STALE}\n    digest: {STALE}");
    let text = std::fs::read_to_string(&job)
        .unwrap()
        .replace(&format!("    digest: {STALE}"), &pins);
    std::fs::write(&job, &text).unwrap();
    std::fs::write(root.path().join("model.yaml"), "model").unwrap();
    std::fs::write(root.path().join("schema.json"), "schema").unwrap();
    for (file, limit) in [
        ("model.yaml", registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES),
        ("schema.json", 256 * 1024),
        (
            "mappings/register-household.rhai",
            registry_adapter_core::MAXIMUM_GENERATED_SCRIPT_BYTES,
        ),
    ] {
        let path = root.path().join(file);
        std::fs::write(&path, vec![b' '; limit + 1]).unwrap();
        let (exit, report) = run_json(&["job", "lock", &job]);
        assert_eq!(exit, ExitCode::from(1), "{report}");
        assert!(
            codes(&report)
                .iter()
                .any(|c| c == "adapterctl.job-lock-pinned-file-too-large"),
            "{report}"
        );
        assert_eq!(std::fs::read_to_string(&job).unwrap(), text);
        std::fs::write(path, "short").unwrap();
    }
}

#[test]
fn lock_updates_the_whole_reviewed_mapping_and_pack_atomically() {
    let root = workspace();
    let job = stale_job(&root);
    let pack = path(&root, "pack/pack.yaml");
    let pins = format!("    model:\n      file: model.yaml\n      digest: {STALE}\n    schema:\n      file: schema.json\n      digest: {STALE}\n    digest: {STALE}");
    let text = std::fs::read_to_string(&job)
        .unwrap()
        .replace(&format!("    digest: {STALE}"), &pins)
        .replace(SHIPPED_PACK_PIN, STALE);
    std::fs::write(&job, &text).unwrap();
    std::fs::write(root.path().join("model.yaml"), "model").unwrap();
    let args = ["job", "lock", &job, "--pack", &pack];
    let (exit, report) = run_json(&args);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        codes(&report)
            .iter()
            .any(|c| c == "adapterctl.job-lock-pinned-file-missing"),
        "{report}"
    );
    assert_eq!(std::fs::read_to_string(&job).unwrap(), text);
    std::fs::write(root.path().join("schema.json"), "schema").unwrap();
    let (exit, report) = run_json(&args);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["filesChecked"], 5);
    let locked = std::fs::read_to_string(&job).unwrap();
    for digest in [
        SHIPPED_PACK_PIN,
        SHIPPED_MAPPING_PIN,
        &registry_platform_config::sha256_uri(b"model"),
        &registry_platform_config::sha256_uri(b"schema"),
    ] {
        assert!(locked.contains(digest));
    }
    std::fs::write(root.path().join("schema.json"), "revised").unwrap();
    let (_, report) = run_json(&args);
    assert_eq!(report["mapping"], "updated");
    let (_, report) = run_json(&args);
    assert_eq!(report["mapping"], "unchanged");
}

/// A stale mapping pin is refused at the pin, and the refusal names the
/// command that repins it.
#[test]
fn job_check_of_a_stale_mapping_pin_points_at_job_lock() {
    let root = workspace();
    stale_job(&root);
    let (exit, report) = job_check(&root, &[]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["path"], "/destination/mapping/digest", "{report}");
    let next = finding["suggestedAction"].as_str().unwrap();
    assert!(next.contains("adapterctl job lock"), "{next}");
}

#[test]
fn lock_rewrites_a_stale_mapping_pin_and_the_job_then_checks_clean() {
    let root = workspace();
    let job = stale_job(&root);
    let before = std::fs::read_to_string(&job).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["command"], "job lock");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["mapping"], "updated");
    assert!(report.get("pack").is_none(), "{report}");
    assert_eq!(report["filesChecked"], 2, "{report}");
    // Only the digest value changed: comments, order and every other byte stay.
    assert_eq!(
        std::fs::read_to_string(&job).unwrap(),
        before.replace(STALE, SHIPPED_MAPPING_PIN)
    );
    let (exit, report) = job_check(&root, &["--deny-warnings"]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
}

#[cfg(unix)]
#[test]
fn lock_keeps_the_file_mode_of_the_job() {
    use std::os::unix::fs::PermissionsExt;
    let root = workspace();
    let job = stale_job(&root);
    std::fs::set_permissions(&job, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["mapping"], "updated");
    let mode = std::fs::metadata(&job).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// A job named without a directory, from the job's own directory, is locked
/// in place. The child process runs in that directory, so the test never
/// moves this process's working directory.
#[test]
fn lock_of_a_bare_job_file_name_writes_the_pin() {
    let root = workspace();
    let job = stale_job(&root);
    let before = std::fs::read_to_string(&job).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
        .current_dir(root.path())
        .args(["--format=json", "job", "lock", "job.yaml"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    assert!(output.status.success(), "{report}");
    assert_eq!(report["mapping"], "updated", "{report}");
    assert_eq!(
        std::fs::read_to_string(&job).unwrap(),
        before.replace(STALE, SHIPPED_MAPPING_PIN)
    );
}

/// A section header followed only by a comment opens its section like a
/// bare one (CFG-YAML-7), and the comment survives the rewrite.
#[test]
fn lock_reaches_pins_under_commented_section_headers() {
    let root = workspace();
    let job = stale_job(&root);
    let text = std::fs::read_to_string(&job).unwrap();
    std::fs::write(&job, text.replace(SHIPPED_PACK_PIN, STALE)).unwrap();
    let text = std::fs::read_to_string(&job).unwrap();
    let mut commented = text.clone();
    for header in [
        "\nsource:\n",
        "\n  pack:\n",
        "\ndestination:\n",
        "\n  mapping:\n",
    ] {
        assert!(commented.contains(header), "{header:?}: {text}");
        let name = header.trim().trim_end_matches(':');
        let with_comment = format!("{} # the {name} section\n", header.trim_end());
        commented = commented.replacen(header, &with_comment, 1);
    }
    std::fs::write(&job, &commented).unwrap();
    let pack = path(&root, "pack/pack.yaml");
    let (exit, report) = run_json(&["job", "lock", &job, "--pack", &pack]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["mapping"], "updated", "{report}");
    assert_eq!(report["pack"], "updated", "{report}");
    // The source section comes first in the example, so the first stale
    // digest is the pack's and the second the mapping's.
    assert_eq!(
        std::fs::read_to_string(&job).unwrap(),
        commented
            .replacen(STALE, SHIPPED_PACK_PIN, 1)
            .replacen(STALE, SHIPPED_MAPPING_PIN, 1),
        "only the digests change; every comment stays"
    );
}

#[test]
fn lock_of_a_current_job_changes_nothing() {
    let root = workspace();
    let job = path(&root, "job.yaml");
    let before = std::fs::read(&job).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["mapping"], "unchanged");
    assert_eq!(std::fs::read(&job).unwrap(), before);
    assert!(
        std::fs::read_dir(root.path()).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")),
        "no temporary file is left behind"
    );
}

#[test]
fn lock_keeps_a_trailing_comment_on_the_digest_line() {
    let root = workspace();
    let job = stale_job(&root);
    let text = std::fs::read_to_string(&job).unwrap();
    std::fs::write(&job, text.replace(STALE, &format!("{STALE} # generated"))).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    let text = std::fs::read_to_string(&job).unwrap();
    assert!(
        text.contains(&format!("digest: {SHIPPED_MAPPING_PIN} # generated")),
        "{text}"
    );
}

#[test]
fn lock_with_a_pack_also_repins_the_pack_and_without_it_leaves_it() {
    let root = workspace();
    let job = path(&root, "job.yaml");
    let text = std::fs::read_to_string(&job).unwrap();
    std::fs::write(&job, text.replace(SHIPPED_PACK_PIN, STALE)).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["mapping"], "unchanged");
    assert!(std::fs::read_to_string(&job).unwrap().contains(STALE));

    let pack = path(&root, "pack/pack.yaml");
    let (exit, report) = run_json(&["job", "lock", &job, "--pack", &pack]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["pack"], "updated");
    assert_eq!(report["mapping"], "unchanged");
    assert_eq!(std::fs::read_to_string(&job).unwrap(), text);
}

#[test]
fn lock_refuses_a_pack_whose_identity_differs_from_the_job_pin() {
    let root = workspace();
    let job = path(&root, "job.yaml");
    let before = std::fs::read(&job).unwrap();
    let other = products().join("packs/dhis2-tracker/pack.yaml");
    let (exit, report) = run_json(&["job", "lock", &job, "--pack", other.to_str().unwrap()]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        codes(&report).contains(&"adapterctl.job-lock-pack-mismatch".to_owned()),
        "{report}"
    );
    assert_eq!(std::fs::read(&job).unwrap(), before);
}

#[test]
fn lock_of_a_job_with_no_job_owned_pin_reports_no_mapping() {
    let root = workspace();
    let job = path(&root, "job.coordinator.yaml");
    let before = std::fs::read(&job).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(report.get("mapping").is_none(), "{report}");
    assert_eq!(std::fs::read(&job).unwrap(), before);
}

#[test]
fn lock_refuses_a_missing_pinned_file_and_leaves_the_job_untouched() {
    let root = workspace();
    let job = stale_job(&root);
    let before = std::fs::read(&job).unwrap();
    std::fs::remove_file(root.path().join("mappings/register-household.rhai")).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        codes(&report).contains(&"adapterctl.job-lock-pinned-file-missing".to_owned()),
        "{report}"
    );
    assert_eq!(std::fs::read(&job).unwrap(), before);
}

#[test]
#[cfg(unix)]
fn job_lock_requires_the_schema_to_remain_in_the_model_directory() {
    let root = workspace();
    let job = stale_job(&root);
    let pins=format!("    model:\n      file: mappings/model.yaml\n      digest: {STALE}\n    schema:\n      file: mappings/schema.json\n      digest: {STALE}\n    digest: {STALE}");
    let text = std::fs::read_to_string(&job)
        .unwrap()
        .replace(&format!("    digest: {STALE}"), &pins);
    std::fs::write(&job, &text).unwrap();
    std::fs::write(root.path().join("mappings/model.yaml"), "model").unwrap();
    std::fs::write(root.path().join("other.json"), "schema").unwrap();
    std::os::unix::fs::symlink("../other.json", root.path().join("mappings/schema.json")).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        codes(&report).contains(&"adapterctl.job-lock-path-invalid".to_owned()),
        "{report}"
    );
    assert_eq!(std::fs::read_to_string(&job).unwrap(), text);
}

#[test]
fn lock_refuses_a_mapping_path_that_leaves_the_job_directory() {
    let root = workspace();
    let job = stale_job(&root);
    let text = std::fs::read_to_string(&job).unwrap();
    std::fs::write(
        &job,
        text.replace(
            "mappings/register-household.rhai",
            "../register-household.rhai",
        ),
    )
    .unwrap();
    let before = std::fs::read(&job).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        codes(&report).contains(&"adapterctl.job-lock-path-invalid".to_owned()),
        "{report}"
    );
    assert_eq!(std::fs::read(&job).unwrap(), before);
}

#[test]
fn lock_refuses_an_invalid_job_and_leaves_it_untouched() {
    let root = workspace();
    let job = stale_job(&root);
    let text = std::fs::read_to_string(&job).unwrap();
    std::fs::write(&job, text.replace("kind: AdapterJob", "kind: NotAJob")).unwrap();
    let before = std::fs::read(&job).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(!codes(&report).is_empty(), "{report}");
    assert_eq!(std::fs::read(&job).unwrap(), before);
}

#[test]
fn lock_refuses_a_pin_it_cannot_rewrite_in_place() {
    let root = workspace();
    let job = stale_job(&root);
    let text = std::fs::read_to_string(&job).unwrap();
    std::fs::write(&job, text.replace(STALE, &format!("\"{STALE}\""))).unwrap();
    let before = std::fs::read(&job).unwrap();
    let (exit, report) = run_json(&["job", "lock", &job]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        codes(&report).contains(&"adapterctl.job-lock-layout".to_owned()),
        "{report}"
    );
    assert_eq!(std::fs::read(&job).unwrap(), before);
}

#[test]
fn lock_of_a_missing_job_is_an_operational_failure() {
    let root = workspace();
    let (exit, report) = run_json(&["job", "lock", &path(&root, "none.yaml")]);
    assert_eq!(exit, ExitCode::from(3), "{report}");
}
