//! Scaffold and CLI regression tests: the first-hour path, exercised as a
//! user drives it — `registry-document-generation init`, first compile, validate without a
//! clock, package creation, repeatability, and verify-before-write ordering.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn document_generation_bin() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"));
    command.env_remove("REGISTRY_STACK_POSTURE");
    command
}

fn tempdir() -> PathBuf {
    tempfile::tempdir()
        .expect("tempdir")
        .keep()
        .canonicalize()
        .expect("physical tempdir path")
}

/// Run the CLI. A render that sets no deadline of its own gets one that a
/// loaded machine cannot meet by being slow.
fn run(args: &[&str]) -> Output {
    let mut command = document_generation_bin();
    command.args(args);
    if args.first() == Some(&"compile") && !args.contains(&"--timeout") {
        command.args(["--timeout", "300"]);
    }
    command
        .output()
        .expect("spawn registry-document-generation")
}

fn compile(bundle: &Path) -> Output {
    run(&[
        "compile",
        "--bundle",
        bundle.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        bundle.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--output",
        bundle.join("letter.pdf").to_str().unwrap(),
    ])
}

#[test]
fn document_generation_starter_names_the_service_and_its_operation() {
    let dir = tempdir();
    assert!(run(&["init", dir.to_str().unwrap()]).status.success());
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    assert!(read("document-generation.yaml").contains("kind: DocumentGenerationProject\n"));
    assert!(!dir.join("render.yaml").exists());
    assert!(read("service.yaml").contains("  documentGeneration:\n    path: ."));
    // Access profiles and audiences are keyed by product ID, unlike products.
    registry_platform_config::service_roles::read_service_roles(&dir.join("service.yaml")).unwrap();
    assert!(read("service.yaml").contains("      document-generation: [render]"));
    assert!(read("dev.yaml").contains("  document-generation: "));
    assert!(read("dev-journeys.yaml").contains("product: document-generation\n"));
    let check = run(&[
        "check",
        "--bundle",
        dir.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(check.status.success());
    let report: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(report["kind"], "DocumentGenerationCtlReport");
    assert_eq!(report["warnings"], 0);
}

fn previous_inputs() -> std::collections::BTreeMap<String, Vec<u8>> {
    const PROJECT: &[u8] = br"apiVersion: id.registrystack.org/formats/render/project/v1alpha1
kind: RenderProject
project:
  id: render
  version: '1'
documentTypes:
  - id: letter
    version: 1
    entryFile: templates/letter.typ
    labels: [en]
";
    const LABELS: &[u8] = br"apiVersion: id.registrystack.org/formats/render/labels/v1alpha1
kind: RenderLabels
labels:
  title: Keep render intact
";
    std::collections::BTreeMap::from([
        ("render.yaml".to_owned(), PROJECT.to_vec()),
        ("labels/en.yaml".to_owned(), LABELS.to_vec()),
        (
            "templates/letter.typ".to_owned(),
            b"= Legacy letter".to_vec(),
        ),
        ("fixtures/data.json".to_owned(), b"{}".to_vec()),
    ])
}

#[test]
fn init_beside_a_service_says_how_to_join_it_and_leaves_agent_rules() {
    let service = tempfile::tempdir().unwrap();
    std::fs::write(service.path().join("service.yaml"), "").unwrap();
    let project = service.path().join("letters");
    let out = run(&["init", project.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(
        printed.contains("#run-several-products-together"),
        "{printed}"
    );
    let rules = std::fs::read_to_string(project.join("AGENTS.md")).unwrap();
    assert!(rules.contains("Run `registry-document-generation check`"));

    let own_rules = service.path().join("own-rules");
    std::fs::create_dir(&own_rules).unwrap();
    std::fs::write(own_rules.join("AGENTS.md"), "Our own rules.\n").unwrap();
    let out = run(&["init", own_rules.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        std::fs::read_to_string(own_rules.join("AGENTS.md")).unwrap(),
        "Our own rules.\n"
    );

    // A folder that holds a service keeps exactly the files it has.
    let holds_service = service.path().join("holds-service");
    std::fs::create_dir(&holds_service).unwrap();
    std::fs::write(holds_service.join("service.yaml"), "").unwrap();
    let out = run(&["init", holds_service.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("give each product its own directory"));
    assert_eq!(std::fs::read_dir(&holds_service).unwrap().count(), 1);
}

#[test]
fn init_refuses_existing_projects_and_package_markers_before_writing() {
    use registry_platform_config::package::{verify_package, write_package};
    use std::collections::BTreeMap;

    fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut entries = BTreeMap::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                entries.extend(snapshot(&path));
                entries.insert(path, None);
            } else {
                entries.insert(path.clone(), Some(std::fs::read(path).unwrap()));
            }
        }
        entries
    }

    let refuse = |dir: &Path| {
        let before = snapshot(dir);
        let out = run(&["init", dir.to_str().unwrap()]);
        assert!(snapshot(dir) == before, "init changed {}", dir.display());
        assert_eq!(
            out.status.code(),
            Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code())
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    };
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    let source = dir.join("source");
    let inputs = previous_inputs();
    for (name, bytes) in &inputs {
        let path = source.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    refuse(&source);
    let package = dir.join("package");
    let limits = registry_document_generation::runtime::package_limits();
    write_package(&package, &inputs, None, &limits, "package").unwrap();
    let original = verify_package(&package, &limits, "package").unwrap();
    refuse(&package);
    let checked = verify_package(&package, &limits, "package").unwrap();
    assert_eq!(checked.digest(), original.digest());

    // A partial project or package must be protected even without the other files.
    for name in [
        "document-generation.yaml",
        "render.yaml",
        "SHA256SUMS",
        "REVISION",
    ] {
        let partial = dir.join(format!("only-{name}"));
        std::fs::create_dir(&partial).unwrap();
        std::fs::write(partial.join(name), "incomplete").unwrap();
        refuse(&partial);
    }
}

#[test]
fn check_matches_warning_approvals_only_for_the_verified_project_format_and_scope() {
    use registry_platform_config::package::write_package;
    use serde_json::json;

    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    let limits = registry_document_generation::runtime::package_limits();
    let approvals = |product: &str, file: &str, path: &str| {
        serde_json::to_vec(&json!({
            "apiVersion": registry_platform_yaml::CHECK_ACCEPTANCES_API_VERSION,
            "kind": registry_platform_yaml::CHECK_ACCEPTANCES_KIND,
            "acceptances": [
                {"code": format!("{product}.bundle.unread-file"),
                 "scope": {"file": file, "path": ""}, "reason": "Review notes."},
                {"code": format!("{product}.bundle.unused-labels"),
                 "scope": {"file": "labels/de.yaml", "path": path}, "reason": "Planned locale."}
            ]
        }))
        .unwrap()
    };
    let check = |project: &Path, product: &str, accepted: bool| {
        let out = run(&[
            "check",
            "--bundle",
            project.to_str().unwrap(),
            "--deny-warnings",
            "--format",
            "json",
        ]);
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            out.status.code(),
            Some(if accepted { 0 } else { 1 }),
            "{report}"
        );
        assert_eq!(report["errors"], 0, "{report}");
        assert_eq!(report["warnings"], if accepted { 0 } else { 2 }, "{report}");
        let findings = report["diagnostics"].as_array().unwrap();
        assert_eq!(findings.len(), 2);
        for (file, path, warning_name, reason) in [
            ("notes.yaml", "", "unread-file", "Review notes."),
            (
                "labels/de.yaml",
                "/kind",
                "unused-labels",
                "Planned locale.",
            ),
        ] {
            let warning = findings
                .iter()
                .find(|d| d["scope"]["file"] == file)
                .unwrap();
            assert_eq!(warning["severity"], "warning");
            assert_eq!(warning["code"], format!("{product}.bundle.{warning_name}"));
            assert_eq!(warning["scope"]["path"], path);
            assert_eq!(
                warning["acceptedReason"].as_str(),
                accepted.then_some(reason)
            );
        }
    };
    let old = approvals("render", "notes.yaml", "/kind");
    let wrong = approvals("render", "other.yaml", "/labels");
    let new = approvals("document-generation", "notes.yaml", "/kind");
    let mut inputs = previous_inputs();
    inputs.insert("notes.yaml".into(), b"title: Notes\n".to_vec());
    inputs.insert("labels/de.yaml".into(), inputs["labels/en.yaml"].clone());
    for (name, bytes, accepted) in [
        ("old", &old, true),
        ("wrong-scope", &wrong, false),
        ("wrong-code", &new, false),
    ] {
        let package = dir.join(name);
        inputs.insert("check-acceptances.yaml".into(), bytes.clone());
        write_package(&package, &inputs, None, &limits, "package").unwrap();
        check(&package, "render", accepted);
        assert_eq!(
            std::fs::read(package.join("check-acceptances.yaml")).unwrap(),
            *bytes
        );
    }

    let source = dir.join("current");
    assert!(run(&["init", source.to_str().unwrap()]).status.success());
    std::fs::write(source.join("notes.yaml"), &inputs["notes.yaml"]).unwrap();
    std::fs::copy(source.join("labels/en.yaml"), source.join("labels/de.yaml")).unwrap();
    std::fs::write(source.join("check-acceptances.yaml"), &old).unwrap();
    check(&source, "document-generation", false);
    std::fs::write(source.join("check-acceptances.yaml"), &new).unwrap();
    check(&source, "document-generation", true);
}

#[test]
fn document_generation_reads_a_verified_predecessor_without_touching_its_bytes() {
    use registry_platform_config::package::{verify_package, write_package};
    let dir = tempdir();
    let package = dir.join("package");
    let inputs = previous_inputs();
    let limits = registry_document_generation::runtime::package_limits();
    write_package(&package, &inputs, None, &limits, "package").unwrap();
    let digest = || {
        verify_package(&package, &limits, "package")
            .unwrap()
            .digest()
            .to_owned()
    };
    let before = digest();
    let check = || {
        run(&[
            "check",
            "--bundle",
            package.to_str().unwrap(),
            "--format",
            "json",
        ])
    };
    for _ in 0..2 {
        let out = check();
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(out.status.success(), "{report}");
        assert_eq!(report["warnings"], 0);
        assert_eq!(
            format!(
                "sha256:{}",
                report["bundle"]["bundleHash"].as_str().unwrap()
            ),
            before
        );
    }
    // Keep the output outside the verified package.
    let pdf = dir.join("letter.pdf");
    assert!(run(&[
        "compile",
        "--bundle",
        package.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        package.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--output",
        pdf.to_str().unwrap()
    ])
    .status
    .success());
    assert!(std::fs::read(pdf).unwrap().starts_with(b"%PDF-"));
    assert_eq!(before, digest());
    std::fs::write(package.join("labels/en.yaml"), "changed").unwrap();
    assert!(!check().status.success());
}

#[test]
fn document_generation_refuses_retired_source_and_explains_the_conversion() {
    let dir = tempdir();
    let source = dir.join("source");
    for (name, bytes) in previous_inputs() {
        let path = source.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    let refused = dir.join("refused");
    for command in ["check", "package"] {
        let mut args = vec![command, "--bundle", source.to_str().unwrap()];
        if command == "package" {
            args.extend(["--output", refused.to_str().unwrap()]);
        }
        let out = run(&args);
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{command} accepted retired source");
        assert!(
            error.contains("document-generation.yaml")
                && error.contains("DocumentGenerationProject"),
            "{error}"
        );
        assert!(!refused.exists());
    }
    // Moving just the file must not silently reactivate an old envelope.
    std::fs::rename(
        source.join("render.yaml"),
        source.join("document-generation.yaml"),
    )
    .unwrap();
    let out = run(&["check", "--bundle", source.to_str().unwrap()]);
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("DocumentGenerationProject"), "{error}");
}

#[test]
fn document_generation_never_guesses_between_two_package_manifests() {
    use registry_platform_config::package::write_package;
    let dir = tempdir();
    let mut inputs = previous_inputs();
    let limits = registry_document_generation::runtime::package_limits();
    let current = dir.join("current");
    assert!(run(&["init", current.to_str().unwrap()]).status.success());
    inputs.insert(
        "document-generation.yaml".to_owned(),
        std::fs::read(current.join("document-generation.yaml")).unwrap(),
    );
    let mixed = dir.join("mixed");
    write_package(&mixed, &inputs, None, &limits, "package").unwrap();
    let out = run(&["check", "--bundle", mixed.to_str().unwrap()]);
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(
        error.contains("document-generation.bundle.ambiguous-manifest"),
        "{error}"
    );
    assert!(
        error.contains("document-generation.yaml") && error.contains("render.yaml"),
        "{error}"
    );
}

#[test]
fn document_generation_requires_the_project_and_labels_to_agree() {
    use registry_platform_config::package::write_package;
    let dir = tempdir();
    let current = dir.join("current");
    assert!(run(&["init", current.to_str().unwrap()]).status.success());
    let previous = previous_inputs();
    let label = "labels/en.yaml";
    let mut inputs = previous.clone();
    inputs.insert(
        label.to_owned(),
        std::fs::read(current.join(label)).unwrap(),
    );
    std::fs::write(current.join(label), &previous[label]).unwrap();
    let limits = registry_document_generation::runtime::package_limits();
    let mixed = dir.join("mixed");
    write_package(&mixed, &inputs, None, &limits, "package").unwrap();
    for (directory, kind) in [
        (&current, "DocumentGenerationLabels"),
        (&mixed, "RenderLabels"),
    ] {
        let out = run(&["check", "--bundle", directory.to_str().unwrap()]);
        assert!(!out.status.success());
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(error.contains(kind) && error.contains(label), "{error}");
    }
}

#[test]
fn default_scaffold_compiles_offline_with_zero_edits_and_no_warnings() {
    let dir = tempdir();
    let init = run(&["init", dir.to_str().unwrap()]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let compiled = compile(&dir);
    assert!(
        compiled.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert!(
        dir.join("letter.pdf").is_file(),
        "the PDF was written next to the scaffold"
    );
    assert!(
        !String::from_utf8_lossy(&compiled.stderr).contains("warning"),
        "the scaffold renders warning-free: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    // The scaffold vendors no third-party package. What it has to teach
    // is where packages live and that nothing is fetched at render time;
    // the example bundles carry a worked one.
    assert!(
        !dir.join("packages").exists(),
        "the scaffold writes no vendored package tree"
    );
    assert!(dir.join("fixtures/data.json").is_file());
    // Starter fonts ship with their license, ready to replace.
    assert!(
        dir.join("fonts/NotoSans-Regular.ttf").is_file(),
        "starter fonts must be real font files"
    );
    assert!(
        dir.join("fonts/NotoNaskhArabic-Regular.ttf").is_file(),
        "an Arabic-capable starter font ships for non-Latin scaffolds"
    );
    assert!(
        dir.join("fonts/OFL.txt").is_file(),
        "the fonts' license travels with them"
    );
}

/// The scaffold prints the seal block the payload reference shows: a sealed render
/// differs from a plain one, and a test seal adds its test line. Strict
/// rendering keeps each one warning-free.
#[test]
fn the_scaffold_prints_the_seal_block_and_a_test_seal_line() {
    let dir = tempdir();
    let init = run(&["init", dir.to_str().unwrap()]);
    assert!(init.status.success());
    let bundle = registry_document_generation::Bundle::load(&dir).expect("the scaffold loads");
    let document = bundle.document("letter").expect("letter").clone();
    let data = std::fs::read_to_string(dir.join("fixtures/data.json")).unwrap();
    let request = registry_document_generation::RenderRequest {
        locale: None,
        data: serde_json::from_str(&data).unwrap(),
        assets: std::collections::BTreeMap::new(),
        issued_at: chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc),
    };
    let sealed = |signer_name: Option<&str>, test_only: bool| {
        let signing = registry_document_generation::envelope::SigningPayload {
            signer_name: signer_name.map(str::to_owned),
            test_only,
        };
        registry_document_generation::render::render_for_sealing(
            &bundle,
            &document,
            &request,
            &signing,
            true,
            registry_document_generation::DEFAULT_MAX_OUTPUT_BYTES,
        )
        .expect("the sealed variant renders warning-free")
        .pdf
    };
    let plain = registry_document_generation::render::render(&bundle, &document, &request, true)
        .expect("the plain variant renders warning-free")
        .pdf;
    let official = sealed(Some("Ministry of Licensing"), false);
    let test_seal = sealed(Some("Ministry of Licensing"), true);
    let unnamed = sealed(None, true);
    assert!(
        official != plain,
        "the seal block prints on a sealed render"
    );
    assert!(test_seal != official, "a test seal prints its test line");
    assert!(
        unnamed != test_seal,
        "a seal without a name prints the fallback"
    );
}

#[test]
fn init_prints_a_first_render_command_that_runs_as_printed() {
    // Replay the printed command from a directory other than the bundle's
    // parent, so a path resolved against the bundle instead of the
    // current directory fails here.
    let dir = tempdir().join("bundle");
    let init = run(&["init", dir.to_str().unwrap()]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let stdout = String::from_utf8(init.stdout).expect("init prints UTF-8");
    assert!(
        !stdout.contains('\u{2014}'),
        "init output carries no em dash: {stdout}"
    );
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some(format!("scaffolded {}. First render:", dir.display()).as_str())
    );
    let command = lines.next().expect("init prints the first render command");
    assert_eq!(lines.next(), None, "{stdout}");
    let mut words = command.split_whitespace();
    assert_eq!(
        words.next(),
        Some("registry-document-generation"),
        "{command}"
    );
    let elsewhere = tempdir();
    let replayed = document_generation_bin()
        .args(words)
        .current_dir(&elsewhere)
        .output()
        .expect("spawn registry-document-generation");
    assert!(
        replayed.status.success(),
        "{command}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&replayed.stdout),
        String::from_utf8_lossy(&replayed.stderr)
    );
    assert!(elsewhere.join("letter.pdf").is_file(), "{command}");
}

#[test]
fn cfg_schema_7_init_writes_the_schema_modeline_first() {
    let dir = tempdir();
    let init = run(&["init", dir.to_str().unwrap(), "--labels", "en,fr"]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    for (file, schema) in [
        (
            "document-generation.yaml",
            "document-generation/project/project",
        ),
        ("labels/en.yaml", "document-generation/labels/labels"),
        ("labels/fr.yaml", "document-generation/labels/labels"),
    ] {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        assert_eq!(
            text.lines().next(),
            Some(
                format!(
                    "# yaml-language-server: $schema=https://id.registrystack.org/schemas/{schema}.v1alpha1.schema.json"
                )
                .as_str()
            ),
            "{file}"
        );
    }
}

#[test]
fn a_locale_listed_twice_is_refused_before_anything_is_written() {
    let dir = tempdir();
    // A repeated locale would scaffold the same label file twice and write
    // a manifest listing it twice. Refuse the argument instead, before the
    // directory is touched.
    let init = run(&["init", dir.to_str().unwrap(), "--labels", "en,en"]);
    assert_eq!(
        init.status.code(),
        Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code()),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(
        !dir.join("document-generation.yaml").exists(),
        "a refused argument leaves no half-made bundle"
    );
}

#[test]
fn a_refused_locale_is_described_without_repeating_it() {
    for labels in ["en,Planted-Locale", "plantedlocale,plantedlocale"] {
        let dir = tempdir();
        let init = run(&["init", dir.to_str().unwrap(), "--labels", labels]);
        let stdout = String::from_utf8_lossy(&init.stdout);
        let stderr = String::from_utf8_lossy(&init.stderr);
        assert_eq!(
            init.status.code(),
            Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code()),
            "stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("--labels"),
            "the refusal names the option: {stderr}"
        );
        assert!(
            !stdout.to_lowercase().contains("planted")
                && !stderr.to_lowercase().contains("planted"),
            "the refusal never repeats the argument: {stdout}{stderr}"
        );
    }
}

#[test]
fn watch_and_emit_envelope_are_refused_together() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    // Watch never returns, so it would ignore the envelope request
    // forever. Clap refuses the pair as a usage error.
    let envelope = dir.join("envelope.json");
    let compiled = run(&[
        "compile",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--output",
        dir.join("letter.pdf").to_str().unwrap(),
        "--watch",
        "--emit-envelope",
        envelope.to_str().unwrap(),
    ]);
    assert_eq!(
        compiled.status.code(),
        Some(2),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert!(!envelope.exists(), "no envelope is written");
}

#[test]
fn comma_separated_labels_flag_is_accepted() {
    let dir = tempdir();
    // `--labels en,fr` reads as two locales to a new operator; a comma is
    // never valid inside one, so the flag accepts the comma-separated form
    // instead of failing kebab-case validation on "en,fr".
    let init = run(&["init", dir.to_str().unwrap(), "--labels", "en,fr"]);
    assert!(
        init.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(dir.join("labels/en.yaml").is_file(), "en label file");
    assert!(dir.join("labels/fr.yaml").is_file(), "fr label file");
    let manifest = std::fs::read_to_string(dir.join("document-generation.yaml")).unwrap();
    assert!(manifest.contains("labels: [\"en\", \"fr\"]"), "{manifest}");
}

#[test]
fn non_latin_scaffold_compiles_zero_edits() {
    let dir = tempdir();
    let init = run(&["init", dir.to_str().unwrap(), "--labels", "ar"]);
    assert!(init.status.success());
    // Label files are seeded with the full key set (in English), so the
    // first render is warning-free even before localization + fonts.
    let compiled = compile(&dir);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&compiled.stderr).contains("warning"),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let labels = std::fs::read_to_string(dir.join("labels/ar.yaml")).unwrap();
    for key in [
        "title:",
        "reference:",
        "generated:",
        "issued-at:",
        "version-note:",
    ] {
        assert!(labels.contains(key), "seeded label file misses {key}");
    }
}

#[test]
fn validate_is_a_dry_run_and_needs_no_clock() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let data = dir.join("fixtures/data.json").to_str().unwrap().to_owned();
    let good = run(&[
        "validate",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        &data,
    ]);
    assert_eq!(good.status.code(), Some(0), "no --issued-at required");

    let bad_path = dir.join("bad.json");
    std::fs::write(&bad_path, r#"{"reference": "X"}"#).unwrap();
    let bad = run(&[
        "validate",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        bad_path.to_str().unwrap(),
    ]);
    assert_eq!(
        bad.status.code(),
        Some(registry_document_generation::ProblemKind::DataInvalid.exit_code())
    );
    let text = String::from_utf8_lossy(&bad.stderr);
    assert!(text.contains("body"), "the missing field is named: {text}");
}

/// The retired `seal` command and `check --seal` say what `seal` was and
/// where document sealing lives now, so neither reads as a way to sign.
#[test]
fn retired_seal_command_names_the_package_replacement() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let bundle = dir.to_str().unwrap();
    let sealing = "To seal documents with a PAdES signature, declare `signing.seals` in the \
                   runtime file and call `POST /v1/seal/{documentType}`.";
    let refused = run(&["seal", "--bundle", bundle]);
    assert_eq!(
        refused.status.code(),
        Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code())
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(&format!(
            "`seal` was the old name for `package`: build a deployment package with \
             `registry-document-generation package --bundle {bundle} --output <directory>`. {sealing}"
        )),
        "retired command must name its replacement: {stderr}"
    );
    let refused = run(&["check", "--seal", "--bundle", bundle]);
    assert_eq!(
        refused.status.code(),
        Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code())
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(&format!(
            "`check --seal` was the old way to build a package: run `registry-document-generation check`, \
             then build a deployment package with `registry-document-generation package --bundle <source> \
             --output <directory>`. {sealing}"
        )),
        "retired flag must name its replacement: {stderr}"
    );
}

/// `compile --preview-seal` renders a template's sealed variant, with the
/// `signing` member the seal route adds, and signs nothing: its output is
/// the pinned sealed golden, and it says on standard error that the file
/// is not sealed.
#[test]
fn compile_preview_seal_renders_the_sealed_variant_without_a_signature() {
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo_root().join("products/document-generation/golden.json"))
            .unwrap(),
    )
    .unwrap();
    let pinned = &golden["sealedPreview"];
    let bundle = repo_root().join(pinned["bundle"].as_str().unwrap());
    let dir = tempdir();
    let data = dir.join("data.json");
    std::fs::write(&data, pinned["data"].to_string()).unwrap();
    let compile = |extra: &[&str], output: &Path| {
        let mut args = vec![
            "compile",
            "--bundle",
            bundle.to_str().unwrap(),
            "--type",
            "notice",
            "--data",
            data.to_str().unwrap(),
            "--issued-at",
            golden["issuedAt"].as_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        run(&args)
    };

    let pdf = dir.join("sealed-variant.pdf");
    let out = compile(
        &[
            "--preview-seal",
            "test-only",
            "--signer-name",
            pinned["signing"]["signerName"].as_str().unwrap(),
            "--format",
            "json",
        ],
        &pdf,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty(), "JSON mode has no stderr chatter");
    let summary: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    for (digest, hex) in [("pdfDigest", "pdfSha256"), ("dataDigest", "dataSha256")] {
        assert_eq!(
            summary[digest].as_str(),
            Some(format!("sha256:{}", pinned[hex].as_str().unwrap()).as_str()),
            "{summary}"
        );
    }
    let bytes = std::fs::read(&pdf).unwrap();
    for marker in [&b"/ByteRange"[..], b"/SigFlags", b"/DocMDP"] {
        assert!(
            !bytes.windows(marker.len()).any(|window| window == marker),
            "a preview carries no signature: found {}",
            String::from_utf8_lossy(marker)
        );
    }

    let envelope = dir.join("envelope.json");
    let out = compile(
        &[
            "--preview-seal",
            "production",
            "--emit-envelope",
            envelope.to_str().unwrap(),
        ],
        &dir.join("production.pdf"),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--preview-seal") && stderr.contains("not sealed"),
        "the preview says it is not a sealed file: {stderr}"
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&envelope).unwrap()).unwrap();
    assert_eq!(
        envelope["signing"],
        serde_json::json!({"mode": "seal", "testOnly": false}),
        "without --signer-name the member names no signer, as for a certificate that names none"
    );

    let refused_pdf = dir.join("refused.pdf");
    let refused = compile(&["--signer-name", "Ministry"], &refused_pdf);
    assert_eq!(
        refused.status.code(),
        Some(2),
        "--signer-name needs --preview-seal"
    );
    for name in ["", "   ", "Ministry\u{7}"] {
        let refused = compile(
            &["--preview-seal", "test-only", "--signer-name", name],
            &refused_pdf,
        );
        assert_eq!(refused.status.code(), Some(2), "{name:?}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("--signer-name"),
            "{}",
            String::from_utf8_lossy(&refused.stderr)
        );
    }
    assert!(!refused_pdf.exists(), "a refused preview writes nothing");
}

#[test]
fn package_excludes_development_companions() {
    let root = tempdir();
    let bundle = root.join("bundle");
    let package = root.join("package");
    assert!(run(&["init", bundle.to_str().unwrap()]).status.success());
    std::fs::copy(bundle.join("dev.yaml"), bundle.join("copy-of-dev.yml")).unwrap();
    std::fs::write(
        bundle.join("alternate.json"),
        r#"{"apiVersion":"id.registrystack.org/formats/rstack/journeys/v1alpha1","kind":"RStackJourneys"}"#,
    ).unwrap();

    let output = run(&[
        "package",
        "--bundle",
        bundle.to_str().unwrap(),
        "--output",
        package.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sums = std::fs::read_to_string(package.join("SHA256SUMS")).unwrap();
    // A template can read any other file, so the package keeps them all.
    assert!(package.join("AGENTS.md").exists());
    for companion in [
        "service.yaml",
        "dev.yaml",
        "dev-journeys.yaml",
        "copy-of-dev.yml",
        "alternate.json",
    ] {
        assert!(!package.join(companion).exists(), "{companion}");
        assert!(!sums.contains(companion), "{companion}");
    }
}

#[test]
fn source_and_its_package_report_one_digest_that_covers_every_packaged_file() {
    let dir = tempdir();
    let source = dir.join("source");
    assert!(run(&["init", source.to_str().unwrap()]).status.success());
    let checked = |bundle: &Path| {
        let out = run(&[
            "check",
            "--bundle",
            bundle.to_str().unwrap(),
            "--format",
            "json",
        ]);
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(out.status.success(), "{report}");
        report["bundle"]["bundleHash"].as_str().unwrap().to_owned()
    };
    let packaged = |name: &str| {
        let output = dir.join(name);
        assert!(run(&[
            "package",
            "--bundle",
            source.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ])
        .status
        .success());
        output
    };
    let before = checked(&source);
    assert_eq!(before, checked(&packaged("first")));

    // A development companion never reaches the package or its digest.
    let mut companion = std::fs::read(source.join("dev.yaml")).unwrap();
    companion.extend_from_slice(b"# local note\n");
    std::fs::write(source.join("dev.yaml"), companion).unwrap();
    assert_eq!(checked(&source), before);

    let template = source.join("templates/letter.typ");
    let mut text = std::fs::read(&template).unwrap();
    text.extend_from_slice(b"\n// corrected\n");
    std::fs::write(&template, text).unwrap();
    let after = checked(&source);
    assert_ne!(after, before);
    assert_eq!(after, checked(&packaged("second")));

    let compiled = run(&[
        "compile",
        "--bundle",
        source.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        source.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--output",
        dir.join("letter.pdf").to_str().unwrap(),
        "--format",
        "json",
    ]);
    let summary: serde_json::Value = serde_json::from_slice(&compiled.stdout).unwrap();
    assert_eq!(summary["packageDigest"], format!("sha256:{after}"));
}

#[test]
fn check_refuses_source_that_no_package_can_hold() {
    let dir = tempdir();
    assert!(run(&["init", dir.to_str().unwrap()]).status.success());
    std::fs::write(dir.join("old\tnote.txt"), "note").unwrap();
    let out = run(&["check", "--bundle", dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("document-generation.bundle.refused-entry")
            && stderr.contains("has a control character in its name"),
        "{stderr}"
    );
}

#[test]
fn package_command_writes_repeatable_verified_envelopes_and_revision() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let packages = tempdir();
    let first = packages.join("letter-package-a");
    let second = packages.join("letter-package-b");
    for output in [&first, &second] {
        let packaged = run(&[
            "package",
            "--bundle",
            dir.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--revision",
            "revision-1",
        ]);
        assert!(
            packaged.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&packaged.stdout),
            String::from_utf8_lossy(&packaged.stderr)
        );
    }
    assert_eq!(
        std::fs::read(first.join("SHA256SUMS")).unwrap(),
        std::fs::read(second.join("SHA256SUMS")).unwrap(),
        "the same authored bytes and revision produce the same package digest"
    );
    assert_eq!(
        std::fs::read_to_string(first.join("REVISION")).unwrap(),
        "revision-1\n"
    );
    let verified = registry_platform_config::package::verify_package(
        &first,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .expect("written package verifies");
    assert_eq!(verified.revision(), Some("revision-1"));

    let checked = run(&["check", "--bundle", first.to_str().unwrap()]);
    assert!(
        checked.status.success(),
        "a deployment package remains inspectable: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let validated = run(&[
        "validate",
        "--bundle",
        first.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
    ]);
    assert!(
        validated.status.success(),
        "a deployment package remains validatable: {}",
        String::from_utf8_lossy(&validated.stderr)
    );
    let rendered = run(&[
        "compile",
        "--bundle",
        first.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--output",
        packages.join("letter.pdf").to_str().unwrap(),
    ]);
    assert!(
        rendered.status.success(),
        "the CLI consumes the package it produced: {}",
        String::from_utf8_lossy(&rendered.stderr)
    );
    assert!(String::from_utf8_lossy(
        &run(&[
            "package",
            "--bundle",
            dir.to_str().unwrap(),
            "--output",
            first.to_str().unwrap(),
        ])
        .stderr
    )
    .contains("new directory"));
}

#[test]
fn compile_is_bounded_by_a_worker_resource_wall() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    // A pathological template must be bounded by either the worker's memory
    // cap or its timeout. Which wall wins depends on binary and platform
    // layout, but the compile must never run unbounded.
    std::fs::write(
        dir.join("templates/letter.typ"),
        "#let x = range(20000000).fold(0, (a, b) => a + b)\n#x\n",
    )
    .unwrap();
    let out = run(&[
        "compile",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--output",
        dir.join("letter.pdf").to_str().unwrap(),
        "--timeout",
        "1",
    ]);
    let code = out.status.code();
    assert!(
        code == Some(registry_document_generation::ProblemKind::RenderTimeout.exit_code())
            || code == Some(registry_document_generation::ProblemKind::RenderPanicked.exit_code()),
        "compile must be bounded: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("render-timeout") || stderr.contains("render-panicked"),
        "{stderr}"
    );
}

#[test]
fn now_is_loud_about_the_resolved_issued_at() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let out = run(&[
        "compile",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--now",
        "--output",
        dir.join("letter.pdf").to_str().unwrap(),
    ]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--now")
            && stderr.contains("issuedAt")
            && stderr.contains("NOT byte-stable"),
        "--now must announce the nondeterministic instant it chose: {stderr}"
    );
}

#[test]
fn format_json_compile_failures_are_problem_documents_on_stdout() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let bad = dir.join("bad.json");
    std::fs::write(&bad, r#"{"reference": "X"}"#).unwrap();
    let out = run(&[
        "compile",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        bad.to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--output",
        dir.join("letter.pdf").to_str().unwrap(),
        // rstack forwards its report format after the product arguments.
        "--format",
        "json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(registry_document_generation::ProblemKind::DataInvalid.exit_code())
    );
    assert!(out.stderr.is_empty(), "JSON mode has no stderr chatter");
    let problem: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is one JSON problem document");
    assert_eq!(problem["title"], "data-invalid", "{problem}");
    assert_eq!(
        problem["type"], "https://render.registrystack.org/problems/data-invalid",
        "{problem}"
    );
    assert!(
        problem["pointers"]
            .as_array()
            .is_some_and(|p| !p.is_empty()),
        "schema pointers survive into the JSON failure: {problem}"
    );
}

#[test]
fn validate_supports_format_json() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let good = run(&[
        "validate",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(good.status.code(), Some(0));
    let value: serde_json::Value = serde_json::from_slice(&good.stdout).expect("json stdout");
    assert_eq!(value["valid"], true, "{value}");

    let bad_path = dir.join("bad.json");
    std::fs::write(&bad_path, r#"{"reference": "X"}"#).unwrap();
    let bad = run(&[
        "validate",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        bad_path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(
        bad.status.code(),
        Some(registry_document_generation::ProblemKind::DataInvalid.exit_code())
    );
    assert!(bad.stderr.is_empty(), "JSON mode has no stderr chatter");
    let problem: serde_json::Value =
        serde_json::from_slice(&bad.stdout).expect("json problem on stdout");
    assert_eq!(problem["title"], "data-invalid", "{problem}");
}

#[test]
fn compile_supports_format_json() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let pdf = dir.join("letter.pdf");
    let compiled = run(&[
        "compile",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--output",
        pdf.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(compiled.status.code(), Some(0));
    assert!(
        compiled.stderr.is_empty(),
        "JSON mode has no stderr chatter"
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&compiled.stdout).expect("JSON summary on stdout");
    assert_eq!(summary["pdfPath"], pdf.display().to_string());
    // Every digest is labelled; no bare hex copy sits beside it.
    for old in ["pdfSha256", "dataSha256"] {
        assert!(summary.get(old).is_none(), "{old}: {summary}");
    }
    assert!(
        summary["dataDigest"]
            .as_str()
            .and_then(|digest| digest.strip_prefix("sha256:"))
            .is_some_and(|hex| hex.len() == 64),
        "{summary}"
    );
    assert_eq!(
        summary["packageDigest"].as_str(),
        Some(format!("sha256:{}", summary["bundleHash"].as_str().unwrap()).as_str()),
        "{summary}"
    );
    let bytes = std::fs::read(&pdf).unwrap();
    assert_eq!(
        summary["pdfDigest"].as_str(),
        Some(registry_document_generation::hash::sha256_digest(&bytes).as_str())
    );
    assert!(pdf.is_file());
}

#[test]
fn retired_out_is_refused_with_its_replacement_before_effects() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let pdf = dir.join("retired-out.pdf");
    let compiled = run(&[
        "compile",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--out",
        pdf.to_str().unwrap(),
    ]);
    assert_eq!(
        compiled.status.code(),
        Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code())
    );
    assert!(!pdf.exists(), "retired syntax writes no PDF");
    let error = String::from_utf8_lossy(&compiled.stderr);
    assert!(error.contains("--out"), "{error}");
    assert!(error.contains("--output"), "{error}");
}

#[test]
fn retired_out_with_format_json_is_a_problem_document_on_stdout() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let pdf = dir.join("retired-out-json.pdf");
    let compiled = run(&[
        "compile",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--out",
        pdf.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(
        compiled.status.code(),
        Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code())
    );
    assert!(!pdf.exists(), "retired syntax writes no PDF");
    assert!(
        compiled.stderr.is_empty(),
        "JSON mode has no stderr chatter"
    );
    let problem: serde_json::Value =
        serde_json::from_slice(&compiled.stdout).expect("JSON problem on stdout");
    assert_eq!(problem["title"], "invalid-argument", "{problem}");
    assert!(
        problem["detail"]
            .as_str()
            .is_some_and(|detail| { detail.contains("--out") && detail.contains("--output") }),
        "{problem}"
    );
}

#[test]
fn watch_refuses_an_explicit_report_format_before_effects() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let pdf = dir.join("watch.pdf");
    let watched = run(&[
        "compile",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--watch",
        "--output",
        pdf.to_str().unwrap(),
        "--format",
        "human",
    ]);
    assert_eq!(
        watched.status.code(),
        Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code())
    );
    assert!(!pdf.exists(), "refused watch writes no PDF");
    let error = String::from_utf8_lossy(&watched.stderr);
    assert!(error.contains("--format"), "{error}");
    assert!(error.contains("--watch"), "{error}");
}

#[test]
fn retired_json_is_refused_with_its_replacement_before_effects() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let pdf = dir.join("retired-json.pdf");
    let compiled = run(&[
        "compile",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--issued-at",
        "2026-01-01T00:00:00Z",
        "--output",
        pdf.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        compiled.status.code(),
        Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code())
    );
    assert!(!pdf.exists(), "retired syntax writes no PDF");
    let compile_error = String::from_utf8_lossy(&compiled.stderr);
    assert!(compile_error.contains("--json"), "{compile_error}");
    assert!(compile_error.contains("--format json"), "{compile_error}");

    let validated = run(&[
        "validate",
        "--bundle",
        dir.to_str().unwrap(),
        "--type",
        "letter",
        "--data",
        dir.join("fixtures/data.json").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        validated.status.code(),
        Some(registry_document_generation::ProblemKind::InvalidArgument.exit_code())
    );
    let validate_error = String::from_utf8_lossy(&validated.stderr);
    assert!(validate_error.contains("--json"), "{validate_error}");
    assert!(validate_error.contains("--format json"), "{validate_error}");
}

#[test]
fn check_names_a_locale_missing_a_label_key() {
    let dir = tempdir();
    run(&[
        "init",
        dir.to_str().unwrap(),
        "--labels",
        "en",
        "--labels",
        "fr",
    ]);
    // fr loses a key the template (and en) rely on: only the fr render
    // would fail at runtime — check must name it up front.
    let fr = dir.join("labels/fr.yaml");
    let text = std::fs::read_to_string(&fr).unwrap();
    let broken = text.replace("  reference: \"Reference\"\n", "");
    std::fs::write(&fr, broken).unwrap();
    let out = run(&["check", "--bundle", dir.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with(
            "registry-document-generation check refused the input.\nerror[document-generation.labels.missing-key]"
        ) && stderr.contains("labels/fr.yaml:4:1 /labels")
            && stderr.contains("the table has no label reference, which labels/en.yaml defines"),
        "the missing key and locale are named: {stderr}"
    );
}

#[test]
fn package_refuses_a_broken_bundle_before_writing_output() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    // Break script coverage: a label value in a script no font covers,
    // without adding any font to the bundle.
    std::fs::write(
        dir.join("labels/en.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/labels/v1alpha1\nkind: DocumentGenerationLabels\nlabels:\n  title: 你好\n",
    )
    .unwrap();
    let output = tempdir().join("broken-package");
    let out = run(&[
        "package",
        "--bundle",
        dir.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(registry_document_generation::ProblemKind::FontInvalid.exit_code()),
        "authoring validation must run before package output"
    );
    assert!(
        !output.exists(),
        "a failed package leaves no output directory"
    );
}

#[test]
fn bundle_with_symlink_cannot_be_packaged() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("x.txt"), "x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path().join("x.txt"), dir.join("templates/link.typ"))
        .unwrap();
    let output = tempdir().join("symlink-package");
    let out = run(&[
        "package",
        "--bundle",
        dir.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ]);
    #[cfg(unix)]
    assert_eq!(
        out.status.code(),
        Some(registry_document_generation::ProblemKind::ManifestInvalid.exit_code())
    );
    #[cfg(not(unix))]
    let _ = out;
}

#[cfg(unix)]
#[test]
fn cfg_val_8_check_refuses_a_linked_entry_file_at_the_member_that_names_it() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    let package = tempdir().join("package");
    let packaged = run(&[
        "package",
        "--bundle",
        dir.to_str().unwrap(),
        "--output",
        package.to_str().unwrap(),
    ]);
    assert!(
        packaged.status.success(),
        "{}",
        String::from_utf8_lossy(&packaged.stderr)
    );
    let outside = tempdir();
    // The same bytes reached through a link that resolves outside the bundle:
    // a source bundle and a package both refuse it at the member naming it,
    // before any finding about the package as a whole.
    for root in [&dir, &package] {
        let entry = root.join("templates/letter.typ");
        let target = outside.join(root.file_name().unwrap());
        std::fs::copy(&entry, &target).unwrap();
        std::fs::remove_file(&entry).unwrap();
        std::os::unix::fs::symlink(&target, &entry).unwrap();
        let out = run(&["check", "--bundle", root.to_str().unwrap()]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "error[document-generation.bundle.refused-entry] {}:10:16 /documentTypes/0/entryFile\n",
                root.join("document-generation.yaml").display()
            )) && stderr.ends_with("1 error, 0 warnings in 1 file\n"),
            "{stderr}"
        );
        assert!(
            !stderr.contains(&outside.display().to_string()),
            "the report never names the link's target: {stderr}"
        );
    }
}

#[test]
fn openapi_document_has_no_drift() {
    let (_home, runtime, _) = serve_deployment();
    let server = start_server(&runtime);
    let reply = request(server.port, "GET", "/openapi.json", &[], None);
    assert_eq!(reply.status, 200);
    let doc: serde_json::Value = serde_json::from_slice(&reply.body).expect("openapi json");
    // Structural, not substring: the served document declares exactly the
    // implemented surface.
    let paths = doc["paths"].as_object().expect("paths object");
    let expected_paths = [
        "/health",
        "/ready",
        "/openapi.json",
        "/v1/document-types",
        "/v1/render/{documentType}",
    ];
    assert_eq!(paths.len(), expected_paths.len(), "{paths:?}");
    for path in expected_paths {
        assert!(paths.contains_key(path), "missing {path}: {paths:?}");
    }
    assert_eq!(
        paths["/ready"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
            ["required"],
        serde_json::json!(["status", "posture", "developmentSettings"])
    );
    let render = &paths["/v1/render/{documentType}"]["post"];
    assert!(
        render["security"][0]["bearerAuth"].is_array(),
        "auth is declared and enforced"
    );
    let responses = render["responses"].as_object().expect("responses");
    for status in ["200", "400", "401", "413", "422", "500", "503", "504"] {
        assert!(
            responses.contains_key(status),
            "render must document {status}: {responses:?}"
        );
    }
    assert!(
        !responses.contains_key("429"),
        "the semaphore queues rather than rejecting; 429 is not a real outcome"
    );
    assert!(
        paths["/v1/document-types"]["get"]["security"][0]["bearerAuth"].is_array(),
        "documents is authenticated too"
    );
}

fn check_audit_under(runtime: &Path, bundle: &Path, root: &Path) -> Output {
    run(&[
        "check",
        "--bundle",
        bundle.to_str().unwrap(),
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--require-audit-under",
        root.to_str().unwrap(),
    ])
}

#[test]
fn check_proves_the_audit_file_resolves_under_the_root() {
    let (home, runtime, _) = serve_deployment();
    let out = check_audit_under(&runtime, &home.join("bundle"), &home);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!("audit file resolves under {}\n", home.display())),
        "{stdout}"
    );
    assert!(
        !stdout.contains("render.jsonl"),
        "the proof never repeats the audit path the file holds (CFG-SEC-3): {stdout}"
    );
    let elsewhere = tempdir();
    let out = check_audit_under(&runtime, &home.join("bundle"), &elsewhere);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "error[document-generation.runtime.audit-outside-root] {}:",
            runtime.display()
        )) && stderr.contains("/audit/path\n"),
        "{stderr}"
    );
}

#[test]
fn check_refuses_to_prove_a_stdout_audit_destination() {
    let (home, runtime, _) = serve_deployment();
    let text = std::fs::read_to_string(&runtime).unwrap();
    let text = text.replace(
        &format!(
            "  path: {}\n  retentionDays: 90\n",
            home.join("audit/render.jsonl").display()
        ),
        "  destination: stdout\n",
    );
    assert!(text.contains("destination: stdout"), "{text}");
    std::fs::write(&runtime, text).unwrap();
    let out = check_audit_under(&runtime, &home.join("bundle"), &home);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("error[document-generation.runtime.audit-stdout-unprovable]")
            && stderr.contains("audit.destination is stdout, which has no path to prove"),
        "{stderr}"
    );
}

#[test]
fn check_defers_the_audit_proof_of_an_expression_to_the_environment() {
    let (home, runtime, _) = serve_deployment();
    let text = std::fs::read_to_string(&runtime).unwrap();
    let text = text.replace(
        &format!("  path: {}\n", home.join("audit/render.jsonl").display()),
        "  path: ${DOCUMENT_GENERATION_TEST_AUDIT_PATH}\n",
    );
    std::fs::write(&runtime, text).unwrap();
    let out = check_audit_under(&runtime, &home.join("bundle"), &home);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("error[document-generation.runtime.audit-proof-needs-environment]")
            && stderr.contains("/audit/path\n"),
        "{stderr}"
    );
    let out = document_generation_bin()
        .args([
            "check",
            "--runtime-config",
            runtime.to_str().unwrap(),
            "--environment",
            "--require-audit-under",
            home.to_str().unwrap(),
        ])
        .env(
            "DOCUMENT_GENERATION_TEST_AUDIT_PATH",
            home.join("audit/render.jsonl").as_os_str(),
        )
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn check_reports_an_audit_root_it_cannot_read_as_unavailable() {
    let (home, runtime, _) = serve_deployment();
    let out = check_audit_under(&runtime, &home.join("bundle"), &home.join("absent"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.starts_with("registry-document-generation check could not read all of its input.\n")
            && stderr.contains("error[document-generation.check.audit-root-unreadable]"),
        "{stderr}"
    );
}

#[test]
fn check_refuses_a_relative_audit_root_and_an_audit_root_without_a_runtime_file() {
    let (home, runtime, _) = serve_deployment();
    let relative = run(&[
        "check",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--require-audit-under",
        "audit",
    ]);
    assert_eq!(relative.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&relative.stderr)
        .contains("--require-audit-under needs an absolute directory path"));
    for flags in [
        vec!["--require-audit-under", home.to_str().unwrap()],
        vec!["--environment"],
    ] {
        let mut args = vec!["check", "--bundle", "."];
        args.extend(flags);
        let alone = run(&args);
        assert_eq!(
            alone.status.code(),
            Some(2),
            "{args:?} needs --runtime-config"
        );
    }
}

#[test]
fn check_reads_a_runtime_file_alone_and_names_it_as_given() {
    let (home, runtime, _) = serve_deployment();
    // The working directory is not a bundle: a runtime-only check reads no
    // bundle.
    let alone = document_generation_bin()
        .current_dir(&home)
        .args(["check", "--runtime-config", "runtime.yaml"])
        .output()
        .unwrap();
    assert_eq!(
        alone.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&alone.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&alone.stdout),
        "0 errors, 0 warnings in 1 file\n"
    );
    let text = std::fs::read_to_string(&runtime).unwrap();
    std::fs::write(&runtime, format!("{text}unknownMember: 1\n")).unwrap();
    let refused = document_generation_bin()
        .current_dir(&home)
        .args(["check", "--runtime-config", "./runtime.yaml"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("] ./runtime.yaml:") && !stderr.contains(&home.display().to_string()),
        "the runtime file is named as it was given: {stderr}"
    );
}

#[test]
fn check_reports_a_missing_bundle_as_unavailable() {
    let missing = tempdir().join("absent");
    let out = run(&["check", "--bundle", missing.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "error[document-generation.bundle.unreadable] {}\n",
            missing.display()
        )),
        "{stderr}"
    );
    let empty = tempdir();
    let out = run(&["check", "--bundle", empty.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "error[document-generation.bundle.unreadable] {}\n",
            empty.join("document-generation.yaml").display()
        )),
        "{stderr}"
    );
}

#[test]
fn cfg_check_2_check_identifies_every_yaml_file_of_the_bundle_by_its_envelope() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    // A label table no document declares, and a data file a template may
    // read with yaml(): both are reported, neither refuses the bundle.
    std::fs::write(
        dir.join("labels/de.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/labels/v1alpha1\nkind: DocumentGenerationLabels\nlabels:\n  title: Titel\n",
    )
    .unwrap();
    std::fs::create_dir(dir.join("data")).unwrap();
    std::fs::write(dir.join("data/rows.yml"), "rows:\n  - one\n").unwrap();
    let out = run(&["check", "--bundle", dir.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!(
            "warning[document-generation.bundle.unused-labels] {}:2:7 /kind\n",
            dir.join("labels/de.yaml").display()
        )) && stdout.contains(&format!(
            "warning[document-generation.bundle.unread-file] {}\n",
            dir.join("data/rows.yml").display()
        )) && stdout.ends_with("0 errors, 2 warnings in 5 files\n"),
        "{stdout}"
    );
    let denied = run(&[
        "check",
        "--bundle",
        dir.to_str().unwrap(),
        "--deny-warnings",
    ]);
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert_eq!(denied.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.starts_with("registry-document-generation check refused the input.\nwarning["),
        "{stderr}"
    );

    // A runtime file inside the bundle would be packaged and deployed with
    // it: check and package both refuse it.
    std::fs::write(
        dir.join("runtime.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/runtime/v1alpha1\nkind: DocumentGenerationRuntimeConfig\n",
    )
    .unwrap();
    let out = run(&["check", "--bundle", dir.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "error[document-generation.bundle.foreign-kind] {}:2:7 /kind\n",
            dir.join("runtime.yaml").display()
        )) && stderr
            .contains("next: Move it out of the bundle and check it with --runtime-config."),
        "{stderr}"
    );
    let output = tempdir().join("package");
    let packaged = run(&[
        "package",
        "--bundle",
        dir.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ]);
    assert_eq!(
        packaged.status.code(),
        Some(registry_document_generation::ProblemKind::ManifestInvalid.exit_code()),
        "{}",
        String::from_utf8_lossy(&packaged.stderr)
    );
    assert!(String::from_utf8_lossy(&packaged.stderr)
        .contains("error[document-generation.bundle.foreign-kind]"));
    assert!(!output.exists(), "a refused package writes nothing");
}

#[test]
fn cfg_diag_5_unused_label_collisions_share_one_file_budget() {
    for collisions in [101, 1] {
        let dir = tempdir();
        assert!(run(&["init", dir.to_str().unwrap()]).status.success());
        let mut labels = String::from(
            "apiVersion: id.registrystack.org/formats/document-generation/labels/v1alpha1\nkind: DocumentGenerationLabels\nlabels:\n",
        );
        for index in 0..collisions {
            labels.push_str(&format!(
                "  label-{index}: First\n  label_{index}: Second\n"
            ));
        }
        std::fs::write(dir.join("labels/de.yaml"), labels).unwrap();
        let out = run(&[
            "check",
            "--bundle",
            dir.to_str().unwrap(),
            "--format",
            "json",
        ]);
        assert_eq!(out.status.code(), Some(1));
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), (collisions + 1).min(101));
        assert_eq!(
            diagnostics[0]["code"],
            "document-generation.bundle.unused-labels"
        );
        assert_eq!(diagnostics[0]["path"], "/kind");
        assert_eq!(diagnostics[0]["source"]["line"], 2);
        assert_eq!(report["warnings"], 1);
        if collisions > 100 {
            let marker = diagnostics.last().unwrap();
            assert_eq!(marker["code"], "config.too-many-problems");
            assert_eq!(marker["severity"], "error");
            assert_eq!(
                marker["message"],
                "2 more problems in this file are not shown"
            );
        }
    }
}

#[test]
fn cfg_diag_1_check_writes_one_report_with_every_diagnostic() {
    let dir = tempdir();
    run(&["init", dir.to_str().unwrap()]);
    std::fs::write(dir.join("notes.yaml"), "todo: true\n").unwrap();
    let out = run(&[
        "check",
        "--bundle",
        dir.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.starts_with(
            "{\n  \"ok\": true,\n  \"command\": \"check\",\n  \"status\": \"complete\",\n  \
             \"apiVersion\": \"id.registrystack.org/formats/document-generation/ctl-report/v1alpha1\",\n  \
             \"kind\": \"DocumentGenerationCtlReport\",\n"
        ),
        "the envelope members open the report: {text}"
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one report");
    assert_eq!(report["ok"], true);
    assert_eq!(report["status"], "complete");
    assert_eq!(report["kind"], "DocumentGenerationCtlReport");
    assert_eq!(report["warnings"], 1);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "document-generation.bundle.unread-file"
    );
    assert_eq!(report["bundle"]["documentTypes"][0]["id"], "letter");

    let denied = run(&[
        "check",
        "--bundle",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--deny-warnings",
    ]);
    assert_eq!(denied.status.code(), Some(1));
    assert!(denied.stderr.is_empty(), "the report is the only output");
    let report: serde_json::Value = serde_json::from_slice(&denied.stdout).expect("one report");
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "domain-refusal");

    let missing = run(&[
        "check",
        "--bundle",
        dir.join("absent").to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(missing.status.code(), Some(3));
    let report: serde_json::Value = serde_json::from_slice(&missing.stdout).expect("one report");
    assert_eq!(report["status"], "operational-failure");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "document-generation.bundle.unreadable"
    );
    assert!(report.get("bundle").is_none(), "{report}");
}

#[test]
fn cfg_schema_1_the_report_example_is_the_check_output() {
    let out = document_generation_bin()
        .current_dir(repo_root())
        .args([
            "check",
            "--bundle",
            "products/document-generation/bundles/receipt",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let example = std::fs::read_to_string(
        repo_root().join("products/document-generation/examples/ctl-report/check.json"),
    )
    .expect("the registered report example");
    assert_eq!(String::from_utf8_lossy(&out.stdout), example);
}

// ---------- tiny serve helpers shared with the serve suite ----------

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::{answers_render_health, reserved_port, server_output};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crate path")
        .to_path_buf()
}

fn write_secret(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn serve_deployment() -> (PathBuf, PathBuf, u16) {
    let home = tempfile::tempdir()
        .unwrap()
        .keep()
        .canonicalize()
        .expect("physical deployment path");
    let bundle = home.join("bundle");
    copy_dir(
        &repo_root().join("products/document-generation/bundles/receipt"),
        &bundle,
    );
    let mut keys = registry_platform_testing::TokenSigner::new().public_key_set();
    keys["keys"]
        .as_array_mut()
        .unwrap()
        .retain(|key| key["kty"] == "EC");
    write_secret(&home.join("jwks.json"), &keys.to_string());
    std::fs::create_dir(home.join("audit")).unwrap();
    let port = reserved_port();
    let runtime = format!(
        "apiVersion: id.registrystack.org/formats/document-generation/runtime/v1alpha1\nkind: DocumentGenerationRuntimeConfig\nlistener:\n  bind: 127.0.0.1:{port}\npackage:\n  root: {}\nsecretProviders:\n  file:\n    root: {}\nauthentication:\n  oidc:\n    issuers:\n      main:\n        issuer: https://issuer.example.test\n        audience: urn:document-generation:test\n        allowedClients: [portal]\n        jwksSource:\n          type: static\n          documentRef: secret:file/jwks.json\nlimits:\n  renderTimeoutSeconds: 300\naudit:\n  path: {}\n  retentionDays: 90\n",
        bundle.display(),
        home.display(),
        home.join("audit/render.jsonl").display()
    );
    let runtime_path = home.join("runtime.yaml");
    std::fs::write(&runtime_path, runtime).unwrap();
    (home, runtime_path, port)
}

struct Server {
    child: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start `serve` and wait until it answers `/health`.
fn start_server(runtime_path: &Path) -> Server {
    // Standard error goes to a file: an undrained pipe could fill and stall
    // the server.
    let stderr = tempfile::tempfile().expect("server stderr file");
    let mut child = document_generation_bin()
        .args(["serve", "--runtime-config", runtime_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(stderr.try_clone().expect("server stderr handle"))
        .spawn()
        .expect("spawn serve");
    let port: u16 = std::fs::read_to_string(runtime_path)
        .unwrap()
        .lines()
        .find(|l| l.contains("bind:"))
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .expect("port from runtime");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().expect("server status") {
            panic!(
                "server exited early with {status}:\n{}",
                server_output(&stderr)
            );
        }
        if answers_render_health(("127.0.0.1", port)) {
            return Server { child, port };
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("server not healthy in 60s");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Reply {
    status: u16,
    body: Vec<u8>,
}

fn request(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(360)))
        .unwrap();
    let mut wire = format!("{method} {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
    for (name, value) in headers {
        wire.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes()).unwrap();
    if let Some(body) = body {
        stream.write_all(body.as_bytes()).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("terminator");
    let status: u16 = String::from_utf8_lossy(&raw[..split])
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("status");
    Reply {
        status,
        body: raw[split + 4..].to_vec(),
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap().path();
        let target = to.join(entry.file_name().unwrap());
        if entry.is_dir() {
            copy_dir(&entry, &target);
        } else {
            std::fs::copy(&entry, &target).unwrap();
        }
    }
}

#[test]
fn deny_warnings_keeps_the_local_assurance_listing() {
    let (_home, runtime, _) = serve_deployment();
    let text = std::fs::read_to_string(&runtime).unwrap();
    std::fs::write(&runtime, format!("{text}assuranceProfile: local\n")).unwrap();
    let output = document_generation_bin()
        .env_remove("REGISTRY_STACK_POSTURE")
        .args([
            "check",
            "--format",
            "json",
            "--posture",
            "development",
            "--deny-warnings",
            "--runtime-config",
        ])
        .arg(runtime)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["code"] == "document-generation.posture.local-assurance"
                    && finding["severity"] == "warning"
            }),
        "{report}"
    );
}

#[test]
fn conflict_with_environment_names_the_production_flag() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .args(["check", "--format", "json", "--production"])
        .env("REGISTRY_STACK_POSTURE", "development")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["code"], "platform.posture.conflict",
        "{report}"
    );
    assert_eq!(
        report["diagnostics"][0]["message"],
        "--production and REGISTRY_STACK_POSTURE declare different postures",
        "{report}"
    );
}
