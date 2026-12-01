// SPDX-License-Identifier: Apache-2.0

use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SERVICE: &str = r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: renew-medical-licence}
products:
  breg:
    projects:
      medical-licences: {path: ./registry}
ui: {project: web, output: dist}
functions: [renew]
session: session.yaml
"#;

const DEVELOPMENT: &str = r#"apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1
kind: RStackDev
issuer: https://issuer.example.test
audiences: {medical-licences: urn:example:licences}
journeyFile: dev-journeys.yaml
people:
  holder:
    subject: synthetic-holder
    client: renewal-web
    roles: [holder]
"#;

struct Fixture {
    _directory: tempfile::TempDir,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("functions/renew")).unwrap();
        fs::create_dir(root.join("registry")).unwrap();
        fs::create_dir(root.join("web")).unwrap();
        for file in [
            "registry/registry.yaml",
            "functions/renew/index.ts",
            "manifest.yaml",
            "session.yaml",
            "checked-routes.json",
        ] {
            fs::write(root.join(file), "").unwrap();
        }
        fs::write(root.join("service.yaml"), SERVICE).unwrap();
        fs::write(root.join("dev.settings.yaml"), DEVELOPMENT).unwrap();
        Self {
            _directory: directory,
            root,
        }
    }

    fn run(&self, service_file: &str, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rstack"))
            .current_dir(&self.root)
            .args(["service", "plan", service_file, "--format", "json"])
            .args(arguments)
            .output()
            .unwrap()
    }

    fn plan(&self, service_file: &str, arguments: &[&str]) -> Value {
        let output = self.run(service_file, arguments);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

fn assert_refusal(output: Output, code: &str, pointer: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], code, "{report}");
    assert_eq!(diagnostic["path"], pointer, "{report}");
    assert!(diagnostic["source"]["file"].is_string(), "{report}");
    assert!(diagnostic["source"]["line"].is_number(), "{report}");
    assert!(diagnostic["source"]["column"].is_number(), "{report}");
}

#[test]
fn reports_service_capabilities_without_an_installation_or_project() {
    let directory = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .current_dir(directory.path())
        .args([
            "--install-root",
            "missing-install",
            "--bin-dir",
            "missing-bins",
        ])
        .args(["service", "capabilities", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report,
        json!({
            "planVersion": "v1alpha1",
            "serviceApiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
            "serviceKind": "RStackService",
        })
    );
}

#[test]
fn checks_a_service_offline_with_a_configuration_report() {
    let fixture = Fixture::new();
    let check = |options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rstack"))
            .current_dir(&fixture.root)
            .args(["service", "check", "service.yaml", "--format", "json"])
            .args(options)
            .output()
            .unwrap()
    };
    let output = check(&["--deny-warnings"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report, json!({"ok": true, "diagnostics": []}));

    fs::write(
        fixture.root.join("service.yaml"),
        format!("{SERVICE}unrecognizedMember: true\n"),
    )
    .unwrap();
    assert_refusal(check(&[]), "config.unknown-key", "/unrecognizedMember");
}

#[test]
fn emits_native_dev_plan_and_generator_arguments_from_one_register_reference() {
    let fixture = Fixture::new();
    let report = fixture.plan(
        "service.yaml",
        &[
            "--dev-config",
            "dev.settings.yaml",
            "--session-routes",
            "checked-routes.json",
            "--session-route",
            "medical-licences=medical-registry",
        ],
    );
    assert_eq!(report["service"]["publicService"], "renew-medical-licence");
    assert_eq!(
        report["service"]["manifest"],
        json!(fixture.root.join("manifest.yaml"))
    );
    assert_eq!(report["products"][0]["id"], "medical-licences");
    assert_eq!(
        report["products"][0]["project"],
        json!(fixture.root.join("registry"))
    );
    assert_eq!(
        report["functions"]["renew"],
        json!(fixture.root.join("functions/renew/index.ts"))
    );
    assert_eq!(report["ui"]["output"], json!(fixture.root.join("web/dist")));
    assert_eq!(
        report["devPlan"],
        json!({
            "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
            "kind": "RStackDev",
            "issuer": "https://issuer.example.test",
            "products": [{"product": "breg", "project": "registry", "audience": "urn:example:licences"}],
            "journeyFile": "dev-journeys.yaml",
            "people": {"holder": {
                "subject": "synthetic-holder",
                "client": "renewal-web",
                "roles": ["holder"],
            }},
        })
    );
    assert_eq!(
        report["clientArguments"],
        json!([
            "--register",
            format!(
                "medicalLicences={}",
                fixture.root.join("registry").display()
            ),
            "--session-routes",
            fixture.root.join("checked-routes.json"),
            "--session-route",
            "medicalLicences=medical-registry",
        ])
    );
}

#[test]
fn resolves_studio_sibling_projects_within_an_explicit_workspace() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.root.join("nested")).unwrap();
    let service = SERVICE
        .replace("manifest.yaml", "../manifest.yaml")
        .replace("./registry", "../registry")
        .replace("project: web", "project: ../web")
        .replace("functions: [renew]\n", "")
        .replace("session: session.yaml", "session: ../session.yaml");
    fs::write(fixture.root.join("nested/service.yaml"), service).unwrap();
    assert_refusal(
        fixture.run("nested/service.yaml", &[]),
        "rstack.service.path",
        "/service/manifest",
    );
    let report = fixture.plan("nested/service.yaml", &["--workspace-root", "."]);
    assert_eq!(
        report["products"][0]["project"],
        json!(fixture.root.join("registry"))
    );
}

#[test]
fn refuses_a_project_manifest_symlink_outside_the_workspace() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let outside = tempfile::tempdir().unwrap();
    let manifest = outside.path().join("registry.yaml");
    fs::write(&manifest, "").unwrap();
    let original = fixture.root.join("registry/registry.yaml");
    fs::remove_file(&original).unwrap();
    symlink(manifest, original).unwrap();
    assert_refusal(
        fixture.run("service.yaml", &[]),
        "rstack.service.path",
        "/products/breg/projects/medical-licences/path",
    );
}

#[test]
fn refuses_environment_expressions_in_an_authored_service_file() {
    let fixture = Fixture::new();
    let directory = fixture.root.join("${REGISTRY_PROJECT}");
    fs::create_dir(&directory).unwrap();
    fs::write(directory.join("registry.yaml"), "").unwrap();
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace("./registry", r#""./${REGISTRY_PROJECT}""#),
    )
    .unwrap();
    assert_refusal(
        fixture.run("service.yaml", &[]),
        "config.substitution-not-allowed",
        "/products/breg/projects/medical-licences/path",
    );
}

#[test]
fn reports_reserved_typescript_members_at_the_declared_project() {
    let fixture = Fixture::new();
    for id in ["casework", "then", "to-string"] {
        fs::write(
            fixture.root.join("service.yaml"),
            SERVICE.replace("medical-licences:", &format!("{id}:")),
        )
        .unwrap();
        assert_refusal(
            fixture.run("service.yaml", &[]),
            "rstack.service.client-member",
            &format!("/products/breg/projects/{id}"),
        );
    }
}

#[test]
fn points_invalid_route_overrides_at_the_cli_argument() {
    let fixture = Fixture::new();
    let output = fixture.run(
        "service.yaml",
        &[
            "--session-routes",
            "checked-routes.json",
            "--session-route",
            "unknown=registry",
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(
        diagnostic["code"], "rstack.service.route-selection",
        "{report}"
    );
    assert!(diagnostic.get("source").is_none(), "{report}");
    assert!(
        diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("--session-route"),
        "{report}"
    );
}

#[test]
fn refuses_ambiguous_client_names_and_duplicate_dev_ownership() {
    let fixture = Fixture::new();
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace(
            "      medical-licences:",
            "      medical--licences: {path: registry}\n      medical-licences:",
        ),
    )
    .unwrap();
    assert_refusal(
        fixture.run("service.yaml", &[]),
        "rstack.service.client-member",
        "/products/breg/projects/medical-licences",
    );

    fs::write(fixture.root.join("service.yaml"), SERVICE).unwrap();
    fs::write(
        fixture.root.join("dev.settings.yaml"),
        format!("{DEVELOPMENT}\nproducts: []\n"),
    )
    .unwrap();
    assert_refusal(
        fixture.run("service.yaml", &["--dev-config", "dev.settings.yaml"]),
        "rstack.service.dev-products",
        "/products",
    );
}

#[test]
fn changing_casework_path_projects_both_products_and_keeps_native_bindings() {
    let fixture = Fixture::new();
    let casework = Path::new("review/v2");
    fs::create_dir_all(fixture.root.join(casework)).unwrap();
    fs::write(fixture.root.join(casework).join("casework.yaml"), "").unwrap();
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE
            .replace("ui:", "  casework: {path: review/v2}\nui:")
            .replace("session: session.yaml\n", ""),
    )
    .unwrap();
    fs::write(
        fixture.root.join("dev.settings.yaml"),
        DEVELOPMENT.replace(
            "urn:example:licences}",
            "urn:example:licences, casework: urn:example:reviews}",
        ) + "bindings: {}\n",
    )
    .unwrap();
    let report = fixture.plan("service.yaml", &["--dev-config", "dev.settings.yaml"]);
    assert_eq!(
        report["devPlan"]["products"][1],
        json!({"product": "casework", "project": casework, "audience": "urn:example:reviews"}),
    );
    assert_eq!(report["devPlan"]["bindings"], json!({}));
    assert_eq!(
        report["clientArguments"].as_array().unwrap()[2..],
        [json!("--products"), json!("casework")],
    );
}

#[test]
fn client_generate_refuses_session_with_or_without_checked_routes() {
    let fixture = Fixture::new();
    let plan = fixture.plan("service.yaml", &[]);
    assert!(plan.get("clientArguments").is_none(), "{plan}");
    for routes in [&[][..], &["--session-routes", "checked-routes.json"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
            .current_dir(&fixture.root)
            .args([
                "client",
                "generate",
                "--service",
                "service.yaml",
                "--output",
                "web/service.ts",
                "--format",
                "json",
            ])
            .args(routes)
            .output()
            .unwrap();
        assert_refusal(output, "rstack.service.checked-routes", "/session");
        assert!(!fixture.root.join("web/service.ts").exists());
    }
}

#[test]
fn client_generate_uses_the_service_reference_without_session() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace("session: session.yaml\n", ""),
    )
    .unwrap();
    let bin = fixture.root.join("bin");
    fs::create_dir(&bin).unwrap();
    symlink("/bin/sh", bin.join("node")).unwrap();
    let compiler = bin.join("bregctl");
    fs::write(&compiler, "").unwrap();
    let package = fixture.root.join("web/node_modules/@registrystack/client");
    fs::create_dir_all(&package).unwrap();
    fs::write(
        package.join("package.json"),
        r#"{"name":"@registrystack/client","bin":{"registry-generate":"./generate.js"}}"#,
    )
    .unwrap();
    fs::write(package.join("generate.js"), "printf '%s\\n' \"$@\"").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .current_dir(&fixture.root)
        .env("PATH", &bin)
        .env("RSTACK_BREGCTL_BIN", compiler)
        .arg("--install-root")
        .arg(fixture.root.join("install"))
        .arg("--bin-dir")
        .arg(&bin)
        .args([
            "client",
            "generate",
            "--service",
            "service.yaml",
            "--output",
            "web/service.ts",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        [
            "--register",
            &format!(
                "medicalLicences={}",
                fixture.root.join("registry").display()
            ),
            "--output",
            "web/service.ts",
        ],
    );
}

#[test]
fn opens_named_coordinator_and_evidence_projects_and_messaging_without_a_register() {
    let fixture = Fixture::new();
    let projects = [
        ("coordinator", "apply", "flows/apply", "workflow.yaml"),
        ("coordinator", "issue", "flows/issue", "workflow.yaml"),
        ("evidence", "licence", "evidence/licence", "evidence.yaml"),
        ("evidence", "training", "evidence/training", "evidence.yaml"),
        ("messaging", "messaging", "notices", "messaging.yaml"),
    ];
    for (_, _, directory, manifest) in projects {
        let project = fixture.root.join(directory);
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join(manifest), "").unwrap();
    }
    let declaration = r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
products:
  coordinator:
    projects:
      apply: {path: flows/apply}
      issue: {path: flows/issue}
  evidence:
    projects:
      licence: {path: evidence/licence}
      training: {path: evidence/training}
  messaging: {path: notices}
"#;
    fs::write(fixture.root.join("service.yaml"), declaration).unwrap();

    let report = fixture.plan("service.yaml", &[]);
    let expected = projects.map(|(product, id, directory, _)| {
        json!({"id": id, "product": product, "project": fixture.root.join(directory)})
    });
    assert_eq!(report["products"], json!(expected));
    assert!(report.get("clientArguments").is_none(), "{report}");

    fs::write(
        fixture.root.join("dev.settings.yaml"),
        DEVELOPMENT.replace(
            "medical-licences: urn:example:licences",
            "apply: urn:example:coordinator",
        ),
    )
    .unwrap();
    assert_refusal(
        fixture.run("service.yaml", &["--dev-config", "dev.settings.yaml"]),
        "rstack.service.dev-product",
        "/products/coordinator/projects/issue/path",
    );

    fs::remove_file(fixture.root.join("flows/issue/workflow.yaml")).unwrap();
    assert_refusal(
        fixture.run("service.yaml", &[]),
        "rstack.service.path",
        "/products/coordinator/projects/issue/path",
    );
}

#[test]
fn messaging_only_supplies_a_native_dev_product_and_requires_an_explicit_client_choice() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.root.join("messaging")).unwrap();
    fs::write(fixture.root.join("messaging/messaging.yaml"), "").unwrap();
    let service = r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
products:
  messaging: {path: messaging}
"#;
    fs::write(fixture.root.join("service.yaml"), service).unwrap();
    let settings = r#"apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1
kind: RStackDev
issuer: https://issuer.example.test
audiences: {messaging: urn:example:messaging}
people: {}
journeyFile: dev-journeys.yaml
"#;
    fs::write(fixture.root.join("dev.settings.yaml"), settings).unwrap();

    let report = fixture.plan("service.yaml", &["--dev-config", "dev.settings.yaml"]);
    assert_eq!(
        report["devPlan"]["products"],
        json!([{"product": "messaging", "project": "messaging", "audience": "urn:example:messaging"}]),
    );
    assert!(report.get("clientArguments").is_none(), "{report}");

    assert_refusal(
        fixture.run("service.yaml", &["--session-routes", "checked-routes.json"]),
        "rstack.service.client-products",
        "/products",
    );

    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .current_dir(&fixture.root)
        .args([
            "client",
            "generate",
            "--service",
            "service.yaml",
            "--output",
            "web/service.ts",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_refusal(output, "rstack.service.client-products", "/products");
}

#[test]
fn refuses_a_project_id_reused_by_another_product_kind() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.root.join("evidence")).unwrap();
    fs::write(fixture.root.join("evidence/evidence.yaml"), "").unwrap();
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace(
            "ui:",
            "  evidence:
    projects:
      medical-licences: {path: evidence}
ui:",
        ),
    )
    .unwrap();
    assert_refusal(
        fixture.run("service.yaml", &[]),
        "rstack.service.product-id",
        "/products/evidence/projects/medical-licences/path",
    );
}

#[test]
fn plans_role_only_identity_services_with_the_shared_role_decoder() {
    let fixture = Fixture::new();
    let role_only = r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  holder:
    actorKind: human
    claims: [holder_ref]
    accessProfiles: {breg: [licence-holder]}
"#;
    let service = fixture.root.join("service.yaml");
    fs::write(&service, role_only).unwrap();
    let plan = fixture.plan("service.yaml", &[]);
    assert_eq!(plan["products"], json!([]), "{plan}");
    assert_eq!(plan["roles"]["holder"]["actorKind"], "human", "{plan}");
    assert!(plan.get("clientArguments").is_none(), "{plan}");

    fs::write(
        service,
        role_only.replace("holder_ref", "registry_actor_kind"),
    )
    .unwrap();
    assert_refusal(
        fixture.run("service.yaml", &[]),
        "rstack.service.invalid-roles",
        "/roles/holder/claims",
    );
}

#[test]
fn plans_a_role_free_public_service_without_inventory() {
    let fixture = Fixture::new();
    fs::write(
        fixture.root.join("service.yaml"),
        include_str!("../../../products/discovery/examples/starter/service.yaml"),
    )
    .unwrap();
    let plan = fixture.plan("service.yaml", &[]);
    assert_eq!(plan["products"], json!([]));
    assert!(plan.get("roles").is_none());
    assert!(plan.get("clientArguments").is_none());
}
