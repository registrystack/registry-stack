// SPDX-License-Identifier: Apache-2.0

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[path = "fixtures/executable.rs"]
mod executable;

#[path = "fixtures/owner_tools.rs"]
mod owner_tools;
use owner_tools::OwnerTools;

#[path = "fixtures/public_functions.rs"]
mod public_functions;

const SERVICE: &str = r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: renew-medical-licence}
products:
  breg:
    projects:
      medical-licences: {path: ./registry}
ui: {project: web, output: dist}
functions: {renew: {asCaller: [medical-licences]}}
session: session.yaml
"#;

const MINIMAL_SESSION: &str = r#"apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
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
    tools: OwnerTools,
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
            "checked-routes.json",
        ] {
            fs::write(root.join(file), "").unwrap();
        }
        fs::write(root.join("session.yaml"), MINIMAL_SESSION).unwrap();
        fs::write(root.join("service.yaml"), SERVICE).unwrap();
        fs::write(root.join("dev.settings.yaml"), DEVELOPMENT).unwrap();
        let tools = OwnerTools::write(&root.join("owner-tools"));
        owner_tools::write_register(
            &root.join("registry"),
            "medical-licences",
            &["licence-holder", "open", "read"],
        );
        Self {
            _directory: directory,
            root,
            tools,
        }
    }

    /// The launcher in this service, with a stand-in for every product tool.
    fn rstack(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
        command.current_dir(&self.root);
        self.tools.select(&mut command);
        command
    }

    fn check(&self, options: &[&str]) -> Output {
        self.rstack()
            .args(["service", "check", "service.yaml", "--format", "json"])
            .args(options)
            .output()
            .unwrap()
    }

    fn run(&self, service_file: &str, arguments: &[&str]) -> Output {
        self.rstack()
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

fn assert_refusal(output: Output, code: &str, pointer: &str) -> Value {
    assert_plan_error(output, 1, code, pointer)
}

fn first_error(report: &Value) -> &Value {
    // Warnings sort beside the errors by position, so take the first error.
    report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["severity"] == "error")
        .unwrap_or_else(|| panic!("no error in {report}"))
}

fn assert_plan_error(output: Output, exit: i32, code: &str, pointer: &str) -> Value {
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostic = first_error(&report);
    assert_eq!(diagnostic["code"], code, "{report}");
    assert_eq!(diagnostic["path"], pointer, "{report}");
    assert!(diagnostic["source"]["file"].is_string(), "{report}");
    assert!(diagnostic["source"]["line"].is_number(), "{report}");
    assert!(diagnostic["source"]["column"].is_number(), "{report}");
    report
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
            "accessReportVersion": 1,
            "planOptions": ["declaration-only"],
            "planVersion": "v1alpha1",
            "serviceApiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
            "serviceKind": "RStackService",
        })
    );
}

#[test]
fn checks_public_functions_against_the_current_product_profiles() {
    let fixture = Fixture::new();
    let service = SERVICE.replace(
        "functions: {renew: {asCaller: [medical-licences]}}",
        "roles:\n  reader:\n    actorKind: service\n    accessProfiles: {breg: [read]}\nfunctions:\n  renew:\n    callers: {public: {}}\n    asService: {role: reader, products: [medical-licences]}",
    );
    fs::write(fixture.root.join("service.yaml"), service).unwrap();
    let check = |format| {
        fixture
            .rstack()
            .env("RSTACK_BREGCTL_BIN", fixture.root.join("bregctl"))
            .args(["service", "check", "service.yaml", "--format", format])
            .output()
            .unwrap()
    };
    let mut access = public_functions::breg_access("renew-medical-licence-functions-reader");
    public_functions::write_breg_tool(&fixture.root, &access);
    let output = check("json");
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["publicFunctions"],
        json!([{
            "function": "renew", "role": "reader",
            "products": [{
                "product": "medical-licences",
                "profiles": ["read"],
                "lists": [{
                    "profile": "read",
                    "recordType": "contact",
                    "mode": "search",
                    "requiredFilters": [
                        {"fields": ["code"], "minimumLength": 4},
                        {"fields": ["registration-number"]}
                    ]
                }]
            }]
        }])
    );
    let human = check("human");
    assert!(human.status.success(), "{human:?}");
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(
        human.lines().any(|line| line
            == "Public function renew uses role reader with medical-licences profiles read."),
        "{human}"
    );
    assert!(
        human.lines().any(|line| line
            == "  medical-licences read lists contact only by search: code (at least 4 characters), or registration-number."),
        "{human}"
    );

    access["recordTypes"][0]["profiles"][0]["allowCount"] = json!(true);
    public_functions::write_breg_tool(&fixture.root, &access);
    assert_refusal(
        check("json"),
        "rstack.service.function-public-authority",
        "/functions/renew/asService/role",
    );
}

#[test]
fn public_breg_browse_approval_unused_and_dedicated_scope_are_checked_together() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.root.join("functions/browse")).unwrap();
    fs::write(fixture.root.join("functions/browse/index.ts"), "").unwrap();
    let check = |format| {
        fixture
            .rstack()
            .env("RSTACK_BREGCTL_BIN", fixture.root.join("bregctl"))
            .args(["service", "check", "service.yaml", "--format", format])
            .output()
            .unwrap()
    };

    // 1. Browse list without browse: owner-approved is refused.
    let browse_service = SERVICE.replace(
        "functions: {renew: {asCaller: [medical-licences]}}",
        "roles:\n  reader:\n    actorKind: service\n    accessProfiles: {breg: [read]}\nfunctions:\n  renew:\n    callers: {public: {}}\n    asService: {role: reader, products: [medical-licences]}",
    );
    fs::write(fixture.root.join("service.yaml"), &browse_service).unwrap();
    let mut browse_access = public_functions::breg_access("renew-medical-licence-functions-reader");
    browse_access["recordTypes"][0]["profiles"][0]
        .as_object_mut()
        .unwrap()
        .remove("requiredFilters");
    public_functions::write_breg_tool(&fixture.root, &browse_access);
    assert_refusal(
        check("json"),
        "rstack.service.function-public-browse",
        "/functions/renew/callers/public",
    );

    // 2. Writing browse: owner-approved accepts the browse list and reports it in JSON and human output.
    let approved_service = browse_service.replace(
        "callers: {public: {}}",
        "callers: {public: {browse: owner-approved}}",
    );
    fs::write(fixture.root.join("service.yaml"), &approved_service).unwrap();
    let output = check("json");
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["publicFunctions"],
        json!([{
            "function": "renew",
            "role": "reader",
            "browse": "owner-approved",
            "products": [{
                "product": "medical-licences",
                "profiles": ["read"],
                "lists": [{
                    "profile": "read",
                    "recordType": "contact",
                    "mode": "browse"
                }]
            }]
        }])
    );
    let human = check("human");
    assert!(human.status.success(), "{human:?}");
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(
        human.lines().any(|line| line
            == "  medical-licences read lists contact as a browse list: every admitted row can be paged and copied. Approved by the owner (callers.public.browse)."),
        "{human}"
    );

    // 3. browse: owner-approved when this function reaches no BReg browse list is refused.
    let search_access = public_functions::breg_access("renew-medical-licence-functions-reader");
    public_functions::write_breg_tool(&fixture.root, &search_access);
    let unused_report = assert_refusal(
        check("json"),
        "rstack.service.function-public-browse-unused",
        "/functions/renew/callers/public/browse",
    );
    assert!(
        unused_report["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("this function reaches no BReg browse list"),
        "{unused_report}"
    );

    // 4. Scope-less public profile is refused.
    fs::write(fixture.root.join("service.yaml"), &browse_service).unwrap();
    let mut scopeless = search_access.clone();
    scopeless["recordTypes"][0]["profiles"][0]["requiredScopes"] = json!([]);
    public_functions::write_breg_tool(&fixture.root, &scopeless);
    let scopeless_report = assert_refusal(
        check("json"),
        "rstack.service.function-public-authority",
        "/functions/renew/asService/role",
    );
    assert!(
        scopeless_report["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("requires no scope that no other profile in the project requires"),
        "{scopeless_report}"
    );
    assert!(
        scopeless_report["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("medical-licences:public-read"),
        "{scopeless_report}"
    );

    // 5. Public profile whose only scope is also required by a non-selected staff profile is refused.
    let mut shared_scope = search_access.clone();
    shared_scope["recordTypes"][0]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "staff",
            "operations": ["get", "list"],
            "principalClaim": "sub",
            "actorKind": "human",
            "requesterClients": ["staff-app"],
            "requiredScopes": ["permits:read"],
            "requiredPurposes": [],
            "rowBoundaries": "unrestricted",
            "allowCount": false,
            "allowDataExport": false,
            "revisionAccess": false,
            "writableFields": []
        }));
    public_functions::write_breg_tool(&fixture.root, &shared_scope);
    assert_refusal(
        check("json"),
        "rstack.service.function-public-authority",
        "/functions/renew/asService/role",
    );

    // 6. R11: multiple public-function findings are reported in one run.
    let two_functions = SERVICE.replace(
        "functions: {renew: {asCaller: [medical-licences]}}",
        "roles:\n  reader:\n    actorKind: service\n    accessProfiles: {breg: [read]}\n  browser:\n    actorKind: service\n    accessProfiles: {breg: [open]}\nfunctions:\n  renew:\n    callers: {public: {browse: owner-approved}}\n    asService: {role: reader, products: [medical-licences]}\n  browse:\n    callers: {public: {}}\n    asService: {role: browser, products: [medical-licences]}",
    );
    fs::write(fixture.root.join("service.yaml"), two_functions).unwrap();
    let mut combined = search_access;
    combined["recordTypes"][0]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "open",
            "operations": ["list"],
            "principalClaim": "sub",
            "actorKind": "service",
            "requesterClients": ["renew-medical-licence-functions-browser"],
            "requiredScopes": ["permits:open"],
            "requiredPurposes": [],
            "rowBoundaries": "unrestricted",
            "allowCount": false,
            "allowDataExport": false,
            "revisionAccess": false,
            "writableFields": []
        }));
    public_functions::write_breg_tool(&fixture.root, &combined);
    let output = check("json");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let pairs: Vec<(&str, &str)> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["code"].as_str().unwrap(), d["path"].as_str().unwrap()))
        .collect();
    assert!(
        pairs.contains(&(
            "rstack.service.function-public-browse",
            "/functions/browse/callers/public"
        )) && pairs.contains(&(
            "rstack.service.function-public-browse-unused",
            "/functions/renew/callers/public/browse"
        )),
        "{report}"
    );

    // 7. R11 within one function: multiple failing scope profiles AND unapproved browse
    // list are ALL reported in one run.
    let multi_profile_service = SERVICE.replace(
        "functions: {renew: {asCaller: [medical-licences]}}",
        "roles:\n  reader:\n    actorKind: service\n    accessProfiles: {breg: [read, open]}\nfunctions:\n  renew:\n    callers: {public: {}}\n    asService: {role: reader, products: [medical-licences]}",
    );
    fs::write(fixture.root.join("service.yaml"), multi_profile_service).unwrap();
    let mut multi_profile_access =
        public_functions::breg_access("renew-medical-licence-functions-reader");
    multi_profile_access["recordTypes"][0]["profiles"][0]["requiredScopes"] = json!([]);
    multi_profile_access["recordTypes"][0]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "open",
            "operations": ["list"],
            "principalClaim": "sub",
            "actorKind": "service",
            "requesterClients": ["renew-medical-licence-functions-reader"],
            "requiredScopes": [],
            "requiredPurposes": [],
            "rowBoundaries": "unrestricted",
            "allowCount": false,
            "allowDataExport": false,
            "revisionAccess": false,
            "writableFields": []
        }));
    public_functions::write_breg_tool(&fixture.root, &multi_profile_access);
    let output = check("json");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 3, "{report}");
    let scope_messages: Vec<&str> = diagnostics
        .iter()
        .filter(|d| d["code"] == "rstack.service.function-public-authority")
        .map(|d| d["message"].as_str().unwrap())
        .collect();
    assert_eq!(scope_messages.len(), 2, "{report}");
    assert!(
        scope_messages
            .iter()
            .any(|msg| msg.contains("BReg profile open"))
            && scope_messages
                .iter()
                .any(|msg| msg.contains("BReg profile read")),
        "{report}"
    );
    assert!(
        diagnostics.iter().any(|d| {
            d["code"] == "rstack.service.function-public-browse"
                && d["path"] == "/functions/renew/callers/public"
        }),
        "{report}"
    );

    // 8. Missing Booking facts across two public functions is reported once, not duplicated.
    fs::create_dir_all(fixture.root.join("calendar")).unwrap();
    fs::write(fixture.root.join("calendar/booking.yaml"), "").unwrap();
    let two_booking = SERVICE
        .replace(
            "products:\n  breg:",
            "products:\n  booking: {path: calendar}\n  breg:",
        )
        .replace(
            "functions: {renew: {asCaller: [medical-licences]}}",
            "roles:\n  slots:\n    actorKind: service\n    accessProfiles: {booking: [availability]}\nfunctions:\n  renew:\n    callers: {public: {}}\n    asService: {role: slots, products: [booking]}\n  browse:\n    callers: {public: {}}\n    asService: {role: slots, products: [booking]}",
        );
    fs::write(fixture.root.join("service.yaml"), two_booking).unwrap();
    let output = check("json");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let facts_diagnostics: Vec<&Value> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "rstack.service.function-public-facts")
        .collect();
    assert_eq!(facts_diagnostics.len(), 1, "{report}");
}

#[test]
fn service_check_and_plan_resolve_flow_projects_without_a_registry() {
    let fixture = Fixture::new();
    let declaration = r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: renewal}
products:
  flow:
    projects:
      quotes: {path: fees}
roles:
  intake:
    actorKind: service
    accessProfiles: {flow: [submit]}
functions:
  renew:
    callers: {machine: {roles: [intake]}}
"#;
    let source = fixture.root.join("service.yaml");
    fs::write(&source, declaration).unwrap();
    let project = fixture.root.join("fees");
    fs::create_dir(&project).unwrap();
    write_small_flow(&project);
    let output = fixture.check(&["--deny-warnings"]);
    assert!(output.status.success(), "{output:?}");
    let plan = fixture.plan("service.yaml", &[]);
    assert_eq!(
        plan["products"],
        json!([{"id":"quotes","project":project,"product":"flow"}])
    );
    assert_eq!(
        plan["roles"]["intake"]["accessProfiles"],
        json!({"flow":["submit"]})
    );
    assert!(plan.get("clientArguments").is_none());
    assert_eq!(fs::read_to_string(&source).unwrap(), declaration);

    fs::write(
        &source,
        declaration.replace("actorKind: service", "actorKind: human"),
    )
    .unwrap();
    assert_refusal(
        fixture.check(&[]),
        "rstack.service.function-role-kind",
        "/functions/renew/callers/machine/roles/0",
    );
}

/// A flow that receives one request and ends.
fn write_small_flow(project: &Path) {
    for (file, contents) in [
        (
            "flow.yaml",
            r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: quotes, version: "1"}
processes:
  request:
    file: processes/request.bpmn
    callers: {machine: {roles: [intake]}}
"#,
        ),
        (
            "processes/request.bpmn",
            r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:request">
  <process id="request" isExecutable="true">
    <startEvent id="start" name="Request received">
      <extensionElements><flow:request ref="local.request"/></extensionElements>
    </startEvent>
    <endEvent id="received" name="Received"/>
    <sequenceFlow id="finish" sourceRef="start" targetRef="received"/>
  </process>
</definitions>
"#,
        ),
        (
            "contracts/requests/request.schema.json",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,"properties":{}}
"#,
        ),
    ] {
        let path = project.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
}

/// A service of two registers and a flow, some outside the service folder.
fn write_several_projects(fixture: &Fixture) -> PathBuf {
    let service = fixture.root.join("portal/service.yaml");
    fs::create_dir(fixture.root.join("portal")).unwrap();
    for (project, id) in [("first", "people"), ("second", "places")] {
        let project = fixture.root.join(project);
        fs::create_dir(&project).unwrap();
        fs::write(project.join("registry.yaml"), "").unwrap();
        owner_tools::write_register(&project, id, &["clerk"]);
    }
    write_small_flow(&fixture.root.join("steps"));
    fs::write(
        &service,
        r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
products:
  breg:
    projects:
      people: {path: ../first}
      places: {path: ../second}
  flow:
    projects:
      steps: {path: ../steps}
roles:
  clerk: {actorKind: human, accessProfiles: {people: [clerk], places: [clerk]}}
"#,
    )
    .unwrap();
    service
}

fn service_command(fixture: &Fixture, command: &str) -> Command {
    let mut rstack = fixture.rstack();
    rstack.args([
        "service",
        command,
        "portal/service.yaml",
        "--workspace-root",
        ".",
    ]);
    rstack
}

fn codes_and_paths(report: &Value) -> Vec<(&str, &str)> {
    let mut found = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            (
                finding["code"].as_str().unwrap(),
                finding["path"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    found.sort_unstable();
    found
}

#[test]
fn check_and_plan_run_the_owners_check_of_every_named_project_once() {
    let fixture = Fixture::new();
    write_several_projects(&fixture);
    let calls = |fixture: &Fixture| fixture.tools.calls();
    let mut seen = 0;
    for command in ["check", "plan"] {
        let output = service_command(&fixture, command)
            .args(["--format", "json", "--deny-warnings"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(report.get("profilesNotCompared").is_none(), "{report}");
        let all = calls(&fixture);
        assert_eq!(all.len() - seen, 5, "{all:?}");
        seen = all.len();
    }
    let root = fixture.root.display();
    let mut calls = calls(&fixture);
    calls.dedup();
    assert_eq!(
        calls,
        [
            format!("RSTACK_BREGCTL_BIN --format json check {root}/first"),
            format!("RSTACK_BREGCTL_BIN --format json check {root}/second"),
            format!("RSTACK_BREGCTL_BIN --format json explain actions {root}/first"),
            format!("RSTACK_BREGCTL_BIN --format json explain actions {root}/second"),
            format!("RSTACK_FLOW_BIN --format json check --service {root}/portal/service.yaml {root}/steps"),
        ]
    );
}

#[test]
fn check_and_plan_refuse_every_project_its_owner_refuses_in_one_run() {
    let fixture = Fixture::new();
    let service = write_several_projects(&fixture);
    for project in ["second", "steps"] {
        fs::write(fixture.root.join(project).join("refuse-check"), "").unwrap();
    }
    let declaration = fs::read_to_string(&service).unwrap();
    fs::write(
        &service,
        declaration.replace("people: [clerk]", "people: [absent]"),
    )
    .unwrap();
    for command in ["check", "plan"] {
        let output = service_command(&fixture, command)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(
            codes_and_paths(&report),
            [
                (
                    "identity.deployment.unknown-profile",
                    "/roles/clerk/accessProfiles/people"
                ),
                (
                    "rstack.service.project-refused",
                    "/products/breg/projects/places/path"
                ),
                (
                    "rstack.service.project-refused",
                    "/products/flow/projects/steps/path"
                ),
            ]
        );
        assert!(!report.to_string().contains("private"), "{report}");
        let command = format!(
            "Run flow check {}/steps and correct what it reports.",
            fixture.root.display()
        );
        assert!(report.to_string().contains(&command), "{report}");
    }
}

#[test]
fn a_missing_owner_tool_is_a_warning_that_can_be_denied() {
    let fixture = Fixture::new();
    write_several_projects(&fixture);
    for command in ["check", "plan"] {
        let run = |options: &[&str]| {
            service_command(&fixture, command)
                .env("RSTACK_FLOW_BIN", fixture.root.join("missing"))
                .args(options)
                .output()
                .unwrap()
        };
        let output = run(&["--format", "json"]);
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            codes_and_paths(&report),
            [(
                "rstack.service.project-not-checked",
                "/products/flow/projects/steps/path"
            )]
        );
        let denied = run(&["--deny-warnings"]);
        assert_eq!(denied.status.code(), Some(1), "{denied:?}");
        let human = run(&[]);
        assert!(human.status.success(), "{human:?}");
        let warning = String::from_utf8(human.stderr).unwrap();
        assert!(
            warning.contains("RSTACK_FLOW_BIN names a file that does not exist"),
            "{warning}"
        );
        assert!(!warning.contains("not installed"), "{warning}");
    }
}

#[test]
fn a_warning_of_an_owner_reaches_the_service_report_and_can_be_denied() {
    let fixture = Fixture::new();
    write_several_projects(&fixture);
    fs::write(fixture.root.join("first/warn-check"), "").unwrap();
    for command in ["check", "plan"] {
        let run = |options: &[&str]| {
            service_command(&fixture, command)
                .args(["--format", "json"])
                .args(options)
                .output()
                .unwrap()
        };
        let output = run(&[]);
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            codes_and_paths(&report),
            [(
                "rstack.service.project-warnings",
                "/products/breg/projects/people/path"
            )]
        );
        assert!(!report.to_string().contains("private-owner-finding"));
        let denied = run(&["--deny-warnings"]);
        assert_eq!(denied.status.code(), Some(1), "{denied:?}");
    }
}

#[test]
fn the_flow_installation_example_passes_with_denied_warnings() {
    let example = include_str!("../../../products/flow/examples/installation-v2/service.yaml");
    let fixture = Fixture::new();
    fs::create_dir(fixture.root.join("portal")).unwrap();
    write_small_flow(&fixture.root.join("steps"));
    let products = "products: {flow: {projects: {steps: {path: ../steps}}}}\n";
    let run = |text: &str| {
        fs::write(fixture.root.join("portal/service.yaml"), text).unwrap();
        service_command(&fixture, "check")
            .args(["--deny-warnings", "--format", "json"])
            .output()
            .unwrap()
    };
    // The example alone names no project. With its Flow project, the name of
    // the outside system is compared.
    for text in [example.to_owned(), format!("{example}{products}")] {
        let output = run(&text);
        assert!(output.status.success(), "{output:?}");
    }
    assert_eq!(example.matches("{partner: [hours]}").count(), 1);
    let refused = run(&format!("{example}{products}").replace("partner:", "partnr:"));
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(
        codes_and_paths(&report),
        [(
            "rstack.service.profiles-not-compared",
            "/roles/hours-reader/accessProfiles/partnr"
        )]
    );
}

#[test]
fn check_names_the_products_whose_role_profiles_it_does_not_compare() {
    let fixture = Fixture::new();
    let service = write_several_projects(&fixture);
    let declaration = fs::read_to_string(&service).unwrap();
    fs::write(
        &service,
        declaration.replace("places: [clerk]", "steps: [submit]"),
    )
    .unwrap();
    let output = service_command(&fixture, "check")
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["profilesNotCompared"], json!(["steps"]), "{report}");
}

#[test]
fn check_and_plan_refuse_a_flow_contract_made_for_another_register_version() {
    let fixture = Fixture::new();
    write_several_projects(&fixture);
    let contract = |revision: char| {
        let revision = format!("sha256:{}", revision.to_string().repeat(64));
        json!({"records": {"provider": "breg.places", "operations": {"look": [{
            "activity": "read-record", "settings": {},
            "native": {"project": "places", "revision": revision},
        }]}}})
        .to_string()
    };
    let contracts = fixture.root.join("steps/owner-contracts.json");
    for command in ["check", "plan"] {
        let run = || {
            service_command(&fixture, command)
                .args(["--format", "json", "--deny-warnings"])
                .output()
                .unwrap()
        };
        fs::write(&contracts, contract('1')).unwrap();
        let current = run();
        assert!(current.status.success(), "{current:?}");
        fs::write(&contracts, contract('2')).unwrap();
        let outdated = assert_refusal(
            run(),
            "rstack.service.action-contract-outdated",
            "/products/flow/projects/steps/path",
        );
        let action = outdated["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap();
        let register = fixture.root.join("second");
        assert!(
            action.contains(&format!("bregctl explain model {}", register.display())),
            "{action}"
        );
    }
}

#[test]
fn check_and_plan_refuse_a_value_that_a_document_template_does_not_take() {
    let fixture = Fixture::new();
    let service = write_several_projects(&fixture);
    let letters = fixture.root.join("letters");
    fs::create_dir(&letters).unwrap();
    fs::write(letters.join("document-generation.yaml"), "").unwrap();
    let declaration = fs::read_to_string(&service).unwrap();
    fs::write(
        &service,
        declaration.replace("roles:", "  documentGeneration: {path: ../letters}\nroles:"),
    )
    .unwrap();
    fs::write(
        fixture.root.join("steps/owner-contracts.json"),
        json!({"letters": {"provider": "letters", "operations": {"create": [{
            "activity": "render-document",
        }]}}})
        .to_string(),
    )
    .unwrap();
    let files = || {
        ["steps", "letters", "portal"]
            .iter()
            .flat_map(|project| fs::read_dir(fixture.root.join(project)).unwrap())
            .map(|entry| entry.unwrap().path())
            .collect::<BTreeSet<_>>()
    };
    for command in ["check", "plan"] {
        let run = || {
            service_command(&fixture, command)
                .args(["--format", "json", "--deny-warnings"])
                .output()
                .unwrap()
        };
        let before = files();
        let accepted = run();
        assert!(accepted.status.success(), "{accepted:?}");
        // The exports are never written into a project.
        assert_eq!(files(), before);
        let refusal = fixture.root.join("steps/refuse-templates");
        fs::write(&refusal, "").unwrap();
        assert_refusal(
            run(),
            "rstack.service.template-values-refused",
            "/products/flow/projects/steps/path",
        );
        fs::remove_file(refusal).unwrap();
    }
}

#[test]
fn checks_a_service_offline_with_a_configuration_report() {
    let fixture = Fixture::new();
    // A function any signed-in person may call is a warning. It never
    // refuses the service unless warnings are denied.
    let output = fixture.check(&[]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true, "{report}");
    let warnings = report["diagnostics"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{report}");
    assert_eq!(warnings[0]["severity"], "warning", "{report}");
    assert_eq!(
        warnings[0]["code"], "rstack.service.function-any-signed-in-person",
        "{report}"
    );
    assert_eq!(warnings[0]["path"], "/functions/renew", "{report}");
    assert!(warnings[0]["source"]["line"].is_number(), "{report}");
    let denied = fixture.check(&["--deny-warnings"]);
    assert_eq!(denied.status.code(), Some(1), "{denied:?}");
    let refusal: Value = serde_json::from_slice(&denied.stdout).unwrap();
    assert_eq!(refusal["ok"], false, "{refusal}");
    assert_eq!(refusal["diagnostics"], report["diagnostics"], "{refusal}");
    let human = fixture
        .rstack()
        .args(["service", "check", "service.yaml"])
        .output()
        .unwrap();
    assert!(human.status.success(), "{human:?}");
    let stderr = String::from_utf8(human.stderr).unwrap();
    assert!(
        stderr.contains("rstack.service.function-any-signed-in-person"),
        "{stderr}"
    );

    // Naming the roles that may call it clears the warning.
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace(
            "functions: {renew: {asCaller: [medical-licences]}}\n",
            "functions: {renew: {asCaller: [medical-licences], callers: {page: {roles: [holder]}}}}\nroles: {holder: {actorKind: human, accessProfiles: {breg: [licence-holder]}}}\n",
        ),
    )
    .unwrap();
    let output = fixture.check(&["--deny-warnings"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report,
        json!({"ok": true, "diagnostics": [], "publicPages": []})
    );

    fs::write(
        fixture.root.join("service.yaml"),
        format!("{SERVICE}unrecognizedMember: true\n"),
    )
    .unwrap();
    assert_refusal(
        fixture.check(&[]),
        "config.unknown-key",
        "/unrecognizedMember",
    );
}

// Service check validates the same declaration before either host is selected.
fn assert_stream_refusal(
    fixture: &Fixture,
    service: &str,
    code: &str,
    pointer: &str,
    message: &str,
    action: &str,
) {
    fs::write(fixture.root.join("service.yaml"), service).unwrap();
    let report = assert_refusal(fixture.check(&[]), code, pointer);
    let diagnostic = first_error(&report);
    assert_eq!(diagnostic["message"], message, "{report}");
    assert_eq!(diagnostic["suggestedAction"], action, "{report}");
}

#[test]
fn check_refuses_retired_products_and_callers_at_their_source() {
    let fixture = Fixture::new();
    for (service, pointer) in [
        (
            SERVICE.replace(
                "products:\n",
                "products:\n  coordinator: {projects: {renewal: {path: coordinator}}}\n",
            ),
            "/products/coordinator",
        ),
        (
            SERVICE.replace("asCaller: [medical-licences]", "callers: {coordinator: {}}"),
            "/functions/renew/callers/coordinator",
        ),
    ] {
        fs::write(fixture.root.join("service.yaml"), service).unwrap();
        assert_refusal(fixture.check(&[]), "config.removed-key", pointer);
    }
}

#[test]
fn build_refuses_stream_max_below_timeout() {
    let service = SERVICE.replace(
        "asCaller: [medical-licences]",
        "callers: {machine: {}}, limits: {timeoutSeconds: 20, stream: {maximumSeconds: 19}}",
    );
    assert_stream_refusal(
        &Fixture::new(),
        &service,
        "rstack.service.function-limit-range",
        "/functions/renew/limits/stream/maximumSeconds",
        "stream.maximumSeconds must not be below timeoutSeconds.",
        "Raise stream.maximumSeconds, or lower timeoutSeconds. They default to 60 and 10.",
    );
}

#[test]
fn build_refuses_public_stream_above_60_seconds() {
    let service = SERVICE.replace(
        "functions: {renew: {asCaller: [medical-licences]}}",
        "roles: {reader: {actorKind: service, accessProfiles: {breg: [read]}}}
functions:
  renew:
    callers: {public: {}}
    asService: {role: reader, products: [medical-licences]}
    limits: {stream: {maximumSeconds: 61}}",
    );
    assert_stream_refusal(
        &Fixture::new(),
        &service,
        "rstack.service.function-limit-range",
        "/functions/renew/limits/stream/maximumSeconds",
        "stream.maximumSeconds must be between 1 and 60 for a public function.",
        "Lower stream.maximumSeconds to 60 or less, or use a page or machine caller.",
    );
}

#[test]
fn reports_the_deployment_declaration_digest_without_the_development_ui() {
    let fixture = Fixture::new();
    let service = fixture.root.join("service.yaml");
    let digest = registry_rstack_service::declaration_digest;
    let expected = digest(SERVICE.as_bytes());
    assert_eq!(
        fixture.plan("service.yaml", &[])["deploymentDeclarationDigest"],
        expected
    );

    let development = SERVICE.replace(
        "ui: {project: web, output: dist}",
        "ui: {project: web, output: dist, dev: {command: [node, dev.cjs], url: 'http://127.0.0.1:5173/staff/'}}",
    );
    fs::write(&service, &development).unwrap();
    let report = fixture.plan("service.yaml", &[]);
    assert_eq!(report["ui"]["dev"]["url"], "http://127.0.0.1:5173/staff/");
    assert_ne!(digest(development.as_bytes()), expected);
    assert_eq!(report["deploymentDeclarationDigest"], expected);

    fs::write(
        &service,
        development.replace("output: dist", "output: built"),
    )
    .unwrap();
    assert_eq!(
        fixture.plan("service.yaml", &[])["deploymentDeclarationDigest"],
        digest(SERVICE.replace("output: dist", "output: built").as_bytes())
    );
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
fn refuses_a_function_list_and_a_dangling_function_product_in_service_yaml() {
    let fixture = Fixture::new();
    let declared = "functions: {renew: {asCaller: [medical-licences]}}\n";
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace(declared, "functions: [renew]\n"),
    )
    .unwrap();
    assert_refusal(
        fixture.run("service.yaml", &[]),
        "rstack.service.function-list-form",
        "/functions",
    );
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace(declared, "functions: {renew: {asCaller: [ledger]}}\n"),
    )
    .unwrap();
    assert_refusal(
        fixture.run("service.yaml", &[]),
        "rstack.service.function-unknown-product",
        "/functions/renew/asCaller/0",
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
        .replace("functions: {renew: {asCaller: [medical-licences]}}\n", "")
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
fn plan_resolves_two_independently_authored_review_services_without_dev_settings() {
    for (name, authority, action, policy, provider, namespace) in [
        (
            "archive",
            "signoff",
            "amend-catalogue",
            "catalogue-check",
            "frozen-note",
            "archive-series",
        ),
        (
            "workshop",
            "committee",
            "accept-repair",
            "repair-approval",
            "job-summary",
            "tool-desk",
        ),
    ] {
        let fixture = ReviewFixture::new(name, authority, action, policy, provider, namespace);
        let output = fixture.run(&[]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["products"][0]["id"], name);
        assert_eq!(report["products"][1]["id"], "casework");
        assert!(report.get("devPlan").is_none());
        assert_eq!(
            report["reviewWiring"],
            json!({
                "bregProject": name, "caseworkProject": "casework",
                "authority": authority, "action": action, "policy": policy,
                "contextProvider": provider, "sourceNamespace": namespace,
                "deploymentRef": "source-slot",
                "contextContract": ReviewFixture::contract(name, action, namespace),
            }),
        );
        for value in [
            "synthetic-producer",
            "synthetic-status",
            "https://issuer.example.test",
            "journeyFile",
        ] {
            assert!(!report.to_string().contains(value), "{report}");
        }
    }
}

#[test]
fn one_casework_path_keeps_the_exact_plan() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    let output = fixture.run(&["--dev-config", "dev.yaml"]);
    assert!(output.status.success(), "{output:?}");
    let root = fixture.root().canonicalize().unwrap();
    let plan = String::from_utf8(output.stdout)
        .unwrap()
        .replace(root.to_str().unwrap(), "<root>");
    assert_eq!(
        plan,
        include_str!("fixtures/service_review/one-casework-path.plan.json")
    );
}

#[test]
fn a_review_pair_names_the_casework_project_that_declares_its_policy() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    let declaring = fixture.read_json("casework/explanation.json");
    let mut other = declaring.clone();
    for list in ["reviewPolicies", "contextProviders", "trustedProducers"] {
        other[list] = json!([]);
    }
    fixture.add_office(&other);
    assert_eq!(
        review_plan(&fixture)["reviewWiring"]["caseworkProject"],
        "north"
    );

    // The order of the projects decides nothing.
    fixture.write_json("south/explanation.json", &declaring);
    fixture.write_json("casework/explanation.json", &other);
    assert_eq!(
        review_plan(&fixture)["reviewWiring"]["caseworkProject"],
        "south"
    );

    // Two offices that could both take the review are never told apart by order.
    fixture.write_json("casework/explanation.json", &declaring);
    let refused = assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-policy-ambiguous",
        "/products/breg/projects/archive/path",
    );
    let message = first_error(&refused)["message"].as_str().unwrap();
    assert!(
        message.contains("Casework projects north and south both declare"),
        "{message}"
    );

    // A policy of the same name for another register's reviews is not a match.
    let mut elsewhere = declaring.clone();
    elsewhere["contextProviders"][0]["sourceNamespace"] = json!("another-series");
    fixture.write_json("casework/explanation.json", &elsewhere);
    assert_eq!(
        review_plan(&fixture)["reviewWiring"]["caseworkProject"],
        "south"
    );
}

#[test]
fn plans_a_breg_casework_pair_with_the_native_owner_tools() {
    let tools = Path::new(env!("CARGO_BIN_EXE_rstack")).parent().unwrap();
    for tool in ["bregctl", "caseworkctl"] {
        assert!(
            tools.join(tool).is_file(),
            "build {tool} beside rstack first"
        );
    }
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/reviewed-evidence-journey")
        .canonicalize()
        .unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    for path in [
        "registry/registry.yaml",
        "casework/casework.yaml",
        "casework/schemas/status.schema.json",
    ] {
        let destination = root.join(path);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::copy(project.join(path), destination).unwrap();
    }
    let service = fs::read_to_string(project.join("service.yaml")).unwrap();
    fs::write(
        root.join("service.yaml"),
        format!("{service}\nproducts:\n  breg: {{projects: {{breg: {{path: registry}}}}}}\n  casework: {{path: casework}}\n"),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .current_dir(root)
        .arg("--install-root")
        .arg(root.join("install"))
        .args(["service", "plan", "service.yaml", "--format", "json"])
        .env("RSTACK_BREGCTL_BIN", tools.join("bregctl"))
        .env("RSTACK_CASEWORKCTL_BIN", tools.join("caseworkctl"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["reviewWiring"]["action"], "correct-status");
    assert_eq!(report["reviewWiring"]["authority"], "casework");
    assert_eq!(report["reviewWiring"]["contextProvider"], "registry");
}

#[test]
fn plans_one_local_review_pair_alongside_an_unrelated_external_selection() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    fixture.add_withdrawal_export("urn:synthetic:review:withdrawal-check");

    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["reviewWiring"],
        json!({
            "bregProject": "archive", "caseworkProject": "casework",
            "authority": "signoff", "action": "amend-catalogue", "policy": "catalogue-check",
            "contextProvider": "frozen-note", "sourceNamespace": "archive-series",
            "deploymentRef": "source-slot",
            "contextContract": ReviewFixture::contract("archive", "amend-catalogue", "archive-series"),
        }),
    );

    let output = fixture.run(&["--dev-config", "dev.yaml"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let dev_report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(dev_report["reviewWiring"], report["reviewWiring"]);
    assert_eq!(
        dev_report["devPlan"]["bindings"]["caseworkContextProvider"]["action"],
        "amend-catalogue",
    );
}

#[test]
fn a_reviewed_action_that_no_office_of_the_service_decides_is_a_warning() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    for arguments in [
        &["check"][..],
        &["plan"],
        &["plan", "--dev-config", "dev.yaml"],
    ] {
        let output = fixture.run_service(arguments);
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let diagnostics = report.get("diagnostics").and_then(Value::as_array);
        assert!(diagnostics.is_none_or(Vec::is_empty), "{report}");
    }
    fixture.add_withdrawal_export("urn:synthetic:review:withdrawal-check");
    for arguments in [
        &["check", "--deny-warnings"][..],
        &["plan", "--deny-warnings"],
        &["plan", "--dev-config", "dev.yaml", "--deny-warnings"],
    ] {
        let output = fixture.run_service(arguments);
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            codes_and_paths(&report),
            [(
                "rstack.service.review-policy-elsewhere",
                "/products/breg/projects/archive/path"
            )],
            "{report}"
        );
        let warning = &report["diagnostics"][0];
        assert_eq!(warning["severity"], "warning");
        assert_eq!(warning["advisory"], true);
        let message = warning["message"].as_str().unwrap();
        assert!(
            message.contains("withdraw-entry")
                && message.contains("urn:synthetic:review:withdrawal-check"),
            "{message}"
        );
    }

    // Without any Casework project, every reviewed Action is decided elsewhere.
    let service = fixture.root().join("service.yaml");
    let declared = fs::read_to_string(&service).unwrap();
    let without_office = declared.replace("  casework: {path: casework}\n", "");
    assert_ne!(without_office, declared);
    fs::write(&service, without_office).unwrap();
    for command in ["check", "plan"] {
        let output = fixture.run_service(&[command, "--deny-warnings"]);
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let found = report["diagnostics"].as_array().unwrap();
        assert_eq!(found.len(), 2, "{report}");
        for (finding, action) in found.iter().zip(["amend-catalogue", "withdraw-entry"]) {
            assert_eq!(finding["code"], "rstack.service.review-policy-elsewhere");
            assert!(
                finding["message"].as_str().unwrap().contains(action),
                "{report}"
            );
        }
    }
}

#[test]
fn refuses_a_local_review_authority_also_used_by_an_action_with_an_external_policy() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    let breg = fixture.root().join("registry/explanation.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&breg).unwrap()).unwrap();
    report["explanation"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "withdraw-entry",
            "execution": {"mode": "proposal", "proposal": {"permissions": [], "review": {
                "type": "required", "authority": "signoff", "source": "withdrawals",
                "policy": {"id": "urn:synthetic:review:withdrawal-check"},
            }}},
        }));
    fs::write(&breg, serde_json::to_vec(&report).unwrap()).unwrap();

    let refusal = assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-authority-shared",
        "/products/breg/projects/archive/path",
    );
    assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
    assert_eq!(
        first_error(&refusal)["suggestedAction"],
        "Give the other reviewed Actions a different review authority in the BReg project.",
    );
}

/// The JSON plan of a review fixture that the planner accepts.
fn review_plan(fixture: &ReviewFixture) -> Value {
    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

/// Two reviewed Actions of one register that use one review authority.
fn shared_authority_fixture() -> ReviewFixture {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    fixture.add_second_pair(fixture.read_json("casework/explanation.json"));
    let mut report = fixture.read_json("registry/explanation.json");
    report["explanation"]["actions"][1]["execution"]["proposal"]["review"]["authority"] =
        json!("signoff");
    fixture.write_json("registry/explanation.json", &report);
    fixture
}

#[test]
fn actions_of_one_office_can_share_a_review_authority() {
    let fixture = shared_authority_fixture();
    let plan = review_plan(&fixture);
    let pairs = plan["reviewWirings"].as_array().unwrap();
    assert_eq!(pairs.len(), 2, "{plan}");
    for (pair, action, policy, provider) in [
        (
            &pairs[0],
            "amend-catalogue",
            "catalogue-check",
            "frozen-note",
        ),
        (
            &pairs[1],
            "withdraw-entry",
            "withdrawal-check",
            "withdrawal-details",
        ),
    ] {
        assert_eq!(pair["authority"], "signoff");
        assert_eq!(pair["caseworkProject"], "casework");
        assert_eq!(pair["action"], action);
        assert_eq!(pair["policy"], policy);
        assert_eq!(pair["contextProvider"], provider);
    }

    // These development settings name one pair, so the refusal names the
    // Action of every pair that they must connect.
    let refused = assert_refusal(
        fixture.run(&["--dev-config", "dev.yaml"]),
        "rstack.service.review-binding",
        "/bindings",
    );
    let message = first_error(&refused)["message"].as_str().unwrap();
    assert!(
        message.contains("amend-catalogue, withdraw-entry"),
        "{message}"
    );
}

#[test]
fn a_shared_review_authority_never_spans_two_offices() {
    let fixture = shared_authority_fixture();
    let both = fixture.read_json("casework/explanation.json");
    let keep = |index: usize| {
        let mut report = both.clone();
        for list in ["reviewPolicies", "contextProviders", "trustedProducers"] {
            report[list] = json!([both[list][index]]);
        }
        report
    };
    fixture.add_office(&keep(1));
    fixture.write_json("casework/explanation.json", &keep(0));
    let refused = assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-authority-shared",
        "/products/breg/projects/archive/path",
    );
    let message = first_error(&refused)["message"].as_str().unwrap();
    assert!(
        message.contains("The policy of amend-catalogue is in Casework project north, and the policy of withdraw-entry is not."),
        "{message}"
    );

    // With an authority for each office, each pair keeps its own project.
    let mut report = fixture.read_json("registry/explanation.json");
    report["explanation"]["actions"][1]["execution"]["proposal"]["review"]["authority"] =
        json!("adjudication");
    fixture.write_json("registry/explanation.json", &report);
    let plan = review_plan(&fixture);
    let offices = plan["reviewWirings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| (&pair["action"], &pair["caseworkProject"]))
        .collect::<Vec<_>>();
    assert_eq!(
        offices,
        [
            (&json!("amend-catalogue"), &json!("north")),
            (&json!("withdraw-entry"), &json!("south")),
        ]
    );
}

#[test]
fn plans_with_retained_paired_providers_with_distinct_local_bindings() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    let casework = fixture.root().join("casework/explanation.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&casework).unwrap()).unwrap();
    let providers = report["contextProviders"].as_array_mut().unwrap();
    let mut independent = providers[0].clone();
    independent["id"] = json!("withdrawal-details");
    independent["sourceNamespace"] = json!("withdrawals");
    independent["deploymentRef"] = json!("withdrawals-slot");
    independent["capabilities"] = json!(["human-display", "service-status", "task-grant-context"]);
    independent["serviceProfiles"]["task-grant-context"] = json!("withdrawal-task-reader");
    let mut other = independent.clone();
    other["id"] = json!("withdrawal-summary");
    providers.push(independent);
    providers.push(other);
    fixture.write_casework(report.clone());

    let refusal = assert_refusal(
        fixture.run(&["--dev-config", "dev.yaml"]),
        "rstack.service.review-retained-provider-unpaired",
        "/products/casework/path",
    );
    assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
    assert!(!refusal.to_string().contains("withdrawal-details"));

    let description = "context-providers/withdraw-entry.json";
    fixture.write_provider_description(description, "withdrawals", "withdraw-entry", "withdrawals");
    for index in [1, 2] {
        report["contextProviders"][index]["description"] = json!(description);
    }
    fixture.write_casework(report.clone());
    let output = fixture.run(&["--dev-config", "dev.yaml"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["reviewWiring"]["contextProvider"], "frozen-note");
    assert_eq!(
        plan["devPlan"]["bindings"]["caseworkContextProvider"]["deploymentRef"],
        "source-slot",
    );

    report["contextProviders"][1]["deploymentRef"] = json!("source-slot");
    fixture.write_casework(report);
    let refusal = assert_refusal(
        fixture.run(&["--dev-config", "dev.yaml"]),
        "rstack.service.review-deployment-ref-shared",
        "/products/casework/path",
    );
    assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
    assert!(refusal.get("devPlan").is_none(), "{refusal}");
    assert_eq!(
        refusal["diagnostics"][0]["suggestedAction"],
        "Give providers that share this runtime binding distinct deploymentRef values in the Casework project.",
    );
}

#[test]
fn refuses_a_retained_provider_at_the_default_pairing_destination() {
    let fixture = strict_review_fixture();
    let mut report = fixture.read_json("casework/explanation.json");
    let description = "context-providers/job-summary.json";
    fixture.write_provider_description(description, "withdrawals", "withdraw-entry", "withdrawals");
    let mut retained = report["contextProviders"][0].clone();
    retained["id"] = json!("withdrawal-details");
    retained["sourceNamespace"] = json!("withdrawals");
    retained["deploymentRef"] = json!("withdrawals-slot");
    retained["description"] = json!(description);
    report["contextProviders"]
        .as_array_mut()
        .unwrap()
        .push(retained);
    fixture.write_casework(report.clone());

    for settings in [&[][..], &["--dev-config", "dev.yaml"][..]] {
        let refusal = assert_refusal(
            fixture.run(settings),
            "rstack.service.review-provider-description-shared",
            "/products/casework/path",
        );
        assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
        assert!(refusal.get("devPlan").is_none(), "{refusal}");
        assert_eq!(
            refusal["diagnostics"][0]["suggestedAction"],
            "Copy the description to a separate file and update the retained providers that use it in the Casework project.",
        );
        assert!(!refusal.to_string().contains(description));
        assert!(!refusal.to_string().contains("withdrawal-details"));
    }

    let independent = "context-providers/retained/job-summary.json";
    let project = fixture.root().join("casework");
    fs::create_dir(project.join("context-providers/retained")).unwrap();
    fs::rename(project.join(description), project.join(independent)).unwrap();
    report["contextProviders"][1]["description"] = json!(independent);
    fixture.write_casework(report);
    let output = fixture.run(&["--dev-config", "dev.yaml"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["reviewWiring"]["contextProvider"], "job-summary");
}

#[test]
fn refuses_a_retained_provider_at_the_explicit_pairing_destination() {
    let fixture = strict_review_fixture();
    let mut report = fixture.read_json("casework/explanation.json");
    let description = "context-providers/native/repair-export.json";
    fixture.write_provider_description(description, "workshop", "accept-repair", "tool-desk");
    report["contextProviders"][0]["description"] = json!(description);
    // Both providers can refer to this export in the owner's offline check
    // because they describe the same source namespace.
    let mut retained = report["contextProviders"][0].clone();
    retained["id"] = json!("retained-summary");
    retained["deploymentRef"] = json!("retained-slot");
    report["contextProviders"]
        .as_array_mut()
        .unwrap()
        .push(retained);

    // The owner resolves interior dot components and repeated separators when
    // checking an existing description, before production package checks.
    let alias = "context-providers//native/./repair-export.json";
    for path in [description, alias] {
        report["contextProviders"][1]["description"] = json!(path);
        fixture.write_casework(report.clone());
        let refusal = assert_refusal(
            fixture.run(&[]),
            "rstack.service.review-provider-description-shared",
            "/products/casework/path",
        );
        assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
        assert!(!refusal.to_string().contains("repair-export.json"));
    }
}

fn task_context_fixture() -> ReviewFixture {
    let fixture = strict_review_fixture();
    fs::write(fixture.root().join("require-closure"), "").unwrap();
    let mut report = fixture.read_json("casework/explanation.json");
    let provider = &mut report["contextProviders"][0];
    provider["capabilities"] = json!(["human-display", "service-status", "task-grant-context"]);
    provider["serviceProfiles"]["task-grant-context"] = json!("review-task-reader");
    let description = "context-providers/job-summary.json";
    fixture.write_provider_description(description, "workshop", "accept-repair", "tool-desk");
    provider["description"] = json!(description);
    report["reviewPolicies"][0]["dependencies"]["taskTemplates"] =
        json!([{"subjects": {"bookingManager": "applicationId"}}]);
    fixture.write_casework(report);

    let mut breg = fixture.read_json("registry/explanation.json");
    breg["explanation"]["actions"][0]["execution"]["proposal"]["permissions"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"profileId": "review-status", "actorKind": "service",
                "operations": ["get-review-status"], "reviewAuthority": "committee"}),
            json!({"profileId": "review-task-reader", "actorKind": "service",
                "operations": ["get-task-grant-context"], "readableContextFields": ["applicationId"]}),
        ]);
    fixture.write_json("registry/explanation.json", &breg);
    fixture
}

#[test]
fn plans_task_grant_context_without_provisioning_local_authority() {
    let fixture = task_context_fixture();
    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["products"][0]["id"], "workshop");
    assert_eq!(plan["products"][1]["id"], "casework");
    assert!(plan.get("reviewWiring").is_none());
    assert!(plan.get("devPlan").is_none());
    assert!(!plan.to_string().contains("review-task-reader"));

    let refusal = assert_refusal(
        fixture.run(&["--dev-config", "dev.yaml"]),
        "rstack.service.review-provider-capability",
        "/products/casework/path",
    );
    assert!(refusal.get("devPlan").is_none(), "{refusal}");
    assert!(first_error(&refusal)["message"]
        .as_str()
        .unwrap()
        .contains("one status-reader identity"));
    assert!(!refusal.to_string().contains("review-task-reader"));
}

#[test]
fn inspection_requires_an_existing_task_pair_and_its_admitted_producer() {
    let fixture = task_context_fixture();
    let original = fixture.read_json("casework/explanation.json");
    let mut unpaired = original.clone();
    unpaired["contextProviders"][0]
        .as_object_mut()
        .unwrap()
        .remove("description");
    fixture.write_json("casework/explanation.json", &unpaired);
    assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-provider-capability",
        "/products/casework/path",
    );

    let mut untrusted = original.clone();
    untrusted["trustedProducers"][0]["sourceNamespaces"] = json!(["another-source"]);
    fixture.write_json("casework/explanation.json", &untrusted);
    assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-unresolved",
        "/products/casework/path",
    );

    let mut stale = original.clone();
    stale["reviewPolicies"][0]["binding"]["version"] = json!("3");
    fixture.write_json("casework/explanation.json", &stale);
    assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-unresolved",
        "/products/casework/path",
    );

    fixture.write_json("casework/explanation.json", &original);
    let mut package = fixture.read_json("casework/package-check.json");
    package["policyBindings"][0]["version"] = json!("3");
    fixture.write_json("casework/package-check.json", &package);
    assert_plan_error(
        fixture.run(&[]),
        3,
        "rstack.service.review-inspection",
        "/products/casework/path",
    );
}

#[test]
fn task_grant_context_requires_distinct_service_permissions_on_the_paired_action() {
    let fixture = task_context_fixture();
    let refused = || {
        let refusal = assert_refusal(
            fixture.run(&[]),
            "rstack.service.review-provider-capability",
            "/products/casework/path",
        );
        assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
        assert!(!refusal.to_string().contains("review-task-reader"));
    };
    let breg = fixture.read_json("registry/explanation.json");
    for (index, field, wrong) in [
        (1, "reviewAuthority", json!("elsewhere")),
        (1, "operations", json!(["get"])),
        (2, "actorKind", json!("human")),
        (2, "profileId", json!("review-status")),
        (2, "operations", json!(["get-review-context"])),
        (2, "readableContextFields", json!(["tenant"])),
    ] {
        let mut invalid = breg.clone();
        invalid["explanation"]["actions"][0]["execution"]["proposal"]["permissions"][index]
            [field] = wrong;
        fixture.write_json("registry/explanation.json", &invalid);
        refused();
    }
    fixture.write_json("registry/explanation.json", &breg);
    let casework = fixture.read_json("casework/explanation.json");
    for templates in [
        Value::Null,
        json!([
            {"subjects": {"bookingManager": "applicationId"}},
            {"subjects": {"organisation": "tenant"}},
        ]),
    ] {
        let mut report = casework.clone();
        report["reviewPolicies"][0]["dependencies"]["taskTemplates"] = templates;
        fixture.write_json("casework/explanation.json", &report);
        refused();
    }
    for profiles in [
        json!({"service-status": "review-status"}),
        json!({"service-status": "review-status", "task-grant-context": "review-status"}),
        json!({"service-status": "review-status", "task-grant-context": "undeclared"}),
    ] {
        let mut report = casework.clone();
        report["contextProviders"][0]["serviceProfiles"] = profiles;
        fixture.write_json("casework/explanation.json", &report);
        refused();
    }
    for capabilities in [
        json!(["human-display", "task-grant-context"]),
        json!(["human-display", "service-status"]),
        json!(["human-display", "service-status", "routing"]),
    ] {
        let mut report = casework.clone();
        report["contextProviders"][0]["capabilities"] = capabilities;
        fixture.write_json("casework/explanation.json", &report);
        refused();
    }
}

#[test]
fn refuses_local_review_wiring_for_a_description_native_pairing_rejects() {
    let fixture = strict_review_fixture();
    let casework = fixture.root().join("casework/explanation.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&casework).unwrap()).unwrap();
    // The owner accepts existing descriptions below the project directory.
    // This synthetic report varies their paths at the native pairing boundary.
    let mut describe = |path| {
        report["contextProviders"][0]["description"] = json!(path);
        report["reviewPolicies"][0]["dependencies"]["contextProvider"]["description"] = json!(path);
        fs::write(&casework, serde_json::to_vec(&report).unwrap()).unwrap();
    };
    for path in [
        "providers/job-summary.json",
        "context-providers/job-summary..json",
        "context-providers/job-summary.json/",
        "context-providers/job-summary.json/.",
    ] {
        describe(path);
        for settings in [&[][..], &["--dev-config", "dev.yaml"][..]] {
            let refusal = assert_refusal(
                fixture.run(settings),
                "rstack.service.review-provider-description",
                "/products/casework/path",
            );
            assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
            assert!(refusal.get("devPlan").is_none(), "{refusal}");
            assert!(refusal["diagnostics"][0]["suggestedAction"]
                .as_str()
                .unwrap()
                .contains("context-providers/"));
            assert!(!refusal.to_string().contains(path));
        }
    }

    let description = "context-providers/native/job-summary.json";
    describe(description);
    let output = fixture.run(&["--dev-config", "dev.yaml"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["reviewWiring"]["contextProvider"], "job-summary");
    assert!(!fixture.root().join("casework/context-providers").exists());

    fixture.write_provider_description(description, "workshop", "accept-repair", "tool-desk");
    let destination = fixture.root().join("casework").join(description);
    let original = fs::read(&destination).unwrap();
    let output = fixture.run(&["--dev-config", "dev.yaml"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fs::read(destination).unwrap(), original);
}

#[test]
fn refuses_review_descriptions_that_cannot_be_packaged() {
    let paths = [
        "context-providers/unportable\\export.json".to_owned(),
        "context-providers/unportable\texport.json".to_owned(),
        "context-providers//unportable-export.json".to_owned(),
        format!("context-providers/{}deep-export.json", "nested/".repeat(15)),
        format!(
            "context-providers/{}/{}/long-export.json",
            "a".repeat(240),
            "b".repeat(240),
        ),
    ];
    for selected in [true, false] {
        let fixture = strict_review_fixture();
        let mut report = fixture.read_json("casework/explanation.json");
        let index: usize = if selected {
            0
        } else {
            let mut retained = report["contextProviders"][0].clone();
            retained["id"] = json!("retained-summary");
            retained["deploymentRef"] = json!("retained-slot");
            report["contextProviders"]
                .as_array_mut()
                .unwrap()
                .push(retained);
            1
        };
        for path in &paths {
            fixture.write_provider_description(path, "workshop", "accept-repair", "tool-desk");
            report["contextProviders"][index]["description"] = json!(path);
            fixture.write_casework(report.clone());

            for settings in [&[][..], &["--dev-config", "dev.yaml"][..]] {
                let refusal = assert_refusal(
                    fixture.run(settings),
                    "rstack.service.review-provider-description",
                    "/products/casework/path",
                );
                assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
                assert!(refusal.get("devPlan").is_none(), "{refusal}");
                assert!(refusal["diagnostics"][0]["suggestedAction"]
                    .as_str()
                    .unwrap()
                    .contains("project-relative"));
                let encoded_path = json!(path).to_string();
                assert!(!refusal.to_string().contains(encoded_path.trim_matches('"')));
            }
        }
    }
}

#[test]
fn refuses_a_casework_schema_that_collides_with_the_projected_package() {
    let fixture = strict_review_fixture();
    fs::write(fixture.root().join("native-package-check"), "").unwrap();
    let version =
        Command::new(Path::new(env!("CARGO_BIN_EXE_rstack")).with_file_name("caseworkctl"))
            .arg("--version")
            .output()
            .unwrap();
    assert!(version.status.success(), "{version:?}");
    let version = std::str::from_utf8(&version.stdout)
        .unwrap()
        .trim()
        .strip_prefix("caseworkctl ")
        .unwrap();
    for file in [
        "casework/explanation.json",
        "registry/explanation.json",
        "registry/generation.json",
    ] {
        let mut report = fixture.read_json(file);
        report["version"] = json!(version);
        fixture.write_json(file, &report);
    }
    let project = fixture.root().join("casework");
    let project_file = project.join("casework.yaml");
    let mut authored = registry_platform_yaml::Reader::new("casework.yaml")
        .scan(&fs::read(&project_file).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    let display = fixture.context_schema_bytes("accept-repair");
    let valid_path = "schemas/review-display.json";
    fs::create_dir(project.join("schemas")).unwrap();
    fs::write(project.join(valid_path), &display).unwrap();
    authored["reviewPolicies"]["repair-approval"]["displaySchema"] = json!({"$ref": valid_path});
    fs::write(&project_file, serde_norway::to_string(&authored).unwrap()).unwrap();

    let healthy = fixture.run(&[]);
    assert!(
        healthy.status.success() && healthy.stderr.is_empty(),
        "{healthy:?}"
    );

    let obstruction = "Context-Providers/retained-schema.json";
    fs::create_dir(project.join("Context-Providers")).unwrap();
    fs::write(project.join(obstruction), &display).unwrap();
    authored["reviewPolicies"]["repair-approval"]["displaySchema"] = json!({"$ref": obstruction});
    let bytes = serde_norway::to_string(&authored).unwrap();
    fs::write(&project_file, &bytes).unwrap();

    for settings in [&[][..], &["--dev-config", "dev.yaml"][..]] {
        let refusal = assert_refusal(
            fixture.run(settings),
            "rstack.service.review-provider-description",
            "/products/casework/path",
        );
        assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
        assert!(refusal.get("devPlan").is_none(), "{refusal}");
        assert_eq!(
            refusal["diagnostics"][0]["message"],
            "Casework refused the prospective review package."
        );
        assert!(!refusal.to_string().contains(obstruction), "{refusal}");
    }
    assert_eq!(fs::read_to_string(project_file).unwrap(), bytes);
}

#[test]
fn refuses_an_implicit_description_over_a_casework_display_schema() {
    let fixture = strict_review_fixture();
    let relative = "context-providers/job-summary.json";
    let project_file = fixture.root().join("casework/casework.yaml");
    let mut project = registry_platform_yaml::Reader::new("casework.yaml")
        .scan(&fs::read(&project_file).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    let display = &mut project["reviewPolicies"]["repair-approval"]["displaySchema"];
    let file = fixture.root().join("casework").join(relative);
    fs::create_dir(file.parent().unwrap()).unwrap();
    let original = serde_json::to_vec(display).unwrap();
    fs::write(&file, &original).unwrap();
    *display = json!({"$ref": relative});
    let authored = serde_norway::to_string(&project).unwrap();
    fs::write(&project_file, &authored).unwrap();

    for settings in [&[][..], &["--dev-config", "dev.yaml"][..]] {
        let refusal = assert_refusal(
            fixture.run(settings),
            "rstack.service.review-provider-description",
            "/products/casework/path",
        );
        assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
        assert!(refusal.get("devPlan").is_none(), "{refusal}");
        assert!(!refusal.to_string().contains(relative));
        assert_eq!(fs::read(&file).unwrap(), original);
        assert_eq!(fs::read_to_string(&project_file).unwrap(), authored);
    }
}

#[test]
fn refuses_local_review_wiring_for_an_occupied_default_description() {
    let destination = "context-providers/job-summary.json";
    for (obstruction, directory) in [(destination, true), ("context-providers", false)] {
        let fixture = strict_review_fixture();
        let casework = fixture.root().join("casework");
        let blocked = casework.join(obstruction);
        if directory {
            fs::create_dir_all(&blocked).unwrap();
        } else {
            fs::write(&blocked, b"synthetic obstruction").unwrap();
        }
        let original = fs::read(casework.join("casework.yaml")).unwrap();

        for settings in [&[][..], &["--dev-config", "dev.yaml"][..]] {
            let refusal = assert_refusal(
                fixture.run(settings),
                "rstack.service.review-provider-description",
                "/products/casework/path",
            );
            assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
            assert!(refusal.get("devPlan").is_none(), "{refusal}");
            assert!(refusal["diagnostics"][0]["suggestedAction"]
                .as_str()
                .unwrap()
                .contains("regular file"));
            assert!(!refusal.to_string().contains(destination));
        }
        if directory {
            assert!(blocked.is_dir());
        } else {
            assert_eq!(fs::read(blocked).unwrap(), b"synthetic obstruction");
        }
        assert_eq!(fs::read(casework.join("casework.yaml")).unwrap(), original);
    }
}

#[test]
fn refuses_local_review_wiring_for_symlinks_on_the_description_path() {
    use std::os::unix::fs::symlink;

    let destination = "context-providers/job-summary.json";
    for link in ["context-providers", destination] {
        let fixture = strict_review_fixture();
        let casework = fixture.root().join("casework");
        let link_path = casework.join(link);
        let target = casework.join("synthetic-link-target");
        if link == "context-providers" {
            fs::create_dir(&target).unwrap();
        } else {
            fs::create_dir_all(link_path.parent().unwrap()).unwrap();
        }
        symlink(&target, &link_path).unwrap();

        let refusal = assert_refusal(
            fixture.run(&[]),
            "rstack.service.review-provider-description",
            "/products/casework/path",
        );
        assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
        assert!(!refusal.to_string().contains(destination));
        assert!(!refusal.to_string().contains("synthetic-link-target"));
        assert_eq!(fs::read_link(link_path).unwrap(), target);
        if link == "context-providers" {
            assert!(fs::read_dir(target).unwrap().next().is_none());
        } else {
            assert!(!target.exists());
        }
    }
}

#[test]
fn refuses_local_review_wiring_for_a_deployment_ref_outside_the_runtime_key_grammar() {
    let fixture = strict_review_fixture();
    let mut report = fixture.read_json("casework/explanation.json");
    let overlong = "s".repeat(65);
    for deployment_ref in [
        "urn:synthetic:provider-slot",
        "SyntheticSlot",
        overlong.as_str(),
    ] {
        report["contextProviders"][0]["deploymentRef"] = json!(deployment_ref);
        fixture.write_casework(report.clone());

        for settings in [&[][..], &["--dev-config", "dev.yaml"][..]] {
            let refusal = assert_refusal(
                fixture.run(settings),
                "rstack.service.review-deployment-ref-invalid",
                "/products/casework/path",
            );
            assert!(refusal.get("reviewWiring").is_none(), "{refusal}");
            assert!(refusal.get("devPlan").is_none(), "{refusal}");
            let action = refusal["diagnostics"][0]["suggestedAction"]
                .as_str()
                .unwrap();
            assert!(action.contains("deploymentRef"));
            assert!(action.contains("local identifier"));
            assert!(!refusal.to_string().contains(deployment_ref));
        }
    }
}

#[test]
fn plans_without_a_local_pair_but_refuses_abbreviated_review_bindings() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    let breg = fixture.root().join("registry/explanation.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&breg).unwrap()).unwrap();
    report["explanation"]["actions"][0]["execution"]["proposal"]["review"]["policy"]["id"] =
        json!("urn:synthetic:review:catalogue-check");
    fs::write(&breg, serde_json::to_vec(&report).unwrap()).unwrap();

    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report.get("reviewWiring").is_none(), "{report}");
    assert_refusal(
        fixture.run(&["--dev-config", "dev.yaml"]),
        "rstack.service.review-binding",
        "/bindings",
    );
}

#[test]
fn rejects_policy_ids_outside_the_breg_report_grammar() {
    let fixture = strict_review_fixture();
    let breg = fixture.root().join("registry/explanation.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&breg).unwrap()).unwrap();
    let policy = "/explanation/actions/0/execution/proposal/review/policy/id";
    let maximum = "é".repeat(64);
    *report.pointer_mut(policy).unwrap() = json!(maximum);
    fs::write(&breg, serde_json::to_vec(&report).unwrap()).unwrap();
    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(plan.get("reviewWiring").is_none(), "{plan}");

    for invalid in [json!("é".repeat(65)), json!("   "), json!(42)] {
        *report.pointer_mut(policy).unwrap() = invalid;
        fs::write(&breg, serde_json::to_vec(&report).unwrap()).unwrap();
        assert_plan_error(
            fixture.run(&[]),
            3,
            "rstack.service.review-inspection",
            "/products/breg/projects/workshop/path",
        );
    }
}

#[test]
fn complete_review_bindings_project_from_service_or_legacy_dev_inventory() {
    let fixture = strict_review_fixture();
    let service = fixture.root().join("service.yaml");
    let dev = fixture.root().join("dev.yaml");
    let service_contents = fs::read_to_string(&service).unwrap();
    let (envelope, inventory) = service_contents.split_once("products:").unwrap();
    let full_bindings = bind_breg_run_issuer(&fs::read_to_string(&dev).unwrap(), RUN_ISSUER_GUARD)
        .replace("{producer:", "{id: committee, producer:")
        .replace(
            "{identity: synthetic-status}",
            "{id: job-summary, action: accept-repair, identity: synthetic-status}",
        );
    let standalone = fixture.run(&[]);
    assert!(standalone.status.success(), "{standalone:?}");
    assert!(standalone.stderr.is_empty(), "{standalone:?}");
    let standalone: Value = serde_json::from_slice(&standalone.stdout).unwrap();
    assert_eq!(standalone["reviewWiring"]["deploymentRef"], "source-slot");

    // Both service and legacy dev inventories can project complete bindings
    // without asking Casework for an explanation.
    fs::write(
        fixture.root().join("caseworkctl"),
        "#!/usr/bin/env bash\nif [[ $3 == check && $# == 4 ]]; then exec cat \"$0-check.json\"; fi\nexit 3\n",
    )
    .unwrap();
    let plan = || {
        let output = fixture.run(&["--dev-config", "dev.yaml"]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };

    fs::write(&dev, &full_bindings).unwrap();
    let authored = plan();
    assert!(authored.get("reviewWiring").is_none(), "{authored}");
    assert_eq!(
        authored["devPlan"]["bindings"],
        json!({
            "bregReviewAuthority": {
                "id": "committee", "producer": "workshop-requester", "identity": "synthetic-producer",
                "runIssuerBinding": serde_json::from_str::<Value>(RUN_ISSUER_GUARD).unwrap(),
            },
            "caseworkContextProvider": {"id": "job-summary", "action": "accept-repair", "identity": "synthetic-status"},
        }),
    );

    fs::write(&service, envelope).unwrap();
    fs::write(&dev, format!("{full_bindings}products:{inventory}")).unwrap();
    let legacy = plan();
    assert!(legacy.get("reviewWiring").is_none(), "{legacy}");
    assert_eq!(legacy["devPlan"], authored["devPlan"]);
}

#[test]
fn rejects_a_wrong_policy_pin_or_source_for_a_declared_policy() {
    let fixture = strict_review_fixture();
    let breg = fixture.root().join("registry/explanation.json");
    let original: Value = serde_json::from_slice(&fs::read(&breg).unwrap()).unwrap();
    for (field, value) in [
        ("/policy/version", json!("1")),
        (
            "/policy/digest",
            json!(format!("sha256:{}", "0".repeat(64))),
        ),
        ("/source", json!("other-desk")),
    ] {
        let mut report = original.clone();
        let review = &mut report["explanation"]["actions"][0]["execution"]["proposal"]["review"];
        *review.pointer_mut(field).unwrap() = value;
        fs::write(&breg, serde_json::to_vec(&report).unwrap()).unwrap();
        for command in ["check", "plan"] {
            assert_refusal(
                fixture.run_service(&[command]),
                "rstack.service.review-unresolved",
                "/products/casework/path",
            );
        }
    }
}

#[test]
fn check_finds_an_outdated_review_connection_and_leaves_local_limits_to_the_plan() {
    let fixture = strict_review_fixture();
    let calls = fixture.root().join("bregctl-calls");
    for command in ["check", "plan"] {
        fs::write(&calls, "").unwrap();
        let output = fixture.run_service(&[command, "--deny-warnings"]);
        assert!(output.status.success(), "{output:?}");
        let calls = fs::read_to_string(&calls).unwrap();
        for inspection in ["check", "explain", "generate"] {
            assert_eq!(
                calls.lines().filter(|call| *call == inspection).count(),
                1,
                "{command}: {calls}"
            );
        }
    }

    // An unpaired provider cannot supply task context to either command.
    let original = fixture.read_json("casework/explanation.json");
    let mut unpaired = original.clone();
    let provider = &mut unpaired["contextProviders"][0];
    provider["capabilities"] = json!(["human-display", "service-status", "task-grant-context"]);
    provider["serviceProfiles"]["task-grant-context"] = json!("review-task-reader");
    fixture.write_casework(unpaired);
    for command in ["check", "plan"] {
        assert_refusal(
            fixture.run_service(&[command]),
            "rstack.service.review-provider-capability",
            "/products/casework/path",
        );
    }

    // A verified pair can serve a deployment. Automatic local wiring has
    // only one status reader.
    let paired = task_context_fixture();
    for command in ["check", "plan"] {
        let output = paired.run_service(&[command, "--deny-warnings"]);
        assert!(output.status.success(), "{output:?}");
    }
    assert_refusal(
        paired.run_service(&["plan", "--dev-config", "dev.yaml"]),
        "rstack.service.review-provider-capability",
        "/products/casework/path",
    );

    // The same provider with an outdated pin is refused by both.
    let mut hosted = paired.read_json("casework/explanation.json");
    hosted["reviewPolicies"][0]["context"]["contract"]["schemaDigest"] =
        json!(format!("sha256:{}", "0".repeat(64)));
    paired.write_json("casework/explanation.json", &hosted);
    for command in ["check", "plan"] {
        let refusal = assert_refusal(
            paired.run_service(&[command]),
            "rstack.service.review-contract",
            "/products/casework/path",
        );
        assert_eq!(refusal["diagnostics"].as_array().unwrap().len(), 1);
    }

    // A register whose schemas cannot be read is not compared.
    fixture.write_casework(original);
    let mut generation = fixture.read_json("registry/generation.json");
    generation.as_object_mut().unwrap().remove("version");
    fixture.write_json("registry/generation.json", &generation);
    let output = fixture.run_service(&["check"]);
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        codes_and_paths(&report),
        [(
            "rstack.service.review-policies-not-compared",
            "/products/breg/projects/workshop/path"
        )],
        "{report}"
    );
    assert!(report["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .contains("bregctl generate schemas"));
    let output = fixture.run_service(&["check", "--deny-warnings"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

#[test]
fn a_plan_of_the_declaration_alone_starts_no_tool_and_says_so() {
    let fixture = strict_review_fixture();
    let checked: Value = serde_json::from_slice(&fixture.run_service(&["plan"]).stdout).unwrap();
    assert!(checked.get("projectsChecked").is_none(), "{checked}");
    assert_eq!(checked["reviewWiring"]["action"], "accept-repair");

    // The register has a fault, and the tool of the office is missing.
    let calls = fixture.root().join("bregctl-calls");
    fixture.write_json("bregctl-check.json", &json!({}));
    fs::remove_file(fixture.root().join("caseworkctl")).unwrap();
    for command in ["check", "plan"] {
        let output = fixture.run_service(&[command, "--deny-warnings"]);
        assert!(!output.status.success(), "{command}: {output:?}");
    }

    fs::write(&calls, "").unwrap();
    let output = fixture.run_service(&["plan", "--declaration-only", "--deny-warnings"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read_to_string(&calls).unwrap(), "");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    // The rest of the report is the one of a checked service.
    let mut expected = checked;
    expected.as_object_mut().unwrap().remove("reviewWiring");
    expected["projectsChecked"] = json!(false);
    assert_eq!(plan, expected);

    let refused = fixture.run_service(&["plan", "--declaration-only", "--dev-config", "dev.yaml"]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    fs::write(
        fixture.root().join("service.yaml"),
        "kind: RStackService
",
    )
    .unwrap();
    let refused = fixture.run_service(&["plan", "--declaration-only"]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
}

#[test]
fn review_selection_requires_omission_or_a_pair_of_non_null_pins() {
    let fixture = strict_review_fixture();
    let breg = fixture.root().join("registry/explanation.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&breg).unwrap()).unwrap();
    let policy = "/explanation/actions/0/execution/proposal/review/policy";
    let digest = report.pointer(policy).unwrap()["digest"].clone();
    let id = "repair-approval";
    for invalid in [
        json!({"id": id, "version": null}),
        json!({"id": id, "digest": null}),
        json!({"id": id, "version": null, "digest": null}),
        json!({"id": id, "version": null, "digest": digest}),
        json!({"id": id, "version": "2", "digest": null}),
        json!({"id": id, "version": 2, "digest": digest}),
        json!({"id": id, "version": "2", "digest": "sha256:invalid"}),
    ] {
        *report.pointer_mut(policy).unwrap() = invalid;
        fs::write(&breg, serde_json::to_vec(&report).unwrap()).unwrap();
        assert_plan_error(
            fixture.run(&["--dev-config", "dev.yaml"]),
            3,
            "rstack.service.review-inspection",
            "/products/breg/projects/workshop/path",
        );
    }
    for partial in [
        json!({"id": id, "version": "2"}),
        json!({"id": id, "digest": digest}),
    ] {
        *report.pointer_mut(policy).unwrap() = partial;
        fs::write(&breg, serde_json::to_vec(&report).unwrap()).unwrap();
        assert_refusal(
            fixture.run(&["--dev-config", "dev.yaml"]),
            "rstack.service.review-unresolved",
            "/products/casework/path",
        );
    }

    *report.pointer_mut(policy).unwrap() = json!({"id": id});
    fs::write(&breg, serde_json::to_vec(&report).unwrap()).unwrap();
    let output = fixture.run(&["--dev-config", "dev.yaml"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["reviewWiring"]["policy"], id);
    assert_eq!(
        plan["devPlan"]["bindings"]["bregReviewAuthority"]["id"],
        "committee"
    );
}

#[test]
fn distinguishes_missing_owner_tools_from_authored_project_refusals() {
    let fixture = strict_review_fixture();
    let tool = fixture.root().join("caseworkctl");
    let backup = fixture.root().join("caseworkctl.original");
    fs::rename(&tool, &backup).unwrap();
    assert_plan_error(
        fixture.run(&[]),
        3,
        "rstack.service.review-tool-unavailable",
        "/products/casework/path",
    );
    fs::rename(backup, &tool).unwrap();

    let response = json!({
        "apiVersion": "id.registrystack.org/formats/casework/report/v1",
        "kind": "CaseworkReport", "command": "explain", "status": "domain-refusal",
        "ok": false, "version": "0.53.0", "additionalReportDetail": "discarded-owner-detail",
        "diagnostics": [{
            "severity": "error", "code": "casework.synthetic", "path": "/reviewPolicies",
            "message": "discarded-owner-detail", "suggestedAction": "Correct the project."
        }]
    });
    fixture.replace_owner_output("casework", 1, &response);
    let refusal = assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-project-refused",
        "/products/casework/path",
    );
    assert!(!refusal.to_string().contains("discarded-owner-detail"));

    for (field, invalid) in [
        ("version", json!("")),
        ("diagnostics", json!([])),
        ("diagnostics", json!([{"message":"discarded-owner-detail"}])),
        (
            "diagnostics",
            json!([{
                "severity": "warning", "code": "casework.synthetic", "path": "",
                "message": "discarded-owner-detail", "suggestedAction": "Correct the project."
            }]),
        ),
    ] {
        let mut malformed = response.clone();
        malformed[field] = invalid;
        fixture.replace_owner_output("casework", 1, &malformed);
        let failure = assert_plan_error(
            fixture.run(&[]),
            3,
            "rstack.service.review-inspection",
            "/products/casework/path",
        );
        assert!(!failure.to_string().contains("discarded-owner-detail"));
    }

    let mut operational = response.clone();
    operational["status"] = json!("operational-failure");
    fixture.replace_owner_output("casework", 3, &operational);
    let failure = assert_plan_error(
        fixture.run(&[]),
        3,
        "rstack.service.review-inspection",
        "/products/casework/path",
    );
    assert!(!failure.to_string().contains("discarded-owner-detail"));
    let check = assert_plan_error(
        fixture.run_dev("check"),
        3,
        "rstack.dev.check-unavailable",
        "/products/casework/path",
    );
    assert_eq!(check["status"], "operational-failure");
    let start = fixture.run_dev("start");
    assert_eq!(start.status.code(), Some(3), "{start:?}");
    let report: Value = serde_json::from_slice(&start.stdout).unwrap();
    assert_eq!(report["error"]["class"], "operational");
    assert!(!report.to_string().contains("discarded-owner-detail"));
    assert!(!fixture.root().join("runs").exists());
}

#[test]
fn breg_review_refusal_accepts_the_owners_command_and_document_diagnostics() {
    let fixture = strict_review_fixture();
    let mut response = json!({
        "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
        "kind": "BRegCtlReport", "command": "explain", "status": "domain-refusal",
        "ok": false, "version": "0.53.0",
        "diagnostics": [{
            "severity": "error", "code": "breg.synthetic", "artifact": "registry-project",
            "path": "/actions", "message": "discarded-owner-detail",
            "suggestedAction": "correct-authoring-source",
            "related": [{"path": "/actions/other", "message": "discarded-owner-detail"}]
        }]
    });
    fixture.replace_owner_output("breg", 1, &response);
    let refused = assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-project-refused",
        "/products/breg/projects/workshop/path",
    );
    assert!(!refused.to_string().contains("discarded-owner-detail"));

    response["diagnostics"] = json!([
        {
            "severity": "warning", "code": "breg.synthetic-warning", "rank": "hygiene",
            "path": "/actions", "message": "discarded-owner-detail",
            "suggestedAction": "Review this finding."
        },
        {
            "severity": "error", "code": "breg.synthetic", "path": "/actions",
            "message": "discarded-owner-detail", "suggestedAction": "Correct the project.",
            "source": {"file":"registry.yaml","line":2,"column":1}
        }
    ]);
    fixture.replace_owner_output("breg", 1, &response);
    let refused = assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-project-refused",
        "/products/breg/projects/workshop/path",
    );
    assert!(!refused.to_string().contains("discarded-owner-detail"));

    response["diagnostics"][0]["rank"] = json!("discarded-owner-rank");
    fixture.replace_owner_output("breg", 1, &response);
    let refused = assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-project-refused",
        "/products/breg/projects/workshop/path",
    );
    assert!(!refused.to_string().contains("discarded-owner-"));

    for field in ["severity", "code", "path", "message", "suggestedAction"] {
        let mut malformed = response.clone();
        malformed["diagnostics"][0][field] = Value::Null;
        fixture.replace_owner_output("breg", 1, &malformed);
        let failure = assert_plan_error(
            fixture.run(&[]),
            3,
            "rstack.service.review-inspection",
            "/products/breg/projects/workshop/path",
        );
        assert!(!failure.to_string().contains("discarded-owner-"));
    }
}

const RUN_ISSUER_GUARD: &str = r#"{"producer":{"expectedIssuer":"https://issuer.example.test","expectedProfile":"requester","expectedSubject":"synthetic-producer"}}"#;
const EXTERNAL_REVIEW_ISSUER: &str = "http://127.0.0.1:41400";

fn strict_review_fixture() -> ReviewFixture {
    ReviewFixture::new(
        "workshop",
        "committee",
        "accept-repair",
        "repair-approval",
        "job-summary",
        "tool-desk",
    )
}

fn bind_breg_run_issuer(settings: &str, guard: &str) -> String {
    settings
        .replace("issuer: https://issuer.example.test", "issuer: run")
        .replace(
            "identity: synthetic-producer}",
            &format!("identity: synthetic-producer, runIssuerBinding: {guard}}}"),
        )
}

fn assert_review_refused_before_provisioning(fixture: &ReviewFixture, pointer: &str, reason: &str) {
    let code = "rstack.service.review-binding";
    for checked in [
        fixture.run(&["--dev-config", "dev.yaml"]),
        fixture.run_dev("check"),
    ] {
        let report = assert_refusal(checked, code, pointer);
        let diagnostic = &report["diagnostics"][0];
        assert!(diagnostic["source"]["file"]
            .as_str()
            .unwrap()
            .ends_with("dev.yaml"));
        assert!(diagnostic["message"].as_str().unwrap().contains(reason));
        for issuer in [
            "https://issuer.example.test",
            service_review::ALTERNATE_ISSUER,
            EXTERNAL_REVIEW_ISSUER,
        ] {
            assert!(!report.to_string().contains(issuer));
        }
    }

    let started = fixture.run_dev("start");
    assert_eq!(started.status.code(), Some(1), "{started:?}");
    assert!(started.stderr.is_empty(), "{started:?}");
    let report: Value = serde_json::from_slice(&started.stdout).unwrap();
    let message = report["error"]["message"].as_str().unwrap();
    for field in [code, "dev.yaml", pointer, reason] {
        assert!(message.contains(field), "{message}");
    }
    for issuer in [
        "https://issuer.example.test",
        service_review::ALTERNATE_ISSUER,
        EXTERNAL_REVIEW_ISSUER,
    ] {
        assert!(!report.to_string().contains(issuer));
    }
    assert!(!fixture.root().join("runs").exists());
}

#[test]
fn abbreviated_review_refuses_external_keys_even_with_the_matching_producer_issuer() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    fixture.set_producer_issuer(EXTERNAL_REVIEW_ISSUER);
    let dev = fixture.root().join("dev.yaml");
    let jwks = format!("{EXTERNAL_REVIEW_ISSUER}/keys");
    let external = fs::read_to_string(&dev).unwrap().replace(
        "issuer: https://issuer.example.test",
        &format!("issuer: {EXTERNAL_REVIEW_ISSUER}\nexternalJwksUri: {jwks}"),
    );
    fs::write(&dev, &external).unwrap();

    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let metadata: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(metadata["reviewWiring"]["authority"], "signoff");
    assert!(metadata.get("devPlan").is_none());
    assert_review_refused_before_provisioning(&fixture, "/externalJwksUri", "run's own key set");

    let explicit = external
        .replace("{producer:", "{id: signoff, producer:")
        .replace(
            "{identity: synthetic-status}",
            "{id: frozen-note, action: amend-catalogue, identity: synthetic-status}",
        );
    let project = |settings: &str| {
        fs::write(&dev, settings).unwrap();
        let output = fixture.run(&["--dev-config", "dev.yaml"]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(plan["devPlan"]["externalJwksUri"], jwks);
        plan["devPlan"].clone()
    };
    let projected = project(&explicit);
    let service = fixture.root().join("service.yaml");
    let authored = fs::read_to_string(&service).unwrap();
    let (envelope, inventory) = authored.split_once("products:").unwrap();
    fs::write(&service, envelope).unwrap();
    assert_eq!(
        project(&format!("{explicit}products:{inventory}")),
        projected
    );
}

#[test]
fn abbreviated_review_refuses_rebinding_the_guarded_producer_in_the_policy_digest() {
    let fixture = strict_review_fixture();
    fixture.add_alternate_producer("repair-approval");

    let dev = fixture.root().join("dev.yaml");
    let authored = fs::read_to_string(&dev).unwrap();
    fs::write(&dev, bind_breg_run_issuer(&authored, RUN_ISSUER_GUARD)).unwrap();
    assert_review_refused_before_provisioning(
        &fixture,
        "/bindings/bregReviewAuthority/runIssuerBinding",
        "digest",
    );

    fs::write(
        &dev,
        authored.replace(
            "identity: synthetic-producer}",
            "identity: synthetic-producer, runIssuerBinding: null}",
        ),
    )
    .unwrap();
    assert_refusal(
        fixture.run_dev("check"),
        "config.null-value",
        "/bindings/bregReviewAuthority/runIssuerBinding",
    );
}

#[test]
fn abbreviated_review_requires_the_fixed_issuer_of_the_selected_producer() {
    let fixture = strict_review_fixture();
    fixture.add_alternate_producer("repair-approval");
    let dev = fixture.root().join("dev.yaml");
    let authored = fs::read_to_string(&dev).unwrap();
    let alternate_issuer = authored.replace(
        "https://issuer.example.test",
        service_review::ALTERNATE_ISSUER,
    );
    fs::write(&dev, &alternate_issuer).unwrap();
    assert_review_refused_before_provisioning(&fixture, "/issuer", "selected Casework producer");

    fs::write(
        &dev,
        alternate_issuer.replace(
            "producer: workshop-requester, identity: synthetic-producer",
            "producer: alternate-requester, identity: synthetic-alternate-producer",
        ),
    )
    .unwrap();
    let output = fixture.run(&["--dev-config", "dev.yaml"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["devPlan"]["bindings"]["bregReviewAuthority"]["producer"],
        "alternate-requester"
    );
}

#[test]
fn abbreviated_review_requires_a_breg_run_guard() {
    let fixture = strict_review_fixture();
    fixture.add_alternate_producer("other-approval");

    let dev = fixture.root().join("dev.yaml");
    let authored = fs::read_to_string(&dev).unwrap();
    fs::write(
        &dev,
        authored.replace("issuer: https://issuer.example.test", "issuer: run"),
    )
    .unwrap();
    assert_review_refused_before_provisioning(
        &fixture,
        "/bindings/bregReviewAuthority",
        "own runIssuerBinding",
    );

    let project = |settings| {
        fs::write(&dev, settings).unwrap();
        let output = fixture.run(&["--dev-config", "dev.yaml"]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["devPlan"]["bindings"]["bregReviewAuthority"]["id"],
            "committee"
        );
        report["devPlan"]["bindings"].clone()
    };
    project(authored.clone());
    let null_guard = bind_breg_run_issuer(&authored, "null")
        .replace("issuer: run", "issuer: https://issuer.example.test");
    assert_eq!(
        project(null_guard)["bregReviewAuthority"].get("runIssuerBinding"),
        Some(&Value::Null)
    );
    let breg = fixture.root().join("registry/explanation.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&breg).unwrap()).unwrap();
    report["explanation"]["actions"][0]["execution"]["proposal"]["review"]["policy"] =
        json!({"id": "repair-approval"});
    fs::write(&breg, serde_json::to_vec(&report).unwrap()).unwrap();
    let breg_only = bind_breg_run_issuer(&authored, RUN_ISSUER_GUARD);
    assert!(project(breg_only)["bregReviewAuthority"]["runIssuerBinding"].is_object());
}

#[test]
fn local_settings_supply_only_the_review_identities_and_producer() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    let output = fixture.run(&["--dev-config", "dev.yaml"]);
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["devPlan"]["bindings"],
        json!({
            "bregReviewAuthority": {"id": "signoff", "producer": "archive-requester", "identity": "synthetic-producer"},
            "caseworkContextProvider": {"id": "frozen-note", "action": "amend-catalogue", "identity": "synthetic-status", "deploymentRef": "source-slot"},
        }),
    );
    assert_eq!(report["devPlan"]["journeyFile"], "dev-journeys.yaml");

    let dev = fixture.root().join("dev.yaml");
    let authored = fs::read_to_string(&dev).unwrap();
    fs::write(
        &dev,
        authored.replace("archive-requester", "another-producer"),
    )
    .unwrap();
    assert_refusal(
        fixture.run(&["--dev-config", "dev.yaml"]),
        "rstack.service.review-binding",
        "/bindings/bregReviewAuthority/producer",
    );
}

#[test]
fn review_wiring_refuses_a_stale_contract_and_reports_two_independent_pairs() {
    let fixture = ReviewFixture::new(
        "archive",
        "signoff",
        "amend-catalogue",
        "catalogue-check",
        "frozen-note",
        "archive-series",
    );
    let casework = fixture.root().join("casework/explanation.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&casework).unwrap()).unwrap();
    let exact = report["reviewPolicies"][0]["context"]["contract"]["schemaDigest"].clone();
    report["reviewPolicies"][0]["context"]["contract"]["schemaDigest"] =
        json!(format!("sha256:{}", "0".repeat(64)));
    fs::write(&casework, serde_json::to_vec(&report).unwrap()).unwrap();
    assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-contract",
        "/products/casework/path",
    );
    report["reviewPolicies"][0]["context"]["contract"]["schemaDigest"] = exact;
    let mut conflicting = report["reviewPolicies"][0].clone();
    conflicting["binding"]["id"] = json!("secondary-catalogue-check");
    conflicting["context"]["contract"]["schemaDigest"] =
        json!(format!("sha256:{}", "0".repeat(64)));
    report["reviewPolicies"]
        .as_array_mut()
        .unwrap()
        .push(conflicting);
    fs::write(&casework, serde_json::to_vec(&report).unwrap()).unwrap();
    assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-contract",
        "/products/casework/path",
    );
    report["reviewPolicies"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap();
    fixture.add_second_pair(report);
    let plan = review_plan(&fixture);
    assert!(plan.get("reviewWiring").is_none(), "{plan}");
    assert_eq!(
        plan["reviewWirings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| [
                &pair["action"],
                &pair["authority"],
                &pair["contextProvider"]
            ])
            .collect::<Vec<_>>(),
        [
            [
                &json!("amend-catalogue"),
                &json!("signoff"),
                &json!("frozen-note")
            ],
            [
                &json!("withdraw-entry"),
                &json!("adjudication"),
                &json!("withdrawal-details")
            ],
        ]
    );

    let mut report = fixture.read_json("casework/explanation.json");
    let description = "context-providers/frozen-note.json";
    fixture.write_provider_description(description, "withdrawals", "withdraw-entry", "withdrawals");
    report["contextProviders"][1]["description"] = json!(description);
    fixture.write_casework(report);
    // Pairing the first provider would replace the second one's description.
    assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-provider-description-shared",
        "/products/casework/path",
    );

    let mut report = fixture.read_json("casework/explanation.json");
    report["contextProviders"][0]["deploymentRef"] = json!("urn:synthetic:provider-slot");
    report["contextProviders"][1]
        .as_object_mut()
        .unwrap()
        .remove("description")
        .unwrap();
    fixture.write_casework(report);
    fs::create_dir(
        fixture
            .root()
            .join("casework/context-providers/withdrawal-details.json"),
    )
    .unwrap();
    assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-deployment-ref-invalid",
        "/products/casework/path",
    );
}

#[test]
fn review_preflight_requires_the_same_build_in_all_owner_reports() {
    let fixture = strict_review_fixture();
    let build = "0.53.0-nightly.20990101.synthetic";
    for file in [
        "casework/explanation.json",
        "registry/explanation.json",
        "registry/generation.json",
    ] {
        let mut report = fixture.read_json(file);
        report["version"] = json!(build);
        fixture.write_json(file, &report);
    }
    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");

    for (file, pointer) in [
        ("casework/explanation.json", "/products/casework/path"),
        (
            "registry/explanation.json",
            "/products/breg/projects/workshop/path",
        ),
        (
            "registry/generation.json",
            "/products/breg/projects/workshop/path",
        ),
    ] {
        let mut report = fixture.read_json(file);
        report.as_object_mut().unwrap().remove("version");
        fixture.write_json(file, &report);
        assert_plan_error(
            fixture.run(&[]),
            3,
            "rstack.service.review-inspection",
            pointer,
        );
        report["version"] = json!(build);
        fixture.write_json(file, &report);
    }

    for (file, pointer) in [
        (
            "registry/explanation.json",
            "/products/breg/projects/workshop/path",
        ),
        (
            "registry/generation.json",
            "/products/breg/projects/workshop/path",
        ),
        ("casework/package-check.json", "/products/casework/path"),
    ] {
        let mut report = fixture.read_json(file);
        let mismatched = "0.53.0-nightly.20990101.mismatched-canary";
        report["version"] = json!(mismatched);
        fixture.write_json(file, &report);
        let failure = assert_plan_error(
            fixture.run(&[]),
            3,
            "rstack.service.review-inspection",
            pointer,
        );
        assert!(!failure.to_string().contains(build));
        assert!(!failure.to_string().contains(mismatched));
        let start = fixture.run_dev("start");
        assert_eq!(start.status.code(), Some(3), "{start:?}");
        assert!(!fixture.root().join("runs").exists());
        report["version"] = json!(build);
        fixture.write_json(file, &report);
    }
}

#[test]
fn review_preflight_requires_human_submit_for_an_initiator_excluding_stage() {
    let fixture = strict_review_fixture();
    let breg_facts = "registry/explanation.json";
    let mut breg = fixture.read_json(breg_facts);
    const PERMISSIONS: &str = "/explanation/actions/0/execution/proposal/permissions";
    let grants = json!([
        {"profileId": "machine-submitter", "actorKind": "service", "operations": ["submit"]},
        {"profileId": "human-reader", "actorKind": "human", "operations": ["get"]},
    ]);
    *breg.pointer_mut(PERMISSIONS).unwrap() = grants;
    fixture.write_json(breg_facts, &breg);

    let mut casework = fixture.read_json("casework/explanation.json");
    let mut other_policy = casework["reviewPolicies"][0].clone();
    other_policy["binding"]["id"] = json!("separate-approval");
    other_policy["stages"][0]["excludeInitiator"] = json!(true);
    casework["reviewPolicies"]
        .as_array_mut()
        .unwrap()
        .push(other_policy);
    fixture.write_casework(casework.clone());
    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");

    casework["reviewPolicies"][0]["stages"] = json!([
        {"excludeInitiator": false}, {"excludeInitiator": true},
    ]);
    let producer = &mut casework["trustedProducers"][0];
    producer["trustedInitiatorIssuer"] = producer["issuer"].clone();
    producer["trustedInitiatorPrincipalClaim"] = json!("registry_principal");
    fixture.write_casework(casework);

    let refusal = assert_refusal(
        fixture.run(&[]),
        "rstack.service.review-human-submit-required",
        "/products/breg/projects/workshop/path",
    );
    assert!(!refusal.to_string().contains("machine-submitter"));

    for actor_kind in [json!("human"), Value::Null] {
        breg.pointer_mut(PERMISSIONS).unwrap()[0]["actorKind"] = actor_kind;
        fixture.write_json(breg_facts, &breg);
        let output = fixture.run(&[]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
}

#[test]
fn review_preflight_validates_the_generated_schema_bytes_before_local_preparation() {
    const SCHEMA_LIMIT: usize = 1024 * 1024;
    let fixture = strict_review_fixture();
    let action = "accept-repair";
    let original = fixture.context_schema_bytes(action);
    let check_refused = || {
        assert_plan_error(
            fixture.run(&[]),
            3,
            "rstack.service.review-inspection",
            "/products/breg/projects/workshop/path",
        );
        assert!(!fixture.root().join("casework/context-providers").exists());
        assert!(!fixture.root().join("runs").exists());
    };

    let mut changed_bytes = original.clone();
    changed_bytes.push(b'\n');
    fixture.replace_context_schema(action, &changed_bytes, false);
    check_refused();
    assert_plan_error(
        fixture.run_dev("check"),
        3,
        "rstack.dev.check-unavailable",
        "/products/breg/projects/workshop/path",
    );
    let start = fixture.run_dev("start");
    assert_eq!(start.status.code(), Some(3), "{start:?}");
    assert!(!fixture.root().join("runs").exists());

    fixture.replace_context_schema(action, b"not-json", true);
    check_refused();

    let mut changed_schema: Value = serde_json::from_slice(&original).unwrap();
    changed_schema["properties"]["summary"]["maxLength"] = json!(159);
    fixture.replace_context_schema(action, &serde_json::to_vec(&changed_schema).unwrap(), true);
    check_refused();

    let mut oversized = original.clone();
    oversized.resize(SCHEMA_LIMIT + 1, b' ');
    fixture.replace_context_schema(action, &oversized, true);
    check_refused();

    fixture.replace_context_schema(action, &original, true);
    fixture.replace_context_index_path(action, "generated/review-context-schemas/missing.json");
    check_refused();
    fixture.replace_context_index_path(
        action,
        "generated/review-context-schemas/../review-context-schemas/accept-repair.schema.json",
    );
    check_refused();

    fs::write(
        fixture
            .root()
            .join("registry/context-schemas/named-export.schema.json"),
        &original,
    )
    .unwrap();
    fixture.replace_context_index_path(
        action,
        "generated/review-context-schemas/named-export.schema.json",
    );
    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");

    fixture.replace_context_index_path(
        action,
        "generated/review-context-schemas/accept-repair.schema.json",
    );
    oversized.truncate(SCHEMA_LIMIT);
    fixture.replace_context_schema(action, &oversized, true);
    let output = fixture.run(&[]);
    assert!(output.status.success(), "{output:?}");
}

#[path = "fixtures/service_review/mod.rs"]
mod service_review;
use service_review::ReviewFixture;

#[test]
fn client_generate_refuses_session_with_or_without_checked_routes() {
    let fixture = Fixture::new();
    let plan = fixture.plan("service.yaml", &[]);
    assert!(plan.get("clientArguments").is_none(), "{plan}");
    for routes in [&[][..], &["--session-routes", "checked-routes.json"][..]] {
        let output = fixture
            .rstack()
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

    let output = fixture
        .rstack()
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
fn opens_named_evidence_projects_and_notifications_without_a_register() {
    let fixture = Fixture::new();
    let projects = [
        ("evidence", "licence", "evidence/licence", "evidence.yaml"),
        ("evidence", "training", "evidence/training", "evidence.yaml"),
        (
            "notifications",
            "notifications",
            "notices",
            "notifications.yaml",
        ),
    ];
    for (_, _, directory, manifest) in projects {
        let project = fixture.root.join(directory);
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join(manifest), "").unwrap();
    }
    let declaration = r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
products:
  evidence:
    projects:
      licence: {path: evidence/licence}
      training: {path: evidence/training}
  notifications: {path: notices}
"#;
    fs::write(fixture.root.join("service.yaml"), declaration).unwrap();

    let report = fixture.plan("service.yaml", &[]);
    let expected = projects.map(|(product, id, directory, _)| {
        json!({"id": id, "product": product, "project": fixture.root.join(directory)})
    });
    assert_eq!(report["products"], json!(expected));
    assert!(report.get("clientArguments").is_none(), "{report}");

    let settings = r#"apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1
kind: RStackDev
issuer: run
audiences:
  licence: urn:example:licence
  training: urn:example:training
  notifications: urn:example:notifications
people: {}
journeyFile: dev-journeys.yaml
"#;
    fs::write(fixture.root.join("dev.settings.yaml"), settings).unwrap();
    let report = fixture.plan("service.yaml", &["--dev-config", "dev.settings.yaml"]);
    let expected = projects.map(|(product, id, project, _)| {
        let mut entry = json!({"product": product, "project": project, "audience": format!("urn:example:{id}")});
        if product != "notifications" {
            entry["id"] = json!(id);
        }
        entry
    });
    assert_eq!(report["devPlan"]["products"], json!(expected));

    fs::remove_file(fixture.root.join("evidence/training/evidence.yaml")).unwrap();
    assert_refusal(
        fixture.run("service.yaml", &[]),
        "rstack.service.path",
        "/products/evidence/projects/training/path",
    );
}

#[test]
fn document_generation_starter_uses_local_ids_for_profiles_and_audiences() {
    let fixture = Fixture::new();
    let starter = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/document-generation/examples/starter");
    fs::write(fixture.root.join("document-generation.yaml"), "").unwrap();
    for file in ["service.yaml", "dev.yaml", "dev-journeys.yaml"] {
        fs::copy(starter.join(file), fixture.root.join(file)).unwrap();
    }
    let report = fixture.plan("service.yaml", &["--dev-config", "dev.yaml"]);
    assert_eq!(report["products"][0]["id"], "document-generation");
    assert_eq!(
        report["roles"]["reader"]["accessProfiles"],
        json!({"document-generation": ["render"]})
    );
    assert_eq!(
        report["devPlan"]["products"],
        json!([{"product": "document-generation", "project": ".", "audience": "urn:example:document-generation"}])
    );
}

#[test]
fn product_names_reject_retired_service_keys_with_the_replacement() {
    let fixture = Fixture::new();
    let products = [
        ("scheduling", "booking", "booking"),
        ("messaging", "notifications", "notifications"),
        ("render", "documentGeneration", "document-generation"),
    ];
    let mut service = String::from(
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nproducts:\n",
    );
    for (_, key, id) in products {
        fs::create_dir(fixture.root.join(id)).unwrap();
        fs::write(fixture.root.join(format!("{id}/{id}.yaml")), "").unwrap();
        service.push_str(&format!("  {key}: {{path: {id}}}\n"));
    }
    let file = fixture.root.join("service.yaml");
    fs::write(&file, &service).unwrap();
    let report = fixture.plan("service.yaml", &[]);
    for (old, key, id) in products {
        assert!(report["products"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| { entry["id"] == id && entry["product"] == id }));
        fs::write(
            &file,
            service.replace(&format!("{key}:"), &format!("{old}:")),
        )
        .unwrap();
        let report = assert_refusal(
            fixture.run("service.yaml", &[]),
            "config.removed-key",
            &format!("/products/{old}"),
        );
        let action = first_error(&report)["suggestedAction"].as_str().unwrap();
        assert!(action.contains(&format!("products.{key}")));
        assert!(action.contains(&format!("{id}.yaml")));
    }
}

#[test]
fn notifications_only_supplies_a_native_dev_product_and_requires_an_explicit_client_choice() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.root.join("notifications")).unwrap();
    fs::write(fixture.root.join("notifications/notifications.yaml"), "").unwrap();
    let service = r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
products:
  notifications: {path: notifications}
"#;
    fs::write(fixture.root.join("service.yaml"), service).unwrap();
    let settings = r#"apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1
kind: RStackDev
issuer: https://issuer.example.test
audiences: {notifications: urn:example:notifications}
people: {}
journeyFile: dev-journeys.yaml
"#;
    fs::write(fixture.root.join("dev.settings.yaml"), settings).unwrap();

    let report = fixture.plan("service.yaml", &["--dev-config", "dev.settings.yaml"]);
    assert_eq!(
        report["devPlan"]["products"],
        json!([{"product": "notifications", "project": "notifications", "audience": "urn:example:notifications"}]),
    );
    assert!(report.get("clientArguments").is_none(), "{report}");

    assert_refusal(
        fixture.run("service.yaml", &["--session-routes", "checked-routes.json"]),
        "rstack.service.client-products",
        "/products",
    );

    let output = fixture
        .rstack()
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
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\n",
    )
    .unwrap();
    let plan = fixture.plan("service.yaml", &[]);
    assert_eq!(plan["products"], json!([]));
    assert!(plan.get("roles").is_none());
    assert!(plan.get("clientArguments").is_none());
}

#[test]
fn checks_public_pages_with_reachability_and_shadowing() {
    let fixture = Fixture::new();
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace(
            "functions: {renew: {asCaller: [medical-licences]}}\n",
            "functions: {renew: {asCaller: [medical-licences], callers: {page: {roles: [holder]}}}}\nroles: {holder: {actorKind: human, accessProfiles: {breg: [licence-holder]}}}\n",
        ),
    )
    .unwrap();
    fs::write(
        fixture.root.join("session.yaml"),
        r#"apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
modules:
  - id: portal-api
    product: breg
    prefix: /portal/api/
    audience: urn:example:licences
  - id: nested-module
    product: breg
    prefix: /registry/
    audience: urn:example:licences
  - id: pub-api
    product: breg
    prefix: /pub/api/
    audience: urn:example:licences
pages:
  - prefix: /portal/
    public: true
  - prefix: /portal/staff/
    signIn: staff
  - prefix: /portal/staff/help/
    public: true
  - prefix: /portal/docs/
    public: true
  - prefix: /
    match: exact
    public: true
  - prefix: /app/
    signIn: staff
  - prefix: /app/public/
    public: true
  - prefix: /registry/guide/
    public: true
  - prefix: /pub
    public: true
  - prefix: /pub/staff
    signIn: staff
  - prefix: /public-staff/
    signIn: staff
"#,
    )
    .unwrap();

    let run_check = |args: &[&str]| {
        fixture
            .rstack()
            .args(["service", "check", "service.yaml"])
            .args(args)
            .output()
            .unwrap()
    };

    let output = run_check(&["--format", "json", "--deny-warnings"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(
        report["publicPages"],
        json!([
            {
                "prefix": "/",
                "match": "exact",
                "public": true,
                "reachable": "full"
            },
            {
                "prefix": "/app/public/",
                "match": "prefix",
                "public": true,
                "reachable": "full"
            },
            {
                "prefix": "/portal/",
                "match": "prefix",
                "public": true,
                "reachable": "partial",
                "shadowedBy": [
                    {
                        "kind": "module",
                        "id": "portal-api",
                        "prefix": "/portal/api/"
                    },
                    {
                        "kind": "page",
                        "prefix": "/portal/staff/",
                        "signIn": "staff"
                    }
                ]
            },
            {
                "prefix": "/portal/docs/",
                "match": "prefix",
                "public": true,
                "reachable": "full"
            },
            {
                "prefix": "/portal/staff/help/",
                "match": "prefix",
                "public": true,
                "reachable": "full"
            },
            {
                "prefix": "/pub",
                "match": "prefix",
                "public": true,
                "reachable": "partial",
                "shadowedBy": [
                    {
                        "kind": "module",
                        "id": "pub-api",
                        "prefix": "/pub/api/"
                    },
                    {
                        "kind": "page",
                        "prefix": "/pub/staff",
                        "signIn": "staff"
                    }
                ]
            },
            {
                "prefix": "/registry/guide/",
                "match": "prefix",
                "public": true,
                "reachable": "full"
            }
        ])
    );

    let human = run_check(&["--format", "human"]);
    assert!(human.status.success(), "{human:?}");
    assert!(human.stderr.is_empty(), "{human:?}");
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        stdout
            .lines()
            .any(|line| line == "Public page / (exact) is reachable without sign-in."),
        "{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|line| line == "Public page /app/public/ (prefix) is reachable without sign-in."),
        "{stdout}"
    );
    assert!(
        stdout.lines().any(|line| line
            == "Public page /portal/ (prefix) is partially reachable without sign-in (shadowed by module portal-api at /portal/api/ and signed page /portal/staff/ (sign-in staff))."),
        "{stdout}"
    );
    assert!(
        stdout.lines().any(|line| line
            == "Public page /pub (prefix) is partially reachable without sign-in (shadowed by module pub-api at /pub/api/ and signed page /pub/staff (sign-in staff))."),
        "{stdout}"
    );

    // Combined publicFunctions + publicPages appear together in JSON and human output.
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace(
            "functions: {renew: {asCaller: [medical-licences]}}",
            "roles:\n  reader:\n    actorKind: service\n    accessProfiles: {breg: [read]}\nfunctions:\n  renew:\n    callers: {public: {}}\n    asService: {role: reader, products: [medical-licences]}",
        ),
    )
    .unwrap();
    let access = public_functions::breg_access("renew-medical-licence-functions-reader");
    public_functions::write_breg_tool(&fixture.root, &access);
    let combined = fixture
        .rstack()
        .env("RSTACK_BREGCTL_BIN", fixture.root.join("bregctl"))
        .args(["service", "check", "service.yaml", "--format", "json"])
        .output()
        .unwrap();
    assert!(combined.status.success(), "{combined:?}");
    let combined_report: Value = serde_json::from_slice(&combined.stdout).unwrap();
    assert_eq!(combined_report["publicFunctions"][0]["function"], "renew");
    assert_eq!(combined_report["publicPages"][0]["prefix"], "/");
    assert_eq!(combined_report["publicPages"][2]["reachable"], "partial");

    let combined_human = fixture
        .rstack()
        .env("RSTACK_BREGCTL_BIN", fixture.root.join("bregctl"))
        .args(["service", "check", "service.yaml", "--format", "human"])
        .output()
        .unwrap();
    assert!(combined_human.status.success(), "{combined_human:?}");
    let combined_stdout = String::from_utf8(combined_human.stdout).unwrap();
    assert!(
        combined_stdout.lines().any(|line| line
            == "Public function renew uses role reader with medical-licences profiles read."),
        "{combined_stdout}"
    );
    assert!(
        combined_stdout
            .lines()
            .any(|line| line == "Public page / (exact) is reachable without sign-in."),
        "{combined_stdout}"
    );
}

#[test]
fn reports_empty_public_pages_for_signed_only_session_and_omits_when_session_is_absent() {
    let fixture = Fixture::new();
    let clean_service = SERVICE.replace(
        "functions: {renew: {asCaller: [medical-licences]}}\n",
        "functions: {renew: {asCaller: [medical-licences], callers: {page: {roles: [holder]}}}}\nroles: {holder: {actorKind: human, accessProfiles: {breg: [licence-holder]}}}\n",
    );
    fs::write(fixture.root.join("service.yaml"), &clean_service).unwrap();
    fs::write(
        fixture.root.join("session.yaml"),
        r#"apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
pages:
  - prefix: /staff/
    signIn: staff
"#,
    )
    .unwrap();

    let output = fixture
        .rstack()
        .args(["service", "check", "service.yaml", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report,
        json!({"ok": true, "diagnostics": [], "publicPages": []})
    );

    fs::write(
        fixture.root.join("service.yaml"),
        clean_service.replace("session: session.yaml\n", ""),
    )
    .unwrap();
    let output = fixture
        .rstack()
        .args(["service", "check", "service.yaml", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report, json!({"ok": true, "diagnostics": []}));
}

#[test]
fn refuses_pages_only_empty_or_invalid_session_files_in_service_check() {
    let fixture = Fixture::new();
    let check = || {
        fixture
            .rstack()
            .args(["service", "check", "service.yaml", "--format", "json"])
            .output()
            .unwrap()
    };

    // Empty session file is refused (missing PlatformSessionRuntimeConfig envelope).
    fs::write(fixture.root.join("session.yaml"), "").unwrap();
    assert_refusal(check(), "config.missing-envelope", "");

    // Pages-only session file (no envelope) is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        "pages:\n  - prefix: /public/\n    public: true\n",
    )
    .unwrap();
    assert_refusal(check(), "config.missing-envelope", "");

    // Oversize session file (> 1 MiB) is refused at /session with a value-free message (CFG-SEC-3).
    fs::write(
        fixture.root.join("session.yaml"),
        vec![b' '; 1024 * 1024 + 1],
    )
    .unwrap();
    let oversize = assert_refusal(check(), "rstack.service.session-input", "/session");
    assert!(
        !oversize["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains(&fixture.root.display().to_string()),
        "{oversize}"
    );

    let envelope = "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\nkind: PlatformSessionRuntimeConfig\n";

    // Page with both public: true and signIn is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /public/\n    public: true\n    signIn: staff\n"),
    )
    .unwrap();
    assert_refusal(check(), "rstack.service.page-mode", "/pages/0");

    // Page with neither public: true nor signIn is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /public/\n"),
    )
    .unwrap();
    assert_refusal(check(), "rstack.service.page-mode", "/pages/0");

    // Unknown field on a page (such as a sign_in typo alongside public: true) is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /public/\n    public: true\n    sign_in: staff\n"),
    )
    .unwrap();
    assert_refusal(check(), "config.unknown-key", "/pages/0/sign_in");

    // Duplicate module IDs are refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!(
            "{envelope}modules:\n  - id: dup\n    prefix: /a/\n    audience: urn:example:a\n  - id: dup\n    prefix: /b/\n    audience: urn:example:b\n"
        ),
    )
    .unwrap();
    assert_refusal(check(), "config.duplicate-id", "/modules/1/id");

    // Exact match on non-root prefix is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /public/\n    match: exact\n    public: true\n"),
    )
    .unwrap();
    assert_refusal(
        check(),
        "rstack.service.exact-page-requires-root",
        "/pages/0/match",
    );

    // Root prefix without match: exact overlaps reserved function paths when functions are declared.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /\n    public: true\n"),
    )
    .unwrap();
    let refused = assert_refusal(
        check(),
        "rstack.service.function-prefix-overlap",
        "/pages/0/prefix",
    );
    assert!(refused.to_string().contains("match: exact"), "{refused}");

    // Page under /session/ is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /session/me\n    public: true\n"),
    )
    .unwrap();
    assert_refusal(
        check(),
        "rstack.service.session-prefix-overlap",
        "/pages/0/prefix",
    );

    // Duplicate canonical prefix across module and page is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!(
            "{envelope}modules:\n  - id: pub\n    prefix: /public\n    audience: urn:example:pub\npages:\n  - prefix: /public/\n    public: true\n"
        ),
    )
    .unwrap();
    assert_refusal(
        check(),
        "rstack.service.duplicate-prefix",
        "/pages/0/prefix",
    );

    // Gateway route name collision across distinct page prefixes is refused with a value-free message (CFG-SEC-3).
    fs::write(
        fixture.root.join("session.yaml"),
        format!(
            "{envelope}pages:\n  - prefix: /public/docs/\n    public: true\n  - prefix: /public-docs/\n    public: true\n"
        ),
    )
    .unwrap();
    let collision = assert_refusal(
        check(),
        "rstack.service.route-name-collision",
        "/pages/1/prefix",
    );
    let collision_message = collision["diagnostics"][0]["message"].as_str().unwrap();
    assert!(
        !collision_message.contains("/public/docs/")
            && !collision_message.contains("/public-docs/")
            && !collision_message.contains("page-public-docs"),
        "{collision}"
    );

    // Unclean prefixes never trigger spurious route-name collisions or echo raw values (CFG-SEC-3).
    fs::write(
        fixture.root.join("session.yaml"),
        format!(
            "{envelope}pages:\n  - prefix: public/docs\n    public: true\n  - prefix: /public/docs/\n    public: true\n"
        ),
    )
    .unwrap();
    let unclean_pair = check();
    assert_eq!(unclean_pair.status.code(), Some(1), "{unclean_pair:?}");
    let unclean_report: Value = serde_json::from_slice(&unclean_pair.stdout).unwrap();
    let unclean_codes: Vec<&str> = unclean_report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|diagnostic| diagnostic["code"].as_str())
        .collect();
    assert_eq!(
        unclean_codes,
        [
            "rstack.service.invalid-prefix",
            "rstack.service.function-any-signed-in-person"
        ]
    );

    fs::write(
        fixture.root.join("session.yaml"),
        format!(
            "{envelope}pages:\n  - prefix: /a/b?token=CANARY\n    public: true\n  - prefix: /a-b?token=CANARY\n    public: true\n"
        ),
    )
    .unwrap();
    let canary_out = check();
    assert_eq!(canary_out.status.code(), Some(1), "{canary_out:?}");
    let canary_stdout = String::from_utf8(canary_out.stdout).unwrap();
    assert!(!canary_stdout.contains("CANARY"), "{canary_stdout}");

    // Page above /api/functions/ is refused when the service declares functions.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /api/\n    public: true\n"),
    )
    .unwrap();
    assert_refusal(
        check(),
        "rstack.service.function-prefix-overlap",
        "/pages/0/prefix",
    );

    // Page holding /registry-call-pass is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /registry-call-pass\n    public: true\n"),
    )
    .unwrap();
    assert_refusal(
        check(),
        "rstack.service.release-path-overlap",
        "/pages/0/prefix",
    );

    // Invalid prefix syntax is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /public/../secret/\n    public: true\n"),
    )
    .unwrap();
    assert_refusal(check(), "rstack.service.invalid-prefix", "/pages/0/prefix");

    // Multiple route findings are accumulated and returned in one report (CFG-DIAG-5).
    fs::write(
        fixture.root.join("session.yaml"),
        format!(
            "{envelope}pages:\n  - prefix: /session/me\n    public: true\n  - prefix: /registry-call-pass\n    public: true\n"
        ),
    )
    .unwrap();
    let multi = check();
    assert_eq!(multi.status.code(), Some(1), "{multi:?}");
    let multi_report: Value = serde_json::from_slice(&multi.stdout).unwrap();
    let codes: Vec<&str> = multi_report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|diagnostic| diagnostic["code"].as_str())
        .collect();
    assert!(
        codes.contains(&"rstack.service.session-prefix-overlap")
            && codes.contains(&"rstack.service.release-path-overlap"),
        "{multi_report}"
    );

    // Environment expression in session.yaml is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /${{PREFIX}}/\n    public: true\n"),
    )
    .unwrap();
    assert_refusal(
        check(),
        "config.substitution-not-allowed",
        "/pages/0/prefix",
    );

    // Retired key is refused.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}senderListener: 127.0.0.1:8122\n"),
    )
    .unwrap();
    assert_refusal(check(), "config.removed-key", "/senderListener");

    // Switch to a function-free service to test function-free route rules,
    // session-declared function/machine overlaps, and preview_root carve-outs.
    fs::write(
        fixture.root.join("service.yaml"),
        SERVICE.replace("functions: {renew: {asCaller: [medical-licences]}}\n", ""),
    )
    .unwrap();

    // Page under /api/functions/ is refused even with no functions anywhere.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /api/functions/search\n    public: true\n"),
    )
    .unwrap();
    assert_refusal(
        check(),
        "rstack.service.function-prefix-overlap",
        "/pages/0/prefix",
    );

    // Root prefix page without match: exact is refused for overlapping /session/.
    fs::write(
        fixture.root.join("session.yaml"),
        format!("{envelope}pages:\n  - prefix: /\n    public: true\n"),
    )
    .unwrap();
    let refused = assert_refusal(
        check(),
        "rstack.service.session-prefix-overlap",
        "/pages/0/prefix",
    );
    assert!(refused.to_string().contains("match: exact"), "{refused}");

    // Session-declared functions block blocks pages above /api/functions/.
    fs::write(
        fixture.root.join("session.yaml"),
        format!(
            "{envelope}pages:\n  - prefix: /api/\n    public: true\nfunctions:\n  entries:\n    search:\n      prefix: /api/functions/search\n"
        ),
    )
    .unwrap();
    assert_refusal(
        check(),
        "rstack.service.function-prefix-overlap",
        "/pages/0/prefix",
    );

    // An empty machine caller array does not enable machine-prefix refusal.
    fs::write(
        fixture.root.join("session.yaml"),
        format!(
            "{envelope}pages:\n  - prefix: /api/machine/\n    public: true\nfunctions:\n  entries:\n    search:\n      prefix: /api/functions/search\n      callers:\n        public: {{}}\n        machine: []\n"
        ),
    )
    .unwrap();
    let empty_machine = check();
    assert!(empty_machine.status.success(), "{empty_machine:?}");
    let empty_machine_report: Value = serde_json::from_slice(&empty_machine.stdout).unwrap();
    assert_eq!(
        empty_machine_report["publicPages"],
        json!([{"prefix": "/api/machine/", "match": "prefix", "public": true, "reachable": "full"}])
    );

    // Non-empty machine callers DO block /api/machine/ pages.
    fs::write(
        fixture.root.join("session.yaml"),
        format!(
            "{envelope}pages:\n  - prefix: /api/machine/\n    public: true\nfunctions:\n  entries:\n    job:\n      prefix: /api/functions/job\n      callers:\n        machine:\n          - clientId: job-client\n"
        ),
    )
    .unwrap();
    assert_refusal(
        check(),
        "rstack.service.function-prefix-overlap",
        "/pages/0/prefix",
    );

    // preview_root (cookieNamespace) carves out /api/functions, /api/machine/functions,
    // and /registry-call-pass even with no functions; refuse overlapping pages so
    // publicPages never reports reachable: "full" for carved paths.
    let preview_header = format!(
        "{envelope}cookieNamespace: \"0123456789abcdef0123456789abcdef\"\nlistener:\n  bind: 127.0.0.1:8120\n  tlsTermination: development-loopback\n"
    );
    for (prefix, code) in [
        (
            "/api/machine/functions/",
            "rstack.service.function-prefix-overlap",
        ),
        ("/api/", "rstack.service.function-prefix-overlap"),
        (
            "/registry-call-pass/",
            "rstack.service.release-path-overlap",
        ),
    ] {
        fs::write(
            fixture.root.join("session.yaml"),
            format!("{preview_header}pages:\n  - prefix: {prefix}\n    public: true\n"),
        )
        .unwrap();
        assert_refusal(check(), code, "/pages/0/prefix");
    }
}
