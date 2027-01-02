use super::flow_contracts::{CONTRACTS_NOT_COMPARED, CONTRACT_OUTDATED};
use super::templates::{TEMPLATES_NOT_COMPARED, TEMPLATE_NAMES_DIFFER, TEMPLATE_VALUES_REFUSED};
use super::*;
use crate::service_compiler::{development_plan, plan, Options, ServicePlan, DEV_FORMAT};
use registry_platform_yaml::{Expect, Reader};
use serde_json::json;
use std::fs;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

const HEADER: &str =
    "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\n";
const OLD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const NEW: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// A service whose owning tools answer with canned reports.
struct Service {
    _directory: tempfile::TempDir,
    plan: ServicePlan,
    /// The `check` and `explain` report of each project directory.
    reports: BTreeMap<(String, String), ToolResult>,
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl Service {
    fn new(body: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        for (project, manifest) in [
            ("births", "registry.yaml"),
            ("land", "registry.yaml"),
            ("office", "casework.yaml"),
            ("branch", "casework.yaml"),
            ("steps", "flow.yaml"),
            ("more", "flow.yaml"),
            ("notices", "notifications.yaml"),
            ("letters", "document-generation.yaml"),
            ("vault", "documents.yaml"),
            ("broker", "project.yaml"),
            ("calendar", "booking.yaml"),
            ("proof", "evidence.yaml"),
            ("directory", "origins.yaml"),
        ] {
            fs::create_dir(root.join(project)).unwrap();
            fs::write(root.join(project).join(manifest), "").unwrap();
        }
        fs::write(root.join("service.yaml"), format!("{HEADER}{body}")).unwrap();
        let plan = plan(&root.join("service.yaml"), Options::default()).unwrap();
        Self {
            _directory: directory,
            plan,
            reports: BTreeMap::new(),
            calls: Mutex::default(),
        }
    }

    fn answer(&mut self, project: &str, command: &str, answer: ToolResult) {
        self.reports
            .insert((project.to_owned(), command.to_owned()), answer);
    }

    fn register(&mut self, project: &str, id: &str, revision: &str, actions: &[(&str, &str)]) {
        let actions = actions
            .iter()
            .map(|(id, revision)| json!({"id": id, "revision": revision}))
            .collect::<Vec<_>>();
        self.answer(
            project,
            "explain",
            Ok(complete(
                "breg",
                "explain",
                json!({"revision": revision, "explanation": {
                    "registryId": id, "accessProfiles": [{"id": "clerk"}], "actions": actions,
                }}),
            )),
        );
    }

    fn run(&self, product: &str, args: &[&OsStr]) -> ToolResult {
        let args = args
            .iter()
            .map(|arg| arg.to_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        self.calls
            .lock()
            .unwrap()
            .push((product.to_owned(), args.clone()));
        let project = Path::new(args.last().unwrap())
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        let (name, reported) = match args[0].as_str() {
            "check" if args.contains(&"--template-contracts".to_owned()) => ("compare", "check"),
            "generate" => ("generate", "generate templates"),
            command => (command, command),
        };
        self.reports
            .get(&(project.to_owned(), name.to_owned()))
            .cloned()
            .unwrap_or_else(|| {
                Ok(complete(
                    product,
                    reported,
                    json!({"plan": {}, "accessProfiles": []}),
                ))
            })
    }

    fn check(&self) -> ProjectChecks {
        check_projects(
            self.plan.document(),
            &self.plan.products,
            ReviewInspection::Needed,
            &|product, args| self.run(product, args),
        )
        .unwrap()
    }

    fn findings(&self) -> Vec<Diagnostic> {
        self.check().findings.into_diagnostics()
    }
}

fn complete(product: &str, command: &str, members: Value) -> ReviewToolOutput {
    report(product, command, 0, "complete", members)
}

fn refused(product: &str) -> ToolResult {
    refused_command(product, "check")
}

fn refused_command(product: &str, command: &str) -> ToolResult {
    refused_for(product, command, &["owner.finding"])
}

fn refused_for(product: &str, command: &str, codes: &[&str]) -> ToolResult {
    let diagnostics = codes
        .iter()
        .map(|code| {
            json!({
                "severity": "error", "code": code, "path": "/private",
                "message": "private-owner-finding", "suggestedAction": "Correct it.",
            })
        })
        .collect::<Vec<_>>();
    Ok(report(
        product,
        command,
        1,
        "domain-refusal",
        json!({"diagnostics": diagnostics}),
    ))
}

fn report(
    product: &str,
    command: &str,
    exit: i32,
    status: &str,
    members: Value,
) -> ReviewToolOutput {
    let format = crate::service_authoring::report_format(product).unwrap();
    let mut report = json!({
        "apiVersion": format.api, "kind": format.kind, "command": command,
        "status": status, "ok": exit == 0, "version": "1.0.0",
    });
    for (name, value) in members.as_object().unwrap() {
        report[name] = value.clone();
    }
    ReviewToolOutput::new(Some(exit), report)
}

fn flow(contracts: Value) -> ToolResult {
    Ok(complete(
        "flow",
        "check",
        json!({"plan": {"contracts": contracts}}),
    ))
}

fn action(project: &str, revision: &str, action: &str, action_revision: &str) -> Value {
    json!({"activity": "run-registry-action", "settings": {"action": action}, "native": {
        "project": project, "revision": revision, "actionRevision": action_revision,
        "inputs": {}, "outputs": {}, "effects": [],
    }})
}

const TWO_REGISTERS: &str = "products:
  breg:
    projects:
      births: {path: births}
      land: {path: land}
  flow:
    projects:
      steps: {path: steps}
";

#[test]
fn flow_checks_the_service_once_and_reports_each_caller_role_finding() {
    let mut service = Service::new(TWO_REGISTERS);
    let diagnostics = json!([
        {"severity":"error","code":"flow.callers.role-unknown","path":"/processes/order/callers/page/roles/0","message":"service.yaml has no role oficer.","suggestedAction":"Add it there or correct the name."},
        {"severity":"error","code":"flow.callers.role-kind","path":"/processes/order/callers/page/roles/1","message":"The role robot has the wrong kind.","suggestedAction":"Use a human role under page and a service role under machine."}
    ]);
    service.answer(
        "steps",
        "check",
        Ok(report(
            "flow",
            "check",
            1,
            "domain-refusal",
            json!({"diagnostics":diagnostics}),
        )),
    );
    let findings = service.findings();
    assert_eq!(
        findings.iter().map(|d| d.code.as_str()).collect::<Vec<_>>(),
        ["flow.callers.role-unknown", "flow.callers.role-kind"]
    );
    assert!(findings[0].message.contains("oficer"));
    assert!(findings[1].message.contains("robot"));
    let calls = service.calls.lock().unwrap();
    let calls: Vec<_> = calls.iter().filter(|(name, _)| name == "flow").collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1[1], "--service");
    assert_eq!(Path::new(&calls[0].1[2]), service.plan.file);
}

#[test]
fn every_refused_project_is_reported_without_the_owners_findings() {
    let mut service = Service::new(TWO_REGISTERS);
    service.answer("births", "check", refused("breg"));
    service.answer("steps", "check", refused("flow"));
    let findings = service.findings();
    assert_eq!(findings.len(), 2, "{findings:?}");
    for (finding, path, command) in [
        (
            &findings[0],
            "/products/breg/projects/births/path",
            "bregctl check ",
        ),
        (
            &findings[1],
            "/products/flow/projects/steps/path",
            "flow check ",
        ),
    ] {
        assert_eq!(finding.code, PROJECT_REFUSED);
        assert_eq!(finding.severity, Severity::Error);
        assert_eq!(finding.path, path);
        assert!(finding.source.as_ref().unwrap().line.is_some());
        assert!(finding.suggested_action.contains(command), "{finding:?}");
    }
    assert!(!format!("{findings:?}").contains("private"));
}

#[test]
fn a_role_can_name_a_connection_to_a_system_outside_the_service() {
    // Several registers, whose keys must be project IDs, do not change this.
    let source = format!(
        "{TWO_REGISTERS}roles:
  by-kind: {{actorKind: service, accessProfiles: {{partner: [work]}}}}
  by-connection: {{actorKind: service, accessProfiles: {{laboratory: [work]}}}}
  misspelled: {{actorKind: service, accessProfiles: {{labratory: [work]}}}}
  other-connection: {{actorKind: service, accessProfiles: {{form: [work]}}}}
"
    );
    let mut service = Service::new(&source);
    service.answer(
        "steps",
        "check",
        flow(json!({
            "form": {"provider": "service.check-a-well"},
            "laboratory": {"provider": "partner.laboratory"},
        })),
    );
    assert_eq!(
        service
            .findings()
            .iter()
            .map(|finding| (finding.code.as_str(), finding.path.as_str()))
            .collect::<Vec<_>>(),
        [
            (
                PROFILES_NOT_COMPARED,
                "/roles/misspelled/accessProfiles/labratory"
            ),
            (
                PROFILES_NOT_COMPARED,
                "/roles/other-connection/accessProfiles/form"
            ),
        ]
    );

    // The connections of a project that was not read are unknown.
    service.answer("steps", "check", Err(ReviewToolFailure::Unavailable));
    let [finding] = &service.findings()[..] else {
        panic!("expected one finding");
    };
    assert_eq!(finding.code, PROJECT_NOT_CHECKED);
}

#[test]
fn the_warnings_of_an_owner_are_counted_and_not_repeated() {
    let warning = |code: &str, member: Option<(&str, Value)>| {
        let mut warning = json!({
            "severity": "warning", "code": code, "path": "/private",
            "message": "private-owner-finding", "suggestedAction": "Correct it.",
        });
        if let Some((name, value)) = member {
            warning[name] = value;
        }
        warning
    };
    let kept = [
        warning("breg.posture.placeholder-identity", None),
        warning("breg.example", Some(("acceptedReason", json!("Agreed.")))),
        warning("breg.example", Some(("advisory", json!(true)))),
    ];
    for (count, expected) in [
        (0, None),
        (1, Some("bregctl has 1 warning about project births.")),
        (2, Some("bregctl has 2 warnings about project births.")),
    ] {
        let mut diagnostics = kept.to_vec();
        diagnostics.extend((0..count).map(|_| warning("breg.example", None)));
        let mut service = Service::new(TWO_REGISTERS);
        service.answer(
            "births",
            "check",
            Ok(complete(
                "breg",
                "check",
                json!({"diagnostics": diagnostics, "accessProfiles": []}),
            )),
        );
        let findings = service.findings();
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.message.as_str())
                .collect::<Vec<_>>(),
            expected.into_iter().collect::<Vec<_>>()
        );
        assert_eq!(crate::has_denied_warnings(&findings), expected.is_some());
        if let [finding] = &findings[..] {
            assert_eq!(finding.code, PROJECT_WARNINGS);
            assert_eq!(finding.path, "/products/breg/projects/births/path");
            assert!(finding.suggested_action.contains("bregctl check "));
            assert!(!format!("{finding:?}").contains("private"));
        }
    }
}

#[test]
fn a_tool_that_is_not_installed_is_a_warning_that_says_how_to_get_it() {
    let mut service = Service::new(TWO_REGISTERS);
    service.answer("steps", "check", Err(ReviewToolFailure::Unavailable));
    let [finding] = &service.findings()[..] else {
        panic!("expected one finding");
    };
    assert_eq!(finding.code, PROJECT_NOT_CHECKED);
    assert_eq!(finding.severity, Severity::Warning);
    assert_eq!(
        finding.suggested_action,
        "Run rstack install flow, or set RSTACK_FLOW_BIN to a matching flow. Then run the command again."
    );
}

#[test]
fn a_wrong_tool_path_is_named_as_the_cause() {
    let mut service = Service::new(TWO_REGISTERS);
    service.answer("steps", "check", Err(ReviewToolFailure::OverrideNotFound));
    let [finding] = &service.findings()[..] else {
        panic!("expected one finding");
    };
    assert_eq!(finding.code, PROJECT_NOT_CHECKED);
    assert_eq!(finding.severity, Severity::Warning);
    assert_eq!(
        finding.message,
        "Project steps was not checked, because RSTACK_FLOW_BIN names a file that does not exist."
    );
    assert!(finding.suggested_action.contains("Correct RSTACK_FLOW_BIN"));
}

#[test]
fn a_slow_tool_is_reported_as_slow() {
    let mut service = Service::new(TWO_REGISTERS);
    service.answer("land", "check", Err(ReviewToolFailure::TimedOut));
    let report = service.check().findings;
    let [finding] = report.diagnostics() else {
        panic!("expected one finding");
    };
    assert_eq!(finding.code, PROJECT_CHECK_FAILED);
    assert_eq!(
        finding.message,
        "bregctl did not finish the check of project land in time."
    );
    assert!(!finding.suggested_action.contains("release"), "{finding:?}");
}

#[test]
fn an_incompatible_report_is_an_operational_error() {
    let mut service = Service::new(TWO_REGISTERS);
    service.answer("land", "check", Ok(complete("breg", "explain", json!({}))));
    let report = service.check().findings;
    assert_eq!(report.diagnostics()[0].code, PROJECT_CHECK_FAILED);
    assert!(crate::service_authoring::review_tool_failure(&report).is_some());
}

#[test]
fn an_interrupted_check_is_reported_once() {
    let mut service = Service::new(TWO_REGISTERS);
    for project in ["births", "land", "steps"] {
        service.answer(project, "check", Err(ReviewToolFailure::Interrupted));
    }
    let report = check_projects(
        service.plan.document(),
        &service.plan.products,
        ReviewInspection::Needed,
        &|product, args| service.run(product, args),
    )
    .err()
    .unwrap();
    assert_eq!(report.diagnostics().len(), 1);
    assert!(crate::service_authoring::review_tool_failure(&report).is_some());
}

#[test]
fn each_project_gets_the_check_of_its_own_tool_once() {
    let service = Service::new(
        "products:
  breg: {projects: {births: {path: births}, land: {path: land}}}
  casework: {path: office}
  notifications: {path: notices}
  documentGeneration: {path: letters}
  documents: {path: vault}
  discovery: {path: directory}
",
    );
    assert_eq!(service.findings(), []);
    let mut calls = service.calls.into_inner().unwrap();
    calls.sort();
    let root = service.plan.file.parent().unwrap();
    let path = |name: &str| root.join(name).display().to_string();
    let call = |product: &str, args: &[&str], project: &str| {
        let mut args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        args.push(path(project));
        (product.to_owned(), args)
    };
    assert_eq!(
        calls,
        [
            call("breg", &["check"], "births"),
            call("breg", &["check"], "land"),
            call("casework", &["check"], "office"),
            call("discovery", &["check", "--format", "json"], "directory"),
            call(
                "document-generation",
                &["check", "--format", "json", "--bundle"],
                "letters"
            ),
            call("documents", &["check"], "vault"),
            call("notifications", &["check"], "notices"),
        ]
    );
}

#[test]
fn a_role_profile_that_no_named_project_declares_is_refused() {
    let mut service = Service::new(&format!(
        "{TWO_REGISTERS}  notifications: {{path: notices}}
roles:
  one: {{actorKind: human, accessProfiles: {{births: [clerk, absent]}}}}
  either: {{actorKind: human, accessProfiles: {{births: [clerk], land: [clerk]}}}}
  neither: {{actorKind: human, accessProfiles: {{land: [absent]}}}}
  sender: {{actorKind: service, accessProfiles: {{notifications: [absent]}}}}
  starter: {{actorKind: service, accessProfiles: {{steps: [anything], mcp: [reader]}}}}
  stranger: {{actorKind: service, accessProfiles: {{lands: [clerk]}}}}
"
    ));
    service.register("births", "births", NEW, &[]);
    service.register("land", "land", NEW, &[]);
    let checks = service.check();
    let found = checks
        .findings
        .diagnostics()
        .iter()
        .map(|finding| (finding.code.as_str(), finding.path.as_str()))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        found,
        BTreeSet::from([
            (
                "identity.deployment.unknown-profile",
                "/roles/one/accessProfiles/births"
            ),
            (
                "identity.deployment.unknown-profile",
                "/roles/neither/accessProfiles/land"
            ),
            (
                "identity.deployment.unknown-profile",
                "/roles/sender/accessProfiles/notifications"
            ),
            (
                PROFILES_NOT_COMPARED,
                "/roles/stranger/accessProfiles/lands"
            ),
        ])
    );
    // The deployment declares the profiles of a Flow project.
    assert_eq!(
        checks.profiles_not_stated,
        BTreeSet::from(["mcp".to_owned(), "steps".to_owned()])
    );
}

#[test]
fn deployment_profiles_not_stated_by_the_owner_are_listed_as_uncompared() {
    let mut service = Service::new(
        "products:
  adapter: {path: broker}
  booking: {path: calendar}
  documentGeneration: {path: letters}
  documents: {path: vault}
  evidence: {projects: {claims: {path: proof}}}
roles:
  worker:
    actorKind: service
    accessProfiles:
      adapter: [write]
      booking: [reads]
      document-generation: [render]
      documents: [custodian]
      evidence: [ask]
",
    );
    for (product, path) in [
        ("adapter", "broker"),
        ("booking", "calendar"),
        ("document-generation", "letters"),
        ("documents", "vault"),
        ("evidence", "proof"),
    ] {
        service.answer(path, "check", Ok(complete(product, "check", json!({}))));
    }
    let checks = service.check();
    assert_eq!(checks.findings.diagnostics(), []);
    assert_eq!(
        checks.profiles_not_stated,
        BTreeSet::from(
            [
                "adapter",
                "booking",
                "document-generation",
                "documents",
                "evidence"
            ]
            .map(str::to_owned)
        )
    );
}

#[test]
fn a_role_is_compared_only_with_the_casework_project_it_names() {
    let mut service = Service::new(
        "products:
  casework: {projects: {north: {path: office}, south: {path: branch}}}
roles:
  north-clerk: {actorKind: human, accessProfiles: {north: [north-staff]}}
  stray: {actorKind: human, accessProfiles: {south: [north-staff]}}
",
    );
    for (project, profile) in [("office", "north-staff"), ("branch", "south-staff")] {
        service.answer(
            project,
            "explain",
            Ok(complete(
                "casework",
                "explain",
                json!({"project": {"id": project}, "accessProfiles": [{"id": profile}],
                    "reviewPolicies": []}),
            )),
        );
    }
    let findings = service.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, "identity.deployment.unknown-profile");
    assert_eq!(findings[0].path, "/roles/stray/accessProfiles/south");
}

#[test]
fn a_role_names_the_only_register_by_its_product() {
    for (key, expected) in [
        ("breg", None),
        ("births", Some("identity.deployment.unknown-product")),
    ] {
        let mut service = Service::new(&format!(
            "products: {{breg: {{projects: {{births: {{path: births}}}}}}}}
roles: {{clerk: {{actorKind: human, accessProfiles: {{{key}: [clerk]}}}}}}
"
        ));
        service.register("births", "births", NEW, &[]);
        let findings = service.findings();
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.code.as_str())
                .collect::<Vec<_>>(),
            expected.into_iter().collect::<Vec<_>>(),
            "{findings:?}"
        );
    }
}

#[test]
fn a_role_is_not_refused_over_a_project_that_could_not_be_read() {
    let mut service = Service::new(&format!(
        "{TWO_REGISTERS}roles:\n  any: {{actorKind: human, accessProfiles: {{land: [absent]}}}}\n"
    ));
    service.register("births", "births", NEW, &[]);
    service.answer("land", "check", refused("breg"));
    let findings = service.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, PROJECT_REFUSED);
}

#[test]
fn a_flow_contract_made_for_the_current_project_passes() {
    let mut service = Service::new(TWO_REGISTERS);
    service.register("births", "births", NEW, &[("enter", NEW)]);
    // Another project of the service can carry the same native ID.
    service.register("land", "births", OLD, &[("enter", OLD)]);
    service.answer(
        "steps",
        "check",
        flow(
            json!({"register": {"provider": "breg.births", "operations": {
            "enter": [action("births", NEW, "enter", NEW)],
        }}, "form": {"provider": "service.form", "operations": {}}}),
        ),
    );
    assert_eq!(service.findings(), []);
}

#[test]
fn an_outdated_flow_contract_says_what_changed() {
    for (current, expected, review) in [
        (NEW, "Action enter itself has changed.", true),
        (
            OLD,
            "Action enter has not changed. Only something else in the register has.",
            false,
        ),
    ] {
        let mut service = Service::new(TWO_REGISTERS);
        service.register("births", "births", NEW, &[("enter", current)]);
        service.register("land", "land", NEW, &[]);
        let contract = json!({"provider": "breg.births", "operations": {
            "enter": [action("births", OLD, "enter", OLD)],
        }});
        // Two aliases of one provider document are one finding.
        service.answer(
            "steps",
            "check",
            flow(json!({"first": contract, "second": contract})),
        );
        let [finding] = &service.findings()[..] else {
            panic!("expected one finding");
        };
        assert_eq!(finding.code, CONTRACT_OUTDATED);
        assert_eq!(finding.severity, Severity::Error);
        assert_eq!(finding.path, "/products/flow/projects/steps/path");
        assert!(finding.message.ends_with(expected), "{}", finding.message);
        assert!(finding
            .message
            .contains("contracts/providers/breg.births.json"));
        let action = &finding.suggested_action;
        assert!(action.contains("bregctl explain model /"), "{action}");
        assert!(
            action.contains("flow export MAPPING --owner-report"),
            "{action}"
        );
        assert_eq!(action.contains("Review what changed"), review, "{action}");
    }
}

#[test]
fn an_action_the_register_dropped_and_a_record_read_are_named_as_such() {
    let mut service = Service::new(TWO_REGISTERS);
    service.register("births", "births", NEW, &[]);
    service.register("land", "land", NEW, &[]);
    let mut read = action("births", OLD, "enter", OLD);
    read["activity"] = json!("read-record");
    read["settings"] = json!({});
    read["native"]["actionRevision"].take();
    for (operation, expected) in [
        (
            action("births", OLD, "enter", OLD),
            "Action enter is no longer in the project.",
        ),
        (read, "It can be the record the contract reads."),
    ] {
        service.answer(
            "steps",
            "check",
            flow(json!({"register": {"provider": "breg.births", "operations": {"one": [operation]}}})),
        );
        let findings = service.findings();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.ends_with(expected), "{findings:?}");
    }
}

#[test]
fn a_casework_contract_is_compared_with_the_policy_it_asks_for() {
    let mut service = Service::new(
        "products:
  casework: {path: office}
  flow: {projects: {steps: {path: steps}}}
",
    );
    let explain = |digest: &str| {
        Ok(complete(
            "casework",
            "explain",
            json!({"project": {"id": "permits"}, "accessProfiles": [],
                "reviewPolicies": [{"binding": {"id": "decide", "version": "1", "digest": digest}}]}),
        ))
    };
    service.answer(
        "steps",
        "check",
        flow(json!({"office": {"provider": "casework.permits", "operations": {
            "ask": [{"activity": "request-decision", "settings": {"policy": "decide", "version": "1"},
                "native": {"project": "permits", "revision": OLD, "inputs": {}, "outputs": {}, "effects": []}}],
        }}})),
    );
    service.answer("office", "explain", explain(OLD));
    assert_eq!(service.findings(), []);
    service.answer("office", "explain", explain(NEW));
    let findings = service.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, CONTRACT_OUTDATED);
    assert!(findings[0]
        .message
        .ends_with("Policy decide itself has changed."));
    assert!(findings[0]
        .suggested_action
        .contains("caseworkctl explain /"));
}

#[test]
fn a_flow_contract_that_cannot_be_compared_is_a_warning() {
    let mut unpinned = action("births", OLD, "enter", OLD);
    unpinned["native"].take();
    for (operation, unavailable, expected) in [
        (
            unpinned,
            false,
            "does not say which version of a BReg project",
        ),
        (
            action("elsewhere", OLD, "enter", OLD),
            false,
            "which this service does not name",
        ),
        (
            action("births", OLD, "enter", OLD),
            true,
            "a BReg project of this service could not be read",
        ),
    ] {
        let mut service = Service::new(TWO_REGISTERS);
        service.register("births", "births", OLD, &[("enter", OLD)]);
        service.register("land", "land", OLD, &[]);
        service.answer(
            "steps",
            "check",
            flow(json!({"register": {"provider": "breg.births", "operations": {"one": [operation]}}})),
        );
        if unavailable {
            service.answer("births", "check", Err(ReviewToolFailure::Unavailable));
        }
        let findings = service.findings();
        assert!(findings
            .iter()
            .all(|finding| finding.severity == Severity::Warning));
        let compared = findings
            .iter()
            .filter(|finding| finding.code == CONTRACTS_NOT_COMPARED)
            .collect::<Vec<_>>();
        assert_eq!(compared.len(), 1, "{findings:?}");
        assert!(compared[0].message.contains(expected), "{findings:?}");
        // Another office can own the project. The other reasons are gaps.
        assert_eq!(
            compared[0].is_advisory(),
            expected == "which this service does not name"
        );
    }
}

/// A proposal step as `flow export` pins it.
fn proposal(revision: &str, action_revision: &str) -> Value {
    json!({"activity": "proposal-operation",
        "settings": {"action": "enter", "version": "1"},
        "proposal": {"command": "submit"},
        "native": {"project": "births", "revision": revision, "actionRevision": action_revision,
            "inputs": {}, "outputs": {}, "effects": []}})
}

/// The answer of `bregctl explain actions` for one reviewed Action.
fn reviewed_action(action: &str, policy: &str) -> ToolResult {
    Ok(complete(
        "breg",
        "explain",
        json!({"revision": OLD, "explanation": {
            "apiVersion": "id.registrystack.org/formats/breg/actions-explanation/v2",
            "kind": "BRegActionsExplanation",
            "reviewAuthorities": [
                {"id": "desk", "protocol": "id.registrystack.org/protocols/review/v1"},
            ],
            "actions": [{"id": action, "execution": {"mode": "proposal", "proposal": {
                "permissions": [],
                "review": {"type": "required", "authority": "desk", "source": "filings",
                    "policy": {"id": policy}},
            }}}],
        }}),
    ))
}

#[test]
fn a_review_comparison_names_every_project_that_could_not_be_explained() {
    let mut service = Service::new(
        "products:
  breg:
    projects:
      births: {path: births}
      land: {path: land}
  casework:
    projects:
      office: {path: office}
      branch: {path: branch}
",
    );
    for project in ["births", "land"] {
        let file = service
            ._directory
            .path()
            .join(project)
            .join("registry.yaml");
        fs::write(file, "reviewAuthorities: {desk: {}}\n").unwrap();
    }
    service.answer("births", "explain", Err(ReviewToolFailure::TimedOut));
    service.answer("land", "explain", reviewed_action("divide", "division"));
    service.answer("office", "explain", Err(ReviewToolFailure::Failed));
    service.answer(
        "branch",
        "explain",
        Ok(complete(
            "casework",
            "explain",
            json!({"reviewPolicies": [], "contextProviders": [], "trustedProducers": []}),
        )),
    );
    let findings = service.findings();
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.path.as_str()))
            .collect::<Vec<_>>(),
        [
            (
                "rstack.service.review-policies-not-compared",
                "/products/breg/projects/births/path"
            ),
            (
                "rstack.service.review-policies-not-compared",
                "/products/casework/projects/office/path"
            ),
        ]
    );
    assert!(findings
        .iter()
        .all(|finding| finding.severity == Severity::Warning));
    assert!(findings[0].message.contains("did not finish in time"));
    assert!(!findings[0].suggested_action.contains("release"));
    assert!(findings[1].suggested_action.contains("release"));
}

#[test]
fn an_exported_proposal_contract_is_compared_with_its_action() {
    let mut wait = proposal(OLD, OLD);
    wait["activity"] = json!("await-proposal");
    wait.as_object_mut().unwrap().remove("proposal");
    for (step, current, expected) in [
        (proposal(NEW, NEW), NEW, None),
        (
            proposal(OLD, OLD),
            NEW,
            Some("Action enter itself has changed."),
        ),
        (wait, OLD, Some("Only something else in the register has.")),
    ] {
        let mut service = Service::new(TWO_REGISTERS);
        service.register("births", "births", NEW, &[("enter", current)]);
        service.register("land", "land", NEW, &[]);
        service.answer(
            "steps",
            "check",
            flow(json!({"register": {"provider": "breg.births", "operations": {"one": [step]}}})),
        );
        let findings = service.findings();
        let Some(expected) = expected else {
            assert_eq!(findings, []);
            continue;
        };
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, CONTRACT_OUTDATED);
        assert!(findings[0].message.ends_with(expected), "{findings:?}");
    }
}

#[test]
fn a_proposal_contract_without_a_pin_says_whether_export_can_write_it() {
    for (command, expected) in [
        ("submit", "Write the contract with flow export"),
        ("add", "flow export does not write it"),
    ] {
        let mut step = proposal(NEW, NEW);
        step["native"].take();
        step["proposal"]["command"] = json!(command);
        let mut service = Service::new(TWO_REGISTERS);
        service.answer(
            "steps",
            "check",
            flow(json!({"register": {"provider": "breg.births", "operations": {"one": [step]}}})),
        );
        let findings = service.findings();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, CONTRACTS_NOT_COMPARED);
        assert!(
            findings[0].suggested_action.contains(expected),
            "{findings:?}"
        );
    }
}

const WITH_TEMPLATES: &str = "products:
  flow: {projects: {steps: {path: steps}, more: {path: more}}}
  documentGeneration: {path: letters}
  notifications: {path: notices}
";

/// A Flow project that creates a document and sends a message.
fn sends_values() -> ToolResult {
    flow(json!({
        "letters": {"provider": "letters", "operations": {"create": [{"activity": "render-document"}]}},
        "notices": {"provider": "notices", "operations": {"send": [{"activity": "send-message"}]}},
    }))
}

fn compared(findings: Value) -> ToolResult {
    Ok(complete("flow", "check", json!({"diagnostics": findings})))
}

#[test]
fn the_values_of_a_flow_are_compared_with_the_templates_of_the_service() {
    let mut service = Service::new(WITH_TEMPLATES);
    service.answer("steps", "check", sends_values());
    assert_eq!(service.findings(), []);
    let calls = std::mem::take(&mut *service.calls.lock().unwrap());
    let root = service.plan.file.parent().unwrap();
    // The project without such a step is not checked a second time.
    assert_eq!(calls.len(), 7, "{calls:?}");
    let mut exports = Vec::new();
    for (project, options) in [
        (
            "letters",
            &["generate", "templates", "--format", "json"][..],
        ),
        ("notices", &["generate", "templates"][..]),
    ] {
        let (_, args) = calls
            .iter()
            .find(|(_, args)| {
                args[0] == "generate" && Path::new(args.last().unwrap()) == root.join(project)
            })
            .unwrap();
        assert_eq!(&args[..options.len()], options);
        let output = &args[args.iter().position(|arg| arg == "--output").unwrap() + 1];
        assert!(!Path::new(output).starts_with(root), "{output}");
        assert!(!Path::new(output).parent().unwrap().exists(), "{output}");
        exports.push(output.clone());
    }
    let (product, args) = calls.last().unwrap();
    assert_eq!(product, "flow");
    let (letters, notices, steps) = (&exports[0], &exports[1], root.join("steps"));
    assert_eq!(
        args,
        &[
            "check",
            "--template-contracts",
            notices,
            "--template-contracts",
            letters,
            steps.to_str().unwrap(),
        ]
    );
}

#[test]
fn a_value_that_a_template_does_not_take_refuses_the_service() {
    let mut service = Service::new(WITH_TEMPLATES);
    service.answer("steps", "check", sends_values());
    service.answer(
        "steps",
        "compare",
        refused_for("flow", "check", &["flow.template.mismatch"]),
    );
    let findings = service.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, TEMPLATE_VALUES_REFUSED);
    assert_eq!(findings[0].severity, Severity::Error);
    assert_eq!(findings[0].path, "/products/flow/projects/steps/path");
    for command in [
        "registry-document-generation generate templates /",
        "notificationsctl generate templates /",
        "flow check /",
        "--template-contracts",
    ] {
        assert!(
            findings[0].suggested_action.contains(command),
            "{findings:?}"
        );
    }
    assert!(!format!("{findings:?}").contains("private"));

    service.answer(
        "steps",
        "compare",
        compared(json!([{"severity": "warning", "code": "flow.template.renamed"}])),
    );
    let findings = service.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, TEMPLATE_NAMES_DIFFER);
    assert_eq!(findings[0].severity, Severity::Warning);
}

#[test]
fn a_template_of_another_office_is_advisory_and_a_wrong_value_stays_an_error() {
    let mut service = Service::new(WITH_TEMPLATES);
    service.answer("steps", "check", sends_values());
    let mut findings = |codes: &[&str]| {
        service.answer("steps", "compare", refused_for("flow", "check", codes));
        service
            .findings()
            .into_iter()
            .map(|finding| {
                assert!(!format!("{finding:?}").contains("private"), "{finding:?}");
                finding
            })
            .collect::<Vec<_>>()
    };
    let elsewhere = findings(&["flow.template.unknown"]);
    assert_eq!(elsewhere.len(), 1, "{elsewhere:?}");
    assert_eq!(elsewhere[0].code, TEMPLATES_NOT_COMPARED);
    assert!(elsewhere[0].is_advisory());
    assert!(elsewhere[0].suggested_action.contains("another office"));

    let both = findings(&["flow.template.unknown", "flow.template.unknown-locale"]);
    assert_eq!(
        both.iter()
            .map(|finding| (finding.code.as_str(), finding.is_advisory()))
            .collect::<Vec<_>>(),
        [
            (TEMPLATE_VALUES_REFUSED, false),
            (TEMPLATES_NOT_COMPARED, true)
        ]
    );

    // Flow refused the export, so no value was compared.
    let unread = findings(&["flow.template.export-too-large"]);
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert_eq!(unread[0].code, TEMPLATES_NOT_COMPARED);
    assert_eq!(unread[0].severity, Severity::Warning);
    assert!(!unread[0].is_advisory());
    assert!(unread[0].message.contains("flow.template.export-too-large"));
    assert!(!unread[0].message.contains("does not accept"));
}

#[test]
fn templates_that_cannot_be_compared_are_said_once() {
    // A project that its own tool refuses is reported already.
    let mut service = Service::new(WITH_TEMPLATES);
    service.answer("steps", "check", sends_values());
    service.answer("letters", "check", refused("document-generation"));
    let findings = service.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, PROJECT_REFUSED);

    let mut service = Service::new(WITH_TEMPLATES);
    service.answer("steps", "check", sends_values());
    service.answer("letters", "generate", Err(ReviewToolFailure::Failed));
    let findings = service.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, PROJECT_CHECK_FAILED);
    assert_eq!(findings[0].path, "/products/documentGeneration/path");

    let mut service = Service::new(
        "products:
  flow: {projects: {steps: {path: steps}}}
  notifications: {path: notices}
",
    );
    service.answer("steps", "check", sends_values());
    let findings = service.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, TEMPLATES_NOT_COMPARED);
    assert_eq!(findings[0].severity, Severity::Warning);
    assert!(findings[0].is_advisory());
    assert!(
        findings[0].message.contains("Document Generation"),
        "{findings:?}"
    );
}

#[test]
fn owner_reports_run_one_inspection_once() {
    let runs = AtomicUsize::new(0);
    let reports = OwnerReports::new(|_, _| {
        runs.fetch_add(1, Ordering::Relaxed);
        Err(ReviewToolFailure::Unavailable)
    });
    for args in [["check", "a"], ["check", "a"], ["check", "b"]] {
        assert!(reports.report("breg", &args.map(OsStr::new)).is_err());
    }
    assert_eq!(runs.into_inner(), 2);
}

#[test]
fn work_runs_side_by_side_within_the_bound_and_keeps_its_order() {
    let items = (0..CONCURRENT_TOOLS * 3).collect::<Vec<_>>();
    let running = AtomicUsize::new(0);
    let most = AtomicUsize::new(0);
    let exceeded = AtomicBool::new(false);
    let results = concurrently(&items, |item| {
        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
        most.fetch_max(now, Ordering::SeqCst);
        if now > CONCURRENT_TOOLS {
            exceeded.store(true, Ordering::SeqCst);
        }
        thread::sleep(Duration::from_millis(20));
        running.fetch_sub(1, Ordering::SeqCst);
        item * 2
    });
    assert_eq!(
        results,
        items.iter().map(|item| item * 2).collect::<Vec<_>>()
    );
    assert!(most.into_inner() > 1);
    assert!(!exceeded.into_inner());
}

#[test]
fn a_path_in_a_command_is_one_shell_word() {
    assert_eq!(shell_word("/srv/a-b.c"), "/srv/a-b.c");
    assert_eq!(shell_word("/srv/it's here"), r"'/srv/it'\''s here'");
}

/// The Flow projects of a service that also names a register.
fn development_flows() -> (Service, DevelopmentFlows) {
    let service = Service::new(
        "products:
  breg: {projects: {land: {path: land}}}
  flow: {projects: {opening: {path: steps}, closing: {path: more}}}
",
    );
    let root = service.plan.file.parent().unwrap();
    let settings = root.join("dev.yaml");
    fs::write(
        &settings,
        "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\nkind: RStackDev\naudiences: {land: urn:example:land}\n",
    )
    .unwrap();
    let settings = Reader::new(settings.display().to_string())
        .read(&fs::read(&settings).unwrap(), &Expect::one(&DEV_FORMAT))
        .unwrap();
    let flows = development_plan(root, &settings).unwrap().flows;
    (service, flows)
}

#[test]
fn development_checks_flow_roles_against_the_same_service_before_running_examples() {
    let (mut service, flows) = development_flows();
    service.answer(
        "steps",
        "check",
        refused_for(
            "flow",
            "check",
            &["flow.callers.role-unknown", "flow.callers.role-kind"],
        ),
    );
    let run = |product: &str, args: &[&OsStr]| {
        if args[0] == "check" {
            assert_eq!(args[1], "--service");
            assert_eq!(Path::new(args[2]), service.plan.file);
        }
        service.run(product, args)
    };
    let report = test_flows(&flows, &run).unwrap();
    let findings = report.diagnostics();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].code, "flow.callers.role-unknown");
    assert_eq!(findings[1].code, "flow.callers.role-kind");
    assert!(findings
        .iter()
        .all(|d| d.path == "/products/flow/projects/opening/path"));
    let refused = check_run_flows(&flows, &run).unwrap_err();
    assert_eq!(
        refused
            .diagnostics()
            .iter()
            .map(|d| &d.code)
            .collect::<Vec<_>>(),
        findings.iter().map(|d| &d.code).collect::<Vec<_>>()
    );
    let checked = check_unstarted_flows(&flows, &run);
    assert_eq!(checked[0].check, FlowCheck::Passed);
    assert_eq!(checked[1].check, FlowCheck::Refused);
    assert!(checked[1].message.contains("--service"));
    let calls = service.calls.lock().unwrap();
    let examples = calls
        .iter()
        .filter(|(_, args)| args[0] == "test")
        .collect::<Vec<_>>();
    assert_eq!(examples.len(), 1);
    assert!(Path::new(&examples[0].1[1]).ends_with("more"));
}

#[test]
fn a_flow_declared_in_dev_settings_alone_keeps_its_project_check() {
    let (service, _) = development_flows();
    let root = service.plan.file.parent().unwrap();
    let settings = root.join("dev.yaml");
    let inventory = fs::read_to_string(&service.plan.file).unwrap();
    let mut dev = fs::read_to_string(&settings).unwrap();
    dev.push_str(inventory.strip_prefix(HEADER).unwrap());
    fs::write(&settings, &dev).unwrap();
    let settings = Reader::new(settings.display().to_string())
        .read(dev.as_bytes(), &Expect::one(&DEV_FORMAT))
        .unwrap();
    fs::remove_file(&service.plan.file).unwrap();
    let flows = development_plan(root, &settings).unwrap().flows;
    let run = |product: &str, args: &[&OsStr]| {
        assert_eq!(args.len(), 2);
        service.run(product, args)
    };
    assert!(test_flows(&flows, &run).unwrap().diagnostics().is_empty());
    assert!(check_unstarted_flows(&flows, &run)
        .iter()
        .all(|flow| flow.check == FlowCheck::Passed));
}

#[test]
fn a_flow_beside_a_run_is_checked_and_named_as_not_started() {
    let (mut service, flows) = development_flows();
    let states = |service: &Service| {
        check_unstarted_flows(&flows, &|product, args| service.run(product, args))
            .into_iter()
            .map(|flow| (flow.project.as_str().to_owned(), flow.check, flow.message))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        states(&service),
        [
            (
                "closing".to_owned(),
                FlowCheck::Passed,
                "Flow project closing is checked, not started.".to_owned()
            ),
            (
                "opening".to_owned(),
                FlowCheck::Passed,
                "Flow project opening is checked, not started.".to_owned()
            ),
        ]
    );
    for (answer, state, text) in [
        (refused("flow"), FlowCheck::Refused, "Run flow check /"),
        (
            Err(ReviewToolFailure::Unavailable),
            FlowCheck::NotChecked,
            "Run rstack install flow",
        ),
        (
            Err(ReviewToolFailure::OverrideNotFound),
            FlowCheck::NotChecked,
            "RSTACK_FLOW_BIN names a file that does not exist",
        ),
        (
            Err(ReviewToolFailure::TimedOut),
            FlowCheck::NotChecked,
            "did not finish in time",
        ),
        (
            Err(ReviewToolFailure::Failed),
            FlowCheck::NotChecked,
            "did not complete",
        ),
    ] {
        service.answer("steps", "check", answer);
        let (_, check, message) = states(&service).pop().unwrap();
        assert_eq!(check, state);
        assert!(message.contains(text), "{message}");
        assert!(message.contains("not started"), "{message}");
    }
}

#[test]
fn the_examples_of_every_accepted_flow_run_once() {
    let (mut service, flows) = development_flows();
    service.answer("steps", "check", refused("flow"));
    service.answer("more", "test", refused_command("flow", "test"));
    let report = test_flows(&flows, &|product, args| service.run(product, args)).unwrap();
    let findings = report
        .diagnostics()
        .iter()
        .map(|finding| (finding.code.as_str(), finding.path.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        findings,
        [
            (FLOW_TEST_FAILED, "/products/flow/projects/closing/path"),
            (PROJECT_REFUSED, "/products/flow/projects/opening/path"),
        ]
    );
    let calls = service.calls.lock().unwrap();
    assert_eq!(calls.len(), 3, "{calls:?}");
    drop(calls);

    service.answer("more", "test", Err(ReviewToolFailure::Interrupted));
    assert!(test_flows(&flows, &|product, args| service.run(product, args)).is_err());
}
