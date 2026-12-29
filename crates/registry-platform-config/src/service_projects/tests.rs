use super::flow_contracts::{CONTRACTS_NOT_COMPARED, CONTRACT_OUTDATED};
use super::*;
use crate::service_compiler::{plan, Options, ServicePlan};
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
            ("steps", "flow.yaml"),
            ("notices", "notifications.yaml"),
            ("letters", "document-generation.yaml"),
            ("vault", "documents.yaml"),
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
        self.reports
            .get(&(project.to_owned(), args[0].clone()))
            .cloned()
            .unwrap_or_else(|| {
                Ok(complete(
                    product,
                    &args[0],
                    json!({"plan": {}, "accessProfiles": []}),
                ))
            })
    }

    fn check(&self) -> ProjectChecks {
        check_projects(
            self.plan.document(),
            &self.plan.products,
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
    Ok(report(
        product,
        "check",
        1,
        "domain-refusal",
        json!({"diagnostics": [{
            "severity": "error", "code": "owner.finding", "path": "/private",
            "message": "private-owner-finding", "suggestedAction": "Correct it.",
        }]}),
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
  either: {{actorKind: human, accessProfiles: {{breg: [clerk]}}}}
  neither: {{actorKind: human, accessProfiles: {{breg: [absent]}}}}
  sender: {{actorKind: service, accessProfiles: {{notifications: [absent]}}}}
  starter: {{actorKind: service, accessProfiles: {{steps: [anything], breg-mcp: [reader]}}}}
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
                "/roles/neither/accessProfiles/breg"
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
        BTreeSet::from(["breg-mcp".to_owned(), "steps".to_owned()])
    );
}

#[test]
fn a_role_is_not_refused_over_a_project_that_could_not_be_read() {
    let mut service = Service::new(&format!(
        "{TWO_REGISTERS}roles:\n  any: {{actorKind: human, accessProfiles: {{breg: [absent]}}}}\n"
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
    }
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
