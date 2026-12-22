// SPDX-License-Identifier: Apache-2.0
//! The district owns the selection. The authority sees only the public journey.
use registry_coordinator::{
    definition::{Definition, Step},
    external_http::ExternalHttpConnection,
    protocol::CallOutcome,
    runtime::RuntimeConfig,
    scenarios::{self, Reply, Scenario, Wait},
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf, process::Command};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

fn project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/school-transport")
        .canonicalize()
        .unwrap()
}

#[test]
fn the_empty_procedure_can_be_checked_before_the_first_activity_is_added() {
    let prepared = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/school-transport-start")
        .canonicalize()
        .unwrap();
    let definition = Definition::load(&prepared).expect("load the prepared project");
    assert_eq!(definition.workflow.start, "ready");
    assert_eq!(definition.workflow.steps.len(), 1);
    assert!(matches!(
        definition.workflow.steps["ready"],
        Step::Finish { .. }
    ));
    let full = Definition::load(&project()).unwrap();
    let contracts = |def: &Definition| serde_json::to_value(&def.workflow.operations).unwrap();
    assert_eq!(contracts(&definition), contracts(&full));
    assert_eq!(
        fs::read(prepared.join("functions.rhai")).unwrap(),
        fs::read(project().join("functions.rhai")).unwrap()
    );
}

fn fixture(name: &str) -> Scenario {
    scenarios::load(&project().join(format!("fixtures/{name}.yaml")))
        .unwrap()
        .cases
        .remove(0)
}

#[test]
fn only_the_selected_journey_goes_to_the_authority() {
    let definition = Definition::load(&project()).unwrap();
    for (name, revision, route, outcome, office) in [
        ("served", "3", "R4", "seat-review", "placements"),
        ("conditional", "4", "R9", "access-review", "accessibility"),
    ] {
        let case = fixture(name);
        let input = case.start_input(&definition).unwrap();
        let Reply::Success { success } = &case.replies["read-selection"][0] else {
            panic!("expected a private register response")
        };
        assert_eq!(success["body"]["revision"], revision);
        assert_eq!(
            definition
                .evaluate("read-selection", &input, &BTreeMap::new())
                .unwrap(),
            json!({"path":"applications/selection","query":{"application":"application-21"}})
        );
        let outputs = BTreeMap::from([("read-selection".into(), success.clone())]);
        assert_eq!(
            definition
                .evaluate("read-assessment", &input, &outputs)
                .unwrap(),
            json!({"path":"stops/assessment","query":{"route":route,"stop":"S2","planRevision":"7"}})
        );
        let report = scenarios::run(&definition, &case).unwrap();
        assert_eq!(report.outcome.as_deref(), Some(outcome));
        assert_eq!(report.follow_up.as_deref(), Some(office));
        assert_eq!(report.call_attempts.len(), 2);
        assert_eq!(report.output, Some(Value::Null));
    }
}

#[test]
fn another_applications_selection_cannot_start_the_public_lookup() {
    let definition = Definition::load(&project()).unwrap();
    for name in ["served", "incomplete"] {
        let mut case = fixture(name);
        case.input["application"] = json!("another-application");
        let error = scenarios::run(&definition, &case)
            .err()
            .expect("wrong application");
        assert_eq!(error.code, "transform.execution", "{error}");
    }
}

#[tokio::test]
async fn the_public_get_excludes_private_fields_and_district_authority() {
    let definition = Definition::load(&project()).unwrap();
    let runtime = RuntimeConfig::load(&project().join("runtime.yaml")).unwrap();
    runtime.validate_workflow(&definition.workflow).unwrap();
    let connection = |step: &str| {
        let Step::Call { call, .. } = &definition.workflow.steps[step] else {
            panic!("expected a read")
        };
        runtime.connections[&call.connection]
            .external_http()
            .unwrap()
    };
    assert!(connection("read-selection").authorization.is_some());
    let mut public = connection("read-assessment").clone();
    let server = MockServer::start().await;
    public.base_url = server.uri().parse().unwrap();
    let client = ExternalHttpConnection::new(&public, None).unwrap();
    let case = fixture("conditional");
    let input = case.start_input(&definition).unwrap();
    let Reply::Success { success } = &case.replies["read-selection"][0] else {
        panic!("expected a private register response")
    };
    let outputs = BTreeMap::from([("read-selection".into(), success.clone())]);
    let mut query = definition
        .evaluate("read-assessment", &input, &outputs)
        .unwrap();
    Mock::given(method("GET"))
        .and(path("/stops/assessment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "route":"R9","stop":"S2","planRevision":"7","state":"conditional"
        })))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        client.get(&query, false).await,
        CallOutcome::Success(_)
    ));
    query["query"]["application"] = input["application"].clone();
    assert!(matches!(
        client.get(&query, false).await,
        CallOutcome::Refused { .. }
    ));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.url.query_pairs().count(), 3);
    assert_eq!(
        request
            .url
            .query_pairs()
            .into_owned()
            .collect::<BTreeMap<_, _>>(),
        BTreeMap::from([
            ("route".into(), "R9".into()),
            ("stop".into(), "S2".into()),
            ("planRevision".into(), "7".into())
        ])
    );
    assert!(request.body.is_empty());
    assert!(!request.headers.contains_key("authorization"));
}

#[test]
fn a_different_journey_cannot_settle_a_finding_or_a_withheld_report() {
    let definition = Definition::load(&project()).unwrap();
    for (field, value) in [("route", "R4"), ("stop", "S3"), ("planRevision", "6")] {
        for name in ["conditional", "withheld"] {
            let mut case = fixture(name);
            let Wait::Observations { responses, .. } =
                case.waits.get_mut("await-assessment").unwrap()
            else {
                panic!("expected a published assessment")
            };
            let body = &mut responses.last_mut().unwrap()["body"];
            body[field] = json!(value);
            if name == "conditional" {
                body["state"] = json!("served");
            }
            let error = scenarios::run(&definition, &case)
                .err()
                .expect("wrong observation");
            assert!(error.code.ends_with("wait-observation"), "{field}: {error}");
        }
    }
}

#[test]
fn a_report_cannot_replace_the_selected_route_with_a_literal() {
    let draft = tempfile::tempdir().unwrap();
    for file in ["functions.rhai", "procedure.bpmn"] {
        std::fs::copy(project().join(file), draft.path().join(file)).unwrap();
    }
    let source = std::fs::read_to_string(project().join("workflow.yaml")).unwrap();
    let changed = source.replace(
        "{type: step, step: read-selection, path: /body/journey/route}",
        "{type: literal, value: R4}",
    );
    assert_ne!(source, changed);
    std::fs::write(draft.path().join("workflow.yaml"), changed).unwrap();
    let error = Definition::load(draft.path()).err().expect("unbound route");
    assert_eq!(error.code, "coordinator.procedure.activity", "{error}");
    assert_eq!(
        error.field.as_deref(),
        Some("/workflow/activities/assessment")
    );
}

#[test]
fn publication_at_the_final_check_counts_but_pending_does_not_establish_a_finding() {
    let definition = Definition::load(&project()).unwrap();
    let mut case = fixture("pending");
    let Wait::Observations { responses, .. } = case.waits.get_mut("await-assessment").unwrap()
    else {
        panic!("expected observations through the final check")
    };
    assert_eq!(responses.len(), 5);
    responses[4]["body"]["state"] = json!("conditional");
    case.expect = fixture("conditional").expect;
    case.expect.elapsed_seconds = Some(86_400);
    let report = scenarios::run(&definition, &case).unwrap();
    assert_eq!(report.outcome.as_deref(), Some("access-review"));
}

#[test]
fn each_handover_and_unavailable_read_has_its_own_result() {
    let definition = Definition::load(&project()).unwrap();
    assert_eq!(
        definition
            .workflow
            .deadline_follow_up
            .as_ref()
            .unwrap()
            .office,
        "transport"
    );
    for (name, outcome) in [
        ("incomplete", Some("selection-incomplete")),
        ("unserved", Some("unserved")),
        ("withheld", Some("withheld")),
        ("pending", Some("outstanding")),
        ("unavailable", None),
    ] {
        let case = fixture(name);
        let report = scenarios::run(&definition, &case).unwrap();
        assert_eq!(report.outcome.as_deref(), outcome);
        assert_eq!(report.follow_up.as_deref(), Some("transport"));
        match name {
            "incomplete" => assert!(!report.call_attempts.contains_key("read-assessment")),
            "pending" => assert_eq!(report.elapsed_seconds, 86_400),
            "unavailable" => assert_eq!(report.state, "retryable"),
            _ => {}
        }
    }
}

#[test]
fn the_native_project_checks_tests_and_packages_offline() {
    let output = tempfile::tempdir().unwrap();
    let package = output.path().join("package");
    for command in ["check", "test", "package"] {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
        cli.args(["--format", "json", command]).arg(project());
        if command == "check" {
            cli.arg("--explain");
        } else if command == "package" {
            cli.arg("--output").arg(&package);
        }
        let result = cli.output().unwrap();
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(result.status.success(), "{command}: {report}");
        if command == "check" {
            let cases = report["procedureCases"].as_array().unwrap();
            let example = cases
                .iter()
                .find(|case| case["name"] == "conditional")
                .unwrap();
            assert_eq!(example["sourceTrigger"], "submitted");
            assert!(!example.to_string().contains("application-21"));
            assert_eq!(
                report["presentation"]["eventTriggers"]["submitted"]["label"],
                "Application submitted"
            );
            let steps = &report["presentation"]["steps"];
            let check = &steps["read-assessment"]["procedure"]["group"];
            assert_eq!(check["kind"], "check-report");
            assert_eq!(
                check["elements"],
                json!([
                    "read-assessment",
                    "await-assessment",
                    "release-state",
                    "finding"
                ])
            );
            assert_eq!(
                steps["seat-review"]["procedure"]["handoverOwner"],
                "Placements"
            );
            assert_eq!(
                steps["access-review"]["procedure"]["handoverOwner"],
                "Accessibility"
            );
        }
    }
    assert!(package.is_dir());
}
