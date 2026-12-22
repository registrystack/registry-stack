// SPDX-License-Identifier: Apache-2.0
//! Exercise the same publisher examples against both local report contracts.
use registry_coordinator::{
    definition::{Definition, Step},
    external_http::ExternalHttpConnection,
    protocol::CallOutcome,
    runtime::RuntimeConfig,
    scenarios::{self, Scenario, Wait},
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

fn project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/lab-handover")
        .canonicalize()
        .unwrap()
}

const RELEASE: &str = "packs/example-seed-network/seed-lab/1.0.0";
const PROVIDERS: [(&str, i64); 2] = [("national", 3), ("district", 2)];

fn fixture(provider: &str) -> Scenario {
    scenarios::load(&project().join(format!("fixtures/{provider}.yaml")))
        .unwrap()
        .cases
        .remove(0)
}

#[test]
fn the_same_release_uses_distinct_sources_and_wait_limits() {
    let definition = Definition::load(&project()).unwrap();
    RuntimeConfig::load(&project().join("runtime.yaml"))
        .unwrap()
        .validate_workflow(&definition.workflow)
        .unwrap();
    let explain = definition.explain().unwrap();
    let steps = &explain["presentation"]["steps"];
    let pin = &steps["read-national"]["procedure"]["group"]["pack"];
    assert_eq!(pin["activity"], "check-laboratory");
    for file in ["pack.yaml", "cases.yaml", "laboratory.bpmn"] {
        let member = PathBuf::from(RELEASE).join(file);
        assert_eq!(
            fs::read(project().join(&member)).unwrap(),
            fs::read(project().join("../seed-certification").join(&member)).unwrap(),
            "{file}"
        );
    }
    for (provider, days) in PROVIDERS {
        let read = format!("read-{provider}");
        let group = &steps[&read]["procedure"]["group"];
        assert_eq!(group["pack"], *pin);
        assert_eq!(group["outputs"]["passed-tests"]["onExit"], "satisfactory");
        let Step::Call { call, .. } = &definition.workflow.steps[&read] else {
            panic!("missing {read}")
        };
        assert_eq!(call.connection, provider);
        let Step::WaitFor {
            timeout_seconds,
            wait_for,
            ..
        } = &definition.workflow.steps[&format!("await-{provider}")]
        else {
            panic!("missing wait")
        };
        assert_eq!(wait_for.step, read);
        assert_eq!(timeout_seconds.map(i64::from), Some(days * 86400));
        let case = fixture(provider);
        let outputs = BTreeMap::from([(
            "await-assignment".into(),
            json!({"state":"complete", "result":{"finding":"assigned","lot":"selected","assignment":"private"}}),
        )]);
        assert_eq!(
            definition.evaluate(&read, &case.input, &outputs).unwrap(),
            json!({"path":"seed/reports","query":{"application":"seed-21","revision":"rev-3","report":"laboratory","lot":"selected"}})
        );
    }
}

#[tokio::test]
async fn both_laboratories_receive_only_the_four_report_selectors() {
    let definition = Definition::load(&project()).unwrap();
    let runtime = RuntimeConfig::load(&project().join("runtime.yaml")).unwrap();
    for (provider, category) in [("national", "original"), ("district", "renewal")] {
        let case = fixture(provider);
        let observation = |step: &str| {
            let Wait::Observations { responses } = &case.waits[step] else {
                panic!("expected observations for {step}")
            };
            &responses[0]
        };
        let command = definition
            .evaluate("read-assignment", &case.input, &BTreeMap::new())
            .unwrap();
        let assignment = definition
            .evaluate_function(
                "observe-assignment",
                &json!({"command":command,"response":observation("await-assignment")}),
                true,
            )
            .unwrap();
        let outputs = BTreeMap::from([("await-assignment".into(), assignment)]);
        let selected = definition
            .evaluate("select-lab", &case.input, &outputs)
            .unwrap();
        assert_eq!(selected, category);
        let Step::Choose { cases, .. } = &definition.workflow.steps["select-lab"] else {
            panic!("expected a laboratory selection")
        };
        let read = &cases[category];
        let Step::Call { call, .. } = &definition.workflow.steps[read] else {
            panic!("expected {read}")
        };
        assert_eq!(call.connection, provider);
        let mut config = runtime.connections[&call.connection]
            .external_http()
            .unwrap()
            .clone();
        let server = MockServer::start().await;
        config.base_url = server.uri().parse().unwrap();
        let client = ExternalHttpConnection::new(&config, None).unwrap();
        let query = definition.evaluate(read, &case.input, &outputs).unwrap();
        for field in ["assignment", "visit", "category"] {
            let mut extra = query.clone();
            extra["query"][field] = json!("hidden");
            assert!(matches!(client.get(&extra, false).await,
                CallOutcome::Refused { code } if code == "external-invalid-command"));
        }

        let expected = observation(&format!("await-{provider}"));
        Mock::given(method("GET"))
            .and(path("/seed/reports"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&expected["body"]))
            .expect(1)
            .mount(&server)
            .await;
        assert!(matches!(client.get(&query, false).await,
            CallOutcome::Success(value) if value == *expected));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert!(request.body.is_empty());
        assert!(!request.headers.contains_key("authorization"));
        let mut pairs = request.url.query_pairs().into_owned().collect::<Vec<_>>();
        pairs.sort_unstable();
        assert_eq!(
            pairs,
            [
                ("application", "seed-21"),
                ("lot", "lot-8"),
                ("report", "laboratory"),
                ("revision", "rev-3"),
            ]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
        );
    }
}

// Only the district laboratory uses single-letter codes. Leave omitted tests absent.
fn response(provider: &str, subject: &Value, example: &Value) -> Value {
    let mut body = example["observation"].clone();
    if body["state"] == "unavailable" {
        return json!({"status":503, "body":{}});
    }
    for field in ["application", "revision", "report"] {
        if body.get(field).is_none() {
            body[field] = subject[field].clone();
        }
    }
    if body["state"] == "recorded" {
        // Simulate the source of the report, independently of the four
        // selectors sent in the application query.
        let visit = example.get("fromVisit").unwrap_or(&subject["visit"]);
        body["visit"] = json!(format!("visit-{visit}"));
    }
    if provider == "district" {
        for field in ["cleaning", "germination"] {
            if let Some(value) = body.get_mut(field) {
                *value = match value.as_str().unwrap() {
                    "passed" => json!("P"),
                    "failed" => json!("F"),
                    other => panic!("unknown result {other}"),
                };
            }
        }
    }
    json!({"status":200, "body":body})
}

fn assert_rejected(definition: &Definition, case: &Scenario, wait: &str, name: &str) {
    assert_rejected_at(definition, case, wait, name, 0);
}

fn assert_rejected_at(
    definition: &Definition,
    case: &Scenario,
    wait: &str,
    name: &str,
    index: usize,
) {
    let Err(error) = scenarios::run(definition, case) else {
        panic!("{name} accepted an invalid report")
    };
    assert_eq!(error.code, "scenario.wait-observation", "{name}: {error}");
    assert!(
        error
            .field
            .as_deref()
            .unwrap()
            .starts_with(&format!("/waits/{wait}/responses/{index}")),
        "{name}: {error}"
    );
}

#[test]
fn every_shared_case_runs_through_each_providers_interpreter() {
    let definition = Definition::load(&project()).unwrap();
    let explain = definition.explain().unwrap();
    let bytes = fs::read(project().join(RELEASE).join("cases.yaml")).unwrap();
    let pack = registry_platform_yaml::Reader::new("cases.yaml")
        .scan(&bytes)
        .unwrap()
        .unwrap()
        .to_json_value();
    let examples = pack["cases"].as_array().unwrap();
    assert_eq!(examples.len(), 12);
    for (provider, days) in PROVIDERS {
        let wait = format!("await-{provider}");
        let group =
            &explain["presentation"]["steps"][format!("read-{provider}")]["procedure"]["group"];
        for example in examples {
            let mut case = fixture(provider);
            let name = format!("{provider}/{}", example["id"]);
            let mut responses = vec![response(provider, &pack["subject"], example)];
            let final_read = example["at"] == "final-read";
            let observation = if final_read {
                let pending = examples
                    .iter()
                    .find(|e| e["observation"]["state"] == "pending")
                    .expect("the shared pending report");
                responses.insert(0, response(provider, &pack["subject"], pending));
                Wait::TimedObservations {
                    final_read_at: case.admitted_at + chrono::Duration::days(days),
                    responses,
                }
            } else {
                Wait::Observations { responses }
            };
            case.waits.insert(wait.clone(), observation);
            let expect = &example["expect"];
            if let Some(issue) = expect["issue"].as_str() {
                // The publisher's old report carries both old references.
                // Independent mutations below change just one at a time.
                if issue == "different-visit" {
                    assert_eq!(example["fromVisit"], 1);
                    assert_eq!(pack["subject"]["visit"], 2);
                    assert_ne!(
                        example["observation"]["assignment"],
                        pack["subject"]["assignment"]
                    );
                }
                assert_rejected_at(&definition, &case, &wait, &name, usize::from(final_read));
                continue;
            }
            let exit = expect["exit"].as_str().unwrap();
            let path = &mut case.expect.path;
            path.truncate(path.iter().position(|s| s == &wait).unwrap() + 1);
            if exit != "expired" {
                path.push(format!("{provider}-state"));
                if exit != "withheld" {
                    path.push(format!("{provider}-finding"));
                }
            }
            path.push(format!("{provider}-{exit}"));
            case.expect.outcome = Some(exit.into());
            let report =
                scenarios::run(&definition, &case).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(report.outcome.as_deref(), Some(exit), "{name}");
            let available: Vec<_> = group["outputs"]
                .as_object()
                .unwrap()
                .iter()
                .filter(|(_, output)| output["onExit"] == exit)
                .map(|(key, _)| key)
                .collect();
            assert_eq!(
                json!(available),
                expect
                    .get("available")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                "{name}"
            );
            assert_eq!(
                report.elapsed_seconds,
                if final_read { days * 86400 } else { 0 },
                "{name}"
            );
            assert_eq!(report.call_attempts.len(), 2, "{name}");
            assert_eq!(
                report.call_attempts[&format!("read-{provider}")],
                1,
                "{name}"
            );
            assert_eq!(report.output, Some(Value::Null), "{name}");
            assert_eq!(report.follow_up.as_deref(), Some("certification"), "{name}");
        }
    }
}

#[test]
fn neither_lab_can_substitute_a_subject_assignment_or_result_encoding() {
    let definition = Definition::load(&project()).unwrap();
    for (provider, _) in PROVIDERS {
        let read = format!("read-{provider}");
        let checks = &definition.workflow.observation_checks[&read];
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].producer, "await-assignment");
        assert_eq!(checks[0].output_path, "/result/assignment");
        assert_eq!(checks[0].response_path, "/body/assignment");
        assert_eq!(checks[1].producer, "await-assignment");
        assert_eq!(checks[1].output_path, "/result/visit");
        assert_eq!(checks[1].response_path, "/body/visit");
        let other_code = if provider == "national" {
            "P"
        } else {
            "passed"
        };
        for (field, replacement) in [
            ("application", Some("seed-22")),
            ("revision", Some("rev-4")),
            ("lot", Some("lot-9")),
            ("report", Some("assignment")),
            ("assignment", Some("assignment-7")),
            ("assignment", None),
            ("visit", Some("visit-1")),
            ("visit", None),
            ("cleaning", None),
            ("germination", None),
            ("cleaning", Some(other_code)),
            ("germination", Some(other_code)),
        ] {
            let mut case = fixture(provider);
            let wait = format!("await-{provider}");
            let Wait::Observations { responses } = case.waits.get_mut(&wait).unwrap() else {
                panic!("missing {wait}")
            };
            let body = responses[0]["body"].as_object_mut().unwrap();
            assert!(body.remove(field).is_some());
            if let Some(value) = replacement {
                body.insert(field.into(), json!(value));
            }
            assert_rejected(&definition, &case, &wait, &format!("{provider}/{field}"));
        }
    }
}

#[test]
fn offline_fixtures_cover_both_routes() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "test"])
        .arg(project())
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "{report}");
    assert_eq!(report["ok"], true);
    assert_eq!(report["diagnostics"], json!([]));
    for (provider, _) in PROVIDERS {
        let result = report["fixtures"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == provider)
            .unwrap();
        assert_eq!(result["outcome"], "satisfactory");
        assert_eq!(result["followUp"], "certification");
        assert_eq!(result["path"][5], format!("read-{provider}"));
    }
}

#[test]
fn a_matching_assignment_does_not_prove_the_visit() {
    for (provider, name) in [
        ("national", "national"),
        ("district", "district"),
        ("national", "national-expired"),
        ("district", "district-expired"),
        ("national", "national-withheld"),
        ("laboratory", "certified"),
        ("laboratory", "pending-laboratory"),
    ] {
        let root = if provider == "laboratory" {
            project().with_file_name("seed-certification")
        } else {
            project()
        };
        let definition = Definition::load(&root).unwrap();
        let mut case = scenarios::load(&root.join(format!("fixtures/{name}.yaml")))
            .unwrap()
            .cases
            .remove(0);
        let wait = format!("await-{provider}");
        let responses = match case.waits.get_mut(&wait).unwrap() {
            Wait::Observations { responses } | Wait::TimedObservations { responses, .. } => {
                responses
            }
            _ => panic!("missing observations"),
        };
        let body = &mut responses[0]["body"];
        body["assignment"] = json!("assignment-8");
        body["visit"] = json!("visit-1");
        assert_rejected(&definition, &case, &wait, name);
    }
}

#[test]
fn private_visit_evidence_cannot_be_missing_or_invented() {
    let definition = Definition::load(&project()).unwrap();
    let mut case = fixture("national");
    let Wait::Observations { responses } = case.waits.get_mut("await-national").unwrap() else {
        unreachable!()
    };
    responses[0]["body"]
        .as_object_mut()
        .unwrap()
        .remove("visit");
    assert_rejected(&definition, &case, "await-national", "missing visit");

    let copy = tempfile::tempdir().unwrap();
    let root = copy.path();
    fs::create_dir_all(root.join(RELEASE)).unwrap();
    for file in ["pack.yaml", "cases.yaml", "laboratory.bpmn"] {
        let file = PathBuf::from(RELEASE).join(file);
        fs::copy(project().join(&file), root.join(&file)).unwrap();
    }
    for file in ["workflow.yaml", "procedure.bpmn"] {
        fs::copy(project().join(file), root.join(file)).unwrap();
    }
    let source = fs::read_to_string(project().join("functions.rhai")).unwrap();
    let changed = source.replace("visit: body.visit", "visit: \"visit-2\"");
    assert_ne!(source, changed);
    fs::write(root.join("functions.rhai"), changed).unwrap();
    let altered = Definition::load(root).unwrap();
    let mut case = fixture("district");
    let Wait::Observations { responses } = case.waits.get_mut("await-assignment").unwrap() else {
        unreachable!()
    };
    responses[0]["body"]["visit"] = json!("visit-1");
    assert_rejected(&altered, &case, "await-assignment", "invented visit");

    let yaml = fs::read_to_string(root.join("workflow.yaml")).unwrap();
    for block in ["assignment-response", "district-response"] {
        let (head, tail) = yaml.split_once(&format!("  {block}:")).unwrap();
        let changed = tail.replacen("visit: {type: string", "other: {type: string", 1);
        fs::write(
            root.join("workflow.yaml"),
            format!("{head}  {block}:{changed}"),
        )
        .unwrap();
        let problem = Definition::load(root)
            .err()
            .expect("missing visit contract");
        assert!(problem.code.ends_with("procedure.activity"), "{problem}");
        assert!(problem.message.contains("visit"), "{problem}");
    }
}
