// SPDX-License-Identifier: Apache-2.0
//! An office decides on the exact submitted version under a reviewed approval
//! policy. The recorded status, never an outcome's name, selects the route.
use super::{plan, run, save, workflow_file};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::Reader;
use serde_json::{json, Value};
use std::{fs, path::Path};

const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
const DECISION: &str = "permits.decision";

pub(super) fn installation() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/officer-decision");
    fs::create_dir_all(dir.path().join("packs/permits")).unwrap();
    for name in [
        "dependencies.yaml",
        "packs/permits/pack.yaml",
        "packs/permits/service.yaml",
    ] {
        fs::copy(source.join(name), dir.path().join(name)).unwrap();
    }
    dir
}

pub(super) fn read_yaml(path: &Path) -> Value {
    Reader::new("test.yaml")
        .scan(&fs::read(path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value()
}

// Install a synthetic variation of the service under its own verified pins.
pub(super) fn vary(root: &Path, edit: impl FnOnce(&mut Value)) {
    let dir = root.join("packs/permits");
    let mut service = read_yaml(&dir.join("service.yaml"));
    edit(&mut service);
    let service = service.to_string();
    let mut pack = read_yaml(&dir.join("pack.yaml"));
    pack["members"]["service.yaml"] = json!(sha256_uri(service.as_bytes()));
    let pack = pack.to_string();
    let mut dependencies = read_yaml(&root.join("dependencies.yaml"));
    dependencies["releases"]["permits"]["digest"] = json!(sha256_uri(pack.as_bytes()));
    fs::write(dir.join("service.yaml"), service).unwrap();
    fs::write(dir.join("pack.yaml"), pack).unwrap();
    fs::write(root.join("dependencies.yaml"), dependencies.to_string()).unwrap();
}

fn ending(id: &str, from: &str, exit: &str, label: &str, office: &str) -> Value {
    json!({"id":id,"from":from,"exit":exit,"label":label,"meaning":super::meaning(exit),
        "followUp":{"office":office,"work":"Follow up the application."}})
}

// Each status has a destination of its own. Approval alone leads to more work.
pub(super) fn journey() -> Value {
    json!({"start":"permits.submitted","limitSeconds":2_592_000,
        "deadlineFollowUp":{"office":"intake","work":"Review the unfinished application."},
        "placements":[
            {"id":"work-1","offer":DECISION,"from":"start","exit":"next",
                "office":"central","waitSeconds":1_209_600},
            {"id":"work-2","offer":"permits.fee","from":"work-1","exit":"approved"}],
        "endings":[
            ending("end-1","work-2","paid","Ready to issue","central"),
            ending("end-2","work-2","unpaid","Fee outstanding","intake"),
            ending("end-3","work-1","rejected","Refused","central"),
            ending("end-4","work-1","changes-requested","Corrections requested","intake"),
            ending("end-5","work-1","cancelled","Request cancelled","intake"),
            ending("end-6","work-1","superseded","Newer version submitted","intake"),
            ending("end-7","work-1","pending-at-limit","No decision in time","coastal")]})
}

pub(super) fn example(id: &str, results: &[&str], end: (&str, &str)) -> Value {
    let shown = [
        json!({"activity":"street-market","location":"harbour-square"}),
        json!({"application":"application-21"}),
    ];
    let reads = results
        .iter()
        .enumerate()
        .map(|(n, result)| json!({"id":format!("work-{}",n+1),"query":shown[n],"result":result}))
        .collect::<Vec<_>>();
    json!({"id":id,
        "start":{"application":"application-21","version":"3","contentDigest":DIGEST,
            "activity":"street-market","location":"harbour-square"},
        "events":{"permits.submitted":{"/subject/recordReference":"application-21",
            "/data/version":"3","/data/contentDigest":DIGEST,
            "/data/activity":"street-market","/data/location":"harbour-square"}},
        "reads":reads,"ending":end.0,"office":end.1})
}

pub(super) fn examples() -> Vec<Value> {
    vec![
        example("approved", &["approved", "paid"], ("end-1", "central")),
        example("unpaid", &["approved", "unpaid"], ("end-2", "intake")),
        example("rejected", &["rejected"], ("end-3", "central")),
        example("changes", &["changes-requested"], ("end-4", "intake")),
        example("cancelled", &["cancelled"], ("end-5", "intake")),
        example("superseded", &["superseded"], ("end-6", "intake")),
        example("undecided", &["pending-at-limit"], ("end-7", "coastal")),
    ]
}

pub(super) fn try_example(root: &Path, input: &Value, success: bool) -> Value {
    fs::write(root.join("example.json"), input.to_string()).unwrap();
    run(root, "author", &["--example"], success)
}

pub(super) fn promote(root: &Path, examples: &[Value], success: bool) -> Value {
    fs::write(
        root.join("examples.json"),
        json!({"project":{"id":"permit-review","label":"Decide on the application"},"examples":examples})
            .to_string(),
    )
    .unwrap();
    run(root, "author", &["--promote", "--deny-warnings"], success)
}

pub(super) fn install(files: &Value) -> tempfile::TempDir {
    let dir = installation();
    fs::create_dir_all(dir.path().join("fixtures")).unwrap();
    for (name, body) in files.as_object().unwrap() {
        fs::write(dir.path().join(name), body.as_str().unwrap()).unwrap();
    }
    dir
}

fn saved() -> Value {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    promote(root, &examples(), true)["files"].clone()
}

// The executable procedure on its own. With the installation beside it, the
// altered project or fixture would be refused before it could run.
pub(super) fn alone(files: &Value) -> tempfile::TempDir {
    let checked = install(files);
    fs::remove_dir_all(checked.path().join("packs")).unwrap();
    fs::remove_file(checked.path().join("dependencies.yaml")).unwrap();
    checked
}

fn recorded(files: &Value, name: &str, edit: &dyn Fn(&mut Value), success: bool) -> Value {
    let checked = alone(files);
    let path = checked.path().join(format!("fixtures/{name}.yaml"));
    let mut fixture = read_yaml(&path);
    edit(&mut fixture["waits"]["wait-work-1"]["value"]);
    fs::write(&path, fixture.to_string()).unwrap();
    run(checked.path(), "test", &[], success)
}

fn activity(report: &Value) -> &Value {
    report["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == DECISION)
        .unwrap()
}

fn message(report: &Value) -> String {
    report["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn action(report: &Value) -> String {
    report["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn an_empty_installation_offers_a_decision_apart_from_a_question() {
    let temp = installation();
    let report = run(temp.path(), "author", &["--draft"], true);
    assert_eq!(report["choices"], json!({"start":null,"placements":[]}));
    let offered = activity(&report);
    assert_eq!(offered["kind"], "ask-for-decision");
    assert_eq!(
        offered["exits"],
        json!([
            "approved",
            "rejected",
            "changes-requested",
            "cancelled",
            "superseded",
            "pending-at-limit"
        ])
    );
    assert_eq!(
        offered["wait"],
        json!({"minimumSeconds":1,"pendingExit":"pending-at-limit"})
    );
    assert!(offered.get("question").is_none() && offered.get("request").is_none());
    let review = &offered["review"];
    assert_eq!(review["purpose"], "approval");
    // A pin says which policy to use, not that the review service holds it.
    assert_eq!(review["policiesVerified"], false);
    assert!(review.get("answers").is_none());
    assert_eq!(
        review["decisions"],
        json!([
            {"exit":"approved","label":"Permit approved"},
            {"exit":"rejected","label":"Permit refused"},
            {"exit":"changes-requested","label":"Corrections requested"}
        ])
    );
    assert_eq!(review["closedExits"], json!(["cancelled", "superseded"]));
    let names = |key: &str| {
        review[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["name"].as_str().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(names("show"), ["activity", "location"]);
    assert_eq!(
        names("alsoSent"),
        [
            "requesterReference",
            "subject.source",
            "subject.type",
            "subject.id",
            "subject.version",
            "subject.digest"
        ]
    );
    assert_eq!(review["offices"][0]["office"], "central");
    assert_eq!(
        review["offices"][0]["policy"]["id"],
        "central-permit-decision"
    );
    assert_eq!(
        review["noDecision"],
        json!({"taskStaysOpen":true,"followUpRequired":true})
    );
    let discovered = run(temp.path(), "author", &[], true);
    assert_eq!(activity(&discovered)["review"], *review);
}

#[test]
fn a_decision_on_the_submitted_version_runs_from_an_empty_start_to_a_reopened_version() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &journey(), true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    // The request is bound to what the event says was submitted, and the
    // office receives the permitted fields of that version and no others.
    let request = &workflow_file(&report)["workflow"]["bindings"]["work-1"]["input"]["fields"];
    let from = |field: &str| json!({"type":"input","path":format!("/{field}")});
    let subject = &request["subject"]["fields"];
    assert_eq!(subject["id"], from("application"));
    assert_eq!(subject["version"], from("version"));
    assert_eq!(subject["digest"], from("contentDigest"));
    assert_eq!(
        request["context"]["fields"]["snapshot"]["fields"],
        json!({"activity":from("activity"),"location":from("location")})
    );
    assert_eq!(request["policy"]["value"]["id"], "central-permit-decision");
    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], report["files"]);
    assert_eq!(reopened["choices"], report["choices"]);

    for input in examples() {
        let tried = try_example(root, &input, true);
        assert_eq!(tried["case"]["outcome"], input["ending"], "{input}");
        assert_eq!(tried["case"]["followUp"], input["office"], "{input}");
    }
    let promoted = promote(root, &examples(), true);
    assert_eq!(
        workflow_file(&promoted)["workflow"]["activities"]["work-1"]["kind"],
        "ask-for-decision"
    );
    let checked = install(&promoted["files"]);
    let root = checked.path();
    super::check_explained_offices(
        root,
        &promoted["files"],
        "work-1",
        ("central", "Central permits"),
        (
            "intake",
            "Applications desk",
            "Review the unfinished application.",
        ),
    );
    let explained = run(root, "check", &["--deny-warnings", "--explain"], true).to_string();
    assert!(explained.contains("ask-for-decision") && !explained.contains("ask-for-answer"));
    let tests = run(root, "test", &[], true);
    assert_eq!(tests["fixtures"].as_array().unwrap().len(), 7, "{tests}");
    let package = root.join("package");
    run(
        root,
        "package",
        &["--output", package.to_str().unwrap()],
        true,
    );
    let revised = run(root, "author", &["--draft"], true);
    let mut expected = report["choices"].clone();
    expected["examples"] = json!(examples());
    assert_eq!(revised["choices"], expected);
    assert_eq!(
        revised["files"]["procedure.bpmn"],
        report["files"]["procedure.bpmn"]
    );

    // Another office brings its own policy into a second version.
    let mut edit = revised["choices"].clone();
    edit["placements"][0]["office"] = json!("coastal");
    let report = plan(root, &edit, true);
    let request = &workflow_file(&report)["workflow"]["bindings"]["work-1"]["input"]["fields"];
    assert_eq!(request["policy"]["value"]["id"], "coastal-permit-decision");
    save(root, &report);
    let second = install(&promote(root, &examples(), true)["files"]);
    let version = run(second.path(), "check", &["--deny-warnings"], true);
    assert_eq!(version["workflowVersion"], "2");
    run(second.path(), "test", &[], true);
    let kept = run(second.path(), "author", &["--draft"], true);
    assert_eq!(kept["choices"]["placements"][0]["office"], "coastal");
}

// A policy names its own outcomes. Only the status says what was decided.
#[test]
fn the_recorded_status_selects_the_route_whatever_the_outcome_is_called() {
    let files = saved();
    let own = [
        ("approved", "refuse"),
        ("rejected", "approved"),
        ("changes", "approved"),
    ];
    for (name, outcome) in own {
        let renamed = |result: &mut Value| result["outcome"] = json!(outcome);
        recorded(&files, name, &renamed, true);
    }
    // The other status ends elsewhere, so the prediction no longer holds.
    let relabelled = |result: &mut Value| result["status"] = json!("rejected");
    recorded(&files, "approved", &relabelled, false);
}

#[test]
fn a_result_for_another_purpose_request_version_or_policy_is_refused() {
    let files = saved();
    let wrong = |edit: &dyn Fn(&mut Value)| recorded(&files, "approved", edit, false);
    // An answer called approved is information and decides nothing.
    let answer = wrong(&|result| {
        result["status"] = json!("answered");
        result["outcome"] = json!("approved");
    });
    assert!(answer.to_string().contains("decision-work-1"), "{answer}");
    wrong(&|result| result["requestId"] = json!("00000000-0000-4000-8000-0000000000ff"));
    wrong(&|result| result["subject"]["version"] = json!("4"));
    wrong(&|result| result["subject"]["digest"] = json!(DIGEST.replace('1', "2")));
    wrong(&|result| result["policy"]["id"] = json!("coastal-permit-decision"));
    wrong(&|result| result["policy"]["version"] = json!("2"));
    // The review protocol allows no information with an approval.
    wrong(&|result| result["result"] = json!({"conditions":"none"}));
}

// The office can still decide after the limit, but this run has moved on.
#[test]
fn a_decision_after_the_limit_does_not_approve() {
    let checked = alone(&saved());
    let root = checked.path();
    let path = root.join("fixtures/approved.yaml");
    let mut fixture = read_yaml(&path);
    let mut decided = |time: &str, elapsed: u32, edit: &dyn Fn(&mut Value)| {
        fixture["waits"]["wait-work-1"]["value"]["completedAt"] = json!(time);
        fixture["expect"]["workflowElapsedSeconds"] = json!(elapsed);
        edit(&mut fixture["expect"]);
        fs::write(&path, fixture.to_string()).unwrap();
        run(root, "test", &[], true)["fixtures"][0]["outcome"].clone()
    };
    assert_eq!(decided("2026-01-14T23:59:59Z", 1_209_599, &|_| {}), "end-1");
    let late = decided("2026-01-15T00:00:01Z", 1_209_600, &|expect| {
        expect["reads"] = json!([]);
        expect["path"] = json!(["work-1", "wait-work-1", "end-7"]);
        expect["outcome"]["value"] = json!("end-7");
        expect["followUp"] = json!("coastal");
    });
    assert_eq!(late, "end-7");
}

#[test]
fn a_decision_needs_an_eligible_office_and_handovers_for_an_open_task() {
    let temp = installation();
    let root = temp.path();
    let blocked = |edit: &dyn Fn(&mut Value)| {
        let mut choices = journey();
        edit(&mut choices);
        plan(root, &choices, true)["rehearsalBlocker"].clone()
    };
    let drop = |value: &mut Value, key: &str| {
        value.as_object_mut().unwrap().remove(key).unwrap();
    };
    assert_eq!(
        blocked(&|c| drop(&mut c["placements"][0], "office")),
        "question-office"
    );
    assert_eq!(
        blocked(&|c| drop(&mut c["endings"][6], "followUp")),
        "question-follow-up"
    );
    assert_eq!(
        blocked(&|c| drop(c, "deadlineFollowUp")),
        "deadline-follow-up"
    );
    assert_eq!(
        blocked(&|c| c["limitSeconds"] = json!(1_209_600)),
        "deadline-conflict"
    );

    // The applications desk is prepared but has no policy for this decision.
    let mut choices = journey();
    choices["placements"][0]["office"] = json!("intake");
    let refused = plan(root, &choices, false);
    assert_eq!(
        message(&refused),
        "This office cannot make the decision at \"Request a decision on the application\"."
    );
    plan(root, &journey(), true);
}

#[test]
fn an_open_decision_offers_only_an_ending() {
    let temp = installation();
    let root = temp.path();
    let mut choices = journey();
    choices["endings"].as_array_mut().unwrap().pop();
    let report = plan(root, &choices, true);
    let point = report["points"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["exit"] == "pending-at-limit")
        .unwrap();
    assert_eq!(point["endingOnly"], true);
    assert_eq!(point["available"], json!([]));
    assert!(point["destinations"]
        .as_array()
        .unwrap()
        .iter()
        .all(|d| d["id"].as_str().unwrap().starts_with("end-")));
    choices["joins"] = json!([{"from":"work-1","exit":"pending-at-limit","to":"work-2"}]);
    let refused = plan(root, &choices, false);
    assert!(message(&refused).contains("still open with the office"));
    assert!(action(&refused).contains("no decision in time"));

    let visited = |exit: &str| format!("{DECISION}={exit}");
    let after = |exit: &str| {
        let args = ["--start", "permits.submitted", "--after", &visited(exit)];
        run(root, "author", &args, true)
    };
    assert_eq!(after("pending-at-limit")["endingOnly"], true);
    assert_eq!(after("pending-at-limit")["activities"], json!([]));
    assert!(after("approved").get("endingOnly").is_none());
}

// Results that need the same follow-up can still share it.
#[test]
fn results_without_an_approval_can_share_one_ending() {
    let temp = installation();
    let root = temp.path();
    let mut choices = journey();
    choices["endings"]
        .as_array_mut()
        .unwrap()
        .retain(|end| !matches!(end["exit"].as_str(), Some("cancelled" | "superseded")));
    choices["joins"] = json!([
        {"from":"work-1","exit":"cancelled","to":"end-4"},
        {"from":"work-1","exit":"superseded","to":"end-4"}]);
    let report = plan(root, &choices, true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    save(root, &report);
    let mut inputs = examples();
    for input in &mut inputs {
        if matches!(input["id"].as_str(), Some("cancelled" | "superseded")) {
            input["ending"] = json!("end-4");
        }
    }
    let checked = install(&promote(root, &inputs, true)["files"]);
    run(checked.path(), "test", &[], true);
    let opened = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(opened["choices"]["joins"], report["choices"]["joins"]);
    assert_eq!(opened["choices"]["examples"], json!(inputs));
}

#[test]
fn a_prediction_must_agree_with_the_request_and_the_decision() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut input = examples()[0].clone();
        edit(&mut input);
        try_example(root, &input, false)
    };
    let shown = refused(&|e| e["reads"][0]["query"]["location"] = json!("old-town"));
    assert_eq!(shown["diagnostics"][0]["path"], "/expect/reads/0");
    refused(&|e| e["reads"][0]["result"] = json!("answered"));
    refused(&|e| e["reads"][0]["result"] = json!("grant"));
    refused(&|e| e["reads"][0]["result"] = json!("rejected"));
    refused(&|e| e["reads"][0]["output"] = json!({"conditions":"none"}));
    refused(&|e| e["reads"][0]["query"]["application"] = json!("application-21"));
    refused(&|e| e["ending"] = json!("end-3"));
    try_example(root, &examples()[0], true);
}

// Only the approval purpose settles with these statuses, and an approval
// policy always declares an approval.
#[test]
fn a_service_cannot_offer_a_decision_its_policies_do_not_record() {
    let refused = |why: &str, edit: &dyn Fn(&mut Value)| {
        let temp = installation();
        vary(temp.path(), edit);
        let report = run(temp.path(), "author", &["--draft"], false);
        assert!(message(&report).contains(why), "{report}");
        report["diagnostics"][0]["path"].clone()
    };
    let drop = |value: &mut Value, key: &str| value.as_object_mut().unwrap().remove(key).unwrap();
    let label = json!({"label":"Another result"});
    for status in ["answered", "cancelled", "grant"] {
        refused("expected one of `approved`", &|s| {
            s["offers"]["decision"]["review"]["decisions"][status] = label.clone();
        });
    }
    refused("Declare approved among the decisions", &|s| {
        drop(
            &mut s["offers"]["decision"]["review"]["decisions"],
            "approved",
        );
    });
    refused("between one and 64 offices", &|s| {
        s["offers"]["decision"]["review"]["offices"] = json!({});
    });
    let contract = "Give ask-for-answer a question and ask-for-decision a review";
    refused(contract, &|s| {
        s["offers"]["decision"]["kind"] = json!("ask-for-answer")
    });
    refused(contract, &|s| {
        let mut question = drop(&mut s["offers"]["decision"], "review");
        question["answers"] = drop(&mut question, "decisions");
        s["offers"]["decision"]["question"] = question;
    });
    refused("A read needs an external GET", &|s| {
        s["offers"]["decision"]["kind"] = json!("action");
    });
    refused("through a review request", &|s| {
        s["offers"]["decision"]["operation"] = json!("read-fee");
    });
    refused("Remove expose from the decision", &|s| {
        s["offers"]["decision"]["expose"] =
            json!({"onExit":"approved","path":"/result","produces":"submitted-application"});
    });
    refused("lowercase SHA-256 digest", &|s| {
        s["offers"]["decision"]["review"]["subject"]["digestFrom"]["field"] = json!("version");
    });
    refused("required string fields of an input role", &|s| {
        s["offers"]["decision"]["review"]["show"]["phone"] =
            json!({"slot":"application","field":"phone"});
    });
    refused(
        "Offices central and coastal work under the same policy",
        &|s| {
            let offices = &mut s["offers"]["decision"]["review"]["offices"];
            offices["coastal"] = offices["central"].clone();
        },
    );
    let unknown = refused("The review names office harbour", &|s| {
        let offices = &mut s["offers"]["decision"]["review"]["offices"];
        offices["harbour"] = drop(offices, "coastal");
    });
    assert_eq!(unknown, "/offers/decision/review/offices/harbour");
}

// Casework gives each policy one purpose, so one pin cannot promise both.
#[test]
fn one_policy_cannot_serve_a_question_and_a_decision() {
    let temp = installation();
    let question = |service: &mut Value, offices: &[&str]| {
        let mut offer = service["offers"]["decision"].clone();
        let contract = offer.as_object_mut().unwrap();
        let mut asked = contract.remove("review").unwrap();
        let fields = asked.as_object_mut().unwrap();
        let answers = fields.remove("decisions").unwrap();
        fields.insert("answers".into(), answers);
        let named = fields["offices"].as_object_mut().unwrap();
        named.retain(|office, _| offices.contains(&office.as_str()));
        contract.insert("question".into(), asked);
        offer["kind"] = json!("ask-for-answer");
        service["offers"]["opinion"] = offer;
    };
    vary(temp.path(), |service| question(service, &["central"]));
    let report = run(temp.path(), "author", &["--draft"], false);
    let refused = message(&report);
    assert!(
        refused.contains("permits.decision") && refused.contains("permits.opinion"),
        "{report}"
    );
    assert!(refused.contains("central-permit-decision"), "{report}");
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/offers/opinion/question/offices/central"
    );

    // A second decision may rely on the same policy, and so may a question
    // that has a policy of its own.
    let shared = installation();
    vary(shared.path(), |service| {
        service["offers"]["renewal"] = service["offers"]["decision"].clone();
        question(service, &["central"]);
        let policy = &mut service["offers"]["opinion"]["question"]["offices"]["central"]["policy"];
        policy["id"] = json!("central-permit-opinion");
        policy["digest"] = json!(format!("sha256:{}", "a".repeat(64)));
    });
    run(shared.path(), "author", &["--draft"], true);
}

// The policy settles what it can record. An activity that leaves out one of
// its statuses would stop the run when an office records it.
#[test]
fn activities_under_one_policy_declare_the_same_statuses() {
    let renewal = |edit: &dyn Fn(&mut Value)| {
        let temp = installation();
        vary(temp.path(), |service| {
            let mut offer = service["offers"]["decision"].clone();
            edit(&mut offer["review"]);
            service["offers"]["renewal"] = offer;
        });
        temp
    };
    let forget = |review: &mut Value| {
        let decisions = review["decisions"].as_object_mut().unwrap();
        decisions.remove("changes-requested").unwrap();
    };
    let incomplete = renewal(&forget);
    let report = run(incomplete.path(), "author", &["--draft"], false);
    for part in [
        "permits.decision",
        "permits.renewal",
        "central-permit-decision",
        "approved, rejected, changes-requested",
    ] {
        assert!(message(&report).contains(part), "{part}: {report}");
    }
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/offers/renewal/review/decisions"
    );

    // Labels are the owner's words, and another policy may settle otherwise.
    for allowed in [
        renewal(&|review| {
            review["decisions"]["approved"]["label"] = json!("Renewal approved");
        }),
        renewal(&|review| {
            forget(review);
            for (n, office) in ["central", "coastal"].into_iter().enumerate() {
                let policy = &mut review["offices"][office]["policy"];
                policy["id"] = json!(format!("{office}-renewal-decision"));
                policy["digest"] = json!(format!("sha256:{:064x}", n + 10));
            }
        }),
    ] {
        run(allowed.path(), "author", &["--draft"], true);
    }
}

// A policy that can only approve or refuse has no route for corrections.
#[test]
fn a_status_the_policies_do_not_declare_has_no_route() {
    let temp = installation();
    let root = temp.path();
    vary(root, |s| {
        let decisions = &mut s["offers"]["decision"]["review"]["decisions"];
        decisions
            .as_object_mut()
            .unwrap()
            .remove("changes-requested");
    });
    let mut choices = journey();
    plan(root, &choices, false);
    choices["endings"].as_array_mut().unwrap().remove(3);
    save(root, &plan(root, &choices, true));
    let mut inputs = examples();
    inputs.remove(3);
    let files = promote(root, &inputs, true)["files"].clone();
    recorded(&files, "rejected", &|_| {}, true);
    let changes = |result: &mut Value| result["status"] = json!("changes-requested");
    recorded(&files, "rejected", &changes, false);
}

const SHAPE: &str = "A decision needs a review request, a wait for its result and a choice by the recorded status, not by the name of an outcome.";

// These projects run as ordinary steps. What is refused is the claim that
// the route follows the recorded decision.
#[test]
fn a_decision_activity_cannot_replace_the_recorded_status() {
    let files = saved();
    let checked = alone(&files);
    let root = checked.path();
    let mut project = read_yaml(&root.join("workflow.yaml"));
    project.as_object_mut().unwrap().remove("authoring");
    let original = fs::read_to_string(root.join("functions.rhai")).unwrap();
    // With examples of approval only, no example shows what is wrong.
    for name in ["rejected", "changes", "cancelled", "superseded"] {
        fs::remove_file(root.join(format!("fixtures/{name}.yaml"))).unwrap();
    }
    let check = |project: &Value, source: &str, success| {
        fs::write(root.join("workflow.yaml"), project.to_string()).unwrap();
        fs::write(root.join("functions.rhai"), source).unwrap();
        run(root, "check", &["--deny-warnings"], success)
    };
    check(&project, &original, true);
    let refuse = |project: &Value, source: &str| {
        let report = check(project, source, false);
        assert_eq!(
            report["diagnostics"].as_array().unwrap().len(),
            1,
            "{report}"
        );
        assert_eq!(message(&report), SHAPE);
        assert_eq!(
            report["diagnostics"][0]["path"],
            "/workflow/activities/work-1"
        );
        let mut plain = project.clone();
        plain["workflow"]["activities"]
            .as_object_mut()
            .unwrap()
            .remove("work-1");
        check(&plain, source, true);
    };
    let body = |body: &str| {
        let start = original.find("fn decision_work_1(").unwrap();
        let end = start + original[start..].find("\n}").unwrap() + 2;
        [&original[..start], body, &original[end..]].concat()
    };
    for source in [
        "fn decision_work_1(args) { \"approved\" }",
        "fn decision_work_1(args) { if args.status == \"rejected\" { \"approved\" } else { args.status } }",
        "// fn decision_work_1(args) { args.status }\nfn decision_work_1(args) { \"approved\" }",
    ] {
        refuse(&project, &body(source));
    }
    // An answer is not a decision, even when the function passes it on.
    let mut answers = project.clone();
    answers["transforms"]["decision-work-1"]["inputs"]["status"]["enum"]
        .as_array_mut()
        .unwrap()
        .push(json!("answered"));
    refuse(&answers, &original);
    // Without a closed list, the function was not tried on every status.
    let mut open = project.clone();
    open["transforms"]["decision-work-1"]["inputs"]["status"] = json!({"type":"string"});
    refuse(&open, &original);
    let mut outcome = project;
    outcome["workflow"]["bindings"]["result-work-1"]["choose"]["inputs"]["status"]["path"] =
        json!("/outcome");
    refuse(&outcome, &original);
}

// Joined results share a destination, so an ending alone does not show that
// the owner has seen where each of them goes.
#[test]
fn a_shared_ending_cannot_reduce_the_minimum_examples_for_distinct_decisions() {
    let temp = installation();
    let root = temp.path();
    // Each decision goes to an office of its own.
    vary(root, |service| {
        let offices = &mut service["offers"]["decision"]["review"]["offices"];
        for number in 2..=13 {
            let mut office = offices["central"].clone();
            office["policy"]["id"] = json!(format!("permit-decision-{number}"));
            offices[format!("office-{number}")] = office;
        }
    });
    let mut dependencies = read_yaml(&root.join("dependencies.yaml"));
    for number in 2..=13 {
        dependencies["workLists"][format!("office-{number}")] =
            json!({"label": format!("Office {number}")});
    }
    fs::write(root.join("dependencies.yaml"), dependencies.to_string()).unwrap();
    let mut choices = journey();
    let fee = choices["placements"].as_array_mut().unwrap().pop().unwrap();
    choices["joins"] = json!([]);
    for number in 2..=13 {
        let mut next = choices["placements"][0].clone();
        let id = format!("work-{}", number + 1);
        next["id"] = json!(id);
        next["from"] = choices["placements"].as_array().unwrap().last().unwrap()["id"].clone();
        next["exit"] = json!("approved");
        next["office"] = json!(format!("office-{number}"));
        choices["placements"].as_array_mut().unwrap().push(next);
        for (exit, end) in [
            ("rejected", 3),
            ("changes-requested", 4),
            ("cancelled", 5),
            ("superseded", 6),
            ("pending-at-limit", 7),
        ] {
            choices["joins"].as_array_mut().unwrap().push(json!({
                "from":id,"exit":exit,"to":format!("end-{end}")
            }));
        }
        if number >= 12 {
            let mut complete = choices.clone();
            let mut fee = fee.clone();
            fee["from"] = json!(id);
            complete["placements"].as_array_mut().unwrap().push(fee);
            let preview = plan(root, &complete, true);
            // Five non-approvals per decision and two results of the final fee check.
            if number == 12 {
                assert!(preview.get("rehearsalBlocker").is_none());
            } else {
                assert_eq!(preview["rehearsalBlocker"], "example-limit");
                // Now two routes share the next decision. Its twelve reviews
                // need 62 examples and the first still has four separate exits.
                complete["endings"][2]["from"] = json!("work-3");
                complete["joins"][0] = json!({"from":"work-1","exit":"rejected","to":"work-3"});
                assert_eq!(
                    plan(root, &complete, true)["rehearsalBlocker"],
                    "example-limit"
                );
            }
        }
    }
}

#[test]
fn a_fee_result_named_procedure_deadline_is_still_a_fee_result() {
    let dir = installation();
    let root = dir.path();
    let rename_fee_result = |service: &mut Value| {
        service["operations"]["read-fee"]["responseSchema"]["properties"]["body"]["properties"]
            ["state"]["enum"][1] = json!("procedure-deadline");
    };
    vary(root, rename_fee_result);
    let mut choices = journey();
    choices["endings"][1]["exit"] = json!("procedure-deadline");
    save(root, &plan(root, &choices, true));
    let mut cases = examples();
    cases[1]["reads"][1]["result"] = json!("procedure-deadline");
    assert_eq!(
        try_example(root, &cases[1], true)["case"]["outcome"],
        "end-2"
    );
    let promoted = promote(root, &cases, true);
    let checked = install(&promoted["files"]);
    let target = checked.path();
    vary(target, rename_fee_result);
    run(target, "test", &[], true);
    assert_eq!(
        run(target, "author", &["--draft"], true)["choices"]["examples"],
        json!(cases)
    );
}

#[test]
fn every_result_of_a_decision_needs_an_example_even_when_routes_join() {
    let temp = installation();
    let root = temp.path();
    let mut choices = journey();
    choices["endings"]
        .as_array_mut()
        .unwrap()
        .retain(|end| !["end-3", "end-4", "end-5", "end-6"].contains(&end["id"].as_str().unwrap()));
    choices["joins"] = json!([
        {"from":"work-1","exit":"rejected","to":"work-2"},
        {"from":"work-1","exit":"changes-requested","to":"end-2"},
        {"from":"work-1","exit":"cancelled","to":"end-2"},
        {"from":"work-1","exit":"superseded","to":"end-2"}
    ]);
    save(root, &plan(root, &choices, true));
    let all = [
        example("approved", &["approved", "paid"], ("end-1", "central")),
        example("rejected", &["rejected", "unpaid"], ("end-2", "intake")),
        example("changes", &["changes-requested"], ("end-2", "intake")),
        example("cancelled", &["cancelled"], ("end-2", "intake")),
        example("superseded", &["superseded"], ("end-2", "intake")),
        example("undecided", &["pending-at-limit"], ("end-7", "coastal")),
    ];
    let mut two = Vec::new();
    for keep in ["approved", "cancelled", "undecided"] {
        two.push(all.iter().find(|e| e["id"] == keep).unwrap().clone());
    }
    // These three reach every ending.
    let report = promote(root, &two, false);
    let missing = message(&report);
    assert!(
        missing.contains("Request a decision on the application")
            && missing.contains(
                r#""Permit refused", "Corrections requested", "Replaced by a newer request""#
            ),
        "{report}"
    );
    assert!(!missing.contains("Cancelled"), "{report}");
    // The values stay beside the words, for a tool that compares them.
    let related = report["diagnostics"][0]["related"].as_array().unwrap();
    let values = related
        .iter()
        .map(|place| place["message"].as_str().unwrap());
    assert_eq!(
        values.collect::<Vec<_>>(),
        ["work-1", "rejected", "changes-requested", "superseded"]
    );
    assert_eq!(report["diagnostics"][0]["path"], "/examples");

    // Every result needs its own example. A wrong one is still a wrong
    // prediction, not a missing result.
    for index in 0..all.len() {
        let mut most = all.to_vec();
        let gone = most.remove(index);
        let report = promote(root, &most, false);
        let result = gone["reads"][0]["result"].as_str().unwrap();
        let related = &report["diagnostics"][0]["related"];
        assert_eq!(related[1]["message"], result, "{report}");
    }
    let mut wrong = all.to_vec();
    wrong[4] = example("superseded", &["superseded"], ("end-1", "central"));
    let report = promote(root, &wrong, false);
    assert!(message(&report).contains("superseded"), "{report}");
    assert_ne!(report["diagnostics"][0]["path"], "/examples");
    promote(root, &all, true);
}

// The review contract lets a status of answered reach any procedure that
// chooses by status. It needs a route, but an answer has approved nothing.
#[test]
fn an_answer_cannot_share_the_route_of_an_approval() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/permit-decision");
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    copy_files(&source, root);
    let mut project = read_yaml(&root.join("workflow.yaml"));
    // Without a consumer of the approval, only the decision itself is checked.
    let activities = project["workflow"]["activities"].as_object_mut().unwrap();
    activities.retain(|id, _| id == "permit-review");
    activities["permit-review"]
        .as_object_mut()
        .unwrap()
        .remove("outputs");
    fs::write(root.join("workflow.yaml"), project.to_string()).unwrap();
    run(root, "check", &[], true);

    let mut diagram = fs::read_to_string(root.join("procedure.bpmn")).unwrap();
    let approved = "<bpmn:incoming>Flow_9</bpmn:incoming>";
    let answered = "<bpmn:incoming>Flow_12</bpmn:incoming>";
    for (from, to) in [
        (answered.to_owned(), String::new()),
        (approved.to_owned(), format!("{approved}{answered}")),
        (
            r#"name="answered" sourceRef="decide" targetRef="not-decided""#.to_owned(),
            r#"name="answered" sourceRef="decide" targetRef="assess""#.to_owned(),
        ),
    ] {
        assert_eq!(diagram.matches(&from).count(), 1, "{from}");
        diagram = diagram.replace(&from, &to);
    }
    fs::write(root.join("procedure.bpmn"), diagram).unwrap();
    let report = run(root, "check", &[], false);
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/workflow/activities/permit-review"
    );
    assert!(message(&report).contains("answered"), "{report}");
}

fn copy_files(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_files(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}
