// SPDX-License-Identifier: Apache-2.0
//! Facts that an editor shows beside a draft, so that it never has to make
//! words of an identifier or try a case to learn a rule.
use super::{officer_decision as permits, order::laboratory, *};

fn activity<'a>(report: &'a Value, id: &str) -> &'a Value {
    let mut all = report["activities"].as_array().unwrap().iter();
    all.find(|activity| activity["id"] == id).unwrap()
}

fn point<'a>(report: &'a Value, from: &str, exit: &str) -> &'a Value {
    let mut all = report["points"].as_array().unwrap().iter();
    all.find(|point| point["from"] == from && point["exit"] == exit)
        .unwrap()
}

fn covering(report: &Value, step: &str) -> Value {
    let mut all = report["requiredCases"].as_array().unwrap().iter();
    let case = all.find(|case| case["step"] == step).unwrap();
    case["coveredBy"].clone()
}

#[test]
fn an_input_with_several_sources_is_a_problem_before_a_case_is_tried() {
    let temp = installation();
    let root = temp.path();
    let mut edit = json!({"start":"district.submitted","placements":[
        {"id":"work-1","offer":"district.selection","from":"start","exit":"next"},
        {"id":"work-2","offer":"district.selection","from":"work-1","exit":"selected"},
        {"id":"work-3","offer":"district.assessment","from":"work-2","exit":"selected",
            "waitSeconds":86400}
    ],"limitSeconds":2_592_000,"endings":[]});
    let results = [
        ("work-1", "incomplete"),
        ("work-2", "incomplete"),
        ("work-3", "served"),
        ("work-3", "conditional"),
        ("work-3", "unserved"),
        ("work-3", "withheld"),
        ("work-3", "pending-at-limit"),
    ];
    for (index, (from, exit)) in results.into_iter().enumerate() {
        let ending = json!({"id":format!("end-{}", index + 1),"from":from,
            "exit":exit,"label":format!("Ending {}", index + 1)});
        edit["endings"].as_array_mut().unwrap().push(ending);
    }
    let report = plan(root, &edit, true);
    let choices = |report: &Value| {
        let problems = report["problems"].as_array().unwrap().iter();
        let found = problems.filter(|problem| problem["reason"] == "source-choice");
        found.cloned().collect::<Vec<_>>()
    };
    let found = choices(&report);
    assert_eq!(report["problems"], json!(found), "{report}");
    assert_eq!(found[0]["step"], "work-3");
    assert_eq!(found[0]["path"], "/placements/2");
    assert_eq!(found[0]["roles"], json!(["journey-selection"]));
    let message = found[0]["message"].as_str().unwrap();
    assert!(
        message.ends_with("Choose a source for every input before you try a case."),
        "{message}"
    );
    // It is an unfinished choice, like a result without a destination.
    assert!(report.get("rehearsalBlocker").is_none());
    // Trying a case refuses with the same words.
    save(root, &report);
    fs::write(root.join("fixture.yaml"), "{}").unwrap();
    let refused = run(root, "author", &["--rehearse"], false);
    assert_eq!(refused["diagnostics"][0]["message"], found[0]["message"]);

    edit["placements"][2]["sources"] = json!([{"role":"journey-selection","from":"work-1"}]);
    assert_eq!(choices(&plan(root, &edit, true)), Vec::<Value>::new());
}

#[test]
fn a_case_of_the_draft_counts_beside_the_examples_on_disk() {
    let temp = permits::installation();
    let root = temp.path();
    let examples = permits::examples();
    let mut edit = permits::journey();
    edit["examples"] = json!([examples[0]]);
    let report = plan(root, &edit, true);
    assert_eq!(covering(&report, "end-1"), json!(["approved"]));
    assert!(report.get("otherExamples").is_none());

    // An empty collection hides nothing.
    let collect = |examples: &[Value]| {
        let file = json!({"project":{"id":"permit-review","label":"Decide"},"examples":examples});
        fs::write(root.join("examples.json"), file.to_string()).unwrap();
    };
    collect(&[]);
    let report = plan(root, &edit, true);
    assert_eq!(covering(&report, "end-1"), json!(["approved"]));
    assert!(report.get("otherExamples").is_none());

    // An example that only the file has is counted, and the report says where
    // it is. One that both have is counted once.
    collect(&examples[..2]);
    let report = plan(root, &edit, true);
    assert_eq!(covering(&report, "end-1"), json!(["approved"]));
    assert_eq!(covering(&report, "end-2"), json!(["unpaid"]));
    assert_eq!(
        report["otherExamples"],
        json!({"file":"examples.json","ids":["unpaid"]})
    );

    // A file that cannot be read hides only its own examples.
    fs::write(root.join("examples.json"), "{").unwrap();
    let report = plan(root, &edit, true);
    assert_eq!(covering(&report, "end-1"), json!(["approved"]));
    assert_eq!(covering(&report, "end-2"), json!([]));
}

#[test]
fn everything_an_activity_can_lack_has_a_label() {
    let temp = disposition::installation();
    let root = temp.path();
    let report = plan(root, &disposition::journey(), true);
    let mut seen = 0;
    for point in report["points"].as_array().unwrap() {
        for available in point["available"].as_array().unwrap() {
            let needs = &activity(&report, available["id"].as_str().unwrap())["needs"];
            for lacking in available["missing"].as_array().unwrap() {
                let label = needs[lacking.as_str().unwrap()].as_str();
                assert!(label.is_some_and(|label| label != lacking), "{lacking}");
                seen += 1;
            }
        }
    }
    assert!(seen > 0);
    let needs = &activity(&report, "copies.record-approval")["needs"];
    assert_eq!(needs["copy-request"], "Proposed copy request");
    let decision = needs["decision.approved"].as_str().unwrap();
    assert_eq!(
        decision,
        "The result \"Copy approved\" of \"Decide on the proposed copy request\""
    );
}

#[test]
fn an_activity_that_a_result_cannot_continue_at_is_listed_with_the_reason() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = permits::journey();
    // Leave a result of each activity open.
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["id"] != "end-2" && end["id"] != "end-7");
    let report = plan(root, &edit, true);
    let reasons = &report["unavailableReasons"];
    let unpaid = &point(&report, "work-2", "unpaid")["unavailable"];
    assert_eq!(unpaid, &json!({"earlier":["work-1"],"same":["work-2"]}));
    let pending = &point(&report, "work-1", "pending-at-limit")["unavailable"];
    assert_eq!(
        pending,
        &json!({"open-request":["work-2"],"same":["work-1"]})
    );
    for reason in ["earlier", "same", "open-request"] {
        assert!(reasons[reason].as_str().unwrap().ends_with('.'), "{reason}");
    }
    assert_eq!(reasons.as_object().unwrap().len(), 3);
    // No office of this installation answers questions of an owner.
    assert!(point(&report, "start", "next").get("ask").is_none());
    // Each step is in exactly one of the two lists.
    for point in report["points"].as_array().unwrap() {
        let Some(destinations) = point["destinations"].as_array() else {
            continue;
        };
        if point["from"] == "start" {
            continue;
        }
        let mut steps = destinations
            .iter()
            .map(|step| step["id"].as_str().unwrap())
            .filter(|id| id.starts_with("work-"))
            .collect::<Vec<_>>();
        let unavailable = point["unavailable"].as_object().unwrap();
        for ids in unavailable.values() {
            steps.extend(ids.as_array().unwrap().iter().filter_map(Value::as_str));
        }
        steps.sort_unstable();
        assert_eq!(steps, ["work-1", "work-2"], "{point}");
    }
}

#[test]
fn the_fields_of_a_case_have_their_names_and_limits_beside_them() {
    let temp = permits::installation();
    let report = plan(temp.path(), &permits::journey(), true);
    let about = &report["exampleFields"]["about"];
    assert_eq!(
        about["application"],
        json!({"label":"Application reference","limits":{"minLength":1,"maxLength":64}})
    );
    assert_eq!(
        about["contentDigest"],
        json!({"label":"Content fingerprint","limits":{"pattern":"^sha256:[0-9a-f]{64}$"}})
    );
    let fields = report["exampleFields"]["start"].as_array().unwrap();
    assert_eq!(about.as_object().unwrap().len(), fields.len());
}

#[test]
fn the_fields_of_a_receipt_have_their_names_and_limits_beside_them() {
    let temp = laboratory();
    let root = temp.path();
    let choices = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/starters/laboratory-order/choices.json"),
    )
    .unwrap();
    let report = plan(root, &serde_json::from_str(&choices).unwrap(), true);
    let activities = report["exampleFields"]["activities"].as_array().unwrap();
    let receipts = activities
        .iter()
        .filter_map(|activity| activity["output"]["about"].get("receiptId"))
        .collect::<Vec<_>>();
    assert_eq!(receipts.len(), 1, "{activities:?}");
    assert_eq!(receipts[0]["limits"]["format"], "uuid");
    assert!(receipts[0]["label"].is_string());
}

#[test]
fn each_rule_that_keeps_a_result_from_an_activity_has_its_own_reason() {
    // A service function belongs to one change of the record.
    let temp = service_function::grant_installation();
    let mut edit = service_function::grant_journey();
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["exit"] != "rejected");
    let changed = plan(temp.path(), &edit, true);
    let rejected = &point(&changed, "work-2", "rejected")["unavailable"];
    assert_eq!(rejected["approval"], json!(["work-3"]));
    assert_eq!(rejected["record-change"], json!(["work-4"]));

    // A correction of work-3 would ask work-5 about the other reading again.
    let temp = repeated_checks::installation();
    let mut edit = repeated_checks::journey();
    let sources = json!([{"role": "copy-request", "from": "work-1"}]);
    edit["endings"] = json!([]);
    edit["joins"] = json!([]);
    edit["placements"] = json!([
        edit["placements"][0],
        edit["placements"][1],
        {"id": "work-3", "offer": "copies.decision", "from": "work-2", "exit": "clear",
         "office": "central", "waitSeconds": 86400, "correctionWaitSeconds": 86400,
         "sources": sources},
        {"id": "work-4", "offer": "copies.read-request", "from": "work-2", "exit": "unclear"},
        {"id": "work-5", "offer": "copies.site-question", "from": "work-4", "exit": "next",
         "office": "intake", "waitSeconds": 86400,
         "sources": [{"role": "copy-request", "from": "work-4"}]}
    ]);
    let corrected = plan(temp.path(), &edit, true);
    let answered = &point(&corrected, "work-5", "acceptable")["unavailable"];
    assert_eq!(answered["correction"], json!(["work-3"]));

    // Every reason has its words in the same report.
    for report in [changed, corrected] {
        for point in report["points"].as_array().unwrap() {
            let given = point["unavailable"].as_object();
            for reason in given.into_iter().flat_map(|given| given.keys()) {
                let words = report["unavailableReasons"][reason].as_str();
                assert!(words.is_some_and(|words| words.ends_with('.')), "{reason}");
            }
        }
    }
}
