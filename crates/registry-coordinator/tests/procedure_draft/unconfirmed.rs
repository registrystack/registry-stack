// SPDX-License-Identifier: Apache-2.0
//! A case can leave out what a step sends. The tool answers with what the
//! procedure would send, so that a person can check it. It confirms nothing.
use super::{
    correction, examples as journeys, observations, officer_decision as permits, order,
    owner_question, service_function, *,
};

const ELSEWHERE: &str = "coordinator.example.ends-elsewhere";

fn without_queries(case: &Value) -> Value {
    let mut case = case.clone();
    for read in case["reads"].as_array_mut().unwrap() {
        read.as_object_mut().unwrap().remove("query").unwrap();
    }
    case
}

/// The case as a person confirms it: each listed value under its exact name.
fn confirmed(case: &Value, sent: &Value) -> Value {
    let mut case = case.clone();
    for step in sent.as_array().unwrap() {
        let read = &mut case["reads"][step["read"].as_u64().unwrap() as usize];
        assert_eq!(read["id"], step["id"]);
        for field in step["fields"].as_array().unwrap() {
            read["query"][field["name"].as_str().unwrap()] = field["value"].clone();
        }
    }
    case
}

fn sent<'a>(report: &'a Value, read: usize, name: &str) -> &'a Value {
    let steps = report["case"]["sent"].as_array().unwrap();
    let step = steps.iter().find(|step| step["read"] == read).unwrap();
    let fields = step["fields"].as_array().unwrap();
    fields.iter().find(|field| field["name"] == name).unwrap()
}

/// Each kind of step, from an outside read to a call after a disposition.
#[test]
fn a_case_without_requests_answers_what_every_step_would_send() {
    let laboratory = order::laboratory();
    let ordered = order::json_file(laboratory.path(), "examples.json")["examples"].clone();
    let procedures = [
        (installation(), assigned(), journeys::examples()),
        (
            permits::installation(),
            permits::journey(),
            permits::examples(),
        ),
        (
            correction::installation(),
            correction::journey(14, "intake"),
            vec![correction::correct_twice_example()],
        ),
        (
            service_function::grant_installation(),
            service_function::grant_journey(),
            service_function::grant_examples(),
        ),
        (
            order::laboratory(),
            order::json_file(laboratory.path(), "choices.json"),
            ordered.as_array().unwrap().clone(),
        ),
    ];
    for (temp, choices, cases) in &procedures {
        let root = temp.path();
        save(root, &plan(root, choices, true));
        for case in cases {
            let open = without_queries(case);
            let report = permits::try_example(root, &open, true);
            assert_eq!(report["capability"], "procedure-example/v1");
            assert_eq!(report["case"]["status"], "not-confirmed");
            assert_eq!(report["case"]["outcome"], case["ending"]);
            let listed = &report["case"]["sent"];
            assert_eq!(
                listed.as_array().unwrap().len(),
                case["reads"].as_array().unwrap().len()
            );
            assert_eq!(&confirmed(&open, listed), case);
            // The tool wrote none of it into the case of the person.
            let kept = fs::read_to_string(root.join("example.json")).unwrap();
            assert_eq!(kept, open.to_string());

            let report = permits::try_example(root, case, true);
            assert_eq!(report["case"]["status"], "passed");
            assert!(report["case"].get("sent").is_none());
        }
    }
}

#[test]
fn a_listed_value_says_its_name_and_where_it_comes_from() {
    let temp = correction::installation();
    let root = temp.path();
    save(root, &plan(root, &correction::journey(14, "intake"), true));
    let case = without_queries(&correction::correct_twice_example());
    let report = permits::try_example(root, &case, true);
    let record = sent(&report, 0, "recordId");
    assert_eq!(record["from"], "start");
    // The second review shows the corrected record, not the first one.
    for (read, copy) in [(1, "Initial copy v1"), (3, "Revised copy v2")] {
        let shown = sent(&report, read, "proposedCopy");
        assert_eq!(shown["value"], copy);
        assert_eq!(shown["from"], "work-1");
    }
    // A fixed value of the service comes from no step.
    let fixed = sent(&report, 6, "disposition");
    assert_eq!(fixed["value"], "approved");
    assert!(fixed.get("from").is_none());

    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &permits::journey(), true));
    let case = without_queries(&permits::examples()[0]);
    let report = permits::try_example(root, &case, true);
    assert_eq!(
        report["case"]["sent"][0],
        json!({"read":0,"id":"work-1","fields":[
            {"name":"activity","label":"Activity","value":"street-market","from":"start"},
            {"name":"location","label":"Location","value":"harbour-square","from":"start"}]})
    );
}

#[test]
fn only_the_steps_that_nobody_confirmed_are_listed() {
    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &permits::journey(), true));
    let mut case = permits::examples()[0].clone();
    case["reads"][1].as_object_mut().unwrap().remove("query");
    let report = permits::try_example(root, &case, true);
    let listed = report["case"]["sent"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["read"], 1);
    // What the person did confirm is still compared.
    case["reads"][0]["query"]["location"] = json!("old-town");
    let refused = permits::try_example(root, &case, false);
    assert_eq!(refused["diagnostics"][0]["path"], "/expect/reads/0");
    assert!(refused.get("case").is_none());
}

#[test]
fn a_case_that_ends_elsewhere_says_where_before_anything_is_confirmed() {
    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &permits::journey(), true));
    let refused = |case: &Value| {
        let report = permits::try_example(root, case, false);
        assert_eq!(report["diagnostics"].as_array().unwrap().len(), 1);
        report
    };
    let mut case = permits::examples()[2].clone();
    case["ending"] = json!("end-1");
    let report = refused(&case);
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["code"], ELSEWHERE);
    assert_eq!(finding["path"], "/expect/outcome/value");
    assert_eq!(
        finding["message"],
        "This example predicts \"Ready to issue\", but it ends with \"Refused\"."
    );
    assert_eq!(
        report["case"],
        json!({"status":"ended-elsewhere","outcome":"end-3"})
    );

    // Also when nothing is confirmed, and when what was confirmed is stale.
    assert_eq!(refused(&without_queries(&case)), report);
    let mut stale = case.clone();
    stale["reads"][0]["query"]["location"] = json!("old-town");
    assert_eq!(refused(&stale), report);

    // The case goes on after the procedure has ended.
    let mut longer = permits::examples()[0].clone();
    longer["reads"][0]["result"] = json!("rejected");
    let report = refused(&longer);
    assert_eq!(report["diagnostics"][0]["code"], ELSEWHERE);
    assert_eq!(report["case"]["outcome"], "end-3");

    // The limit of the whole procedure is not an ending with a name.
    let mut late = correction::correct_twice_example();
    late["reads"][5]["response"]["afterSeconds"] = json!(13 * 86_400);
    let slow = correction::installation();
    let mut journey = correction::journey(14, "intake");
    journey["limitSeconds"] = json!(20 * 86_400);
    save(slow.path(), &plan(slow.path(), &journey, true));
    late["reads"][1]["response"]["afterSeconds"] = json!(13 * 86_400);
    let report = permits::try_example(slow.path(), &late, false);
    assert_eq!(report["diagnostics"][0]["code"], ELSEWHERE, "{report}");
    assert_eq!(report["case"], json!({"status":"ended-elsewhere"}));
}

#[test]
fn a_case_that_cannot_be_played_is_told_apart() {
    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &permits::journey(), true));
    // The approval leads to another step, and the case says nothing for it.
    let mut short = permits::examples()[0].clone();
    short["reads"].as_array_mut().unwrap().pop();
    let mut unknown = permits::examples()[0].clone();
    unknown["reads"][0]["result"] = json!("grant");
    for (case, says) in [
        (
            short,
            "The result \"Permit approved\" of \"Request a decision on the application\" leads to \"Check whether the fee is paid\", but this example continues with \"Ready to issue\".",
        ),
        (
            unknown,
            "Example approved, \"Request a decision on the application\": This activity has no such result.",
        ),
    ] {
        for case in [without_queries(&case), case] {
            let report = permits::try_example(root, &case, false);
            let finding = &report["diagnostics"][0];
            assert_eq!(finding["code"], "coordinator.procedure.draft");
            assert_eq!(finding["message"], says, "{report}");
            assert_eq!(report["case"], json!({"status":"not-playable"}));
        }
    }
}

/// The case comes to a step that it says nothing about. The owner reads who has
/// to write what there, and nothing about the replies of a product.
#[test]
fn a_step_without_an_example_answer_is_named_in_the_owners_words() {
    let unanswered = |finding: &Value, step: &str| {
        let says = format!(
            "This case comes to {step}, and nobody has given an example answer for it at this place yet."
        );
        assert_eq!(finding["message"], says, "{finding}");
        let action = finding["suggestedAction"].as_str().unwrap();
        for part in [
            "Whoever tries the case",
            "No office",
            "Add this step to reads",
        ] {
            assert!(action.contains(part), "{part}: {finding}");
        }
        assert!(!words(finding).contains("repl"), "{finding}");
    };
    let temp = owner_question::installation();
    let root = temp.path();
    save(root, &plan(root, &owner_question::journey(), true));
    let mut all = owner_question::examples();
    all[0]["reads"].as_array_mut().unwrap().remove(0);
    let report = owner_question::try_example(root, &all[0], false);
    let finding = &report["diagnostics"][0];
    unanswered(finding, "\"Check the place\"");
    assert_eq!(finding["path"], "/expect/reads/0", "{report}");
    assert_eq!(finding["source"]["file"], "example.json", "{report}");
    assert_eq!(report["case"], json!({"status":"not-playable"}));

    let report = owner_question::promote(root, &all, false);
    let finding = &report["diagnostics"][0];
    unanswered(finding, "\"Check the place\"");
    assert_eq!(finding["path"], "/examples/0/reads", "{report}");
    assert_eq!(finding["source"]["file"], "examples.json", "{report}");
    assert!(finding["source"]["line"].is_u64(), "{report}");

    // The same for a step that reads from a service.
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &assigned(), true);
    let mut activities = report["activities"].as_array().unwrap().iter();
    let label = &assigned()["placements"][1]["offer"];
    let label = activities.find(|one| one["id"] == *label).unwrap()["label"].clone();
    save(root, &report);
    let mut all = journeys::examples();
    all[1]["reads"].as_array_mut().unwrap().pop().unwrap();
    let report = observations::promote(root, &all, false);
    let finding = &report["diagnostics"][0];
    unanswered(finding, &label.to_string());
    assert_eq!(finding["path"], "/examples/1/reads", "{report}");
}

#[test]
fn a_saved_example_needs_every_request() {
    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &permits::journey(), true));
    let mut cases = permits::examples();
    cases[0]["reads"][1]
        .as_object_mut()
        .unwrap()
        .remove("query");
    let refused = permits::promote(root, &cases, false);
    let finding = &refused["diagnostics"][0];
    assert_eq!(finding["path"], "/examples/0/reads/1/query");
    assert_eq!(finding["source"]["file"], "examples.json");
    assert!(finding["message"]
        .as_str()
        .unwrap()
        .contains("Nobody has confirmed"));
    // The draft keeps only confirmed examples as well.
    let mut edit = permits::journey();
    edit["examples"] = json!(cases);
    plan(root, &edit, false);
}

/// A value at the start that the service would never send. Each wrong field is
/// named with its label and its place, and no value is repeated.
#[test]
fn each_start_value_that_breaks_its_limit_is_named() {
    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &permits::journey(), true));
    let long = "a".repeat(65);
    let mut case = permits::examples().remove(0);
    for (name, path, value) in [
        ("application", "/subject/recordReference", long.as_str()),
        ("contentDigest", "/data/contentDigest", "not-a-digest"),
    ] {
        case["start"][name] = json!(value);
        case["events"]["permits.submitted"][path] = json!(value);
    }
    let expected = [
        (
            "/start/application",
            "Application reference: expected a string of at most 64 characters.",
        ),
        (
            "/start/contentDigest",
            "Version seal: expected a string matching ^sha256:[0-9a-f]{64}$.",
        ),
    ];
    let check = |report: &Value, file: &str, entry: &str| {
        let found = report["diagnostics"].as_array().unwrap();
        assert_eq!(found.len(), expected.len(), "{report}");
        for (finding, (place, message)) in found.iter().zip(expected) {
            assert_eq!(finding["code"], "coordinator.scenario.source-event");
            assert_eq!(finding["source"]["file"], file, "{finding}");
            assert_eq!(finding["path"], format!("{entry}{place}"), "{finding}");
            assert!(finding["source"]["line"].is_u64(), "{finding}");
            assert_eq!(finding["message"], format!("Example approved: {message}"));
        }
        assert!(!report.to_string().contains(&long), "{report}");
        assert!(!report.to_string().contains("not-a-digest"), "{report}");
    };
    let report = permits::try_example(root, &case, false);
    assert_eq!(report["case"], json!({"status":"not-playable"}));
    check(&report, "example.json", "");
    let mut all = permits::examples();
    all[0] = case.clone();
    check(
        &permits::promote(root, &all, false),
        "examples.json",
        "/examples/0",
    );

    // The event alone is wrong, so its own field is the place.
    case["start"] = permits::examples()[0]["start"].clone();
    let report = permits::try_example(root, &case, false);
    let places = report["diagnostics"].as_array().unwrap();
    let places = places
        .iter()
        .map(|finding| finding["path"].as_str().unwrap());
    assert_eq!(
        places.collect::<Vec<_>>(),
        [
            "/events/permits.submitted/~1subject~1recordReference",
            "/events/permits.submitted/~1data~1contentDigest"
        ]
    );
}

/// A value that a step gives back is named by its label too.
#[test]
fn a_returned_value_that_breaks_its_limit_is_named_by_its_label() {
    let temp = correction::installation();
    let root = temp.path();
    save(root, &plan(root, &correction::journey(14, "intake"), true));
    let mut case = correction::correct_twice_example();
    case["reads"][0]["output"]["contentDigest"] = json!("not-a-digest");
    fs::write(root.join("example.json"), case.to_string()).unwrap();
    let report = run(root, "author", &["--example"], false);
    let finding = &report["diagnostics"][0];
    let service = fs::read_to_string(root.join("packs/copies/service.yaml")).unwrap();
    let message = finding["message"].as_str().unwrap();
    let label = message.strip_prefix("Predicted fact ").unwrap();
    let label = label.split_once(": expected").unwrap().0;
    assert_ne!(label, "contentDigest", "{finding}");
    assert!(service.contains(label), "{finding}");
    assert_eq!(finding["path"], "/expect/reads/0/output/contentDigest");
}
