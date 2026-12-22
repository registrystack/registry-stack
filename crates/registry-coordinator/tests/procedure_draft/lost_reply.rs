// SPDX-License-Identifier: Apache-2.0
//! The receiver may have acted although its reply never arrived. An example
//! predicts that sending the same request again leads to one ordinary result.
use super::{
    disposition::standalone,
    officer_decision::{promote, read_yaml, try_example},
    service_function::{grant_examples, grant_installation, grant_journey},
    *,
};

fn lost(mut example: Value, visits: &[usize]) -> Value {
    for visit in visits {
        example["reads"][visit]["lostReply"] = json!(true);
    }
    example
}

fn reopened(files: &Value) -> Value {
    let temp = grant_installation();
    disposition::write_files(temp.path(), files);
    run(temp.path(), "author", &["--draft"], true)["choices"]["examples"].clone()
}

#[test]
fn a_lost_reply_and_its_safe_retry_stay_with_the_procedure() {
    let temp = grant_installation();
    let root = temp.path();
    save(root, &plan(root, &grant_journey(), true));
    // The request to the office, the record action and the function call can
    // each lose a reply. The result and the ending stay the same.
    let mut examples = grant_examples();
    let granted = examples[0].clone();
    for (id, visits) in [
        ("lost-request", &[1][..]),
        ("lost-action", &[2]),
        ("lost-call", &[3]),
        ("lost-each", &[1, 2, 3]),
    ] {
        let mut example = lost(granted.clone(), visits);
        example["id"] = json!(id);
        let case = &try_example(root, &example, true)["case"];
        assert_eq!(case["outcome"], "end-1", "{id}: {case}");
        examples.push(example);
    }
    let files = promote(root, &examples, true)["files"].clone();
    let checked = standalone(&files);
    run(checked.path(), "check", &["--deny-warnings"], true);
    run(checked.path(), "test", &[], true);
    let fixture = read_yaml(&checked.path().join("fixtures/lost-call.yaml"));
    assert_eq!(fixture["recovery"], json!({"work-4":"retry-same"}));
    assert_eq!(fixture["replies"]["work-4"][0]["type"], "uncertain");
    // Reopening gives the owner the same predictions back.
    assert_eq!(reopened(&files), json!(examples));

    // Without the retry the procedure cannot continue.
    let path = checked.path().join("fixtures/lost-call.yaml");
    let mut held = fixture;
    held.as_object_mut().unwrap().remove("recovery");
    fs::write(path, held.to_string()).unwrap();
    run(checked.path(), "test", &[], false);
}

#[test]
fn a_lost_reply_belongs_only_to_a_request_that_can_be_repeated() {
    let temp = grant_installation();
    let root = temp.path();
    save(root, &plan(root, &grant_journey(), true));
    let examples = grant_examples();
    // A read has nothing to repeat. A refusal after a lost reply does not
    // prove what the first request did.
    for (example, visit, name) in [(0, 0, "work-1"), (1, 3, "work-4")] {
        let report = try_example(root, &lost(examples[example].clone(), &[visit]), false);
        let finding = &report["diagnostics"][0];
        let path = format!("/expect/reads/{visit}/lostReply");
        assert_eq!(finding["path"], path, "{finding}");
        assert!(words(finding).contains(name));
    }
    // The report says where an example can use it.
    let report = run(root, "author", &["--draft"], true);
    let fields = report["exampleFields"]["activities"].as_array().unwrap();
    for activity in fields {
        let read = activity["id"] == "copies.read-request";
        assert_eq!(activity["lostReply"].is_null(), read, "{activity}");
    }
}
