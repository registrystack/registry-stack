// SPDX-License-Identifier: Apache-2.0
//! What the installation says about an office has a counterpart in Casework.
//! The tool writes the display schema for it and compares the rest.
use super::{officer_decision::read_yaml, owner_question::installation, run, words};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

const STEP: &str = "--office-policies";

fn schema(report: &Value, office: &str) -> Value {
    let text = report["files"][format!("{office}.schema.json")]
        .as_str()
        .unwrap();
    serde_json::from_str(text).unwrap()
}

/// A Casework project whose policies refer to the written schemas. The policy of
/// the decision holds its own, and the service pins its digest.
fn casework(root: &Path) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let schemas = dir.path().join("schemas");
    run(
        root,
        "author",
        &[STEP, "--output", schemas.to_str().unwrap()],
        true,
    );
    change(dir.path(), |_| {});
    dir
}

/// The Casework project of the starter, with this change.
fn change(root: &Path, edit: impl FnOnce(&mut Value)) {
    let starter = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/event-permission/casework/casework.yaml");
    let mut project = read_yaml(&starter);
    edit(&mut project);
    fs::write(root.join("casework.yaml"), project.to_string()).unwrap();
}

/// What the terminal says about the comparison.
fn printed(root: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .arg("author")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

fn compare(root: &Path, casework: &Path, success: bool) -> Value {
    run(
        root,
        "author",
        &[STEP, "--casework", casework.to_str().unwrap()],
        success,
    )
}

/// What the comparison found for each office.
fn states(report: &Value) -> Vec<(&str, &str)> {
    let policies = report["policies"].as_array().unwrap().iter();
    policies
        .map(|policy| {
            (
                policy["office"].as_str().unwrap(),
                policy["state"].as_str().unwrap(),
            )
        })
        .collect()
}

// Test 13.
#[test]
fn the_display_schema_accepts_every_fact_of_the_office_and_nothing_else() {
    let temp = installation();
    let report = run(temp.path(), "author", &[STEP], true);
    let schema = schema(&report, "public-places");
    assert_eq!(schema["properties"]["place"]["title"], "Place");
    assert_eq!(
        schema["properties"]["instructions"]["title"],
        "Instructions"
    );
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let mut shown = json!({"event-name":"Street music","place":"Market square",
        "day":"2027-05-14","instructions":"x".repeat(2000)});
    assert!(validator.is_valid(&shown));
    // A question sends only the facts that its owner chose.
    assert!(validator.is_valid(&json!({"place":"Market square"})));
    assert!(validator.is_valid(&json!({})));
    shown["instructions"] = json!("x".repeat(2001));
    assert!(!validator.is_valid(&shown));
    assert!(!validator.is_valid(&json!({"application":"EV-7"})));
    // An office without questions needs no policy.
    assert_eq!(report["files"].as_object().unwrap().len(), 2, "{report}");
    assert_eq!(report["policies"][0]["compared"], false, "{report}");
    assert!(report["policies"][0].get("state").is_none(), "{report}");
}

#[test]
fn a_casework_project_that_matches_is_compared() {
    let temp = installation();
    let casework = casework(temp.path());
    let report = compare(temp.path(), casework.path(), true);
    assert_eq!(report["diagnostics"], json!([]));
    for policy in report["policies"].as_array().unwrap() {
        assert_eq!(policy["compared"], true, "{report}");
        assert_eq!(policy["state"], "fits", "{report}");
    }
    assert_eq!(
        report["decisions"],
        json!([{"activity":"events.decision","office":"permits","policy":"event-decision",
            "version":"1","state":"fits"}])
    );
    // Without a Casework project there is nothing to say about a decision.
    let alone = run(temp.path(), "author", &[STEP], true);
    assert!(alone.get("decisions").is_none(), "{alone}");
    assert!(printed(temp.path(), &[STEP]).contains("not compared with Casework"));
    let casework = casework.path().to_str().unwrap();
    let said = printed(temp.path(), &[STEP, "--casework", casework]);
    assert!(!said.contains("not compared"), "{said}");
    assert!(said.contains("version, digest, outcomes"), "{said}");
}

/// The digest covers the whole policy, also what a request does not show, and
/// not the labels that staff read.
#[test]
fn a_policy_that_changed_under_the_same_version_is_reported() {
    let temp = installation();
    let casework = casework(temp.path());
    let cases: [fn(&mut Value); 2] = [
        |project| {
            let stage = &mut project["reviewPolicies"]["event-decision"]["stages"][0];
            stage["requiredApprovals"] = json!(2);
        },
        |project| {
            let producer = &mut project["trustedProducers"]["procedures"];
            producer["subject"] = json!("another.example.test");
        },
    ];
    for edit in cases {
        change(casework.path(), edit);
        let report = compare(temp.path(), casework.path(), false);
        let findings = report["diagnostics"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{report}");
        assert_eq!(findings[0]["path"], "/reviewPolicies/event-decision");
        assert!(words(&findings[0]).contains("another digest"), "{report}");
        assert_eq!(report["decisions"][0]["state"], "differs", "{report}");
    }
    change(casework.path(), |project| {
        let stage = &mut project["reviewPolicies"]["event-decision"]["stages"][0];
        stage["label"] = json!("Look at the event and decide");
    });
    let report = compare(temp.path(), casework.path(), true);
    assert_eq!(report["decisions"][0]["state"], "fits", "{report}");
}

/// Casework refuses a project with a stage that names no queue of it, so there
/// is no digest to compare. Nothing may say that it fits.
#[test]
fn a_digest_that_cannot_be_computed_is_not_said_to_match() {
    let temp = installation();
    let casework = casework(temp.path());
    change(casework.path(), |project| {
        let stage = &mut project["reviewPolicies"]["event-decision"]["stages"][0];
        stage["queue"] = json!("unknown");
    });
    let report = compare(temp.path(), casework.path(), true);
    let found = &report["decisions"][0]["state"];
    assert_eq!(*found, "digest-not-compared", "{report}");
    let findings = report["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{report}");
    assert_eq!(findings[0]["severity"], "warning", "{report}");
    let casework = casework.path().to_str().unwrap();
    let said = printed(temp.path(), &[STEP, "--casework", casework]);
    assert!(said.contains("digest not compared"), "{said}");
    let strict = [STEP, "--casework", casework, "--deny-warnings"];
    run(temp.path(), "author", &strict, false);
}

// Test 16, the part that needs no running product.
#[test]
fn a_policy_that_differs_from_the_office_entry_is_reported_in_the_casework_project() {
    type Edit = fn(&mut Value);
    let cases: &[(&str, Edit, &str)] = &[
        (
            "/outcomes",
            |policy| policy["outcomes"]["later"] = json!({"label":"Later"}),
            "outcomes",
        ),
        (
            "/outcomes",
            |policy| {
                policy["outcomes"].as_object_mut().unwrap().remove("done");
            },
            "outcomes",
        ),
        (
            "/purpose",
            |policy| policy["purpose"] = json!("approval"),
            "purpose answer",
        ),
        (
            "/displaySchema",
            |policy| policy["displaySchema"] = json!({"type":"object"}),
            "differs from the facts",
        ),
        (
            "/displaySchema/$ref",
            |policy| policy["displaySchema"] = json!({"$ref":"schemas/missing.json"}),
            "could not be read",
        ),
        (
            "/displaySchema",
            |policy| policy["displaySchema"] = json!({"$ref":"../schemas/other.json"}),
            "differs from the facts",
        ),
        (
            "/displaySchema/$ref",
            |policy| policy["displaySchema"] = json!({"$ref":"schemas/broken.json"}),
            "could not be read",
        ),
        (
            "/outcomes/done/resultRequired",
            |policy| policy["outcomes"]["done"]["resultRequired"] = json!(false),
            "Write resultRequired: true",
        ),
        (
            "/outcomes/could-not-do/publicReason",
            |policy| policy["outcomes"]["could-not-do"]["publicReason"] = json!("optional"),
            "Write publicReason: required",
        ),
        (
            "/resultSchema",
            |policy| {
                policy["resultSchema"]["required"] = json!(["antwoord"]);
                policy["resultSchema"]["properties"] =
                    json!({"antwoord":{"type":"string","maxLength":128}});
            },
            "no text field result",
        ),
        (
            "/resultSchema",
            |policy| policy["resultSchema"]["properties"]["result"]["maxLength"] = json!(3),
            "maxLength 64 or more",
        ),
        (
            "/resultSchema",
            |policy| policy["resultSchema"]["required"] = json!([]),
            "one required property result",
        ),
        (
            "/resultSchema",
            |policy| {
                policy.as_object_mut().unwrap().remove("resultSchema");
            },
            "no text field result",
        ),
    ];
    let temp = installation();
    let casework = casework(temp.path());
    fs::write(casework.path().join("schemas/broken.json"), "[".repeat(200)).unwrap();
    for (path, edit, says) in cases {
        change(casework.path(), |project| {
            edit(&mut project["reviewPolicies"]["office-question"]);
        });
        let report = compare(temp.path(), casework.path(), false);
        let finding = &report["diagnostics"][0];
        assert_eq!(
            finding["path"],
            format!("/reviewPolicies/office-question{path}"),
            "{report}"
        );
        assert!(words(finding).contains(says), "{report}");
        let file = finding["source"]["file"].as_str().unwrap();
        assert!(file.ends_with("casework.yaml"), "{report}");
        // The other office still hears that its policy fits.
        assert_eq!(
            states(&report),
            [("fire-safety", "fits"), ("public-places", "differs")],
            "{report}"
        );
    }
}

#[test]
fn every_office_hears_whether_its_policy_fits_differs_or_is_missing() {
    let temp = installation();
    let casework = casework(temp.path());
    let without = |project: &mut Value| {
        let policies = project["reviewPolicies"].as_object_mut().unwrap();
        policies.remove("fire-safety-question").unwrap();
    };
    change(casework.path(), without);
    let report = compare(temp.path(), casework.path(), true);
    let found = [("fire-safety", "missing"), ("public-places", "fits")];
    assert_eq!(states(&report), found, "{report}");
    assert_eq!(report["policies"][0]["compared"], false, "{report}");
    assert_eq!(report["diagnostics"][0]["severity"], "warning");

    change(casework.path(), |project| {
        without(project);
        project["reviewPolicies"]["office-question"]["purpose"] = json!("approval");
    });
    let report = compare(temp.path(), casework.path(), false);
    let found = [("fire-safety", "missing"), ("public-places", "differs")];
    assert_eq!(states(&report), found, "{report}");
    assert!(report.get("files").is_none(), "{report}");
}

/// An owner writes the answers later, so the tool accepts only keywords that
/// cannot refuse one of them.
#[test]
fn a_result_that_could_refuse_a_later_answer_is_reported_at_its_keyword() {
    let field = "/properties/result";
    let both = json!(["a", format!("a-b_{}", "0".repeat(60))]);
    let cases = [
        (field, "pattern", json!("^a")),
        (field, "enum", both),
        (field, "const", json!("free")),
        (field, "format", json!("uuid")),
        (field, "$ref", json!("#/$defs/answer")),
        (field, "maxLenght", json!(64)),
        (
            "",
            "allOf",
            json!([{"properties":{"result":{"pattern":"^a"}}}]),
        ),
        ("", "not", json!({"properties":{"result":{"const":"free"}}})),
        ("", "if", json!({"properties":{"result":{"const":"free"}}})),
        ("", "propertyNames", json!({"maxLength":6})),
        ("", "answers/free", json!(true)),
    ];
    let temp = installation();
    let casework = casework(temp.path());
    for (at, keyword, value) in cases {
        change(casework.path(), |project| {
            let schema = &mut project["reviewPolicies"]["office-question"]["resultSchema"];
            schema.pointer_mut(at).unwrap()[keyword] = value;
        });
        let report = compare(temp.path(), casework.path(), false);
        // Casework itself refuses some of these schemas. Then the digest of the
        // decision has a warning of its own.
        let findings = report["diagnostics"].as_array().unwrap().iter();
        let findings = findings.filter(|finding| finding["severity"] == "error");
        let findings = findings.collect::<Vec<_>>();
        assert_eq!(findings.len(), 1, "{report}");
        let member = keyword.replace('/', "~1");
        assert_eq!(
            findings[0]["path"],
            format!("/reviewPolicies/office-question/resultSchema{at}/{member}"),
            "{report}"
        );
        assert!(words(findings[0]).contains(keyword), "{report}");
    }
}

#[test]
fn a_result_with_labels_and_the_pattern_of_an_identifier_is_accepted() {
    let temp = installation();
    let casework = casework(temp.path());
    change(casework.path(), |project| {
        project["reviewPolicies"]["office-question"]["resultSchema"] = json!({
            "$schema":"https://json-schema.org/draft/2020-12/schema",
            "type":"object","title":"Answer","description":"What the office found.",
            "additionalProperties":false,"required":["result"],
            "properties":{
                "result":{"type":"string","title":"Answer","description":"The ID of the answer.",
                    "minLength":1,"maxLength":128,"pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                "note":{"type":"string","enum":["morning","evening"]}}});
    });
    let report = compare(temp.path(), casework.path(), true);
    assert_eq!(report["diagnostics"], json!([]), "{report}");
}

#[test]
fn a_changed_office_entry_makes_the_written_schema_stale() {
    let temp = installation();
    let casework = casework(temp.path());
    super::owner_question::prepare(temp.path(), |all| {
        all["workLists"]["public-places"]["facts"][1]["label"] = json!("Public place");
    });
    let report = compare(temp.path(), casework.path(), false);
    let findings = report["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{report}");
    assert_eq!(
        findings[0]["path"],
        "/reviewPolicies/office-question/displaySchema"
    );
}

#[test]
fn a_policy_that_the_project_does_not_have_is_not_reported_as_compared() {
    let temp = installation();
    let casework = casework(temp.path());
    change(casework.path(), |project| {
        project["reviewPolicies"]
            .as_object_mut()
            .unwrap()
            .remove("fire-safety-question");
    });
    let report = compare(temp.path(), casework.path(), true);
    assert_eq!(report["policies"][0]["office"], "fire-safety");
    assert_eq!(report["policies"][0]["compared"], false, "{report}");
    assert_eq!(report["policies"][1]["compared"], true, "{report}");
    assert!(
        words(&report["diagnostics"][0]).contains("not compared"),
        "{report}"
    );
    let casework = casework.path().to_str().unwrap();
    run(
        temp.path(),
        "author",
        &[STEP, "--casework", casework, "--deny-warnings"],
        false,
    );
}

/// The policy that Casework publishes for offices has the outcomes that this
/// product expects. Its display schema belongs to another list of facts.
#[test]
fn the_example_policy_of_casework_has_the_expected_outcomes() {
    let temp = installation();
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/casework/examples/office-question");
    let report = compare(temp.path(), &example, false);
    let errors = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["severity"] == "error")
        .map(|finding| finding["path"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(errors, ["/reviewPolicies/office-question/displaySchema"]);
}

/// Casework would refuse the request, or record a decision without a route.
/// Without this comparison only a running case would show it.
#[test]
fn an_approval_policy_that_does_not_fit_the_decision_is_reported() {
    type Edit = fn(&mut Value);
    let cases: &[(&str, Edit, &str)] = &[
        (
            "/purpose",
            |policy| policy["purpose"] = json!("answer"),
            "purpose approval",
        ),
        (
            "/version",
            |policy| policy["version"] = json!("2"),
            "another version",
        ),
        (
            "/outcomes",
            |policy| {
                policy["outcomes"]["amend"] =
                    json!({"label":"Ask for a change","settlement":"changes-requested"});
            },
            "no route",
        ),
        (
            "/outcomes",
            |policy| {
                let outcomes = policy["outcomes"].as_object_mut().unwrap();
                outcomes.remove("rejected").unwrap();
            },
            "review.decisions",
        ),
        (
            "/displaySchema",
            |policy| {
                let schema = &mut policy["displaySchema"]["properties"];
                schema
                    .as_object_mut()
                    .unwrap()
                    .remove("fireSafety")
                    .unwrap();
            },
            "has no fireSafety",
        ),
        (
            "/displaySchema",
            |policy| {
                let schema = &mut policy["displaySchema"];
                schema["properties"]["note"] = json!({"type":"string"});
                schema["required"] = json!(["event", "place", "date", "fireSafety", "note"]);
            },
            "requires note",
        ),
        (
            "/displaySchema",
            |policy| {
                policy["displaySchema"]["properties"]["fireSafety"]["maxLength"] = json!(128);
            },
            "maxLength: 640",
        ),
        (
            "/displaySchema/$ref",
            |policy| policy["displaySchema"] = json!({"$ref":"schemas/missing.json"}),
            "could not be read",
        ),
        (
            "/displaySchema/$ref",
            |policy| policy["displaySchema"] = json!({"$ref":"../other.json"}),
            "outside the Casework project",
        ),
    ];
    let temp = installation();
    let casework = casework(temp.path());
    for (path, edit, says) in cases {
        change(casework.path(), |project| {
            edit(&mut project["reviewPolicies"]["event-decision"]);
        });
        let report = compare(temp.path(), casework.path(), false);
        let findings = report["diagnostics"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{report}");
        let at = format!("/reviewPolicies/event-decision{path}");
        assert_eq!(findings[0]["path"], at, "{report}");
        assert!(words(&findings[0]).contains(says), "{report}");
        assert_eq!(report["decisions"][0]["state"], "differs", "{report}");
        // The offices still hear that their policies fit.
        assert_eq!(
            states(&report),
            [("fire-safety", "fits"), ("public-places", "fits")]
        );
    }

    // The office can have another Casework project.
    change(casework.path(), |project| {
        let policies = project["reviewPolicies"].as_object_mut().unwrap();
        policies.remove("event-decision").unwrap();
    });
    let report = compare(temp.path(), casework.path(), true);
    assert_eq!(report["decisions"][0]["state"], "missing", "{report}");
    assert_eq!(report["diagnostics"][0]["severity"], "warning", "{report}");
}
