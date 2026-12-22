// SPDX-License-Identifier: Apache-2.0
//! The owner's name for an activity lives in the diagram alone.
use super::{drawing, first, install, plan, promote, remodel, run, save};
use crate::{installation, workflow_file};
use serde_json::{json, Value};
use std::fs;

const DEFAULT: &str = "name=\"Check whether the stop is served\"";

fn name(report: &Value, id: &str) -> String {
    let doc = roxmltree::Document::parse(drawing(report)).unwrap();
    let node = doc
        .descendants()
        .find(|n| n.has_tag_name("serviceTask") && n.attribute("id") == Some(id))
        .unwrap();
    node.attribute("name").unwrap().to_owned()
}

#[test]
fn a_task_renamed_with_its_timer_and_layout_survives_promotion_and_revision() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let prior = run(root, "check", &["--explain", "--deny-warnings"], true);
    let opened = run(root, "author", &["--draft"], true);
    save(root, &opened);
    // The new name, the new limit and the moved shapes arrive together.
    let written = "name='L&apos;arrêt &amp; &lt;l&quot;accès&gt;'";
    let title = "L'arrêt & <l\"accès>";
    let returned = remodel(drawing(&opened), "work-2.report")
        .replace(DEFAULT, written)
        .replace(">P1D<", ">PT18H<");
    fs::write(root.join("draft/procedure.bpmn"), &returned).unwrap();
    let renamed = run(root, "author", &["--draft"], true);
    assert_eq!(drawing(&renamed), returned);
    assert!(renamed.get("layoutRedrawn").is_none());
    let mut expected = opened["choices"].clone();
    expected["placements"][1]["label"] = json!(title);
    expected["placements"][1]["waitSeconds"] = json!(64800);
    assert_eq!(renamed["choices"], expected);
    // Only the diagram holds the name. Bindings and predictions stay as saved.
    assert_eq!(
        renamed["files"]["workflow.yaml"],
        opened["files"]["workflow.yaml"]
    );

    let kept = expected["examples"].as_array().unwrap();
    let two = promote(root, kept, true);
    assert_eq!(
        two["files"]["procedure.bpmn"],
        returned.replace("isExecutable='false'", "isExecutable='true'")
    );
    let next = install(&two);
    let root = next.path();
    let review = run(root, "check", &["--explain", "--deny-warnings"], true);
    let label = "/presentation/steps/work-2/label";
    assert_eq!(
        prior.pointer(label),
        Some(&json!("Check whether the stop is served"))
    );
    assert_eq!(review.pointer(label), Some(&json!(title)));
    run(root, "test", &[], true);
    for key in ["bindings", "outcomes"] {
        assert_eq!(
            workflow_file(&two)["workflow"][key],
            workflow_file(&one)["workflow"][key],
            "{key}"
        );
    }
    for key in ["operations", "authoring"] {
        assert!(workflow_file(&one)[key].is_object(), "{key}");
        assert_eq!(workflow_file(&two)[key], workflow_file(&one)[key], "{key}");
    }
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"], expected);
    assert_eq!(drawing(&reopened), returned);

    // A later name goes back into the same drawing, and so does the default.
    let mut edit = expected.clone();
    edit["placements"][1]["label"] = json!("Check access");
    let again = plan(root, &edit, true);
    assert_eq!(
        drawing(&again),
        returned.replace(written, "name='Check access'")
    );
    save(root, &again);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], edit);
    edit["placements"][1]
        .as_object_mut()
        .unwrap()
        .remove("label");
    let automatic = plan(root, &edit, true);
    assert_eq!(
        drawing(&automatic),
        returned.replace(written, "name='Check whether the stop is served'")
    );
    assert_eq!(automatic["choices"], edit);

    // A route edit redraws the layout but keeps the owner's name.
    let mut route = expected;
    route["endings"].as_array_mut().unwrap().pop();
    let redrawn = plan(root, &route, true);
    assert_eq!(redrawn["layoutRedrawn"], true);
    assert_eq!(name(&redrawn, "work-2"), title);
    save(root, &redrawn);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], route);
}

#[test]
fn an_ambiguous_or_unreadable_name_and_any_structural_edit_are_refused() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let opened = run(root, "author", &["--draft"], true);
    let long = "é".repeat(257);
    for bad in [
        "Seat review",
        "SEAT review",
        "Find the selected journey",
        "Wait for report",
        "",
        "  ",
        "Two\nlines",
        long.as_str(),
    ] {
        let written = format!("name=\"{}\"", bad.replace('\n', "&#10;"));
        let changed = drawing(&opened).replace(DEFAULT, &written);
        assert_ne!(changed, drawing(&opened));
        save(root, &opened);
        let path = root.join("draft/procedure.bpmn");
        fs::write(&path, &changed).unwrap();
        let refused = run(root, "author", &["--draft"], false);
        assert!(refused.get("files").is_none(), "{bad:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), changed);
        for file in ["workflow.yaml", "procedure.bpmn"] {
            fs::remove_file(root.join("draft").join(file)).unwrap();
        }
        // A checked file with the same name is refused too.
        let path = root.join("procedure.bpmn");
        let original = one["files"]["procedure.bpmn"].as_str().unwrap();
        fs::write(&path, original.replace(DEFAULT, &written)).unwrap();
        run(root, "author", &["--draft"], false);
        fs::write(&path, original).unwrap();
        // While planning, automatic names make room for a chosen one.
        let mut edit = opened["choices"].clone();
        edit["placements"][1]["label"] = json!(bad);
        match bad {
            "Find the selected journey" => {
                let report = plan(root, &edit, true);
                assert_eq!(name(&report, "work-1"), "Find the selected journey · 2");
            }
            "Wait for report" => {
                assert!(drawing(&plan(root, &edit, true)).contains("\"Wait for report · 2\""));
            }
            _ => {
                plan(root, &edit, false);
            }
        }
    }

    save(root, &opened);
    let path = root.join("draft/procedure.bpmn");
    let renamed = drawing(&opened).replace(DEFAULT, "name=\"Check access\"");
    for (before, after) in [
        (" name=\"Check access\"", ""),
        ("id=\"work-2\"", "id=\"work-3\""),
        ("name=\"Wait for report\"", "name=\"Wait a day\""),
        (
            "<startEvent id=\"start\"",
            "<serviceTask id=\"new\" name=\"New\"/><startEvent id=\"start\"",
        ),
        ("sourceRef=\"limit-work-2\"", "sourceRef=\"result-work-2\""),
        (">served<", ">unserved<"),
    ] {
        let changed = renamed.replacen(before, after, 1);
        assert_ne!(changed, renamed, "{before}");
        fs::write(&path, &changed).unwrap();
        let refused = run(root, "author", &["--draft"], false);
        assert!(refused.get("files").is_none(), "{before}");
        assert_eq!(fs::read_to_string(&path).unwrap(), changed);
    }
    fs::write(&path, &renamed).unwrap();
    run(root, "author", &["--draft"], true);
}

#[test]
fn automatic_names_stay_automatic_beside_a_chosen_one() {
    let temp = installation();
    let root = temp.path();
    let repeated = json!({"start":"district.submitted","placements":[
        {"id":"work-1","offer":"district.selection","from":"start","exit":"next"},
        {"id":"work-2","offer":"district.assessment","from":"work-1","exit":"selected"},
        {"id":"work-3","offer":"district.assessment","from":"work-2","exit":"served"}
    ]});
    let base = plan(root, &repeated, true);
    assert_eq!(
        name(&base, "work-3"),
        "Check whether the stop is served · 2"
    );
    let reopen = |edit: &Value, expected: [&str; 2]| {
        let report = plan(root, edit, true);
        assert_eq!([name(&report, "work-2"), name(&report, "work-3")], expected);
        save(root, &report);
        let opened = run(root, "author", &["--draft"], true);
        assert_eq!(opened["files"], report["files"]);
        assert_eq!(opened["choices"], report["choices"]);
        report["choices"].clone()
    };
    // Naming one use does not renumber or pin the other.
    let mut edit = repeated.clone();
    edit["placements"][1]["label"] = json!("Check access");
    assert_eq!(
        reopen(
            &edit,
            ["Check access", "Check whether the stop is served · 2"]
        ),
        edit
    );
    // A chosen name may take a number. The automatic name moves on.
    edit["placements"][1]["label"] = json!("Check whether the stop is served · 2");
    assert_eq!(
        reopen(
            &edit,
            [
                "Check whether the stop is served · 2",
                "Check whether the stop is served · 3"
            ]
        ),
        edit
    );
    // Repeating the default is not a choice.
    edit["placements"][1]["label"] = json!("Check whether the stop is served");
    assert_eq!(
        reopen(
            &edit,
            [
                "Check whether the stop is served",
                "Check whether the stop is served · 2"
            ]
        ),
        repeated
    );
    // A new use of a removed identifier starts with its own default.
    edit["placements"][2]["label"] = json!("Only this visit");
    reopen(
        &edit,
        ["Check whether the stop is served", "Only this visit"],
    );
    let mut without = repeated.clone();
    without["placements"].as_array_mut().unwrap().pop();
    for choices in [&without, &repeated] {
        let report = plan(root, choices, true);
        assert!(!report["files"].to_string().contains("Only this visit"));
        assert_eq!(&report["choices"], choices);
    }
    assert_eq!(
        reopen(
            &repeated,
            [
                "Check whether the stop is served",
                "Check whether the stop is served · 2"
            ]
        ),
        repeated
    );
}
