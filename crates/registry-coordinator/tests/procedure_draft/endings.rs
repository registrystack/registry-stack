// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn six_office_duties_and_a_separate_deadline_reopen_without_a_second_graph() {
    let temp = installation();
    let root = temp.path();
    let empty = run(root, "author", &["--draft"], true);
    let offices = empty["offices"].as_array().unwrap();
    assert_eq!(offices.len(), 4);
    assert_eq!(
        offices[0],
        json!({"id":"accessibility","label":"Accessibility"})
    );
    assert!(empty["choices"].get("deadlineFollowUp").is_none());
    assert!(empty["choices"].get("endings").is_none());
    let mut edit = assigned();
    let report = plan(root, &edit, true);
    let xml = report["files"]["procedure.bpmn"].as_str().unwrap();
    let doc = roxmltree::Document::parse(xml).unwrap();
    let yaml = workflow_file(&report);
    let workflow = &yaml["workflow"];
    assert_eq!(workflow["deadlineFollowUp"], edit["deadlineFollowUp"]);
    assert_eq!(workflow["workLists"].as_object().unwrap().len(), 3);
    assert_eq!(
        workflow["workLists"]["accessibility"]["label"],
        "Accessibility"
    );
    for ending in edit["endings"].as_array().unwrap() {
        let id = ending["id"].as_str().unwrap();
        let name = ending["label"].as_str().unwrap();
        let end = doc
            .descendants()
            .find(|n| n.attribute("id") == Some(id))
            .unwrap();
        assert!(end.has_tag_name("endEvent"));
        assert_eq!(end.attribute("name"), Some(name));
        assert_eq!(
            workflow["bindings"][id],
            json!({"type":"finish","outcome":id,"meaning":ending["meaning"],"followUp":ending["followUp"]})
        );
        assert_eq!(workflow["outcomes"][id], json!({"type":"null"}));
        assert!(!doc
            .descendants()
            .any(|n| n.attribute("sourceRef") == Some(id)));
        let edge = doc
            .descendants()
            .find(|n| n.attribute("targetRef") == Some(id))
            .unwrap();
        if ending["exit"] == "pending-at-limit" {
            assert_eq!(edge.attribute("sourceRef"), Some("limit-work-2"));
            assert!(!edge
                .children()
                .any(|n| n.has_tag_name("conditionExpression")));
        } else {
            assert_eq!(
                edge.children()
                    .find(|n| n.has_tag_name("conditionExpression"))
                    .unwrap()
                    .text(),
                ending["exit"].as_str()
            );
        }
        assert!(doc
            .descendants()
            .any(|n| n.has_tag_name("BPMNShape") && n.attribute("bpmnElement") == Some(id)));
    }
    save(root, &report);
    fs::remove_file(root.join("choices.json")).unwrap();
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"], edit);
    assert_eq!(reopened["files"], report["files"]);
    edit["endings"][2]["followUp"]["office"] = json!("regional-access");
    let changed = plan(root, &edit, true);
    assert_eq!(changed["files"]["procedure.bpmn"], xml);
    let next = workflow_file(&changed);
    assert!(next["workflow"]["workLists"].get("accessibility").is_none());
    assert_eq!(
        next["workflow"]["bindings"]["end-2"],
        workflow["bindings"]["end-2"]
    );
    save(root, &changed);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], edit);
    run(&root.join("draft"), "check", &[], false);
}

#[test]
fn every_ending_is_terminal_and_open_work_requires_a_prepared_office() {
    let temp = installation();
    let root = temp.path();
    for (key, value) in [
        ("from", json!("end-1")),
        ("from", json!("unknown")),
        ("exit", json!("selected")),
        ("id", json!("end-2")),
        ("id", json!("work-6")),
        ("label", json!("   ")),
        ("label", json!("x\ny")),
        ("label", json!("é".repeat(257))),
        ("followUp", json!({"office":"absent","work":"Review."})),
        ("followUp", json!({"office":"transport","work":" \t"})),
        ("followUp", json!({"office":"transport","work":"a\nb"})),
        (
            "followUp",
            json!({"office":"transport","work":"é".repeat(257)}),
        ),
        (
            "followUp",
            json!({"office":"transport","work":"Review.","resolution":"recorded-reference"}),
        ),
    ] {
        let mut edit = assigned();
        edit["endings"][0][key] = value;
        plan(root, &edit, false);
    }
    let mut edit = assigned();
    edit["endings"][3]["exit"] = json!("served");
    plan(root, &edit, false);
    let mut edit = assigned();
    edit["placements"][1]
        .as_object_mut()
        .unwrap()
        .remove("waitSeconds");
    plan(root, &edit, false);
    let mut edit = assigned();
    edit.as_object_mut().unwrap().remove("limitSeconds");
    plan(root, &edit, false);
    let mut edit = assigned();
    edit["deadlineFollowUp"]["office"] = json!("unknown");
    plan(root, &edit, false);
    assert!(!root.join("draft").exists());
    let direct = json!({"start":"district.submitted","placements":[],
        "endings":[{"id":"end-1","from":"start","exit":"next","label":"No further work"}]});
    plan(root, &direct, false);
    assert!(!root.join("draft").exists());
    let plain = json!({"start":"district.submitted",
        "placements":[{"id":"work-1","offer":"district.selection","from":"start","exit":"next"}],
        "endings":[{"id":"end-1","from":"work-1","exit":"incomplete","label":"No further work"}]});
    let result = plan(root, &plain, true);
    assert!(!result["files"]["workflow.yaml"]
        .as_str()
        .unwrap()
        .contains("followUp"));
    save(root, &result);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], plain);
}

#[test]
fn a_local_office_inventory_never_assigns_work_or_grants_authority() {
    let temp = installation();
    let root = temp.path();
    let path = root.join("dependencies.yaml");
    let prefix = "apiVersion: id.registrystack.org/formats/coordinator/dependencies/v1\nkind: CoordinatorDependencies\nreleases: {}\nworkLists:\n";
    for entry in [
        "  office: {label: ' '}",
        "  office: {label: T, resolution: recorded-reference}",
        "  office: {label: T, work: Do it}",
        "  a-b: {label: A}\n  a_b: {label: B}",
    ] {
        fs::write(&path, format!("{prefix}{entry}\n")).unwrap();
        run(root, "author", &["--draft"], false);
    }
    fs::write(&path, format!("{prefix}  local: {{label: Local}}\n")).unwrap();
    let report = run(root, "author", &["--draft"], true);
    assert_eq!(report["offices"], json!([{"id":"local","label":"Local"}]));
    assert!(!report["files"]["workflow.yaml"]
        .as_str()
        .unwrap()
        .contains("local"));
}
