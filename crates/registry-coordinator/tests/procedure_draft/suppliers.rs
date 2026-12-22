// SPDX-License-Identifier: Apache-2.0
use super::*;

#[path = "suppliers/shared_release.rs"]
mod shared_release;

fn two_selections() -> Value {
    json!({"start":"district.submitted","placements":[
        {"id":"work-1","offer":"district.selection","from":"start","exit":"next"},
        {"id":"work-2","offer":"district.selection","from":"work-1","exit":"selected"},
        {"id":"work-3","offer":"district.assessment","from":"work-2","exit":"selected"}
    ]})
}

#[test]
fn two_possible_journeys_require_one_named_source_for_the_whole_request() {
    let temp = installation();
    let root = temp.path();
    let mut edit = two_selections();
    let report = plan(root, &edit, true);
    assert_eq!(
        report["suppliers"],
        json!([
            {"id":"work-1","role":"application-reference","from":["start"]},
            {"id":"work-2","role":"application-reference","from":["start"]},
            {"id":"work-3","role":"journey-selection","from":["work-1","work-2"]}
        ])
    );
    let call = |v: &Value| workflow_file(v)["workflow"]["bindings"]["work-3"].clone();
    assert!(call(&report).get("input").is_none());
    let args = [
        "--start",
        "district.submitted",
        "--after",
        "district.selection=selected",
        "--after",
        "district.selection=selected",
    ];
    let summary = run(root, "author", &args, true);
    assert_eq!(
        summary["activities"][0]["ambiguous"],
        json!(["journey-selection"])
    );
    let mut more = args.to_vec();
    more.extend(["--after", "district.assessment=served"]);
    run(root, "author", &more, false);
    for from in ["work-2", "work-1"] {
        edit["placements"][2]["sources"] = json!([{"role":"journey-selection","from":from}]);
        let selected = plan(root, &edit, true);
        let read = call(&selected);
        let query = &read["input"]["fields"]["query"]["fields"];
        for name in ["planRevision", "route", "stop"] {
            assert_eq!(query[name]["step"], from);
        }
        assert_eq!(
            selected["files"]["procedure.bpmn"],
            report["files"]["procedure.bpmn"]
        );
        save(root, &selected);
        assert_eq!(run(root, "author", &["--draft"], true)["choices"], edit);
    }
    edit["start"] = json!("district.registered");
    let unresolved = plan(root, &edit, true);
    assert_eq!(unresolved["suppliers"][2]["from"], json!([]));
    assert!(call(&unresolved).get("input").is_none());
    save(root, &unresolved);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], edit);
    edit["start"] = json!("district.submitted");
    assert_eq!(
        call(&plan(root, &edit, true))["input"]["fields"]["query"]["fields"]["stop"]["step"],
        "work-1"
    );
}

#[test]
fn a_sibling_visit_cannot_be_chosen_as_an_input_and_duplicate_choices_are_refused() {
    let temp = installation();
    let root = temp.path();
    let mut edit = two_selections();
    edit["placements"].as_array_mut().unwrap().insert(
        1,
        json!({"id":"work-4","offer":"district.selection","from":"work-1","exit":"incomplete"}),
    );
    for bad in [
        json!([]),
        json!([{"role":"journey-selection","from":"work-4"}]),
        json!([{"role":"journey-selection","from":"work-3"}]),
        json!([{"role":"journey-selection","from":"work-200"}]),
        json!([{"role":"other","from":"work-1"}]),
        json!([{"role":"journey-selection","from":"work-1"},{"role":"journey-selection","from":"work-2"}]),
    ] {
        edit["placements"][3]["sources"] = bad;
        plan(root, &edit, false);
    }
}

#[test]
fn refreshed_evidence_invalidates_facts_derived_from_a_prior_selection() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |text| {
        text
        .replace("types:\n", "types:\n  permit: {type: object, additionalProperties: false, required: [code], properties: {code: {type: string}}}\n")
        .replace("operations:\n", r#"operations:
  lookup:
    uses: external.get/v1
    connection: authority
    path: applications/permit
    responseSchema:
      type: object
      additionalProperties: false
      required: [status, body]
      properties:
        status: {type: integer, const: 200}
        body:
          type: object
          required: [state, permit]
          properties:
            state: {type: string, enum: [issued]}
            permit: {type: object, additionalProperties: false, required: [code], properties: {code: {type: string}}}
"#)
        .replace("    inputs: {selection: journey-selection}\n    query:", "    inputs: {selection: journey-selection, permit: permit}\n    query:\n      code: {slot: permit, field: code}")
        .replace("offers:\n",r#"offers:
  permit:
    label: Check permit
    kind: action
    operation: lookup
    inputs: {selection: journey-selection}
    query:
      stop: {slot: selection, field: stop}
    decision: /body/state
    expose: {onExit: issued, path: /body/permit, produces: permit}
"#)
    });
    let mut edit = json!({"start":"district.submitted","placements":[
        {"id":"work-1","offer":"district.selection","from":"start","exit":"next"},
        {"id":"work-2","offer":"district.permit","from":"work-1","exit":"selected"},
        {"id":"work-3","offer":"district.selection","from":"work-2","exit":"issued"},
        {"id":"work-4","offer":"district.assessment","from":"work-3","exit":"selected"}
    ]});
    let plan1 = plan(root, &edit, true);
    assert_eq!(
        missing(&plan1, "work-2", "issued", "district.assessment"),
        json!([])
    );
    assert_eq!(
        missing(&plan1, "work-3", "selected", "district.assessment"),
        json!(["permit"])
    );
    assert_eq!(
        missing(&plan1, "work-3", "incomplete", "district.assessment"),
        json!(["journey-selection", "permit"])
    );
    assert!(workflow_file(&plan1)["workflow"]["bindings"]["work-4"]
        .get("input")
        .is_none());
    let summary = run(
        root,
        "author",
        &[
            "--start",
            "district.submitted",
            "--after",
            "district.selection=selected",
            "--after",
            "district.permit=issued",
            "--after",
            "district.selection=selected",
        ],
        true,
    );
    assert_eq!(summary["activities"][0]["missing"], json!(["permit"]));
    edit["placements"][3] = json!({"id":"work-4","offer":"district.permit","from":"work-3","exit":"selected",
        "sources":[{"role":"journey-selection","from":"work-3"}]});
    edit["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"work-5","offer":"district.assessment","from":"work-4","exit":"issued"}));
    let repaired = plan(root, &edit, true);
    let file = workflow_file(&repaired);
    let query = &file["workflow"]["bindings"]["work-5"]["input"]["fields"]["query"]["fields"];
    assert_eq!(query["code"]["step"], "work-4");
    assert_eq!(query["route"]["step"], "work-3");
    assert_eq!(
        missing(&repaired, "work-4", "issued", "district.assessment"),
        json!([])
    );
}

#[test]
fn one_report_does_not_select_a_journey_for_an_independent_later_report() {
    let temp = installation();
    let mut edit = two_selections();
    edit["placements"][2]["sources"] = json!([{"role":"journey-selection","from":"work-1"}]);
    edit["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"work-4","offer":"district.assessment","from":"work-3","exit":"served"}));
    let open = plan(temp.path(), &edit, true);
    assert_eq!(open["suppliers"][3]["from"], json!(["work-1", "work-2"]));
    assert!(workflow_file(&open)["workflow"]["bindings"]["work-4"]
        .get("input")
        .is_none());
    edit["placements"][3]["sources"] = json!([{"role":"journey-selection","from":"work-2"}]);
    let chosen = plan(temp.path(), &edit, true);
    let query = |id: &str| {
        workflow_file(&chosen)["workflow"]["bindings"][id]["input"]["fields"]["query"]["fields"]
            ["stop"]["step"]
            .clone()
    };
    assert_eq!(query("work-3"), "work-1");
    assert_eq!(query("work-4"), "work-2");
}

#[test]
fn an_explicit_source_must_be_capable_of_producing_the_role_on_this_branch() {
    let temp = installation();
    let root = temp.path();
    let mut bad = two_selections();
    bad["placements"][1]["sources"] = json!([{"role":"application-reference","from":"work-1"}]);
    plan(root, &bad, false);
    let mut edit = two_selections();
    edit["placements"][0]["sources"] = json!([{"role":"application-reference","from":"start"}]);
    edit["start"] = json!("district.registered");
    let stale = plan(root, &edit, true);
    assert!(workflow_file(&stale)["workflow"]["bindings"]["work-1"]
        .get("input")
        .is_none());
    edit["start"] = json!("district.submitted");
    edit["placements"][1]["exit"] = json!("incomplete");
    edit["placements"][2]["sources"] = json!([{"role":"journey-selection","from":"work-1"}]);
    plan(root, &edit, false);
    edit["placements"][2]["sources"] = json!([{"role":"journey-selection","from":"start"}]);
    plan(root, &edit, false);
}

#[test]
fn a_renewal_keeps_the_dependencies_of_its_inputs_even_when_it_supersedes_them() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |text| {
        let role = text
            .split_once("  journey-selection:\n")
            .unwrap()
            .1
            .split_once("starts:\n")
            .unwrap()
            .0;
        text.replace(
            "starts:\n",
            &format!("  eligibility:\n{role}  permit:\n{role}starts:\n"),
        )
        .replace(
            "offers:\n",
            r#"offers:
  eligibility:
    label: Find eligibility
    kind: action
    operation: read-selection
    inputs: {request: application-reference}
    query: {application: {slot: request, field: application}}
    decision: /body/state
    expose: {onExit: selected, path: /body/journey, produces: eligibility}
  permit:
    label: Read permit
    kind: action
    operation: read-selection
    inputs: {journey: journey-selection, eligibility: eligibility}
    query:
      stop: {slot: journey, field: stop}
      approvedStop: {slot: eligibility, field: stop}
    decision: /body/state
    expose: {onExit: selected, path: /body/journey, produces: permit}
  renew:
    label: Read renewed journey
    kind: action
    operation: read-selection
    inputs: {issued: permit}
    query: {route: {slot: issued, field: route}}
    decision: /body/state
    expose: {onExit: selected, path: /body/journey, produces: journey-selection}
"#,
        )
    });
    let mut edit = json!({"start":"district.submitted","placements":[]});
    for (i, offer) in [
        "selection",
        "eligibility",
        "permit",
        "renew",
        "eligibility",
        "assessment",
    ]
    .iter()
    .enumerate()
    {
        edit["placements"].as_array_mut().unwrap().push(json!({
            "id":format!("work-{}",i+1),"offer":format!("district.{offer}"),
            "from":if i==0 {"start".to_owned()}else{format!("work-{i}")},
            "exit":if i==0 {"next"}else{"selected"}
        }));
    }
    edit["placements"][5]["sources"] = json!([{"role":"journey-selection","from":"work-4"}]);
    let renewed = plan(root, &edit, true);
    assert_eq!(
        renewed["suppliers"].as_array().unwrap().last().unwrap()["from"],
        json!(["work-1"])
    );
    assert!(workflow_file(&renewed)["workflow"]["bindings"]["work-6"]
        .get("input")
        .is_none());
}
