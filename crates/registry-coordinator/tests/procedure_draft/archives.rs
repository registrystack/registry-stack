// SPDX-License-Identifier: Apache-2.0
//! Build a route from an installation with no procedure or saved predictions.
use super::{plan, run, save, workflow_file};
use serde_json::{json, Value};
use std::{fs, path::Path};

fn archive_office() -> tempfile::TempDir {
    let original = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/archive-office");
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir_all(temp.path().join("packs/archive")).unwrap();
    for file in [
        "dependencies.yaml",
        "packs/archive/pack.yaml",
        "packs/archive/service.yaml",
    ] {
        fs::copy(original.join(file), temp.path().join(file)).unwrap();
    }
    temp
}

fn choices() -> Value {
    json!({
        "start":"archive.offered", "limitSeconds":86400,
        "deadlineFollowUp":{"office":"liaison","work":"Ask the archives for an update."},
        "placements":[
            {"id":"work-1","offer":"archive.transfer","from":"start","exit":"next"},
            {"id":"work-2","offer":"archive.appraisal","from":"work-1","exit":"lodged","waitSeconds":3600},
            {"id":"work-3","offer":"archive.entry","from":"work-2","exit":"accepted"}
        ],
        "endings":[
            {"id":"end-1","from":"work-1","exit":"withdrawn","label":"Offer withdrawn","meaning":"closed-without-decision",
             "followUp":{"office":"intake","work":"Confirm the withdrawal to the sender."}},
            {"id":"end-2","from":"work-2","exit":"return","label":"Return to sender","meaning":"refused",
             "followUp":{"office":"intake","work":"Explain the appraisal to the sender."}},
            {"id":"end-3","from":"work-2","exit":"pending-at-limit","label":"Appraisal overdue","meaning":"closed-without-decision",
             "followUp":{"office":"liaison","work":"Ask the archives for an update."}},
            {"id":"end-4","from":"work-3","exit":"listed","label":"Entry confirmed","meaning":"granted"},
            {"id":"end-5","from":"work-3","exit":"missing","label":"Entry missing","meaning":"other",
             "followUp":{"office":"indexing","work":"Find the missing entry."}}
        ]
    })
}

fn predictions() -> Vec<Value> {
    let start = json!({"transfer":"TR-48", "agency":"parks"});
    let request = json!({"transferRef":"TR-48"});
    let packet = json!({"lot":"L-19","issue":"5"});
    let mut examples = vec![json!({
        "id":"withdrawn", "start":start,"events":{"archive.offered":{"/subject/proposalReference":"TR-48","/data/agency":"parks"}}, "ending":"end-1","office":"intake",
        "reads":[{"id":"work-1","query":request,"result":"withdrawn"}]
    })];
    for (name, verdict, entry, ending, office) in [
        ("returned", "return", None, "end-2", Some("intake")),
        (
            "overdue",
            "pending-at-limit",
            None,
            "end-3",
            Some("liaison"),
        ),
        ("listed", "accepted", Some("listed"), "end-4", None),
        (
            "missing",
            "accepted",
            Some("missing"),
            "end-5",
            Some("indexing"),
        ),
    ] {
        let mut case = json!({"id":name, "start":start,"events":{"archive.offered":{"/subject/proposalReference":"TR-48","/data/agency":"parks"}}, "ending":ending,
            "reads":[{"id":"work-1","query":request,"result":"lodged","output":packet},
                     {"id":"work-2","query":packet,"result":verdict}]});
        if let Some(entry) = entry {
            case["reads"][1]["pending"] = json!(1);
            case["reads"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":"work-3","result":entry,
                "query":{"agency":"parks","lot":"L-19","issue":"5"}}));
        }
        if let Some(office) = office {
            case["office"] = json!(office);
        }
        examples.push(case);
    }
    examples
}

#[test]
fn archives_keep_the_proposal_and_the_selected_packet_distinct_across_a_wait() {
    let temp = archive_office();
    let root = temp.path();
    let draft = plan(root, &choices(), true);
    save(root, &draft);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], draft["files"]);
    assert_eq!(
        reopened["exampleFields"]["start"],
        json!(["agency", "transfer"])
    );
    let workflow = workflow_file(&reopened);
    let query = |step: &str| {
        workflow["workflow"]["bindings"][step]["input"]["fields"]["query"]["fields"].clone()
    };
    assert_eq!(
        query("work-2"),
        json!({
            "lot":{"type":"step","step":"work-1","path":"/body/packet/lot"},
            "issue":{"type":"step","step":"work-1","path":"/body/packet/issue"}
        })
    );
    assert_eq!(
        query("work-3")["agency"],
        json!({"type":"input","path":"/agency"})
    );
    assert!(draft["files"]["procedure.bpmn"]
        .as_str()
        .unwrap()
        .contains("work-2.assessment-ready"));

    let examples = predictions();
    let collection = json!({"project":{"id":"archive-transfers","label":"Archive transfers"},"examples":examples});
    fs::write(root.join("examples.json"), collection.to_string()).unwrap();
    let checked = run(root, "author", &["--promote", "--deny-warnings"], true);
    assert_eq!(checked["examples"], 5);
    let output = tempfile::tempdir().unwrap();
    fs::create_dir(output.path().join("fixtures")).unwrap();
    let files = checked["files"].as_object().unwrap();
    for file in ["workflow.yaml", "functions.rhai", "procedure.bpmn"] {
        fs::write(output.path().join(file), files[file].as_str().unwrap()).unwrap();
    }
    for example in &examples {
        let file = format!("fixtures/{}.yaml", example["id"].as_str().unwrap());
        fs::write(output.path().join(&file), files[&file].as_str().unwrap()).unwrap();
    }
    let installed = archive_office();
    fs::create_dir(installed.path().join("fixtures")).unwrap();
    for name in files.keys() {
        fs::copy(output.path().join(name), installed.path().join(name)).unwrap();
    }
    let reopened = run(installed.path(), "author", &["--draft"], true);
    let restored = reopened["choices"]["examples"].as_array().unwrap();
    assert_eq!(restored.len(), examples.len());
    for prediction in examples {
        assert!(restored.contains(&prediction), "lost {}", prediction["id"]);
    }
    let listed = registry_platform_yaml::Reader::new("fixtures/listed.yaml")
        .scan(files["fixtures/listed.yaml"].as_str().unwrap().as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    assert_eq!(
        listed["source"]["event"]["subject"]["proposalReference"],
        "TR-48"
    );
    assert_eq!(listed["source"]["event"]["data"]["agency"], "parks");
    assert_eq!(listed["expect"]["workflowElapsedSeconds"], 900);
    assert_eq!(listed["expect"]["followUpAbsent"], true);
    let result = run(
        output.path(),
        "check",
        &["--explain", "--deny-warnings"],
        true,
    );
    assert_eq!(result["procedureCases"].as_array().unwrap().len(), 5);
    let mut altered = workflow_file(&checked);
    altered["workflow"]["bindings"]["end-4"]["followUp"] =
        json!({"office":"indexing","work":"Investigate this entry."});
    fs::write(
        output.path().join("workflow.yaml"),
        serde_norway::to_string(&altered).unwrap(),
    )
    .unwrap();
    let refused = run(output.path(), "test", &[], false);
    assert!(refused["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["path"] == "/expect/followUpAbsent"));
}

#[test]
fn archive_predictions_check_the_office_and_echoed_packet() {
    let temp = archive_office();
    let root = temp.path();
    save(root, &plan(root, &choices(), true));
    let examples = predictions();
    let mut wrong_office = examples[1].clone();
    wrong_office["office"] = json!("liaison");
    let mut wrong_lot = examples[3].clone();
    wrong_lot["reads"][1]["echo"] = json!({"lot":"L-20","issue":"5"});
    for input in [wrong_office, wrong_lot] {
        fs::write(root.join("example.json"), input.to_string()).unwrap();
        let report = run(root, "author", &["--example"], false);
        for private in ["L-19", "L-20", "TR-48", "parks"] {
            assert!(!report.to_string().contains(private));
        }
    }
}
