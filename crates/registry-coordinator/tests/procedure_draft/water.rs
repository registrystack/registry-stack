// SPDX-License-Identifier: Apache-2.0
//! A new observation contract, with no installed procedure or stored examples.
#[cfg(feature = "postgres-test")]
#[path = "water/runtime.rs"]
mod runtime;

use super::{plan, run, save, workflow_file};
use serde_json::{json, Value};
use std::{fs, path::Path};

pub(super) fn water_office() -> tempfile::TempDir {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/water-office");
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir_all(temp.path().join("packs/river")).unwrap();
    for file in [
        "dependencies.yaml",
        "packs/river/pack.yaml",
        "packs/river/sampling.yaml",
    ] {
        fs::copy(source.join(file), temp.path().join(file)).unwrap();
    }
    temp
}

#[test]
fn a_finding_cannot_invent_a_pending_or_withheld_reply() {
    for name in ["withheld", "pending", "pending-at-limit", "recorded"] {
        let installation = super::installation();
        let source =
            fs::read_to_string(water_office().path().join("packs/river/sampling.yaml")).unwrap();
        super::replace_service(installation.path(), |_| source.replace("routine", name));
        run(installation.path(), "author", &["--draft"], false);
    }
}

fn choices() -> Value {
    json!({"start":"river.collected","limitSeconds":86400,
    "placements":[{"id":"work-1","offer":"river.assess","from":"start","exit":"next"}],
    "endings":[
        {"id":"end-1","from":"work-1","exit":"routine","label":"Record the result"},
        {"id":"end-2","from":"work-1","exit":"repeat","label":"Resample"},
        {"id":"end-3","from":"work-1","exit":"investigate","label":"Start investigation"}
    ]})
}

fn examples(local: bool) -> Vec<Value> {
    let sample = json!({"sample":"visit42"});
    let mut codes = ["A", "B", "C"];
    if local {
        codes.swap(0, 1);
    }
    ["routine","repeat","investigate"].iter().enumerate().map(|(i,result)| {
        json!({"id":result,"start":sample,"events":{"river.collected":{"/subject/recordReference":"visit42"}},"ending":format!("end-{}",i+1),
            "reads":[{"id":"work-1","query":sample,"result":result,"observations":{"reading":codes[i]}}]})
    }).collect()
}

pub(super) fn promote(root: &Path, predictions: &[Value], success: bool) -> Value {
    let cases =
        json!({"project":{"id":"water-check","label":"Sample follow-up"},"examples":predictions});
    fs::write(root.join("examples.json"), cases.to_string()).unwrap();
    run(root, "author", &["--promote"], success)
}

pub(super) fn checked(local: bool) -> tempfile::TempDir {
    let installation = water_office();
    let root = installation.path();
    let report = run(root, "author", &["--draft"], true);
    let activity = &report["activities"][0];
    assert_eq!(
        activity["exits"],
        json!(["routine", "repeat", "investigate"])
    );
    let mut work = choices();
    let baseline = plan(root, &work, true);
    if local {
        let mut rows = activity["classification"]["rows"].clone();
        rows[0]["finding"] = json!("repeat");
        rows[1]["finding"] = json!("routine");
        work["placements"][0]["rule"] = rows.clone();
        let changed = plan(root, &work, true);
        assert_eq!(
            changed["files"]["procedure.bpmn"],
            baseline["files"]["procedure.bpmn"]
        );
        assert_eq!(
            workflow_file(&changed)["workflow"]["bindings"]["work-1"]["rule"],
            rows
        );
        save(root, &changed);
        assert!(promote(root, &examples(false), false)
            .get("files")
            .is_none());
    } else {
        save(root, &baseline);
    }
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], work);
    let project = promote(root, &examples(local), true);
    let output = water_office();
    fs::create_dir(output.path().join("fixtures")).unwrap();
    for (name, body) in project["files"].as_object().unwrap() {
        fs::write(output.path().join(name), body.as_str().unwrap()).unwrap();
    }
    output
}

#[test]
fn activity_reads_must_agree_with_the_effective_finding_table_even_after_repinning() {
    use registry_platform_config::sha256_uri;
    for local in [false, true] {
        let source = checked(local);
        let request =
            json!({"publisher":"river","id":"sample","version":"1.0.0","placements":["work-1"]});
        fs::write(source.path().join("export.json"), request.to_string()).unwrap();
        let release = run(source.path(), "author", &["--export-activity"], true);
        let receiver = water_office();
        let root = receiver.path();
        let folder = root.join("packs/sample");
        fs::create_dir(&folder).unwrap();
        for (name, body) in release["files"].as_object().unwrap() {
            fs::write(folder.join(name), body.as_str().unwrap()).unwrap();
        }
        let deps = fs::read_to_string(root.join("dependencies.yaml")).unwrap();
        let original = release["files"]["examples.yaml"].as_str().unwrap();
        let original_pack = release["files"]["pack.yaml"].as_str().unwrap();
        let install = |examples: &str| {
            let pack = original_pack.replace(
                &sha256_uri(original.as_bytes()),
                &sha256_uri(examples.as_bytes()),
            );
            let mut pin = release["pin"].clone();
            pin["digest"] = json!(sha256_uri(pack.as_bytes()));
            fs::write(folder.join("examples.yaml"), examples).unwrap();
            fs::write(folder.join("pack.yaml"), pack).unwrap();
            fs::write(
                root.join("dependencies.yaml"),
                format!("{deps}  sample: {pin}\n"),
            )
            .unwrap();
        };
        install(original);
        run(root, "author", &["--draft"], true);
        let changed = original.replace("reading: A", "reading: B");
        assert_ne!(changed, original);
        install(&changed);
        run(root, "author", &["--draft"], false);
    }
}

#[test]
fn a_working_copy_and_shared_reads_declare_their_own_file_formats() {
    let source = checked(false);
    let request =
        json!({"publisher":"river","id":"sample","version":"1.0.0","placements":["work-1"]});
    fs::write(source.path().join("export.json"), request.to_string()).unwrap();
    let release = run(source.path(), "author", &["--export-activity"], true);
    let draft = plan(water_office().path(), &choices(), true);
    for (report, name, kind, version) in [
        (&draft, "workflow.yaml", "CoordinatorDraft", "draft"),
        (&release, "workflow.yaml", "CoordinatorDraft", "draft"),
        (
            &release,
            "examples.yaml",
            "CoordinatorActivityReads",
            "activity-reads",
        ),
    ] {
        let doc = registry_platform_yaml::Reader::new(name)
            .scan(report["files"][name].as_str().unwrap().as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        assert_eq!(doc["kind"], kind);
        assert_eq!(
            doc["apiVersion"],
            format!("id.registrystack.org/formats/coordinator/{version}/v1")
        );
    }
}

#[test]
fn an_office_can_change_findings_without_changing_the_provider_or_the_routes() {
    for local in [false, true] {
        let output = checked(local);
        run(output.path(), "check", &["--deny-warnings"], true);
        run(output.path(), "test", &[], true);
        let draft = run(output.path(), "author", &["--draft"], true);
        let selection = &draft["choices"]["placements"][0];
        assert_eq!(selection.get("rule").is_some(), local);
        if local {
            assert_eq!(selection["rule"][0]["finding"], "repeat");
        }
        assert_eq!(draft["choices"]["examples"], json!(examples(local)));
    }
}

#[test]
fn the_office_can_only_reassign_a_complete_table() {
    let temp = water_office();
    let root = temp.path();
    let table = &run(root, "author", &["--draft"], true)["activities"][0]["classification"]["rows"];
    for (index, field, value) in [
        (0, "when", json!({"reading":"borderline"})),
        (1, "finding", json!("other")),
        (2, "finding", json!("routine")),
    ] {
        let mut proposal = choices();
        let mut rows = table.clone();
        rows[index][field] = value;
        proposal["placements"][0]["rule"] = rows;
        assert!(plan(root, &proposal, false).get("files").is_none());
    }
    let mut proposal = choices();
    proposal["placements"][0]["rule"] = json!([table[0], table[1]]);
    plan(root, &proposal, false);
    let other = super::installation();
    let mut plain = super::choices();
    plain["placements"][0]["rule"] = table.clone();
    plan(other.path(), &plain, false);
}
