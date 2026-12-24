// SPDX-License-Identifier: Apache-2.0
use super::{assigned, examples, installation, plan, promote, run, save};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn checked() -> tempfile::TempDir {
    let source = installation();
    save(source.path(), &plan(source.path(), &assigned(), true));
    let promoted = promote(source.path(), &examples(), true);
    let checked = installation();
    write_checked(checked.path(), &promoted);
    checked
}

fn write_checked(root: &Path, promoted: &Value) {
    for (name, content) in promoted["files"].as_object().unwrap() {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content.as_str().unwrap()).unwrap();
    }
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(snapshot(&path));
        } else {
            files.insert(path.clone(), fs::read(path).unwrap());
        }
    }
    files
}

fn preview(root: &Path, command: &str, success: bool) -> Value {
    let before = snapshot(root);
    let report = run(root, "author", &[command], success);
    assert_eq!(snapshot(root), before);
    report
}

fn export(root: &Path, placements: &[&str], success: bool) -> Value {
    let id = match placements {
        ["work-1"] => "selection",
        ["work-2"] => "assessment",
        _ => "journey",
    };
    let request = json!({"publisher":"valley","id":id,"version":"1.0.0","placements":placements});
    fs::write(root.join("export.json"), request.to_string()).unwrap();
    preview(root, "--export-activity", success)
}

#[test]
fn an_authored_installation_with_only_the_packs_must_fail_ordinary_check() {
    let project = checked();
    let root = project.path();
    run(root, "check", &[], true);
    let directory = tempfile::tempdir().unwrap();
    fs::rename(
        root.join("dependencies.yaml"),
        directory.path().join("dependencies.yaml"),
    )
    .unwrap();
    for command in ["check", "test"] {
        let result = run(root, command, &[], false);
        assert!(
            result["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == registry_platform_config::UNAVAILABLE_CODE
                    && d.to_string().contains("dependencies.yaml")),
            "{result}"
        );
    }
    let destination = directory.path().join("package");
    run(
        root,
        "package",
        &["--output", destination.to_str().unwrap()],
        false,
    );
    assert!(!destination.exists());
}

#[test]
fn export_shares_only_the_selected_work_and_its_examples() {
    let source = checked();
    let release = export(source.path(), &["work-1", "work-2"], true);
    let pin = &release["pin"];
    assert_eq!(pin["publisher"], "valley");
    assert_eq!(pin["id"], "journey");
    assert_eq!(pin["version"], "1.0.0");
    assert!(pin["digest"].as_str().unwrap().starts_with("sha256:"));
    let files = release["files"].as_object().unwrap();
    assert_eq!(files.len(), 4);
    for name in [
        "pack.yaml",
        "workflow.yaml",
        "procedure.bpmn",
        "examples.yaml",
    ] {
        let body = files[name].as_str().unwrap();
        assert!(!body.is_empty());
        for local in [
            "district.submitted",
            "/subject/recordReference",
            "journey-check",
            "accessibility",
            "Check the outstanding journey.",
            "end-1",
            "end-6",
        ] {
            assert!(!body.contains(local), "{name} includes {local}");
        }
    }
}

fn office(service: &Path, activities: &[(&str, &Value)]) -> tempfile::TempDir {
    office_with_services(&[("north", service)], activities)
}

fn office_with_services(
    services: &[(&str, &Path)],
    activities: &[(&str, &Value)],
) -> tempfile::TempDir {
    let office = tempfile::tempdir().unwrap();
    let root = office.path();
    install(root, services, activities);
    let empty = json!({"start":"north.submitted","placements":[]});
    save(root, &plan(root, &empty, true));
    office
}

fn install(root: &Path, services: &[(&str, &Path)], activities: &[(&str, &Value)]) {
    let mut pins = String::new();
    for (alias, service) in services {
        let dir = root.join("packs").join(alias);
        fs::create_dir_all(&dir).unwrap();
        for name in ["pack.yaml", "service.yaml"] {
            fs::copy(service.join("packs/district").join(name), dir.join(name)).unwrap();
        }
        let original = fs::read_to_string(service.join("dependencies.yaml")).unwrap();
        let (header, pin) = original.split_once("  district:\n").unwrap();
        if pins.is_empty() {
            pins.push_str(header);
        }
        pins.push_str(&format!("  {alias}:\n{pin}"));
    }
    for (alias, release) in activities {
        let dir = root.join("packs").join(alias);
        fs::create_dir(&dir).unwrap();
        for (name, body) in release["files"].as_object().unwrap() {
            fs::write(dir.join(name), body.as_str().unwrap()).unwrap();
        }
        pins.push_str(&format!("  {alias}: {}\n", release["pin"]));
    }
    fs::write(root.join("dependencies.yaml"), pins).unwrap();
}

fn place(root: &Path, activity: &str, from: &str, exit: &str, success: bool) -> Value {
    let request = json!({"activity":activity,"service":"north","from":from,"exit":exit});
    fs::write(root.join("place.json"), request.to_string()).unwrap();
    preview(root, "--place-activity", success)
}

fn assessment_uses(report: &Value, assessment: &str, selection: &str) {
    let workflow = super::super::workflow_file(report);
    let query = &workflow["workflow"]["bindings"][assessment]["input"]["fields"]["query"]["fields"];
    for field in ["planRevision", "route", "stop"] {
        assert_eq!(query[field]["step"], selection);
    }
}

#[test]
fn the_picker_names_the_installed_sequence_and_its_external_inputs() {
    let source = checked();
    let pair = export(source.path(), &["work-1", "work-2"], true);
    let receiver = office_with_services(
        &[("north", source.path()), ("south", source.path())],
        &[("pair", &pair)],
    );
    let draft = preview(receiver.path(), "--draft", true);
    let copies = draft["sharedActivities"].as_array().unwrap();
    assert_eq!(copies.len(), 2);
    for (index, service) in ["north", "south"].iter().enumerate() {
        assert_eq!(
            copies[index],
            json!({"activity":"pair","service":service,"release":pair["pin"],
            "steps":[format!("{service}.selection"),format!("{service}.assessment")],
            "inputs":[{"offer":format!("{service}.selection"),"role":"application-reference"}]})
        );
    }
    let choices = json!({"start":"north.submitted","placements":[
        {"id":"work-1","from":"start","exit":"next","offer":"north.selection"},
        {"id":"work-2","from":"work-1","exit":"selected","offer":"north.selection"}
    ]});
    let proposed = plan(receiver.path(), &choices, true);
    assert_eq!(proposed["sharedActivities"], draft["sharedActivities"]);
    let point = proposed["points"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["from"] == "work-2" && p["exit"] == "selected")
        .unwrap();
    let read = point["available"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "north.assessment")
        .unwrap();
    assert_eq!(read["ambiguous"], json!(["journey-selection"]));
}

#[test]
fn repeated_placements_keep_their_own_selection_and_wait_after_reopening() {
    let source = checked();
    let pair = export(source.path(), &["work-1", "work-2"], true);
    let receiver = office(source.path(), &[("pair", &pair)]);
    let root = receiver.path();
    let first = place(root, "pair", "start", "next", true);
    save(root, &first);
    place(root, "pair", "start", "next", false);
    let second = place(root, "pair", "work-2", "conditional", true);
    let mut choices = second["choices"].clone();
    let placements = &mut choices["placements"];
    assert_eq!(placements.as_array().unwrap().len(), 4);
    for index in [0usize, 2] {
        assert_eq!(placements[index]["offer"], "north.selection");
        assert_eq!(placements[index + 1]["offer"], "north.assessment");
        assert_eq!(placements[index + 1]["waitSeconds"], 86400);
    }
    assessment_uses(&second, "work-2", "work-1");
    assessment_uses(&second, "work-4", "work-3");
    save(root, &second);
    placements[3]["waitSeconds"] = json!(172800);
    let revised = plan(root, &choices, true);
    save(root, &revised);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"], choices);
    let copies = &reopened["choices"]["placements"];
    for index in [0usize, 2] {
        assert_eq!(
            copies[index]["copiedFrom"],
            json!({"activity":"pair","step":"work-1"})
        );
        assert_eq!(
            copies[index + 1]["copiedFrom"],
            json!({"activity":"pair","step":"work-2"})
        );
    }
    assert_eq!(reopened["files"], revised["files"]);
    assessment_uses(&reopened, "work-2", "work-1");
    assessment_uses(&reopened, "work-4", "work-3");
    let xml =
        roxmltree::Document::parse(reopened["files"]["procedure.bpmn"].as_str().unwrap()).unwrap();
    for (wait, duration) in [("wait-work-2", "P1D"), ("wait-work-4", "P2D")] {
        let boundary = xml
            .descendants()
            .find(|n| n.attribute("attachedToRef") == Some(wait))
            .unwrap();
        let timer = boundary
            .descendants()
            .find(|n| n.has_tag_name("timeDuration"))
            .unwrap();
        assert_eq!(timer.text(), Some(duration));
    }
}

#[test]
fn a_single_assessment_needs_a_selected_journey_at_the_destination() {
    let source = checked();
    let selection = export(source.path(), &["work-1"], true);
    let assessment = export(source.path(), &["work-2"], true);
    let receiver = office(
        source.path(),
        &[("pick", &selection), ("assess", &assessment)],
    );
    let root = receiver.path();
    place(root, "assess", "start", "next", false);
    save(root, &place(root, "pick", "start", "next", true));
    place(root, "assess", "work-1", "incomplete", false);
    let result = place(root, "assess", "work-1", "selected", true);
    assessment_uses(&result, "work-2", "work-1");
}

#[test]
fn unknown_regions_and_changed_release_members_are_refused_without_writes() {
    let source = checked();
    export(source.path(), &["work-1", "work-99"], false);
    let pair = export(source.path(), &["work-1", "work-2"], true);
    let receiver = office(source.path(), &[("pair", &pair)]);
    let root = receiver.path();
    place(root, "pair", "start", "next", true);
    let examples = root.join("packs/pair/examples.yaml");
    let original = fs::read_to_string(&examples).unwrap();
    fs::write(examples, format!("{original}\n# changed\n")).unwrap();
    place(root, "pair", "start", "next", false);
}

#[test]
fn a_locally_repinned_service_cannot_replace_the_one_used_by_the_activity() {
    let source = checked();
    let pair = export(source.path(), &["work-1", "work-2"], true);
    let changed = installation();
    super::super::replace_service(changed.path(), |s| format!("{s}\n# new service release\n"));
    // The correct pin is available in the south. The north start supplies
    // the required application role, but its service digest differs.
    let receiver = office_with_services(
        &[("north", changed.path()), ("south", source.path())],
        &[("pair", &pair)],
    );
    place(receiver.path(), "pair", "start", "next", false);
}

#[test]
fn local_predictions_promote_a_standalone_project_and_reopen_with_copy_origins() {
    let source = checked();
    let pair = export(source.path(), &["work-1", "work-2"], true);
    let activities = [("pair", &pair)];
    let receiver = office(source.path(), &activities);
    let root = receiver.path();
    let mut choices = place(root, "pair", "start", "next", true)["choices"].clone();
    let local = assigned();
    for field in ["deadlineFollowUp", "endings"] {
        choices[field] = local[field].clone();
    }
    choices["limitSeconds"] = json!(345600);
    choices["endings"][2]["followUp"]["office"] = json!("regional-access");
    save(root, &plan(root, &choices, true));

    let mut forged = choices.clone();
    forged["placements"][1]["copiedFrom"]["step"] = json!("work-1");
    fs::write(root.join("choices.json"), forged.to_string()).unwrap();
    preview(root, "--plan", false);

    let mut predictions = examples();
    for example in &mut predictions {
        for read in example["reads"].as_array_mut().unwrap() {
            if read["pending"] == 0 {
                read.as_object_mut().unwrap().remove("pending");
            }
        }
        let sample = example["events"]
            .as_object_mut()
            .unwrap()
            .remove("district.submitted")
            .unwrap();
        example["events"]["north.submitted"] = sample;
        if example["id"] == "conditional" {
            example["office"] = json!("regional-access");
        }
    }
    let promoted = promote(root, &predictions, true);
    let standalone = tempfile::tempdir().unwrap();
    let output = standalone.path();
    write_checked(output, &promoted);
    run(output, "check", &["--deny-warnings"], true);
    let cases = run(output, "test", &[], true);
    assert_eq!(
        cases["fixtures"].as_array().unwrap().len(),
        predictions.len()
    );
    let package = tempfile::tempdir().unwrap();
    let destination = package.path().join("package");
    run(
        output,
        "package",
        &["--output", destination.to_str().unwrap()],
        true,
    );
    assert!(destination.join("definition.json").is_file());

    // Only editing requires the receiving office's reviewed releases.
    install(output, &[("north", source.path())], &activities);
    let reopened = run(output, "author", &["--draft"], true);
    choices["examples"] = json!(predictions);
    assert_eq!(reopened["choices"], choices);
    for (index, step) in ["work-1", "work-2"].into_iter().enumerate() {
        assert_eq!(
            reopened["choices"]["placements"][index]["copiedFrom"],
            json!({"activity":"pair","step":step})
        );
    }

    // Identical steps under a new pin are not the reviewed source of the copy.
    let replacement = tempfile::tempdir().unwrap();
    let mut repinned = pair;
    let manifest = format!("{}\n", repinned["files"]["pack.yaml"].as_str().unwrap());
    repinned["pin"]["digest"] = json!(registry_platform_config::sha256_uri(manifest.as_bytes()));
    repinned["files"]["pack.yaml"] = json!(manifest);
    let output = replacement.path();
    install(output, &[("north", source.path())], &[("pair", &repinned)]);
    run(output, "author", &["--draft"], true);
    write_checked(output, &promoted);
    let opened = run(output, "author", &["--draft"], true);
    let warning = &opened["diagnostics"][0];
    let code = "procedure.version.installation-changed";
    assert_eq!(warning["code"], code, "{opened}");
    super::super::refuse_unverified_installation(output);
}

#[test]
fn a_new_placement_cannot_inherit_a_removed_checked_caption() {
    let source = checked();
    let root = source.path();
    let path = root.join("procedure.bpmn");
    let original = fs::read_to_string(&path).unwrap();
    let named = original.replace(
        r#"<message id="work-2.report"/>"#,
        r#"<message id="work-2.report" name="First assessment only"/>"#,
    );
    assert_ne!(original, named);
    fs::write(path, named).unwrap();
    let assessment = export(root, &["work-2"], true);
    assert!(!assessment["files"]
        .to_string()
        .contains("First assessment only"));
    install(
        root,
        &[("district", installation().path())],
        &[("assess", &assessment)],
    );

    let mut choices = preview(root, "--draft", true)["choices"].take();
    let old_assessment = choices["placements"][1].clone();
    choices["placements"].as_array_mut().unwrap().truncate(1);
    choices["endings"] = json!([]);
    for example in choices["examples"].as_array_mut().unwrap() {
        example["reads"].as_array_mut().unwrap().truncate(1);
    }
    let removed = plan(root, &choices, true);
    assert!(!removed["files"]
        .to_string()
        .contains("First assessment only"));
    save(root, &removed);
    // A direct plan can reuse an ID that automatic placement has reserved.
    // The saved draft no longer has a message with that ID.
    assert_eq!(old_assessment["id"], "work-2");
    choices["placements"]
        .as_array_mut()
        .unwrap()
        .push(old_assessment);
    let replanned = plan(root, &choices, true);
    assert!(!replanned["files"]
        .to_string()
        .contains("First assessment only"));

    let request =
        json!({"activity":"assess","service":"district","from":"work-1","exit":"selected"});
    fs::write(root.join("place.json"), request.to_string()).unwrap();
    let placed = preview(root, "--place-activity", true);
    assert!(!placed["files"]
        .to_string()
        .contains("First assessment only"));
    assert_eq!(placed["choices"]["placements"][1]["id"], "work-3");
    save(root, &placed);
    assert_eq!(preview(root, "--draft", true)["files"], placed["files"]);
}

#[test]
fn a_shared_activity_uses_the_service_names_and_keeps_local_ones() {
    let source = checked();
    let root = source.path();
    let plain = export(root, &["work-2"], true);
    // Name the step in the draft, then promote it as the next version.
    let mut choices = preview(root, "--draft", true)["choices"].take();
    choices["placements"][1]["label"] = json!("Our local check");
    save(root, &plan(root, &choices, true));
    let named = promote(root, choices["examples"].as_array().unwrap(), true);
    fs::remove_dir_all(root.join("draft")).unwrap();
    write_checked(root, &named);
    let assessment = export(root, &["work-2"], true);
    assert_eq!(assessment["files"], plain["files"]);
    install(
        root,
        &[("district", installation().path())],
        &[("assess", &assessment)],
    );
    let mut choices = preview(root, "--draft", true)["choices"].take();
    let open = choices["endings"].as_array_mut().unwrap().remove(2);
    save(root, &plan(root, &choices, true));
    let request =
        json!({"activity":"assess","service":"district","from":"work-2","exit":open["exit"]});
    fs::write(root.join("place.json"), request.to_string()).unwrap();
    let placed = preview(root, "--place-activity", true);
    let work = &placed["choices"]["placements"];
    assert_eq!(work[1]["label"], "Our local check");
    assert!(work[2].get("label").is_none());
    save(root, &placed);
    assert_eq!(preview(root, "--draft", true)["files"], placed["files"]);
}

#[test]
fn a_removed_step_referenced_by_a_prediction_is_not_reused() {
    let source = checked();
    let pair = export(source.path(), &["work-1", "work-2"], true);
    let receiver = office(source.path(), &[("pair", &pair)]);
    let root = receiver.path();
    let mut choices = place(root, "pair", "start", "next", true)["choices"].clone();
    let mut missing = examples().remove(0);
    missing["events"] = json!({"north.submitted":{"/subject/recordReference":"application-21"}});
    choices["examples"] = json!([missing]);
    save(root, &plan(root, &choices, true));
    choices["placements"] = json!([]);
    save(root, &plan(root, &choices, true));
    let placed = place(root, "pair", "start", "next", true);
    assert_eq!(placed["choices"]["examples"], choices["examples"]);
    for step in placed["choices"]["placements"].as_array().unwrap() {
        assert_ne!(step["id"], "work-1");
    }

    // A sample kept beside the route holds its number in the same way.
    let sample = &mut choices["examples"][0];
    sample["reads"].as_array_mut().unwrap().truncate(1);
    assert_eq!(sample["reads"][0]["id"], "work-1");
    let mut retained = sample["reads"][0].clone();
    retained["id"] = json!("work-2");
    sample["comparisonReads"] = json!([retained]);
    save(root, &plan(root, &choices, true));
    let placed = place(root, "pair", "start", "next", true);
    assert_eq!(placed["choices"]["examples"], choices["examples"]);
    let steps = placed["choices"]["placements"].as_array().unwrap();
    assert_eq!(steps[0]["id"], "work-3");
    assert_eq!(steps[1]["id"], "work-4");
}

#[test]
fn an_external_journey_input_cannot_be_supplied_by_the_selection_inside_the_copy() {
    let author = installation();
    let mut choices = assigned();
    choices["placements"].as_array_mut().unwrap().insert(
        1,
        json!({
            "id":"work-3","offer":"district.selection","from":"work-1","exit":"selected"
        }),
    );
    choices["placements"][2]["from"] = json!("work-3");
    choices["placements"][2]["sources"] = json!([{"role":"journey-selection","from":"work-1"}]);
    let mut ending = choices["endings"][0].clone();
    ending["id"] = json!("end-7");
    ending["from"] = json!("work-3");
    ending["label"] = json!("Second selection missing");
    choices["endings"].as_array_mut().unwrap().push(ending);
    let mut cases = examples();
    for case in &mut cases[1..] {
        let mut second = case["reads"][0].clone();
        second["id"] = json!("work-3");
        second["output"]["planRevision"] = json!("3");
        case["reads"].as_array_mut().unwrap().insert(1, second);
    }
    let mut incomplete = cases[0].clone();
    incomplete["id"] = json!("second-missing");
    incomplete["ending"] = json!("end-7");
    incomplete["reads"][0]["id"] = json!("work-3");
    incomplete["reads"]
        .as_array_mut()
        .unwrap()
        .insert(0, cases[1]["reads"][0].clone());
    cases.push(incomplete);
    save(author.path(), &plan(author.path(), &choices, true));
    let source = installation();
    write_checked(source.path(), &promote(author.path(), &cases, true));
    let pair = export(source.path(), &["work-3", "work-2"], true);
    let receiver = office(source.path(), &[("pair", &pair)]);
    let root = receiver.path();
    place(root, "pair", "start", "next", false);
    let local = json!({"start":"north.submitted","placements":[
        {"id":"work-1","offer":"north.selection","from":"start","exit":"next"}
    ]});
    save(root, &plan(root, &local, true));
    let placed = place(root, "pair", "work-1", "selected", true);
    assert_eq!(
        placed["choices"]["placements"][2]["sources"],
        json!([{"role":"journey-selection","from":"work-1"}])
    );
    assessment_uses(&placed, "work-3", "work-1");
}

fn yaml_member(release: &Value, name: &str) -> Value {
    registry_platform_yaml::Reader::new(name)
        .scan(release["files"][name].as_str().unwrap().as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn repin_member(release: &Value, name: &str, member: &Value) -> Value {
    let digest = |body: &str| registry_platform_config::sha256_uri(body.as_bytes());
    let mut updated = release.clone();
    let mut pack = yaml_member(release, "pack.yaml");
    let body = serde_norway::to_string(member).unwrap();
    pack["members"][name] = json!(digest(&body));
    let manifest = serde_norway::to_string(&pack).unwrap();
    updated["pin"]["digest"] = json!(digest(&manifest));
    updated["files"]["pack.yaml"] = json!(manifest);
    updated["files"][name] = json!(body);
    updated
}

#[test]
fn reviewed_hashes_do_not_make_inconsistent_journey_examples_valid() {
    let source = checked();
    let pair = export(source.path(), &["work-1", "work-2"], true);
    let samples = yaml_member(&pair, "examples.yaml");
    let discover = |release: &Value, success| {
        let office = tempfile::tempdir().unwrap();
        install(
            office.path(),
            &[("north", source.path())],
            &[("pair", release)],
        );
        preview(office.path(), "--draft", success);
    };
    let control = repin_member(&pair, "examples.yaml", &samples);
    assert_eq!(control, pair);
    discover(&control, true);
    let served = samples["examples"]
        .as_array()
        .unwrap()
        .iter()
        .position(|reads| reads[1]["result"] == "served")
        .unwrap();
    for change in ["query", "field", "output", "echo", "pending", "too-long"] {
        let mut edited = samples.clone();
        let reads = &mut edited["examples"][served];
        match change {
            "query" => reads[1]["query"]["stop"] = json!("S9"),
            "field" => {
                let query = reads[1]["query"].as_object_mut().unwrap();
                let stop = query.remove("stop").unwrap();
                query.insert("station".to_owned(), stop);
            }
            "output" => {
                reads[0].as_object_mut().unwrap().remove("output").unwrap();
            }
            "echo" => {
                let mut echo = reads[1]["query"].clone();
                echo["route"] = json!("R12");
                reads[1]["echo"] = echo;
            }
            "pending" => reads[1]["pending"] = json!(5),
            "too-long" => reads[0]["query"]["application"] = json!("a".repeat(65)),
            _ => unreachable!(),
        }
        let release = repin_member(&pair, "examples.yaml", &edited);
        assert_ne!(release["pin"], pair["pin"], "{change}");
        discover(&release, false);
    }
}

#[test]
fn discovery_rejects_a_selection_invalidated_by_an_incomplete_refresh() {
    let author = installation();
    let mut choices = assigned();
    choices["placements"] = json!([
        {"id":"work-1","offer":"district.selection","from":"start","exit":"next"},
        {"id":"work-2","offer":"district.selection","from":"work-1","exit":"selected"},
        {"id":"work-3","offer":"district.selection","from":"work-2","exit":"incomplete"},
        {"id":"work-4","offer":"district.assessment","from":"work-3","exit":"selected","waitSeconds":86400}
    ]);
    let endings = choices["endings"].as_array_mut().unwrap();
    for ending in &mut endings[1..] {
        ending["from"] = json!("work-4");
    }
    let mut cases = examples();
    let selected = cases[1]["reads"][0].clone();
    let incomplete = cases[0]["reads"][0].clone();
    let mut refresh = incomplete.clone();
    refresh["id"] = json!("work-2");
    let mut latest = selected.clone();
    latest["id"] = json!("work-3");
    // Identical journey values cannot prove which selection supplied the request.
    for case in &mut cases[1..] {
        let mut assessment = case["reads"][1].clone();
        assessment["id"] = json!("work-4");
        case["reads"] = json!([selected, refresh, latest, assessment]);
    }
    for (id, step, exit, label, mut reads) in [
        (
            "end-7",
            "work-2",
            "selected",
            "Refresh succeeded",
            json!([selected, selected]),
        ),
        (
            "end-8",
            "work-3",
            "incomplete",
            "Still incomplete",
            json!([selected, refresh, incomplete]),
        ),
    ] {
        let mut ending = endings[0].clone();
        ending["id"] = json!(id);
        ending["from"] = json!(step);
        ending["exit"] = json!(exit);
        ending["label"] = json!(label);
        endings.push(ending);
        let mut case = cases[0].clone();
        case["id"] = json!(format!("refresh-{exit}"));
        case["ending"] = json!(id);
        reads.as_array_mut().unwrap().last_mut().unwrap()["id"] = json!(step);
        case["reads"] = reads;
        cases.push(case);
    }
    let planned = plan(author.path(), &choices, true);
    assessment_uses(&planned, "work-4", "work-3");
    save(author.path(), &planned);
    let source = installation();
    write_checked(source.path(), &promote(author.path(), &cases, true));
    let release = export(
        source.path(),
        &["work-1", "work-2", "work-3", "work-4"],
        true,
    );
    let discover = |activity: &Value, success| {
        let receiver = tempfile::tempdir().unwrap();
        install(
            receiver.path(),
            &[("north", source.path())],
            &[("refresh", activity)],
        );
        preview(receiver.path(), "--draft", success);
    };
    discover(&release, true);
    let mut workflow = yaml_member(&release, "workflow.yaml");
    assert_eq!(repin_member(&release, "workflow.yaml", &workflow), release);
    let from = &mut workflow["workflow"]["bindings"]["work-4"]["sources"][0]["from"];
    assert_eq!(*from, "work-3");
    *from = json!("work-1");
    discover(&repin_member(&release, "workflow.yaml", &workflow), false);
}
