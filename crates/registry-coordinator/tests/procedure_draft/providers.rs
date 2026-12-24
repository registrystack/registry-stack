// SPDX-License-Identifier: Apache-2.0
//! Two reviewed releases supply different codes for the same sampling activity.
use super::{missing, plan, run, save, water, workflow_file};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::Reader;
use serde_json::{json, Value};
use std::{fs, path::Path};

fn yaml(path: &Path) -> Value {
    Reader::new("source.yaml")
        .scan(&fs::read(path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value()
}

// Pin each variation independently so incompatibilities reach the provider
// selection check, even when the local release files are perfectly intact.
fn installation(edit: impl FnOnce(&mut Value, &mut Value)) -> tempfile::TempDir {
    let temp = water::water_office();
    install_alternative(temp.path(), edit);
    temp
}

fn install_alternative(root: &Path, edit: impl FnOnce(&mut Value, &mut Value)) {
    let mut pins = yaml(&root.join("dependencies.yaml"));
    let mut pack = yaml(&root.join("packs/river/pack.yaml"));
    let mut service = yaml(&root.join("packs/river/sampling.yaml"));
    pack["version"] = json!("2.0.0");
    service["operations"]["reading"]["responseSchema"]["properties"]["body"]["properties"]
        ["measurement"]["enum"] = json!(["LOW", "MID", "HIGH"]);
    service["offers"]["assess"]["classification"]["observations"]["reading"]["codes"] =
        json!({"LOW":"in-range","MID":"borderline","HIGH":"out-of-range"});
    edit(&mut pack, &mut service);
    fs::create_dir(root.join("packs/creek")).unwrap();
    let service = serde_norway::to_string(&service).unwrap();
    fs::write(root.join("packs/creek/sampling.yaml"), &service).unwrap();
    pack["members"]["sampling.yaml"] = json!(sha256_uri(service.as_bytes()));
    let manifest = serde_norway::to_string(&pack).unwrap();
    fs::write(root.join("packs/creek/pack.yaml"), &manifest).unwrap();
    pins["releases"]["creek"] = json!({
        "publisher":pack["publisher"],"id":pack["id"],"version":pack["version"],
        "digest":sha256_uri(manifest.as_bytes())
    });
    fs::write(
        root.join("dependencies.yaml"),
        serde_norway::to_string(&pins).unwrap(),
    )
    .unwrap();
}

fn choices() -> Value {
    json!({"start":"river.collected","limitSeconds":86400,
        "placements":[
            {"id":"work-1","offer":"river.assess","from":"start","exit":"next"},
            {"id":"work-2","offer":"river.assess","provider":"creek.assess","from":"work-1","exit":"repeat"}
        ],
        "endings":[
            {"id":"end-1","from":"work-1","exit":"routine","label":"Record first result"},
            {"id":"end-2","from":"work-1","exit":"investigate","label":"Investigate first result"},
            {"id":"end-3","from":"work-2","exit":"routine","label":"Record second result"},
            {"id":"end-4","from":"work-2","exit":"repeat","label":"Arrange another visit"},
            {"id":"end-5","from":"work-2","exit":"investigate","label":"Investigate second result"}
        ]
    })
}

fn examples() -> Vec<Value> {
    let query = json!({"sample":"visit42"});
    let read = |id: &str, code: &str, result: &str| json!({"id":id,"query":query,"result":result,"observations":{"reading":code}});
    [
        vec![read("work-1","A","routine")],
        vec![read("work-1","C","investigate")],
        vec![read("work-1","B","repeat"),read("work-2","LOW","routine")],
        vec![read("work-1","B","repeat"),read("work-2","MID","repeat")],
        vec![read("work-1","B","repeat"),read("work-2","HIGH","investigate")],
    ].into_iter().enumerate().map(|(n, reads)| {
        json!({"id":format!("case-{}",n+1),"start":query,"events":{"river.collected":{"/subject/recordReference":"visit42"}},"reads":reads,"ending":format!("end-{}",n+1)})
    }).collect()
}

fn promote(root: &Path, cases: &[Value], success: bool) -> Value {
    let collection =
        json!({"project":{"id":"sampling","label":"Check a second reading"},"examples":cases});
    fs::write(root.join("examples.json"), collection.to_string()).unwrap();
    run(root, "author", &["--promote"], success)
}

fn example(root: &Path, input: &Value, success: bool) {
    fs::write(root.join("example.json"), input.to_string()).unwrap();
    let report = run(root, "author", &["--example"], success);
    assert!(!report.to_string().contains("visit42"));
}

fn activity<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == id)
        .unwrap()
}

#[test]
fn installing_a_second_provider_after_promotion_preserves_the_checked_revision() {
    let checked = water::checked(false);
    let root = checked.path();
    let original = run(root, "check", &["--deny-warnings"], true);
    let before = run(root, "author", &["--draft"], true);
    install_alternative(root, |_, _| {});
    let checked = run(root, "check", &["--deny-warnings"], true);
    assert!(checked["workflowRevision"].is_string());
    assert_eq!(checked["workflowRevision"], original["workflowRevision"]);
    run(root, "test", &[], true);
    let output = tempfile::tempdir().unwrap();
    let package = output.path().join("checked");
    run(
        root,
        "package",
        &["--output", package.to_str().unwrap()],
        true,
    );
    assert!(package.join("definition.json").is_file());
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"], before["choices"]);
    assert_eq!(reopened["checkedBase"], before["checkedBase"]);
    assert_eq!(
        activity(&reopened, "river.assess")["alternatives"],
        json!(["creek.assess"])
    );

    let mut upgraded = reopened["choices"].clone();
    upgraded["placements"][0]["provider"] = json!("creek.assess");
    for (case, code) in upgraded["examples"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip(["LOW", "MID", "HIGH"])
    {
        case["reads"][0]["observations"]["reading"] = json!(code);
    }
    save(root, &plan(root, &upgraded, true));
    let next = water::promote(root, upgraded["examples"].as_array().unwrap(), true);
    assert_eq!(workflow_file(&next)["project"]["version"], "2");
    assert_ne!(
        workflow_file(&next)["authoring"]["dependencies"],
        yaml(&root.join("workflow.yaml"))["authoring"]["dependencies"]
    );
}

#[test]
fn an_unused_alternative_still_needs_a_verified_service_member() {
    let checked = water::checked(false);
    let root = checked.path();
    install_alternative(root, |_, _| {});
    fs::write(root.join("packs/creek/sampling.yaml"), "changed\n").unwrap();
    for (command, args) in [("author", &["--draft"][..]), ("check", &[]), ("test", &[])] {
        let refused = run(root, command, args, false);
        assert_eq!(refused["diagnostics"][0]["code"], "coordinator.pack.digest");
    }
}

#[test]
fn identical_contracts_still_pin_the_provider_of_each_placement() {
    let identical_versions = || {
        let temp = water::water_office();
        let root = temp.path();
        install_alternative(root, |_, service| {
            *service = yaml(&root.join("packs/river/sampling.yaml"));
        });
        temp
    };
    let draft = identical_versions();
    let root = draft.path();
    let mut cases = examples();
    for (case, code) in cases[2..].iter_mut().zip(["A", "B", "C"]) {
        case["reads"][1]["observations"]["reading"] = json!(code);
    }
    let mut selection = choices();
    save(root, &plan(root, &selection, true));
    let first = promote(root, &cases, true);
    let provider = selection["placements"][1]
        .as_object_mut()
        .unwrap()
        .remove("provider")
        .unwrap();
    selection["placements"][0]["provider"] = provider;
    save(root, &plan(root, &selection, true));
    let second = promote(root, &cases, true);

    // Both assignments are valid and generate the same executable.
    let original = workflow_file(&first);
    let mut swapped = workflow_file(&second);
    assert_eq!(original["operations"], swapped["operations"]);
    assert_eq!(original["workflow"], swapped["workflow"]);
    assert_eq!(
        first["files"]["functions.rhai"],
        second["files"]["functions.rhai"]
    );
    assert_ne!(
        original["authoring"]["dependencies"],
        swapped["authoring"]["dependencies"]
    );

    let checked = identical_versions();
    let root = checked.path();
    fs::create_dir(root.join("fixtures")).unwrap();
    for (name, body) in second["files"].as_object().unwrap() {
        fs::write(root.join(name), body.as_str().unwrap()).unwrap();
    }
    run(root, "check", &["--deny-warnings"], true);
    swapped["authoring"]["dependencies"] = original["authoring"]["dependencies"].clone();
    fs::write(
        root.join("workflow.yaml"),
        serde_norway::to_string(&swapped).unwrap(),
    )
    .unwrap();
    outdated(root);
    super::refuse_unverified_installation(root);
}

/// The reference of the version is not the one of this installation. Its owner
/// can open it and is told, and nothing else accepts it.
fn outdated(root: &Path) {
    let opened = run(root, "author", &["--draft"], true);
    let mut findings = opened["diagnostics"].as_array().unwrap().iter();
    let code = "procedure.version.installation-changed";
    let found = findings.find(|finding| finding["code"] == code).unwrap();
    // The tool does not know the cause, so it names both of them.
    for cause in ["changed since", "changed the version by hand"] {
        assert!(super::words(found).contains(cause), "{opened}");
    }
}

#[test]
fn repinning_a_used_release_even_with_identical_operations_requires_review() {
    let source = installation(|_, _| {});
    save(source.path(), &plan(source.path(), &choices(), true));
    let project = promote(source.path(), &examples(), true);
    for alias in ["river", "creek"] {
        let checked = installation(|_, _| {});
        let root = checked.path();
        fs::create_dir(root.join("fixtures")).unwrap();
        for (name, body) in project["files"].as_object().unwrap() {
            fs::write(root.join(name), body.as_str().unwrap()).unwrap();
        }
        let manifest = root.join(format!("packs/{alias}/pack.yaml"));
        let changed = format!("{}\n", fs::read_to_string(&manifest).unwrap());
        fs::write(manifest, &changed).unwrap();
        let dependencies = root.join("dependencies.yaml");
        let mut pins = yaml(&dependencies);
        pins["releases"][alias]["digest"] = json!(sha256_uri(changed.as_bytes()));
        fs::write(dependencies, serde_norway::to_string(&pins).unwrap()).unwrap();
        outdated(root);
        super::refuse_unverified_installation(root);
    }
}

#[test]
fn selection_preserves_the_offer_and_compiles_each_translation_separately() {
    let draft = installation(|_, _| {});
    let root = draft.path();
    let report = run(root, "author", &["--draft"], true);
    let pins = yaml(&root.join("dependencies.yaml"));
    let river = activity(&report, "river.assess");
    let creek = activity(&report, "creek.assess");
    assert_eq!(river["release"], pins["releases"]["river"]);
    assert_eq!(creek["release"], pins["releases"]["creek"]);
    assert_ne!(river["release"]["digest"], creek["release"]["digest"]);
    assert_eq!(river["alternatives"], json!(["creek.assess"]));
    for (activity, code) in [(river, "A"), (creek, "LOW")] {
        assert_eq!(
            activity["classification"]["observations"]["reading"]["codes"][code],
            "in-range"
        );
    }
    let choices = choices();
    let preview = plan(root, &choices, true);
    assert_eq!(
        missing(&preview, "work-1", "repeat", "creek.assess"),
        json!(["sample-ref"])
    );
    assert_eq!(
        missing(&preview, "work-1", "repeat", "river.assess"),
        json!([])
    );
    save(root, &preview);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["placements"], choices["placements"]);
    assert_eq!(activity(&reopened, "river.assess"), river);
    assert_eq!(activity(&reopened, "creek.assess"), creek);
    assert_eq!(
        reopened["exampleFields"]["activities"],
        json!([{"id":"river.assess","echo":true}])
    );
    let cases = examples();
    let result = promote(root, &cases, true);
    let project = workflow_file(&result);
    let bindings = &project["workflow"]["bindings"];
    let operation = |id: &str| bindings[id]["operation"].as_str().unwrap();
    assert_ne!(operation("work-1"), operation("work-2"));
    assert_ne!(
        bindings["result-work-1"]["choose"]["transform"],
        bindings["result-work-2"]["choose"]["transform"]
    );
    assert_eq!(bindings["work-1"]["input"], bindings["work-2"]["input"]);
    for (step, codes) in [
        ("work-1", json!(["A", "B", "C"])),
        ("work-2", json!(["LOW", "MID", "HIGH"])),
    ] {
        assert_eq!(
            project["operations"][operation(step)]["responseSchema"]["properties"]["body"]
                ["properties"]["measurement"]["enum"],
            codes
        );
    }
    let checked = installation(|_, _| {});
    fs::create_dir(checked.path().join("fixtures")).unwrap();
    for (name, source) in result["files"].as_object().unwrap() {
        fs::write(checked.path().join(name), source.as_str().unwrap()).unwrap();
    }
    run(checked.path(), "check", &["--deny-warnings"], true);
    run(checked.path(), "test", &[], true);
    let restored = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(restored["choices"]["placements"], choices["placements"]);
    assert_eq!(restored["choices"]["examples"], json!(cases));

    // The checked executable still uses creek. Its reference must survive.
    let mut edited = project;
    let selected = edited["authoring"]["placements"]["work-2"]
        .as_object_mut()
        .unwrap();
    assert_eq!(selected.remove("provider"), Some(json!("creek.assess")));
    fs::write(
        checked.path().join("workflow.yaml"),
        serde_norway::to_string(&edited).unwrap(),
    )
    .unwrap();
    outdated(checked.path());
    super::refuse_unverified_installation(checked.path());
}

#[test]
fn codes_and_coverage_belong_to_each_use() {
    let draft = installation(|_, _| {});
    let root = draft.path();
    save(root, &plan(root, &choices(), true));
    let cases = examples();
    example(root, &cases[0], true);
    example(root, &cases[2], true);
    for (step, code) in [(0, "MID"), (1, "A")] {
        let mut wrong = cases[2].clone();
        wrong["reads"][step]["observations"]["reading"] = json!(code);
        example(root, &wrong, false);
    }
    let mut missing = cases[2].clone();
    missing["reads"][1]
        .as_object_mut()
        .unwrap()
        .remove("observations");
    example(root, &missing, false);
    // Each omission leaves all three meanings represented across the pair.
    for omitted in [0, 4] {
        let mut partial = cases.clone();
        partial.remove(omitted);
        let refused = promote(root, &partial, false);
        assert!(refused.get("files").is_none());
        assert!(refused["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("combination"));
    }
}

#[test]
fn a_verified_pin_cannot_make_a_reversed_translation_match_the_prediction() {
    let draft = installation(|_, service| {
        let codes =
            &mut service["offers"]["assess"]["classification"]["observations"]["reading"]["codes"];
        codes["LOW"] = json!("out-of-range");
        codes["HIGH"] = json!("in-range");
    });
    let root = draft.path();
    save(root, &plan(root, &choices(), true));
    let mut cases = examples();
    example(root, &cases[2], false);
    assert!(promote(root, &cases, false).get("files").is_none());
    cases[2]["reads"][1]["observations"]["reading"] = json!("HIGH");
    cases[4]["reads"][1]["observations"]["reading"] = json!("LOW");
    promote(root, &cases, true);
}

#[test]
fn a_provider_must_name_another_installed_offer_and_omitting_it_keeps_the_original() {
    let draft = installation(|_, _| {});
    let root = draft.path();
    let mut selection = choices();
    for invalid in [
        "river.assess",
        "creek",
        "stream.assess",
        "creek.unknown",
        "creek.collected",
    ] {
        selection["placements"][1]["provider"] = json!(invalid);
        assert!(plan(root, &selection, false).get("files").is_none());
    }
    selection["placements"][1]
        .as_object_mut()
        .unwrap()
        .remove("provider");
    save(root, &plan(root, &selection, true));
    let mut cases = examples();
    example(root, &cases[2], false);
    for (case, code) in cases[2..].iter_mut().zip(["A", "B", "C"]) {
        case["reads"][1]["observations"]["reading"] = json!(code);
    }
    promote(root, &cases, true);
}

#[test]
fn incompatible_installed_releases_are_neither_offered_nor_accepted() {
    for change in [
        "publisher",
        "id",
        "version",
        "name",
        "connection",
        "path",
        "query",
        "response",
        "meanings",
        "row order",
    ] {
        let installation = installation(|pack, service| {
            let offer = &mut service["offers"]["assess"];
            match change {
                "publisher" => pack["publisher"] = json!("other-office"),
                "id" => pack["id"] = json!("other-desk"),
                "version" => pack["version"] = json!("1.0.0"),
                "name" => {
                    let renamed = offer.take();
                    service["offers"] = json!({"recheck":renamed});
                }
                "connection" => service["operations"]["reading"]["connection"] = json!("another"),
                "path" => service["operations"]["reading"]["path"] = json!("samples/other"),
                "query" => {
                    offer["query"] = json!({"specimen":{"slot":"request","field":"sample"}});
                    let body = &mut service["operations"]["reading"]["responseSchema"]
                        ["properties"]["body"];
                    body["required"][0] = json!("specimen");
                    let sample = body["properties"]
                        .as_object_mut()
                        .unwrap()
                        .remove("sample")
                        .unwrap();
                    body["properties"]["specimen"] = sample;
                }
                "response" => {
                    service["operations"]["reading"]["responseSchema"]["properties"]["body"]
                        ["properties"]["extra"] = json!({"type":"string"})
                }
                "meanings" => {
                    let table = &mut offer["classification"];
                    table["observations"]["reading"]["codes"]["MID"] = json!("uncertain");
                    table["rows"][1]["when"]["reading"] = json!("uncertain");
                }
                "row order" => offer["classification"]["rows"]
                    .as_array_mut()
                    .unwrap()
                    .swap(0, 1),
                _ => unreachable!(),
            }
        });
        let root = installation.path();
        let report = run(root, "author", &["--draft"], true);
        assert!(
            activity(&report, "river.assess")
                .get("alternatives")
                .is_none(),
            "{change}"
        );
        let mut selection = choices();
        if change == "name" {
            selection["placements"][1]["provider"] = json!("creek.recheck");
        }
        assert!(
            plan(root, &selection, false).get("files").is_none(),
            "{change}"
        );
    }
}
