// SPDX-License-Identifier: Apache-2.0
//! A provider reports two codes. The owner predicts a local finding separately.
use super::{assigned, installation, plan, replace_service, run, save};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::Reader;
use serde_json::{json, Value};
use std::{fs, path::Path};

#[cfg(feature = "postgres-test")]
#[path = "observations/runtime.rs"]
mod runtime;

pub(super) fn district() -> tempfile::TempDir {
    let dir = installation();
    replace_service(dir.path(), |service| {
        let service = service
            .replace(
                "          required: [finding, route, stop, planRevision]",
                "          required: [finding, route, stop, planRevision]
          if: {properties: {finding: {const: recorded}}}
          then: {required: [accessCode, stopCode]}",
            )
            .replace(
                "enum: [served, conditional, unserved, withheld, pending]}",
                "enum: [recorded, withheld, pending]}
            accessCode: {type: string, enum: [P, F]}
            stopCode: {type: string, enum: [P, F]}",
            );
        format!(
            "{service}{}",
            r#"    classification:
      onResult: recorded
      observations:
        access: {label: Path access, path: /body/accessCode, codes: {P: passed, F: failed}}
        shelter: {label: Stop shelter, path: /body/stopCode, codes: {P: passed, F: failed}}
      findings: [served, unserved]
      rows:
        - {when: {access: passed, shelter: passed}, finding: served}
        - {when: {access: passed, shelter: failed}, finding: unserved}
        - {when: {access: failed, shelter: passed}, finding: unserved}
        - {when: {access: failed, shelter: failed}, finding: unserved}
"#
        )
    });
    dir
}

#[test]
fn classification_errors_name_the_service_offer_and_repair() {
    for (original, replacement, field, problem, repair) in [
        (
            "codes: {P: passed",
            "codes: {PRIVATE-CODE: passed",
            "observations/access/codes",
            "provider codes",
            "enum",
        ),
        (
            "        - {when: {access: failed, shelter: passed}, finding: unserved}\n",
            "",
            "rows",
            "missing",
            "access=failed, shelter=passed",
        ),
        (
            "access: failed, shelter: failed",
            "access: failed, shelter: passed",
            "rows/3/when",
            "duplicates row 3",
            "combination",
        ),
        (
            "access: failed, shelter: failed",
            "access: failed, shelter: unknown",
            "rows/3/when/shelter",
            "meaning",
            "codes",
        ),
    ] {
        let dir = district();
        replace_service(dir.path(), |text| text.replacen(original, replacement, 1));
        let report = run(dir.path(), "author", &["--draft"], false);
        let error = &report["diagnostics"][0];
        assert_eq!(error["code"], "coordinator.pack.contract");
        assert_eq!(error["source"]["file"], "packs/district/service.yaml");
        assert_eq!(
            error["path"],
            format!("/offers/assessment/classification/{field}")
        );
        assert!(
            error["message"].as_str().unwrap().contains(problem),
            "{error}"
        );
        assert!(
            error["suggestedAction"].as_str().unwrap().contains(repair),
            "{error}"
        );
        assert!(!report.to_string().contains("PRIVATE-CODE"));
        if field == "rows" {
            let project = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/school-transport");
            for name in ["workflow.yaml", "procedure.bpmn", "functions.rhai"] {
                fs::copy(project.join(name), dir.path().join(name)).unwrap();
            }
            let checked = run(dir.path(), "check", &[], false);
            assert!(
                checked["diagnostics"].as_array().unwrap().contains(error),
                "{checked}"
            );
        }
    }
}

#[test]
fn a_timer_can_only_observe_a_raw_provider_result() {
    let original = district();
    replace_service(original.path(), |v| {
        v.replace("pendingResult: pending", "pendingResult: served")
    });
    run(original.path(), "author", &["--draft"], false);
}

pub(super) fn predictions() -> Vec<Value> {
    let start = json!({"application":"application-21"});
    let journey = json!({"route":"R11","stop":"S7","planRevision":"2"});
    let mut cases = vec![json!({
        "id":"missing", "start":start,"events":{"district.submitted":{"/subject/recordReference":"application-21"}},
        "reads":[{"id":"work-1","query":start,"result":"incomplete"}],
        "ending":"end-1","office":"transport"
    })];
    for (id, result, ending, codes) in [
        ("both", "served", "end-2", Some(("P", "P"))),
        ("path-only", "unserved", "end-4", Some(("P", "F"))),
        ("shelter-only", "unserved", "end-4", Some(("F", "P"))),
        ("neither", "unserved", "end-4", Some(("F", "F"))),
        ("withheld", "withheld", "end-5", None),
        ("no-report", "pending-at-limit", "end-6", None),
    ] {
        let mut report = json!({"id":"work-2","query":journey,"result":result});
        if let Some((access, shelter)) = codes {
            report["observations"] = json!({"access":access,"shelter":shelter});
            report["pending"] = json!(1);
        }
        cases.push(json!({
            "id":id,"start":start,"events":{"district.submitted":{"/subject/recordReference":"application-21"}},
            "reads":[{"id":"work-1","query":start,"result":"selected","output":journey},report],
            "ending":ending,"office":if result=="served" {"placements"} else {"transport"}
        }));
    }
    cases
}

pub(super) fn promote(root: &Path, examples: &[Value], success: bool) -> Value {
    let collection =
        json!({"project":{"id":"stop-check","label":"Check stop access"},"examples":examples});
    fs::write(root.join("examples.json"), collection.to_string()).unwrap();
    run(root, "author", &["--promote"], success)
}

fn both_releases(reverse_access: bool) -> tempfile::TempDir {
    let dir = district();
    let root = dir.path();
    let mut service = fs::read_to_string(root.join("packs/district/service.yaml"))
        .unwrap()
        .replace("[P, F]", "[CLEAR, FAIL]")
        .replace("P: passed, F: failed", "CLEAR: passed, FAIL: failed");
    if reverse_access {
        service = service.replacen(
            "CLEAR: passed, FAIL: failed",
            "CLEAR: failed, FAIL: passed",
            1,
        );
    }
    let next = root.join("packs/district-new");
    fs::create_dir(&next).unwrap();
    fs::write(next.join("service.yaml"), &service).unwrap();
    let manifest = fs::read_to_string(root.join("packs/district/pack.yaml")).unwrap();
    let (header, _) = manifest.split_once("sha256:").unwrap();
    let pack = format!(
        "{}{}\n",
        header.replace("1.0.1", "2.0.0"),
        sha256_uri(service.as_bytes())
    );
    fs::write(next.join("pack.yaml"), &pack).unwrap();
    let pins = root.join("dependencies.yaml");
    let original = fs::read_to_string(&pins).unwrap();
    let (_, pin) = original.split_once("  district:\n").unwrap();
    let (fields, _) = pin.split_once("sha256:").unwrap();
    fs::write(
        pins,
        format!(
            "{original}  district-new:\n{}{}\n",
            fields.replace("1.0.1", "2.0.0"),
            sha256_uri(pack.as_bytes())
        ),
    )
    .unwrap();
    dir
}

fn assessment_choices(upgrade: bool) -> Value {
    let mut choices = assigned();
    choices["endings"].as_array_mut().unwrap().remove(2);
    if upgrade {
        choices["placements"][1]["provider"] = json!("district-new.assessment");
    }
    choices
}

fn assessment_cases(upgrade: bool) -> Vec<Value> {
    let mut cases = predictions();
    // Both checks pass on the first observation. The other recorded results
    // arrive on the second observation, after one pending report.
    cases[1]["reads"][1]
        .as_object_mut()
        .unwrap()
        .remove("pending");
    if upgrade {
        for case in &mut cases[1..=4] {
            let codes = case["reads"][1]["observations"].as_object_mut().unwrap();
            for code in codes.values_mut() {
                *code = match code.as_str().unwrap() {
                    "P" => json!("CLEAR"),
                    "F" => json!("FAIL"),
                    _ => unreachable!(),
                };
            }
        }
    }
    cases
}

fn checked_assessment(upgrade: bool) -> tempfile::TempDir {
    let draft = both_releases(false);
    let choices = assessment_choices(upgrade);
    save(draft.path(), &plan(draft.path(), &choices, true));
    let cases = assessment_cases(upgrade);
    let promoted = promote(draft.path(), &cases, true);
    let checked = both_releases(false);
    fs::create_dir(checked.path().join("fixtures")).unwrap();
    for (name, text) in promoted["files"].as_object().unwrap() {
        fs::write(checked.path().join(name), text.as_str().unwrap()).unwrap();
    }
    let restored = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(restored["choices"]["placements"], choices["placements"]);
    assert_eq!(restored["choices"]["examples"], json!(cases));
    checked
}

#[test]
fn provider_upgrade_preserves_requests_timing_and_findings_at_each_poll() {
    let original = checked_assessment(false);
    let switched = checked_assessment(true);
    for root in [original.path(), switched.path()] {
        run(root, "check", &["--deny-warnings"], true);
        run(root, "test", &[], true);
    }
    for (case, results) in [
        ("both", vec!["recorded"]),
        ("path-only", vec!["pending", "recorded"]),
        ("withheld", vec!["withheld"]),
        ("no-report", vec!["pending"; 5]),
    ] {
        let file = format!("fixtures/{case}.yaml");
        let load = |root: &Path| {
            Reader::new(&file)
                .scan(&fs::read(root.join(&file)).unwrap())
                .unwrap()
                .unwrap()
                .to_json_value()
        };
        let before = load(original.path());
        let mut after = load(switched.path());
        assert!(after["replies"].get("work-2").is_none());
        let responses = after["waits"]["wait-work-2"]["responses"]
            .as_array_mut()
            .unwrap();
        assert_eq!(responses.len(), results.len());
        for (reply, expected) in responses.iter_mut().zip(results) {
            let body = &mut reply["body"];
            assert_eq!(body["finding"], expected);
            for field in ["accessCode", "stopCode"] {
                if expected == "recorded" {
                    body[field] = match body[field].as_str().unwrap() {
                        "CLEAR" => json!("P"),
                        "FAIL" => json!("F"),
                        _ => panic!("unexpected code in {case}"),
                    };
                } else {
                    assert!(body.get(field).is_none());
                }
            }
        }
        assert_eq!(before, after, "{case}");
    }
}

#[test]
fn provider_upgrade_refuses_old_or_missing_codes_and_reversed_meanings() {
    let choices = assessment_choices(true);
    let cases = assessment_cases(true);
    let draft = both_releases(false);
    let root = draft.path();
    save(root, &plan(root, &choices, true));
    for (case, codes) in [
        (1, json!({"access":"P", "shelter":"CLEAR"})),
        (2, json!({"access":"CLEAR", "shelter":"F"})),
        (2, json!({"access":"CLEAR"})),
        (5, json!({"access":"CLEAR", "shelter":"FAIL"})),
    ] {
        let mut wrong = cases[case].clone();
        wrong["reads"][1]["observations"] = codes;
        fs::write(root.join("example.json"), wrong.to_string()).unwrap();
        run(root, "author", &["--example"], false);
    }
    let mut partial = cases.clone();
    partial.remove(4);
    assert!(promote(root, &partial, false).get("files").is_none());

    // The other version is intact and pinned, but CLEAR means failed access.
    let reversed = both_releases(true);
    let root = reversed.path();
    save(root, &plan(root, &choices, true));
    assert!(promote(root, &cases, false).get("files").is_none());
    let mut corrected = cases;
    for case in &mut corrected[1..=4] {
        let code = &mut case["reads"][1]["observations"]["access"];
        *code = if *code == "CLEAR" {
            json!("FAIL")
        } else {
            json!("CLEAR")
        };
    }
    promote(root, &corrected, true);
}

#[test]
fn example_limit_counts_rows_and_the_routes_they_can_cover_together() {
    let dir = installation();
    let root = dir.path();
    let source = include_str!(
        "../../../../products/coordinator/starters/water-office/packs/river/sampling.yaml"
    );
    let mut service = registry_platform_yaml::Reader::new("sampling.yaml")
        .scan(source.as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    let mut codes = json!({});
    let mut rows = Vec::new();
    for index in 0..32 {
        let meaning = format!("level-{index}");
        codes[format!("R{index}")] = json!(meaning);
        rows.push(json!({
            "when":{"reading":meaning},
            "finding":if index == 0 {"repeat"} else {"routine"}
        }));
    }
    service["operations"]["reading"]["responseSchema"]["properties"]["body"]["properties"]
        ["measurement"]["enum"] = json!(codes.as_object().unwrap().keys().collect::<Vec<_>>());
    let table = &mut service["offers"]["assess"]["classification"];
    table["observations"]["reading"]["codes"] = codes;
    table["findings"] = json!(["repeat", "routine"]);
    table["rows"] = json!(rows);
    replace_service(root, |_| serde_norway::to_string(&service).unwrap());

    let mut choices = json!({"start":"district.collected","limitSeconds":86400,
    "placements":[
        {"id":"work-1","offer":"district.assess","from":"start","exit":"next"},
        {"id":"work-2","offer":"district.assess","from":"work-1","exit":"repeat"}
    ]});
    // The first repeat shares an example with the second check: 31 + 32.
    assert!(plan(root, &choices, true).get("rehearsalBlocker").is_none());
    choices["placements"].as_array_mut().unwrap().push(json!({
        "id":"work-3","offer":"district.assess","from":"work-2","exit":"repeat"
    }));
    // Even with the endings open these three checks require 31 + 31 + 32.
    let blocked = plan(root, &choices, true);
    assert_eq!(blocked["rehearsalBlocker"], "example-limit");
    save(root, &blocked);
    assert_eq!(
        run(root, "author", &["--draft"], true)["rehearsalBlocker"],
        "example-limit"
    );
    // One shared ending needs one example, but every table row still counts.
    let mut shared = choices.clone();
    shared["endings"] = json!([
        {"id":"end-1","from":"work-1","exit":"routine","label":"Routine"},
        {"id":"end-2","from":"work-3","exit":"repeat","label":"Repeat"}]);
    shared["joins"] = json!([
        {"from":"work-2","exit":"routine","to":"end-1"},
        {"from":"work-3","exit":"routine","to":"end-1"}]);
    assert_eq!(
        plan(root, &shared, true)["rehearsalBlocker"],
        "example-limit"
    );
    for option in ["--promote", "--rehearse", "--example"] {
        let failure = run(root, "author", &[option], false);
        assert!(failure["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("64 examples"));
    }

    // Move all but one row onto the continuing branch: 1 + 31 + 32.
    for row in &mut rows[..31] {
        row["finding"] = json!("repeat");
    }
    choices["placements"][0]["rule"] = json!(rows);
    assert!(plan(root, &choices, true).get("rehearsalBlocker").is_none());
    choices["placements"][0]["rule"][30]["finding"] = json!("routine");
    assert_eq!(
        plan(root, &choices, true)["rehearsalBlocker"],
        "example-limit"
    );
}

#[test]
fn every_combination_needs_a_prediction_and_only_settled_reports_supply_codes() {
    let draft = district();
    let root = draft.path();
    let mut choices = assigned();
    choices["endings"].as_array_mut().unwrap().remove(2);
    save(root, &plan(root, &choices, true));
    let cases = predictions();
    let mut incomplete = cases.clone();
    incomplete.remove(4); // Every ending still has an example.
    assert!(promote(root, &incomplete, false).get("files").is_none());
    let mut wrong = cases[2].clone();
    // The route and office are correct. Only the predicted finding is wrong.
    wrong["reads"][1]["result"] = json!("served");
    fs::write(root.join("example.json"), wrong.to_string()).unwrap();
    run(root, "author", &["--example"], false);
    for (index, codes) in [
        (1, json!({"access":"P"})),
        (1, json!({"access":"P","shelter":"Q"})),
        (1, json!({"access":"P","shelter":"P","extra":"P"})),
        (5, json!({"access":"P","shelter":"P"})),
        (6, json!({"access":"P","shelter":"P"})),
    ] {
        let mut bad = cases[index].clone();
        bad["reads"][1]["observations"] = codes;
        fs::write(root.join("example.json"), bad.to_string()).unwrap();
        run(root, "author", &["--example"], false);
    }
    let promoted = promote(root, &cases, true);
    let name = "fixtures/path-only.yaml";
    let fixture = registry_platform_yaml::Reader::new(name)
        .scan(promoted["files"][name].as_str().unwrap().as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    let responses = &fixture["waits"]["wait-work-2"]["responses"];
    assert!(fixture["replies"].get("work-2").is_none());
    assert_eq!(responses.as_array().unwrap().len(), 2);
    assert_eq!(responses[0]["body"]["finding"], "pending");
    assert!(responses[0]["body"].get("accessCode").is_none());
    assert!(responses[0]["body"].get("stopCode").is_none());
    assert_eq!(responses[1]["body"]["finding"], "recorded");
    assert_eq!(responses[1]["body"]["accessCode"], "P");
    assert_eq!(responses[1]["body"]["stopCode"], "F");

    let checked = district();
    fs::create_dir(checked.path().join("fixtures")).unwrap();
    for (name, text) in promoted["files"].as_object().unwrap() {
        fs::write(checked.path().join(name), text.as_str().unwrap()).unwrap();
    }
    let reopened = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["examples"], json!(cases));

    // Replace one fixture with a canonical passing example for another row.
    // Every ending still has coverage, but the double failure is missing.
    let substitute = promoted["files"]["fixtures/shelter-only.yaml"]
        .as_str()
        .unwrap()
        .replace("shelter-only", "neither");
    fs::write(checked.path().join("fixtures/neither.yaml"), substitute).unwrap();
    run(checked.path(), "author", &["--draft"], false);
    super::refuse_unverified_installation(checked.path());
}

#[test]
fn a_repeated_assessment_needs_its_own_examples_for_every_row() {
    let draft = district();
    let root = draft.path();
    let mut choices = assigned();
    choices["placements"].as_array_mut().unwrap().push(json!({
        "id":"work-3","offer":"district.assessment","from":"work-2","exit":"served","waitSeconds":86400
    }));
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.remove(2);
    endings[1]["from"] = json!("work-3");
    for (n, ending) in endings[2..].to_vec().iter_mut().enumerate() {
        ending["id"] = json!(format!("end-{}", n + 7));
        ending["from"] = json!("work-3");
        ending["label"] = json!(format!("Second check {}", n + 1));
        endings.push(ending.clone());
    }
    save(root, &plan(root, &choices, true));
    let mut cases = predictions();
    let first = cases.remove(1);
    for case in &predictions()[1..] {
        let mut again = first.clone();
        again["id"] = json!(format!("again-{}", case["id"].as_str().unwrap()));
        again["office"] = case["office"].clone();
        let mut read = case["reads"][1].clone();
        read["id"] = json!("work-3");
        again["ending"] = json!(match read["result"].as_str().unwrap() {
            "served" => "end-2",
            "unserved" => "end-7",
            "withheld" => "end-8",
            "pending-at-limit" => "end-9",
            _ => unreachable!(),
        });
        again["reads"].as_array_mut().unwrap().push(read);
        cases.push(again);
    }
    let mut partial = cases.clone();
    partial.retain(|case| case["id"] != "again-neither");
    promote(root, &partial, false);
    let promoted = promote(root, &cases, true);
    let checked = district();
    fs::create_dir(checked.path().join("fixtures")).unwrap();
    for (name, text) in promoted["files"].as_object().unwrap() {
        fs::write(checked.path().join(name), text.as_str().unwrap()).unwrap();
    }
    let reopened = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["examples"], json!(cases));
}
