// SPDX-License-Identifier: Apache-2.0
use super::super::workflow_file;
use super::{assigned, examples, installation, plan, promote, run, save};
use serde_json::{json, Value};
use std::{fs, path::Path};

#[path = "names.rs"]
mod names;

pub(crate) fn install(promoted: &Value) -> tempfile::TempDir {
    let temp = installation();
    fs::create_dir(temp.path().join("fixtures")).unwrap();
    fs::create_dir(temp.path().join("draft")).unwrap();
    for (name, value) in promoted["files"].as_object().unwrap() {
        fs::write(temp.path().join(name), value.as_str().unwrap()).unwrap();
    }
    temp
}

fn check_single_application_source(root: &Path) {
    use registry_coordinator::{definition::Definition, scenarios};

    let definition = Definition::load(root).unwrap();
    let path = root.join("fixtures/missing.yaml");
    let mut sample = registry_platform_yaml::Reader::new("fixtures/missing.yaml")
        .scan(&fs::read(path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    let project = |sample: &Value| {
        let doc = scenarios::decode(&sample.to_string(), "missing.yaml").unwrap();
        doc.cases[0]
            .start_input(&definition)
            .map(|input| input.into_owned())
    };
    assert_eq!(project(&sample).unwrap()["application"], "application-21");
    sample["source"]["event"]["data"]["application"] = json!("application-22");
    let refused = project(&sample).unwrap_err();
    assert_eq!(refused.code, "scenario.source-event");
    assert_eq!(refused.field.as_deref(), Some("/source/event"));
    assert!(!refused.to_string().contains("application-22"));
}

#[test]
fn a_saved_submission_refuses_a_payload_reference_before_the_first_read() {
    check_single_application_source(install(&first()).path());
}

#[test]
fn switching_event_source_requires_new_samples_and_preserves_both_after_promotion() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let mut draft = run(root, "author", &["--draft"], true)["choices"].clone();
    draft["start"] = json!("district.received");
    let preview = plan(root, &draft, true);
    save(root, &preview);
    let mut tests = draft["examples"].as_array().unwrap().clone();
    // An equivalent producer supplies the same role. Its event sample must
    // still be supplied independently, even if all predictions are unchanged.
    super::example(root, &tests[0], false);
    promote(root, &tests, false);
    unchanged(root, &one);
    assert_eq!(
        preview["exampleFields"]["event"],
        json!({"application":"/data/newApplication"})
    );
    assert_eq!(
        tests[0]["events"]["district.submitted"]["/subject/recordReference"],
        "application-21"
    );
    tests[0]["events"]["district.received"] = json!({"/data/newApplication":"other-application"});
    let refused = super::example(root, &tests[0], false);
    assert!(refused.to_string().contains("/expect/input"), "{refused}");
    assert!(!refused.to_string().contains("other-application"));
    for sample in &mut tests {
        sample["events"]["district.received"] = json!({"/data/newApplication":"application-21"});
        super::example(root, sample, true);
    }
    draft["examples"] = json!(tests);
    let mut discarded = draft.clone();
    discarded["examples"][0]["events"]
        .as_object_mut()
        .unwrap()
        .remove("district.submitted");
    plan(root, &discarded, false);
    let mut unknown = draft.clone();
    unknown["examples"][0]["events"]["unknown.start"] = json!({"/data/no":"n"});
    plan(root, &unknown, false);
    save(root, &plan(root, &draft, true));
    let two = promote(root, &tests, true);
    unchanged(root, &one);
    let copy = install(&two);
    let reopened = run(copy.path(), "author", &["--draft"], true);
    assert_eq!(reopened["choices"], draft);
    assert_eq!(reopened["checkedBase"]["version"], "2");
    check_single_application_source(copy.path());
    run(copy.path(), "check", &["--deny-warnings"], true);
    run(copy.path(), "test", &[], true);
}

#[test]
fn changing_start_after_correcting_a_kept_sample_keeps_the_latest_draft_answer() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let mut draft = run(root, "author", &["--draft"], true)["choices"].clone();
    draft["examples"][0]["events"]["district.submitted"]["/subject/recordReference"] =
        json!("edited");
    save(root, &plan(root, &draft, true));
    let mut reopened = run(root, "author", &["--draft"], true)["choices"].clone();
    reopened["start"] = json!("district.received");
    let switched = plan(root, &reopened, true);
    assert_eq!(switched["choices"]["examples"], draft["examples"]);
    unchanged(root, &one);
}

#[test]
fn exchanged_bpmn_keeps_writer_formatting_across_rehearsal_and_checked_revision() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let original = one["files"]["procedure.bpmn"].as_str().unwrap();
    let prior = run(root, "check", &["--explain", "--deny-warnings"], true);
    // BPMN writers expand empty tags, omit the standard interrupting
    // default and change indentation or attribute order.
    let returned = original
        .replace(" cancelActivity=\"true\"", "")
        .replace(
            "<process ",
            "<process isClosed=\"false\" processType=\"None\" ",
        )
        .replace(
            "<serviceTask ",
            "<serviceTask implementation=\"##WebService\" startQuantity=\"1\" ",
        )
        .replace(
            "<startEvent ",
            "<startEvent parallelMultiple=\"false\" isInterrupting=\"true\" ",
        )
        .replace("/>", " />")
        .replace("><timeDuration>", ">\n        <timeDuration>")
        .replace(
            "id=\"procedure\" isExecutable=\"true\"",
            "isExecutable = 'true' id=\"procedure\"",
        );
    let path = root.join("procedure.bpmn");
    fs::write(&path, &returned).unwrap();
    let review = run(root, "check", &["--explain", "--deny-warnings"], true);
    for key in ["workflowRevision", "presentation", "procedureCases"] {
        assert_eq!(review[key], prior[key], "{key}");
    }
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(
        opened["files"]["procedure.bpmn"],
        returned.replace("'true'", "'false'")
    );
    save(root, &opened);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["files"], reopened["files"]);
    let kept = reopened["choices"]["examples"].as_array().unwrap();
    let next = promote(root, kept, true);
    assert_eq!(next["files"]["procedure.bpmn"], returned);
    assert_eq!(fs::read_to_string(&path).unwrap(), returned);
    let mut edit = opened["choices"].clone();
    edit["placements"][1]["waitSeconds"] = json!(64800);
    let updated = plan(root, &edit, true);
    save(root, &updated);
    let shorter = promote(root, kept, true);
    assert_eq!(
        shorter["files"]["procedure.bpmn"],
        returned.replace(">P1D<", ">PT18H<")
    );
    // The actual source bytes, including harmless formatting, still pin
    // any in-progress draft. A later external edit invalidates the base.
    fs::write(&path, original).unwrap();
    run(root, "author", &["--draft"], false);
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn exchanged_bpmn_never_discards_foreign_content_or_changes_timer_behavior() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let original = one["files"]["procedure.bpmn"].as_str().unwrap();
    for (before, after) in [
        ("cancelActivity=\"true\"", "cancelActivity=\"false\""),
        ("cancelActivity=\"true\"", "cancelActivity=\"other\""),
        ("<startEvent", "<!-- review this -->\n    <startEvent"),
        ("<startEvent", "<?extra value?>\n    <startEvent"),
        ("<startEvent", "<startEvent custom=\"other\""),
        ("<startEvent", "<startEvent parallelMultiple=\"true\""),
        ("<serviceTask", "<serviceTask startQuantity=\"2\""),
        ("<serviceTask", "<serviceTask implementation=\"local\""),
        ("isExecutable=\"true\"", "isExecutable=\"false\""),
        ("<timeDuration>P1D", "<timeDuration>PT18H"),
        (
            "<conditionExpression>selected",
            "<conditionExpression>incomplete",
        ),
        (
            "<messageEventDefinition",
            "<messageEventDefinition xmlns=\"urn:other\"",
        ),
        (
            "name=\"Check whether the stop is served\"",
            "name=\"Something else\"",
        ),
    ] {
        let changed = original.replacen(before, after, 1);
        assert_ne!(original, changed);
        fs::write(root.join("procedure.bpmn"), &changed).unwrap();
        run(root, "author", &["--draft"], false);
        run(root, "check", &["--deny-warnings"], false);
        assert_eq!(
            fs::read_to_string(root.join("procedure.bpmn")).unwrap(),
            changed
        );
    }
}

#[test]
fn message_captions_survive_revision_but_identities_stay_fixed() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let path = root.join("procedure.bpmn");
    let original = one["files"]["procedure.bpmn"].as_str().unwrap();
    let message = r#"<message id="work-2.report"/>"#;
    assert!(original.contains(message), "{original}");
    let prior = run(root, "check", &["--explain", "--deny-warnings"], true);
    for caption in [
        "",
        "Résultat du transporteur",
        "L&apos;avis &amp; la date",
        "Cancel",
        "&quot;1 &lt; 2&quot; > &#10;&#9;&#x201C;fin&#x201D;",
    ] {
        let named = format!(r#"<message name='{caption}' id="work-2.report"/>"#);
        let returned = original.replace(message, &named);
        fs::write(&path, &returned).unwrap();
        let review = run(root, "check", &["--explain", "--deny-warnings"], true);
        assert_eq!(review["workflowRevision"], prior["workflowRevision"]);
        run(root, "test", &[], true);
        let opened = run(root, "author", &["--draft"], true);
        assert_eq!(
            opened["files"]["procedure.bpmn"],
            returned.replace("isExecutable=\"true\"", "isExecutable=\"false\"")
        );
        // An ordinary timer edit keeps every other byte.
        let mut choices = opened["choices"].clone();
        choices["placements"][1]["waitSeconds"] = json!(64800);
        let shorter = plan(root, &choices, true);
        assert!(shorter.get("layoutRedrawn").is_none());
        save(root, &shorter);
        assert_eq!(
            run(root, "author", &["--draft"], true)["files"],
            shorter["files"]
        );
        let promoted = promote(root, choices["examples"].as_array().unwrap(), true);
        assert_eq!(
            promoted["files"]["procedure.bpmn"],
            returned.replace(">P1D<", ">PT18H<")
        );
        let next = install(&promoted);
        let reopened = run(next.path(), "author", &["--draft"], true);
        assert_eq!(reopened["choices"], choices);
        assert!(reopened["files"]["procedure.bpmn"]
            .as_str()
            .unwrap()
            .contains(&named));
        // A route edit redraws the shapes. The caption is still the owner's.
        let removed = choices["endings"].as_array_mut().unwrap().remove(1);
        assert_eq!(removed["from"], "work-2");
        let redrawn = plan(root, &choices, true);
        let xml = redrawn["files"]["procedure.bpmn"].as_str().unwrap();
        let doc = roxmltree::Document::parse(xml).unwrap();
        let kept = doc
            .descendants()
            .find(|n| n.attribute("id") == Some("work-2.report"))
            .unwrap();
        let source = roxmltree::Document::parse(&returned).unwrap();
        let wanted = source
            .descendants()
            .find(|n| n.attribute("id") == Some("work-2.report"))
            .unwrap();
        assert_eq!(kept.attribute("name"), wanted.attribute("name"));
        assert_eq!(redrawn["layoutRedrawn"], true);
        save(root, &redrawn);
        assert_eq!(
            run(root, "author", &["--draft"], true)["files"],
            redrawn["files"]
        );
        // Only the same message keeps the caption. A new one starts without
        // any and a removed one leaves nothing behind.
        let mut added = choices.clone();
        added["placements"].as_array_mut().unwrap().push(json!({
            "id":"work-3","offer":"district.assessment","from":"work-2","exit":removed["exit"],"waitSeconds":86400
        }));
        let added = plan(root, &added, true);
        let xml = added["files"]["procedure.bpmn"].as_str().unwrap();
        assert!(xml.contains(r#"<message id="work-3.report"/>"#), "{xml}");
        assert_eq!(xml.matches(&format!("name='{caption}'")).count(), 1);
        for list in ["placements", "endings"] {
            let kept = choices[list].as_array().unwrap().iter();
            choices[list] = kept
                .filter(|item| item["id"] != "work-2" && item["from"] != "work-2")
                .cloned()
                .collect();
        }
        let without = plan(root, &choices, true);
        let xml = without["files"]["procedure.bpmn"].as_str().unwrap();
        assert!(!xml.contains("<message") && !xml.contains(&format!("name='{caption}'")));
        fs::remove_dir_all(root.join("draft")).unwrap();
        fs::create_dir(root.join("draft")).unwrap();
    }
    for changed in [
        original.replace("work-2.report", "report-work-2"),
        original.replace("work-2.report", "work-1.report"),
        original.replace(message, r#"<message id="other" name="work-2.report"/>"#),
        original.replace("messageRef=\"work-2.report\"", "messageRef=\"other\""),
        original.replace(message, r#"<message id="work-2.report" itemRef="other"/>"#),
        original.replace(message, &format!("{message}<message id=\"other\"/>")),
    ] {
        assert_ne!(changed, original);
        fs::write(&path, &changed).unwrap();
        run(root, "author", &["--draft"], false);
        run(root, "check", &["--deny-warnings"], false);
        assert_eq!(fs::read_to_string(&path).unwrap(), changed);
    }
}

// Spell a saved diagram the way a modeller writes it, with the defaults,
// spacing, quotes, moved shapes and captions that a real one returns.
fn remodel(diagram: &str, message: &str) -> String {
    let returned = diagram
        .replace(" cancelActivity=\"true\"", "")
        .replace(
            "<process id=\"procedure\" isExecutable=\"false\"",
            "<process isClosed=\"false\" isExecutable='false' id=\"procedure\" processType=\"None\"",
        )
        .replace(
            "<serviceTask ",
            "<serviceTask completionQuantity=\"1\" implementation=\"##WebService\" ",
        )
        .replace("><timeDuration>", ">\n        <timeDuration>")
        .replace("Bounds x=\"40\"", "Bounds x=\"42.5\"")
        .replace("waypoint x=\"76\"", "waypoint x=\"78.5\"")
        .replace(
            &format!("<message id=\"{message}\"/>"),
            &format!("<message id=\"{message}\" name='L&apos;avis attendu'/>"),
        )
        .replace("/>", " />");
    for kept in ["isClosed", "42.5", "78.5", "L&apos;avis"] {
        assert!(returned.contains(kept), "{kept}");
    }
    returned
}

fn drawing(report: &Value) -> &str {
    report["files"]["procedure.bpmn"].as_str().unwrap()
}

#[test]
fn a_draft_returned_by_a_modeller_reopens_unchanged_and_stays_editable() {
    let source = installation();
    let root = source.path();
    let path = root.join("draft/procedure.bpmn");
    let mut partial = assigned();
    let still_pending = partial["endings"].as_array_mut().unwrap().pop().unwrap();
    for choices in [&partial, &assigned()] {
        let saved = plan(root, choices, true);
        save(root, &saved);
        let returned = remodel(drawing(&saved), "work-2.report").replace(
            "name=\"Incomplete selection\"",
            "name='Ask the family &amp; wait'",
        );
        fs::write(&path, &returned).unwrap();
        let opened = run(root, "author", &["--draft"], true);
        assert_eq!(drawing(&opened), returned);
        assert_eq!(
            opened["files"]["workflow.yaml"],
            saved["files"]["workflow.yaml"]
        );
        assert!(opened.get("layoutRedrawn").is_none());
        let mut expected = saved["choices"].clone();
        expected["endings"][0]["label"] = json!("Ask the family & wait");
        assert_eq!(opened["choices"], expected);
        assert_eq!(fs::read_to_string(&path).unwrap(), returned);

        // A timer and an ending title can still change in place.
        let mut edit = opened["choices"].clone();
        edit["placements"][1]["waitSeconds"] = json!(64800);
        edit["endings"][1]["label"] = json!("Check seats");
        let updated = plan(root, &edit, true);
        assert_eq!(
            drawing(&updated),
            returned
                .replace(">P1D<", ">PT18H<")
                .replace("\"Seat review\"", "\"Check seats\"")
        );
        save(root, &updated);
        assert_eq!(
            run(root, "author", &["--draft"], true)["files"],
            updated["files"]
        );
    }
    // A route edit needs a new drawing and says so. Captions still survive.
    let opened = run(root, "author", &["--draft"], true);
    let mut route = opened["choices"].clone();
    assert_eq!(
        route["endings"].as_array_mut().unwrap().pop().unwrap()["id"],
        still_pending["id"]
    );
    let redrawn = plan(root, &route, true);
    assert_eq!(redrawn["layoutRedrawn"], true);
    assert!(drawing(&redrawn).contains("name='L&apos;avis attendu'"));
    assert!(!drawing(&redrawn).contains("42.5"));
    save(root, &redrawn);
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        redrawn["files"]
    );
}

#[test]
fn a_timer_changed_in_a_returned_draft_keeps_old_predictions_until_the_owner_corrects_them() {
    use crate::officer_decision as decision;
    let source = decision::installation();
    save(
        source.path(),
        &plan(source.path(), &decision::journey(), true),
    );
    let mut late = decision::example("day-ten", &["approved", "paid"], ("end-1", "central"));
    late["reads"][0]["response"] = json!({"status":"approved","afterSeconds":864_000});
    let mut cases = decision::examples();
    cases.push(late.clone());
    let one = decision::promote(source.path(), &cases, true);
    let checked = decision::install(&one["files"]);
    let root = checked.path();
    fs::create_dir(root.join("draft")).unwrap();
    let opened = run(root, "author", &["--draft"], true);
    save(root, &opened);

    let path = root.join("draft/procedure.bpmn");
    let returned = remodel(drawing(&opened), "work-1.result").replace(">P14D<", ">P8D<");
    fs::write(&path, &returned).unwrap();
    let changed = run(root, "author", &["--draft"], true);
    assert_eq!(drawing(&changed), returned);
    assert_eq!(changed["choices"]["placements"][0]["waitSeconds"], 691_200);
    assert_eq!(
        changed["choices"]["examples"],
        opened["choices"]["examples"]
    );
    assert_eq!(
        changed["files"]["workflow.yaml"],
        opened["files"]["workflow.yaml"]
    );

    // The approval on day 10 now arrives after the wait has ended.
    let kept = changed["choices"]["examples"].as_array().unwrap().clone();
    let slow = kept.iter().position(|e| e["id"] == "day-ten").unwrap();
    for (index, example) in kept.iter().enumerate() {
        let report = decision::try_example(root, example, index != slow);
        if index == slow {
            let found = report["diagnostics"].to_string();
            for part in [
                "coordinator.example.ends-elsewhere",
                "/expect/reads/0/result",
                "after this wait ended",
            ] {
                assert!(found.contains(part), "{part}: {found}");
            }
        }
    }
    // Both commands point at the owner's own entry, not at a generated file.
    let tried = decision::try_example(root, &kept[slow], false);
    pointed(&tried, "example.json", "/expect/reads/0/result");
    let refused = decision::promote(root, &kept, false);
    pointed(
        &refused,
        "examples.json",
        &format!("/examples/{slow}/reads/0/result"),
    );
    // The whole collection also names the example.
    let said = |report: &Value| {
        report["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        said(&refused),
        format!("scenario case day-ten: {}", said(&tried))
    );
    unchanged(root, &one);

    // Only the owner can say where this case goes now.
    let mut corrected = kept.clone();
    let fee = corrected[slow]["reads"].as_array_mut().unwrap().pop();
    corrected[slow]["reads"][0]["result"] = json!("pending-at-limit");
    corrected[slow]["comparisonReads"] = json!([fee]);
    corrected[slow]["ending"] = json!("end-7");
    corrected[slow]["office"] = json!("coastal");
    decision::try_example(root, &corrected[slow], true);
    // The request to the office counts as an entry before the fee check.
    let mut wrong = decision::example("wrong-fee", &["approved", "paid"], ("end-1", "central"));
    wrong["reads"][1]["query"]["application"] = json!("application-22");
    let tried = decision::try_example(root, &wrong, false);
    pointed(&tried, "example.json", "/expect/reads/1");
    decision::promote(root, &corrected, false);
    let mut choices = changed["choices"].clone();
    choices["examples"] = json!(corrected);
    let reviewed = plan(root, &choices, true);
    assert_eq!(drawing(&reviewed), returned);
    save(root, &reviewed);
    let two = decision::promote(root, &corrected, true);
    assert_eq!(
        drawing(&two),
        returned.replace("isExecutable='false'", "isExecutable='true'")
    );

    let next = decision::install(&two["files"]);
    run(next.path(), "check", &["--deny-warnings"], true);
    run(next.path(), "test", &[], true);
    let reopened = run(next.path(), "author", &["--draft"], true);
    assert_eq!(drawing(&reopened), returned);
    let mut examples = reopened["choices"]["examples"].as_array().unwrap().clone();
    for list in [&mut examples, &mut corrected] {
        list.sort_by_key(|example| example["id"].to_string());
    }
    assert_eq!(examples, corrected);
}

fn pointed(report: &Value, file: &str, path: &str) {
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["source"]["file"], file, "{report}");
    assert_eq!(finding["path"], path, "{report}");
}

#[test]
fn a_shorter_report_wait_names_the_prediction_that_no_longer_fits() {
    let source = installation();
    save(source.path(), &plan(source.path(), &assigned(), true));
    let mut cases = examples();
    let slow = cases.iter().position(|e| e["id"] == "conditional").unwrap();
    // The report arrives after two rechecks, 12 hours into the wait.
    cases[slow]["reads"][1]["pending"] = json!(2);
    let one = promote(source.path(), &cases, true);
    let checked = install(&one);
    let root = checked.path();
    let opened = run(root, "author", &["--draft"], true);
    let returned = remodel(drawing(&opened), "work-2.report").replace(">P1D<", ">PT6H<");
    save(root, &opened);
    fs::write(root.join("draft/procedure.bpmn"), &returned).unwrap();

    let changed = run(root, "author", &["--draft"], true);
    let kept = changed["choices"]["examples"].as_array().unwrap().clone();
    assert_eq!(json!(kept), opened["choices"]["examples"]);
    let slow = kept.iter().position(|e| e["id"] == "conditional").unwrap();
    let tried = super::example(root, &kept[slow], false);
    pointed(&tried, "example.json", "/expect/reads/1/pending");
    let refused = promote(root, &kept, false);
    pointed(
        &refused,
        "examples.json",
        &format!("/examples/{slow}/reads/1/pending"),
    );
    for report in [&tried, &refused] {
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["message"], "Example conditional predicts more pending reports for \"Check whether the stop is served\" than its wait allows. At most 1 fits.");
        assert_eq!(finding["suggestedAction"], "Lower the number of reports before the final one to 1 or less, predict \"No answer in time\" and its route, or allow a longer wait. Do the same in the draft if it keeps this example.");
        for private in ["application-21", "R11", "S7", "stops/assessment"] {
            assert!(!report.to_string().contains(private), "{report}");
        }
    }
    let after = run(root, "author", &["--draft"], true);
    assert_eq!(after["choices"], changed["choices"]);
    assert_eq!(after["files"], changed["files"]);
    unchanged(root, &one);

    // The highest number that the refusal names is accepted.
    let mut choices = changed["choices"].clone();
    choices["examples"][slow]["reads"][1]["pending"] = json!(1);
    super::example(root, &choices["examples"][slow], true);
    save(root, &plan(root, &choices, true));
    promote(root, choices["examples"].as_array().unwrap(), true);
}

#[test]
fn an_equal_duration_is_spelled_as_the_checked_reader_expects() {
    let source = installation();
    let root = source.path();
    let saved = plan(root, &assigned(), true);
    save(root, &saved);
    let returned = remodel(drawing(&saved), "work-2.report");
    for spelling in ["PT24H", "PT1440M", "PT86400S"] {
        fs::write(
            root.join("draft/procedure.bpmn"),
            returned.replace("P1D", spelling),
        )
        .unwrap();
        let opened = run(root, "author", &["--draft"], true);
        assert_eq!(drawing(&opened), returned);
        assert_eq!(opened["choices"], saved["choices"]);
    }
    for unsupported in ["P1W", "P1DT12H", "PT0S", "soon"] {
        fs::write(
            root.join("draft/procedure.bpmn"),
            returned.replace("P1D", unsupported),
        )
        .unwrap();
        let error = run(root, "author", &["--draft"], false);
        assert!(error.to_string().contains("whole days"), "{error}");
    }
}

#[test]
fn a_returned_draft_still_refuses_every_unsupported_or_stale_change() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let path = root.join("draft/procedure.bpmn");
    let opened = run(root, "author", &["--draft"], true);
    save(root, &opened);
    let returned = remodel(drawing(&opened), "work-2.report");
    let shape = "</bpmndi:BPMNShape>";
    for (before, after) in [
        (
            "name=\"Check whether the stop is served\"",
            "name=\"Seat review\"",
        ),
        ("name=\"Wait for report\"", "name=\"PT24H\""),
        ("isExecutable='false'", "isExecutable='true'"),
        ("messageRef=\"work-2.report\"", "messageRef=\"other\""),
        ("<message id=\"work-2.report\"", "<message id=\"other\""),
        (">served<", ">unserved<"),
        ("sourceRef=\"limit-work-2\"", "sourceRef=\"result-work-2\""),
        ("<startEvent", "<!-- note --><startEvent"),
        ("<startEvent", "<manualTask id=\"new\" /><startEvent"),
        ("<startEvent", "<startEvent custom=\"yes\""),
        (
            "<boundaryEvent ",
            "<boundaryEvent cancelActivity=\"false\" ",
        ),
        ("42.5", "NaN"),
        ("78.5", "Infinity"),
        ("<bpmndi:BPMNShape ", "<bpmndi:BPMNShape custom=\"red\" "),
        (shape, "<serviceTask id=\"foreign\" /></bpmndi:BPMNShape>"),
        ("bpmnElement=\"start\"", "bpmnElement=\"unknown\""),
        ("<definitions ", "<!DOCTYPE definitions><definitions "),
        ("</definitions>", ""),
    ] {
        let changed = returned.replacen(before, after, 1);
        assert_ne!(changed, returned, "{before}");
        fs::write(&path, &changed).unwrap();
        let report = run(root, "author", &["--draft"], false);
        assert!(report.get("files").is_none(), "{before}");
        if ["42.5", "78.5"].contains(&before) {
            let source = &report["diagnostics"][0]["source"];
            assert_eq!(source["file"], "draft/procedure.bpmn", "{report}");
        }
        plan(root, &opened["choices"], false);
        assert_eq!(fs::read_to_string(&path).unwrap(), changed);
    }
    fs::write(&path, &returned).unwrap();
    run(root, "author", &["--draft"], true);
    // The bindings and predictions still have to be the saved ones.
    let workflow = root.join("draft/workflow.yaml");
    let source = opened["files"]["workflow.yaml"].as_str().unwrap();
    for (before, after) in [
        ("offer: district.assessment", "offer: district.selection"),
        ("  bindings:", "  # note\n  bindings:"),
    ] {
        let changed = source.replacen(before, after, 1);
        assert_ne!(changed, source, "{before}");
        fs::write(&workflow, &changed).unwrap();
        let report = run(root, "author", &["--draft"], false);
        assert!(report.get("files").is_none(), "{before}");
        assert_eq!(fs::read_to_string(&workflow).unwrap(), changed);
    }
    fs::write(&workflow, source).unwrap();
    let pins = root.join("dependencies.yaml");
    let installed = fs::read_to_string(&pins).unwrap();
    fs::write(
        &pins,
        installed.replace(
            "transport: {label: Transport}",
            "transport: {label: Travel}",
        ),
    )
    .unwrap();
    assert_ne!(fs::read_to_string(&pins).unwrap(), installed);
    // The version uses this office too, so neither of them fits any more.
    let renamed = run(root, "author", &["--draft"], true);
    let findings = renamed["diagnostics"].as_array().unwrap().iter();
    let codes = findings.map(|finding| finding["code"].as_str().unwrap());
    assert_eq!(
        codes.take(2).collect::<Vec<_>>(),
        [
            "procedure.draft.installation-changed",
            "procedure.version.installation-changed"
        ]
    );
    fs::write(&pins, installed).unwrap();
    let base = one["files"]["procedure.bpmn"].as_str().unwrap();
    fs::write(root.join("procedure.bpmn"), format!("{base}\n")).unwrap();
    let error = run(root, "author", &["--draft"], false);
    assert_eq!(error["diagnostics"][0]["path"], "/draft/base");
}

#[test]
fn the_shared_journey_starter_matches_a_fresh_export_and_can_be_placed() {
    let starter = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/shared-journey");
    let copy = tempfile::tempdir().unwrap();
    let root = copy.path();
    for (folder, names) in [
        ("", &["dependencies.yaml"][..]),
        ("packs/north", &["pack.yaml", "service.yaml"][..]),
        (
            "packs/pair",
            &[
                "pack.yaml",
                "workflow.yaml",
                "procedure.bpmn",
                "examples.yaml",
            ][..],
        ),
    ] {
        fs::create_dir_all(root.join(folder)).unwrap();
        for name in names {
            fs::copy(
                starter.join(folder).join(name),
                root.join(folder).join(name),
            )
            .unwrap();
        }
    }
    let source = install(&first());
    fs::write(
        source.path().join("export.json"),
        json!({"publisher":"valley","id":"journey","version":"1.0.0","placements":["work-1","work-2"]})
            .to_string(),
    )
    .unwrap();
    let export = run(source.path(), "author", &["--export-activity"], true);
    for (name, body) in export["files"].as_object().unwrap() {
        let shipped = fs::read_to_string(root.join("packs/pair").join(name)).unwrap();
        assert_eq!(shipped, body.as_str().unwrap(), "{name}");
    }
    let start = json!({"start":"north.submitted","placements":[]});
    save(root, &plan(root, &start, true));
    fs::write(
        root.join("place.json"),
        json!({"activity":"pair","service":"north","from":"start","exit":"next"}).to_string(),
    )
    .unwrap();
    let placed = run(root, "author", &["--place-activity"], true);
    assert!(placed["files"]["procedure.bpmn"]
        .as_str()
        .unwrap()
        .contains(r#"messageRef="work-2.report""#));
    save(root, &placed);
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        placed["files"]
    );
}

#[test]
fn a_structural_edit_warns_before_redrawing_the_exchanged_layout() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let path = root.join("procedure.bpmn");
    let returned = one["files"]["procedure.bpmn"].as_str().unwrap().replacen(
        "Bounds x=\"40\"",
        "Bounds x=\"42.5\"",
        1,
    );
    let mut changes = run(root, "author", &["--draft"], true)["choices"].clone();
    let served = changes["endings"].as_array_mut().unwrap().remove(1);
    assert!(plan(root, &changes, true).get("layoutRedrawn").is_none());
    fs::write(&path, &returned).unwrap();
    let opened = run(root, "author", &["--draft"], true);
    assert!(opened.get("layoutRedrawn").is_none());
    let proposed = plan(root, &changes, true);
    assert_eq!(proposed["layoutRedrawn"], true);
    save(root, &proposed);
    assert_eq!(
        run(root, "author", &["--draft"], true)["layoutRedrawn"],
        true
    );
    changes["endings"].as_array_mut().unwrap().insert(1, served);
    let restored = plan(root, &changes, true);
    assert!(restored.get("layoutRedrawn").is_none());
    assert_eq!(
        restored["files"]["procedure.bpmn"],
        opened["files"]["procedure.bpmn"]
    );
    assert_eq!(fs::read_to_string(path).unwrap(), returned);
}

#[test]
fn exchanged_bpmn_keeps_positions_and_connector_points_when_editing_a_wait() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let original = one["files"]["procedure.bpmn"].as_str().unwrap();
    let returned = original
        .replace(
            "name=\"Incomplete selection\"",
            "name='Incomplete selection'",
        )
        .replacen("Bounds x=\"40\"", "Bounds x=\"42.5\"", 1)
        .replacen("waypoint x=\"76\"", "waypoint x=\"78.5\"", 1);
    assert!(returned.contains("42.5") && returned.contains("78.5"));
    let path = root.join("procedure.bpmn");
    let prior = run(root, "check", &["--explain", "--deny-warnings"], true);
    fs::write(&path, &returned).unwrap();
    let after = run(root, "check", &["--explain", "--deny-warnings"], true);
    assert_eq!(after["workflowRevision"], prior["workflowRevision"]);
    // Presentation describes the activities. The drawing lives in BPMN DI.
    assert_eq!(after["presentation"], prior["presentation"]);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(
        opened["files"]["procedure.bpmn"],
        returned.replace("isExecutable=\"true\"", "isExecutable=\"false\"")
    );
    let mut choices = opened["choices"].clone();
    choices["placements"][1]["waitSeconds"] = json!(64800);
    choices["endings"][0]["label"] = json!("Teacher's answer & plan");
    let revised = plan(root, &choices, true);
    assert!(revised.get("layoutRedrawn").is_none());
    save(root, &revised);
    let edited = promote(root, choices["examples"].as_array().unwrap(), true);
    let expected = returned
        .replace(">P1D<", ">PT18H<")
        .replace("Incomplete selection", "Teacher&apos;s answer &amp; plan");
    assert_eq!(edited["files"]["procedure.bpmn"], expected);
    let copy = install(&edited);
    assert_eq!(
        run(copy.path(), "author", &["--draft"], true)["choices"],
        choices
    );
    for damaged in [
        returned.replace("42.5", "NaN"),
        returned.replace("78.5", "Infinity"),
        returned.replacen("height=\"36\"", "height=\"-1\"", 1),
    ] {
        fs::write(&path, &damaged).unwrap();
        run(root, "check", &["--deny-warnings"], false);
    }
}

#[test]
fn exchanged_bpmn_replaces_the_whole_duration_even_with_split_text() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let original = one["files"]["procedure.bpmn"].as_str().unwrap();
    let returned = original.replace(">P1D<", ">P<![CDATA[1D]]><");
    assert_ne!(original, returned);
    fs::write(root.join("procedure.bpmn"), &returned).unwrap();
    let mut choices = run(root, "author", &["--draft"], true)["choices"].clone();
    choices["placements"][1]["waitSeconds"] = json!(64800);
    let plan = plan(root, &choices, true);
    save(root, &plan);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], choices);
    assert_eq!(
        promote(root, choices["examples"].as_array().unwrap(), true)["files"]["procedure.bpmn"],
        original.replace(">P1D<", ">PT18H<")
    );
}

#[test]
fn every_promoted_version_can_reopen_even_at_the_last_revision() {
    let one = first();
    let previous = install(&one);
    let root = previous.path();
    let yaml = one["files"]["workflow.yaml"].as_str().unwrap();
    let last = yaml.replace("  version: '1'", "  version: '999999998'");
    assert_ne!(yaml, last);
    fs::write(root.join("workflow.yaml"), &last).unwrap();
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["checkedBase"]["version"], "999999998");
    save(root, &opened);
    let final_files = promote(
        root,
        opened["choices"]["examples"].as_array().unwrap(),
        true,
    );
    let copy = install(&final_files);
    let final_root = copy.path();
    let final_draft = run(final_root, "author", &["--draft"], true);
    assert_eq!(final_draft["checkedBase"]["version"], "999999999");
    save(final_root, &final_draft);
    promote(
        final_root,
        final_draft["choices"]["examples"].as_array().unwrap(),
        false,
    );
    unchanged(final_root, &final_files);
    run(final_root, "check", &["--deny-warnings"], true);
    for invalid in ["0", "01", "1000000000", "1.2"] {
        fs::write(
            root.join("workflow.yaml"),
            last.replace("999999998", invalid),
        )
        .unwrap();
        run(root, "check", &["--deny-warnings"], false);
    }
}

#[test]
fn exchanged_bpmn_retains_label_bounds_bends_and_a_collapsed_wait_diagram() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let original = one["files"]["procedure.bpmn"].as_str().unwrap();
    let extra = r#"<bpmndi:BPMNDiagram id="wait_di"><bpmndi:BPMNPlane bpmnElement="wait-work-2" /></bpmndi:BPMNDiagram>"#;
    let label =
        r#"<bpmndi:BPMNLabel><dc:Bounds x="42" y="80" width="90" height="20"/></bpmndi:BPMNLabel>"#;
    let returned = original
        .replace("</definitions>", &format!("{extra}</definitions>"))
        .replacen(
            "</bpmndi:BPMNShape>",
            &format!("{label}</bpmndi:BPMNShape>"),
            1,
        )
        .replacen(
            "</bpmndi:BPMNEdge>",
            r#"<di:waypoint x="82.9" y="169"/></bpmndi:BPMNEdge>"#,
            1,
        );
    let path = root.join("procedure.bpmn");
    fs::write(&path, &returned).unwrap();
    let mut choices = run(root, "author", &["--draft"], true)["choices"].clone();
    choices["placements"][1]["waitSeconds"] = json!(64800);
    save(root, &plan(root, &choices, true));
    let changed = promote(root, choices["examples"].as_array().unwrap(), true);
    assert_eq!(
        changed["files"]["procedure.bpmn"],
        returned.replace(">P1D<", ">PT18H<")
    );
    let copy = install(&changed);
    run(copy.path(), "author", &["--draft"], true);
    for bad in [
        returned.replace(
            "bpmnElement=\"wait-work-2\" />",
            "bpmnElement=\"work-2\" />",
        ),
        returned.replace(extra, &format!("{extra}{extra}")),
        returned.replace(label, "<serviceTask id=\"foreign\"/>"),
        returned.replace(label, "<!-- preserve advice -->"),
        returned.replace(label, "additional words"),
        returned.replace("bpmnElement=\"start\"", "bpmnElement=\"unknown\""),
        returned.replace("82.9", "NaN"),
    ] {
        assert_ne!(returned, bad);
        let separate = install(&one);
        let path = separate.path().join("procedure.bpmn");
        fs::write(&path, &bad).unwrap();
        run(separate.path(), "author", &["--draft"], false);
        assert_eq!(fs::read_to_string(path).unwrap(), bad);
    }
}

pub(crate) fn first() -> Value {
    let source = installation();
    save(source.path(), &plan(source.path(), &assigned(), true));
    promote(source.path(), &examples(), true)
}

fn unchanged(root: &Path, promoted: &Value) {
    for (name, value) in promoted["files"].as_object().unwrap() {
        assert_eq!(
            fs::read_to_string(root.join(name)).unwrap(),
            value.as_str().unwrap()
        );
    }
}

#[test]
fn revise_a_checked_version_keep_it_runnable_and_require_all_previous_examples() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let reviewed = run(root, "check", &["--deny-warnings"], true);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(
        opened["checkedBase"],
        json!({"id":"journey-check","version":"1","label":"Check the journey",
            "exampleIds":["missing","served","conditional","unserved","withheld","pending-at-limit"]})
    );
    assert!(workflow_file(&opened)["draft"]["base"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert_eq!(opened["choices"]["placements"], assigned()["placements"]);
    let mut choices = opened["choices"].clone();
    let mut dropped = choices.clone();
    dropped["examples"].as_array_mut().unwrap().remove(0);
    plan(root, &dropped, false);
    let served = choices["endings"].as_array_mut().unwrap().remove(1);
    choices["placements"][1]["waitSeconds"] = json!(64800);
    let partial = plan(root, &choices, true);
    save(root, &partial);
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        partial["files"]
    );
    let checked_again = run(root, "check", &["--explain", "--deny-warnings"], true);
    assert_eq!(
        checked_again["workflowRevision"],
        reviewed["workflowRevision"]
    );
    assert_eq!(checked_again["procedureCases"].as_array().unwrap().len(), 6);
    promote(root, choices["examples"].as_array().unwrap(), false);
    unchanged(root, &one);
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("pack");
    run(root, "package", &["--output", path.to_str().unwrap()], true);
    assert!(path.join("definition.json").is_file());
    assert!(!path.join("draft").exists());
    choices["endings"].as_array_mut().unwrap().insert(1, served);
    save(root, &plan(root, &choices, true));
    let cases = choices["examples"].as_array().unwrap();
    fs::write(
        root.join("examples.json"),
        json!({"project":{"id":"different","label":"Other"},"examples":cases}).to_string(),
    )
    .unwrap();
    run(root, "author", &["--promote"], false);
    let second = promote(root, cases, true);
    assert_eq!(workflow_file(&second)["project"]["version"], "2");
    assert!(second["files"]["procedure.bpmn"]
        .as_str()
        .unwrap()
        .contains("PT18H"));
    unchanged(root, &one);
    let new = install(&second);
    let next = run(new.path(), "author", &["--draft"], true);
    assert_eq!(next["checkedBase"]["version"], "2");
    assert_eq!(next["choices"], choices);
    assert_ne!(
        run(new.path(), "check", &["--deny-warnings"], true)["workflowRevision"],
        reviewed["workflowRevision"]
    );
}

#[test]
fn an_interrupted_promotion_cannot_be_read_or_packaged_as_one_version() {
    let one = first();
    for marker in [".coordinator-recovery", ".coordinator-draft-recovery"] {
        let install = install(&one);
        let root = install.path();
        // This marker is not the record of a save. A reader never shows it.
        fs::write(root.join(marker), "sensitive-recovery-contents").unwrap();
        let blocked = run(root, "author", &["--draft"], false);
        assert!(!blocked.to_string().contains("sensitive-recovery-contents"));
        let previous_is_available = marker == ".coordinator-draft-recovery";
        let result = run(
            root,
            "check",
            &["--explain", "--deny-warnings"],
            previous_is_available,
        );
        assert!(!result.to_string().contains("sensitive-recovery-contents"));
        run(root, "test", &[], previous_is_available);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("package");
        run(
            root,
            "package",
            &["--output", path.to_str().unwrap()],
            previous_is_available,
        );
        assert_eq!(path.exists(), previous_is_available);
        unchanged(root, &one);
    }
}

#[test]
fn reopening_verifies_the_old_checked_sources_and_the_saved_base_independently() {
    let one = first();
    let checked = install(&one);
    let root = checked.path();
    let start = run(root, "author", &["--draft"], true);
    save(root, &start);
    // The version is tied to the releases and offices that it uses, and the
    // draft beside it only warns about the rest of the installation.
    let source = fs::read_to_string(root.join("dependencies.yaml")).unwrap();
    fs::write(root.join("dependencies.yaml"), format!("{source}\n")).unwrap();
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["checkedBase"], start["checkedBase"]);
    assert_eq!(opened["diagnostics"][0]["path"], "/draft/dependencies");
    fs::write(root.join("dependencies.yaml"), source).unwrap();
    for path in [
        "workflow.yaml",
        "procedure.bpmn",
        "functions.rhai",
        "fixtures/served.yaml",
    ] {
        let source = fs::read_to_string(root.join(path)).unwrap();
        fs::write(root.join(path), format!("{source}\n")).unwrap();
        let problem = run(root, "author", &["--draft"], false);
        assert!(problem.get("files").is_none());
        assert!(!problem.to_string().contains("application-21"));
        fs::write(root.join(path), source).unwrap();
    }
    // A coherent second version can also arrive while the working copy is closed.
    let previous = fs::read_to_string(root.join("workflow.yaml")).unwrap();
    let mut workflow = workflow_file(&one);
    workflow["project"]["label"] = json!("A separately checked change");
    fs::write(
        root.join("workflow.yaml"),
        serde_norway::to_string(&workflow).unwrap(),
    )
    .unwrap();
    let conflict = run(root, "author", &["--draft"], false);
    assert_eq!(
        conflict["diagnostics"][0]["code"],
        "coordinator.procedure.draft"
    );
    assert_eq!(conflict["diagnostics"][0]["path"], "/draft/base");
    assert!(conflict["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .contains("checked procedure"));
    assert!(conflict.get("files").is_none());
    assert_eq!(
        fs::read_to_string(root.join("draft/workflow.yaml")).unwrap(),
        start["files"]["workflow.yaml"]
    );
    run(root, "check", &["--deny-warnings"], true);
    fs::write(root.join("workflow.yaml"), previous).unwrap();
    unchanged(root, &one);
    let draft = root.join("draft/workflow.yaml");
    fs::write(&draft, "invalid").unwrap();
    run(root, "author", &["--draft"], false);
    run(root, "check", &["--explain", "--deny-warnings"], true);
    fs::write(&draft, start["files"]["workflow.yaml"].as_str().unwrap()).unwrap();
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        start["files"]
    );
    fs::write(root.join("fixtures/unexpected.yaml"), "extra").unwrap();
    run(root, "author", &["--draft"], false);
}
