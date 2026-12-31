// SPDX-License-Identifier: Apache-2.0
//! Native, offline calendar entries. A machine and a weekly batch share one checked procedure.
use registry_flow_core::{
    load, load_sources, owner_review, schedule::RULES_REVISION, verify, Basis, Index, Project, Type,
};
use serde_json::json;
use std::path::Path;

const PROJECT: &str = "tests/fixtures/calendar-start";
const WEEKLY: &str = "weekly_check";
const BPMN: &str = "processes/weekly_check.bpmn";
const ROOT: &str = "flow.yaml";
const EXAMPLE: &str = "examples/weekly.json";

fn change(p: &Project, name: &str, from: &str, to: &str) -> Index<Vec<u8>> {
    let mut files = p.sources().clone();
    let data = std::str::from_utf8(&files[name]).unwrap();
    assert!(data.contains(from));
    files.insert(name.to_owned(), data.replace(from, to).into_bytes());
    files
}

#[test]
fn the_clock_supplies_only_two_derived_fields_and_grants_no_machine_access() {
    let p = load(PROJECT).unwrap();
    let plan = &p.plan;
    let input = &plan.processes[WEEKLY].input;
    assert_eq!(input.len(), 2);
    for (name, kind) in [("localDate", Type::Date), ("scheduledAt", Type::Instant)] {
        let field = &input[name];
        assert_eq!(field.kind, kind);
        assert_eq!(field.basis, Basis::Derived);
        assert!(!field.optional && !field.publish && !field.constant);
    }
    let schedule = plan.schedule(WEEKLY).unwrap();
    assert_eq!(schedule.id.as_str(), "due_licences");
    assert!(plan.schedule("manual").is_none() && plan.schedule("check").is_none());
    let slot = schedule
        .resolve("2027-01-04".parse().unwrap())
        .unwrap()
        .unwrap();
    let values = json!({"scheduledAt":"2027-01-04T00:00:00Z","localDate":"2027-01-04"});
    assert_eq!(slot.input(), values);
    for role in ["clerk", "licence-reader", "due_licences"] {
        assert!(!plan.admits_machine_role(WEEKLY, role));
        assert!(plan.validate_admission(WEEKLY, role, &values).is_err());
    }
    assert!(plan
        .validate_admission("manual", "clerk", &json!({"licence":"A"}))
        .is_ok());
    let report = p.test();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    assert_eq!(report.examples.len(), 2);
    let batch = &report.examples[EXAMPLE].calls;
    assert_eq!(batch.len(), 3);
    assert_eq!(batch[0].values["asOf"], values["scheduledAt"]);
    assert_eq!(
        batch[1].values,
        report.examples["examples/manual.json"].calls[0].values
    );
    assert!(batch.iter().all(|c| c.initiator.is_none()));
    for invalid in [
        json!({"localDate":"2027-01-04"}),
        json!({"scheduledAt":"2027-01-04T00:00:00Z","localDate":"2027-01-04","initiator":"person"}),
        json!({"scheduledAt":"08:00","localDate":"2027-01-04"}),
    ] {
        assert!(plan
            .begin("run", WEEKLY, &invalid, slot.instant.timestamp_millis())
            .is_err());
    }
}

#[test]
fn calendar_pair_is_closed_versioned_and_exclusive() {
    let p = load(PROJECT).unwrap();
    let schedule = std::str::from_utf8(&p.sources()[ROOT])
        .unwrap()
        .lines()
        .find(|l| l.contains("schedule:"))
        .unwrap();
    for (name, old, new) in [
        (ROOT, schedule, ""),
        (ROOT, schedule, "    callers: {machine: {roles: [clerk]}}"),
        (ROOT, "project/v1alpha2", "project/v1alpha1"),
        (
            ROOT,
            "    asService: {role: licence-reader, products: [register]}",
            "",
        ),
        (
            ROOT,
            "callers: {schedule:",
            "callers: {machine: {roles: [clerk]}, schedule:",
        ),
        (
            ROOT,
            "    callers: {schedule:",
            "    callable: {inputs: {}, returns: {done: {}}}\n    callers: {schedule:",
        ),
        (
            ROOT,
            "lateStartMinutes: 60",
            "lateStartMinutes: 60, cron: weekly",
        ),
        (
            ROOT,
            "lateStartMinutes: 60",
            "lateStartMinutes: 60, rulesRevision: mine",
        ),
        (
            BPMN,
            "<flow:scheduled/>",
            "<flow:request ref=\"register.select\"/>",
        ),
        (
            BPMN,
            "<flow:scheduled/>",
            "<flow:scheduled/><flow:scheduled/>",
        ),
        (BPMN, "<flow:scheduled/>", "<flow:scheduled id=\"other\"/>"),
        (
            BPMN,
            "<flow:scheduled/>",
            "<flow:scheduled>extra</flow:scheduled>",
        ),
        (
            BPMN,
            "<flow:scheduled/>",
            "<flow:scheduled><flow:input name=\"user\"/></flow:scheduled>",
        ),
        (
            BPMN,
            "<flow:scheduled/>",
            "<flow:scheduled/><flow:request ref=\"register.select\"/>",
        ),
        (
            BPMN,
            "<flow:scheduled/>",
            "<scheduled xmlns=\"urn:elsewhere\"/>",
        ),
        (
            BPMN,
            "<flow:scheduled/>",
            "<flow:request ref=\"scheduled\"/>",
        ),
        (
            BPMN,
            "<outgoing>",
            "<messageEventDefinition messageRef=\"other\"/><outgoing>",
        ),
        (BPMN, "start.scheduledAt", "start.applicant"),
        (BPMN, "start.localDate", "start.scheduledAt"),
        (
            "processes/manual.bpmn",
            "calledElement=\"check\"",
            "calledElement=\"weekly_check\"",
        ),
        (
            "contracts/providers/breg.licences.json",
            "\"basis\": \"derived\"",
            "\"basis\": \"confirmed\"",
        ),
    ] {
        assert!(
            load_sources(change(&p, name, old, new)).is_err(),
            "{name} {new}"
        );
    }
    let mut files = change(&p, BPMN, "id=\"start\"", "id=\"weekly\"");
    let xml = std::str::from_utf8(&files[BPMN])
        .unwrap()
        .replace("start.", "weekly.")
        .replace("sourceRef=\"start\"", "sourceRef=\"weekly\"");
    files.insert(BPMN.into(), xml.into_bytes());
    assert!(load_sources(files).unwrap().test().diagnostics.is_empty());
}

#[test]
fn ids_and_calendar_settings_are_checked_at_the_authored_location() {
    let p = load(PROJECT).unwrap();
    for (old, new, leaf) in [
        ("[monday]", "[]", "weekdays"),
        ("08:00", "24:01", "at"),
        ("Asia/Manila", "Unknown/Place", "timezone"),
        ("60}", "1441}", "lateStartMinutes"),
    ] {
        let errors = load_sources(change(&p, ROOT, old, new)).unwrap_err();
        let d = &errors[0];
        assert_eq!(
            d.path,
            format!("/processes/weekly_check/callers/schedule/{leaf}")
        );
        assert_eq!(d.source.as_ref().unwrap().line, Some(9));
        assert!(!d.suggested_action.is_empty());
    }
    for id in ["due_licences", "due-licences"] {
        let other = format!(
            "callers: {{schedule: {{id: {id}, weekdays: [tuesday], at: '09:00', timezone: UTC, lateStartMinutes: 0}}}}"
        );
        let errors = load_sources(change(
            &p,
            ROOT,
            "callers: {machine: {roles: [clerk]}}",
            &other,
        ))
        .unwrap_err();
        assert!(errors[0].path.ends_with("/callers/schedule/id"));
        assert_eq!(errors[0].related.len(), 1);
    }
}

#[test]
fn offline_examples_use_the_original_local_slot_even_when_started_late() {
    let p = load(PROJECT).unwrap();
    for (from, to) in [
        ("2027-01-04", "2027-01-05"),
        ("00:00:00Z", "00:05:00Z"),
        ("00:05:00Z", "01:01:00Z"),
        ("00:05:00Z", "00:00:00+02:00"),
    ] {
        let edited = load_sources(change(&p, EXAMPLE, from, to)).unwrap();
        let report = edited.test();
        assert_eq!(report.diagnostics.len(), 1, "{from} {to}");
        assert_eq!(report.diagnostics[0].file, EXAMPLE);
        assert!(report.diagnostics[0].code.starts_with("flow.schedule."));
        assert!(report.diagnostics[0]
            .source
            .as_ref()
            .unwrap()
            .line
            .is_some());
    }
}

#[test]
fn the_verified_package_pins_rules_and_preview_uses_the_same_calendar() {
    let p = load(PROJECT).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let dir = folder.path().join("package");
    let digest = p.build(&dir).unwrap();
    let checked = verify(&dir, &digest).unwrap();
    assert_eq!(checked.sources(), p.sources());
    let model = json!(checked.plan.composition);
    assert_eq!(model["scheduleRulesRevision"], RULES_REVISION);
    assert_eq!(model["schedules"][WEEKLY]["id"], "due_licences");
    let changed = load_sources(change(&p, ROOT, "Asia/Manila", "America/New_York")).unwrap();
    let preview = changed
        .plan
        .schedule(WEEKLY)
        .unwrap()
        .preview("2027-01-01T00:00:00Z".parse().unwrap())
        .unwrap();
    assert_eq!(preview.slots.len(), 10);
    assert_eq!(preview.transitions.len(), 2);
    assert!(preview
        .slots
        .iter()
        .all(|s| s.rules_revision == RULES_REVISION));
    let other = load("../../products/flow/examples/waiting-room").unwrap();
    let plain = json!(other.plan.composition);
    assert!(plain.get("schedules").is_none() && plain.get("scheduleRulesRevision").is_none());
}

/// The data before Morocco stayed on UTC from 20 September 2026.
const EARLIER: &str = "2025b";

/// A project whose example holds 08:00 in Casablanca as `EARLIER` resolved it.
fn before_the_clock_change() -> Index<Vec<u8>> {
    let p = load(PROJECT).unwrap();
    let mut files = change(&p, ROOT, "Asia/Manila", "Africa/Casablanca");
    let example = std::str::from_utf8(&files[EXAMPLE])
        .unwrap()
        .replace("T00:0", "T07:0");
    files.insert(EXAMPLE.into(), example.into_bytes());
    files
}

#[test]
fn an_approved_package_stays_valid_when_later_rules_move_its_example() {
    let files = before_the_clock_change();
    // An author at work sees that the clock changed.
    let sources = load_sources(files.clone()).unwrap();
    assert_eq!(sources.plan.schedule_rules(), Some(RULES_REVISION));
    let findings = sources.test().diagnostics;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "flow.schedule.example");

    let folder = tempfile::tempdir().unwrap();
    let dir = folder.path().join("package");
    let approved = load_sources(files.clone())
        .unwrap()
        .with_schedule_rules(Some(EARLIER.into()))
        .unwrap()
        .build(&dir)
        .unwrap();
    let checked = verify(&dir, &approved).unwrap();
    assert_eq!(checked.plan.schedule_rules(), Some(EARLIER));
    assert_eq!(checked.digest().unwrap(), approved);
    // The next start follows the later rules.
    let slot = checked
        .plan
        .schedule(WEEKLY)
        .unwrap()
        .resolve("2027-01-11".parse().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(slot.rules_revision, RULES_REVISION);
    assert_eq!(slot.input()["scheduledAt"], "2027-01-11T08:00:00Z");

    // The digest covers the name of the rules, and nothing else is excused.
    let named = |files: &Index<Vec<u8>>, rules: Option<&str>| {
        load_sources(files.clone())
            .unwrap()
            .with_schedule_rules(rules.map(Into::into))
            .and_then(|p| p.match_digest(&approved))
    };
    named(&files, Some(EARLIER)).unwrap();
    for rules in [None, Some("2025a"), Some(RULES_REVISION)] {
        assert!(named(&files, rules).is_err(), "{rules:?}");
    }
    let mut altered = files.clone();
    altered.get_mut(BPMN).unwrap().push(b'\n');
    assert!(named(&altered, Some(EARLIER)).is_err());
    for to in ["2025a", RULES_REVISION] {
        let plan = dir.join("plan.json");
        let bytes = std::fs::read(&plan).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.contains(EARLIER));
        std::fs::write(&plan, text.replace(EARLIER, to)).unwrap();
        assert!(verify(&dir, &approved).is_err(), "{to}");
        std::fs::write(&plan, bytes).unwrap();
    }
    verify(&dir, &approved).unwrap();
}

#[test]
fn the_named_rules_have_the_form_of_a_release_and_need_no_list() {
    let project = || load(PROJECT).unwrap();
    // A package can come from a release that this one has never seen.
    for rules in ["2025b", "2026f", "2027a", "2031z"] {
        project().with_schedule_rules(Some(rules.into())).unwrap();
    }
    for rules in [
        "",
        "2025",
        "2025B",
        "2025bb",
        "25b",
        "02025b",
        "202b5",
        " 2025b",
        "2025b ",
        "2025b\n",
        "٢٠٢٥b",
        "latest",
    ] {
        assert!(
            project().with_schedule_rules(Some(rules.into())).is_err(),
            "{rules:?}"
        );
    }
    assert!(project().with_schedule_rules(None).is_err());
    let plain = || load("../../products/flow/examples/waiting-room").unwrap();
    plain().with_schedule_rules(None).unwrap();
    assert!(plain().with_schedule_rules(Some(EARLIER.into())).is_err());
}

#[test]
fn earlier_rules_do_not_excuse_an_example_on_another_day() {
    let mut files = before_the_clock_change();
    let example = std::str::from_utf8(&files[EXAMPLE])
        .unwrap()
        .replace("2027-01-04T07", "2027-01-05T09");
    files.insert(EXAMPLE.into(), example.into_bytes());
    let project = load_sources(files)
        .unwrap()
        .with_schedule_rules(Some(EARLIER.into()))
        .unwrap();
    assert_eq!(project.test().diagnostics[0].code, "flow.schedule.example");
}

#[test]
fn schedule_is_visible_in_owner_review_and_schedule_only_changes() {
    let p = load(PROJECT).unwrap();
    let summary = p.plan.owner_summary(None);
    let lines = summary.services[WEEKLY].statements.join(" ");
    let review = owner_review::proposal(&p, None).unwrap();
    let owner = review.summary.services[WEEKLY].statements.join(" ");
    for text in [lines, owner] {
        for expected in [
            "due_licences",
            "Monday",
            "08:00",
            "Asia/Manila",
            "60",
            "skip",
            "scheduledAt",
            "localDate",
        ] {
            assert!(text.contains(expected), "{text}");
        }
        assert!(!text.contains("with the role") && !text.contains("signs in"));
    }
    let changed = load_sources(change(&p, ROOT, "60}", "90}")).unwrap();
    let comparison = owner_review::proposal(&changed, Some(&p)).unwrap();
    assert!(comparison.text().contains("60") && comparison.text().contains("90"));
    let changes = changed.review(&p);
    assert_eq!(
        changes.changes["process/weekly_check"]["after"]["schedule"]["lateStartMinutes"],
        90
    );
}

#[test]
fn importing_a_checked_child_never_brings_its_suppliers_schedule() {
    let p = load(PROJECT).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let package = tmp.path().join("service.flowpkg");
    p.export_callable(&package).unwrap();
    let root = Path::new(PROJECT);
    assert!(Project::import_callable(root, &package, WEEKLY, "privileged").is_err());
    let imported = Project::import_callable(root, &package, "check", "reused").unwrap();
    assert!(imported.plan.schedule("reused").is_none());
    assert_eq!(
        imported.plan.composition.as_ref().unwrap().schedules.len(),
        1
    );
}

#[test]
fn a_child_of_a_supplier_approved_under_earlier_rules_still_imports() {
    let tmp = tempfile::tempdir().unwrap();
    let package = tmp.path().join("service.flowpkg");
    load_sources(before_the_clock_change())
        .unwrap()
        .with_schedule_rules(Some(EARLIER.into()))
        .unwrap()
        .export_callable(&package)
        .unwrap();
    let root = Path::new(PROJECT);
    let imported = Project::import_callable(root, &package, "check", "reused").unwrap();
    assert!(imported.test().diagnostics.is_empty());
    assert_eq!(imported.plan.schedule_rules(), Some(RULES_REVISION));

    let text = std::fs::read_to_string(&package).unwrap();
    std::fs::write(&package, text.replace(EARLIER, "2025a")).unwrap();
    assert!(Project::import_callable(root, &package, "check", "reused").is_err());
}

#[test]
fn a_schedule_stands_alone_under_callers_and_fits_the_diagram() {
    let p = load(PROJECT).unwrap();
    assert_eq!(
        p.plan.start_sentence(WEEKLY),
        r#""weekly_check" can be started by the schedule due_licences, Monday at 08:00 in Asia/Manila."#
    );
    assert_eq!(
        p.plan.start_sentence("check"),
        r#""check" can be started by other flows."#
    );
    let refusal = |name: &str, from: &str, to: &str| {
        let errors = load_sources(change(&p, name, from, to)).unwrap_err();
        assert_eq!(errors.len(), 1, "{errors:?}");
        let d = &errors[0];
        let source = d.source.as_ref().unwrap();
        assert_eq!(source.file, ROOT);
        assert!(source.line.is_some());
        (d.code.clone(), d.path.clone(), d.suggested_action.clone())
    };
    for other in ["machine: {roles: [clerk]}", "page: {}"] {
        let (code, path, _) = refusal(
            ROOT,
            "callers: {schedule:",
            &format!("callers: {{{other}, schedule:"),
        );
        assert_eq!(code, "flow.callers.not-alone");
        assert_eq!(path, "/processes/weekly_check/callers");
    }
    let manual = "    callers: {machine: {roles: [clerk]}}\n    asService: {role: licence-reader, products: [register]}\n  check:";
    let clock = "    callers: {schedule: {id: other, weekdays: [monday], at: '08:00', timezone: UTC, lateStartMinutes: 0}}\n    asService: {role: licence-reader, products: [register]}\n  check:";
    for (name, from, to, process) in [
        // A date starts a diagram that waits for a request.
        (ROOT, manual, clock, "manual"),
        // A request starts a diagram that waits for a date.
        (
            BPMN,
            "<flow:scheduled/>",
            "<flow:request ref=\"register.select\"/>",
            WEEKLY,
        ),
    ] {
        let (code, path, action) = refusal(name, from, to);
        assert_eq!(code, "flow.callers.start-mismatch");
        assert_eq!(path, format!("/processes/{process}/callers"));
        assert!(action.starts_with("Change one of them."), "{action}");
        assert!(action.contains("flow:scheduled"), "{action}");
    }
    // Other flows call this one, so it has no caller of its own.
    let (code, path, action) = refusal(
        ROOT,
        "    callable:\n",
        "    callers: {page: {}}\n    callable:\n",
    );
    assert_eq!(code, "flow.callers.callable");
    assert_eq!(path, "/processes/check/callers");
    assert_eq!(action, "Remove callers or callable.");
}

#[test]
fn a_schedule_beside_callers_is_refused_with_its_place() {
    let p = load(PROJECT).unwrap();
    let schedule = "{id: due_licences, weekdays: [monday], at: '08:00', timezone: Asia/Manila, lateStartMinutes: 60}";
    let errors = load_sources(change(
        &p,
        ROOT,
        &format!("callers: {{schedule: {schedule}}}"),
        &format!("schedule: {schedule}"),
    ))
    .unwrap_err();
    let d = &errors[0];
    assert_eq!(d.code, "config.removed-key");
    assert_eq!(d.path, "/processes/weekly_check/schedule");
    assert_eq!(d.source.as_ref().unwrap().line, Some(9));
    assert_eq!(
        d.suggested_action,
        "The schedule now stands under callers. Move it to callers.schedule."
    );
}
