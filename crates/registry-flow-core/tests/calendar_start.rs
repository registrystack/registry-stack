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
            "    schedule:",
            "    callers: {machine: {roles: [clerk]}}\n    schedule:",
        ),
        (
            ROOT,
            "    schedule:",
            "    callable: {inputs: {}, returns: {done: {}}}\n    schedule:",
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
        assert_eq!(d.path, format!("/processes/weekly_check/schedule/{leaf}"));
        assert_eq!(d.source.as_ref().unwrap().line, Some(9));
        assert!(!d.suggested_action.is_empty());
    }
    for id in ["due_licences", "due-licences"] {
        let other = format!(
            "schedule: {{id: {id}, weekdays: [tuesday], at: '09:00', timezone: UTC, lateStartMinutes: 0}}"
        );
        let errors = load_sources(change(
            &p,
            ROOT,
            "callers: {machine: {roles: [clerk]}}",
            &other,
        ))
        .unwrap_err();
        assert!(errors[0].path.ends_with("/schedule/id"));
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
        assert!(!text.contains("roles can start"));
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
