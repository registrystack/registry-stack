// SPDX-License-Identifier: Apache-2.0
//! Limits in calendar days, months and years, for the whole case and for an
//! office's decision. The last day counts in full, in the time zone of the
//! institution, and an answer recorded in time is never lost.
use registry_coordinator::definition::Definition;
use serde_json::{json, Value};
use std::{fs, path::Path};

#[path = "support/review_office.rs"]
mod review_office;
use review_office::{accepted, approval, input};

const DRAWING: &str = include_str!("golden/sealed-with-seconds/review/procedure.bpmn");
const LENGTH: &str = "<bpmn:timeDuration>P14D</bpmn:timeDuration>";
const LIMIT: &str = "<bpmn:timeDate>limit</bpmn:timeDate>";

fn sealed(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/sealed-with-seconds")
        .join(name)
}

fn authored(name: &str) -> Value {
    registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(&fs::read(sealed(name).join("workflow.yaml")).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn after(amount: Value) -> Value {
    json!({"after": amount, "anchor": {"type": "wait-opened"}})
}

fn case(amount: Value) -> Value {
    json!({"after": amount, "anchor": {"type": "case-started"}})
}

/// One month for the decision in a case of two months, in Paris. The
/// withdrawal after the limit hands on an answer that came first.
fn project() -> Value {
    let mut project = authored("result-of");
    let workflow = &mut project["workflow"];
    workflow.as_object_mut().unwrap().remove("deadlineSeconds");
    workflow["limit"] = case(json!({"months": 2}));
    workflow["timezone"] = json!("Europe/Paris");
    workflow["bindings"]["await-result"]["limit"] = after(json!({"months": 1}));
    project
}

fn write(root: &Path, project: &Value, drawing: &str) {
    fs::write(root.join("workflow.yaml"), project.to_string()).unwrap();
    fs::write(root.join("procedure.bpmn"), drawing).unwrap();
}

fn load_drawn(project: &Value, drawing: &str) -> registry_coordinator::Result<Definition> {
    let root = tempfile::tempdir().unwrap();
    write(root.path(), project, drawing);
    Definition::load(root.path())
}

fn load(project: &Value) -> registry_coordinator::Result<Definition> {
    load_drawn(project, &DRAWING.replace(LENGTH, LIMIT))
}

#[test]
fn a_calendar_limit_is_sealed_restored_and_explained_as_it_was_written() {
    let definition = load(&project()).unwrap();
    let snapshot = definition.snapshot().unwrap();
    let restored = Definition::from_snapshot(&snapshot).unwrap();
    assert_eq!(restored.digest, definition.digest);
    assert_eq!(restored.snapshot().unwrap(), snapshot);

    let frozen: Value = serde_json::from_str(&snapshot).unwrap();
    let workflow = frozen["workflow"].as_object().unwrap();
    assert_eq!(workflow["limit"], case(json!({"months": 2})));
    assert_eq!(workflow["timezone"], "Europe/Paris");
    assert!(!workflow.contains_key("deadline"));
    let wait = workflow["steps"]["await-result"].as_object().unwrap();
    assert_eq!(wait["limit"], after(json!({"months": 1})));
    assert!(!wait.contains_key("timeoutSeconds"));

    let report = definition.explain().unwrap();
    assert_eq!(report["limit"], case(json!({"months": 2})));
    assert_eq!(report["timezone"], "Europe/Paris");
    assert!(report.get("deadlineSeconds").is_none());
    let wait = report["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == "await-result")
        .unwrap();
    assert_eq!(wait["limit"], after(json!({"months": 1})));
    assert!(wait.get("timeoutSeconds").is_none());
}

/// Each of these decides when somebody's time ends, so each is another
/// version of the procedure.
#[test]
fn the_amount_the_unit_and_the_time_zone_are_part_of_the_revision() {
    let mut digests = vec![load(&project()).unwrap().digest];
    for (pointer, value) in [
        ("/workflow/timezone", json!("Africa/Dakar")),
        ("/workflow/limit/after", json!({"months": 3})),
        ("/workflow/limit/after", json!({"calendarDays": 61})),
        (
            "/workflow/bindings/await-result/limit/after",
            json!({"calendarDays": 30}),
        ),
    ] {
        let mut project = project();
        *project.pointer_mut(pointer).unwrap() = value;
        digests.push(load(&project).unwrap().digest);
    }
    // A year is twelve months, and the author's word is still kept.
    for amount in [json!({"months": 12}), json!({"years": 1})] {
        let mut project = project();
        project["workflow"]["limit"]["after"] = amount;
        digests.push(load(&project).unwrap().digest);
    }
    let count = digests.len();
    digests.sort();
    digests.dedup();
    assert_eq!(digests.len(), count);
}

#[test]
fn the_whole_case_takes_a_calendar_limit_beside_waits_in_seconds() {
    // In the inline form.
    let mut inline = authored("service-deadline");
    let workflow = inline["workflow"].as_object_mut().unwrap();
    workflow.remove("deadlineSeconds");
    workflow.insert("limit".into(), case(json!({"years": 2})));
    workflow.insert("timezone".into(), json!("Africa/Dakar"));
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("workflow.yaml"), inline.to_string()).unwrap();
    let definition = Definition::load(root.path()).unwrap();
    let at = |value: &str| value.parse::<chrono::DateTime<chrono::Utc>>().unwrap();
    assert_eq!(
        definition.deadline_at(at("2027-02-28T12:00:00Z")).unwrap(),
        at("2029-03-01T00:00:00Z")
    );
    // In a drawing, with fourteen times 24 hours for the decision.
    let mut drawn = project();
    drawn["workflow"]["bindings"]["await-result"]
        .as_object_mut()
        .unwrap()
        .remove("limit");
    load_drawn(&drawn, DRAWING).unwrap();
}

/// An editor that knows only the schema gives the same answer about the form.
#[cfg(feature = "schema")]
#[test]
fn the_published_schema_takes_exactly_one_form_for_the_case() {
    let schema: Value =
        serde_json::from_str(&registry_coordinator::authoring::project_schema().unwrap()).unwrap();
    let schema = jsonschema::JSONSchema::compile(&schema).unwrap();
    assert!(schema.is_valid(&project()));
    assert!(schema.is_valid(&authored("result-of")));
    let refused: [(&str, Edit); 6] = [
        ("both", |w| w["deadlineSeconds"] = json!(2_592_000)),
        ("neither", |w| {
            drop(w.as_object_mut().unwrap().remove("limit"));
        }),
        ("no time zone", |w| {
            drop(w.as_object_mut().unwrap().remove("timezone"));
        }),
        ("two units", |w| {
            w["limit"]["after"] = json!({"months": 1, "years": 1});
        }),
        ("too long", |w| w["limit"]["after"] = json!({"years": 11})),
        ("wrong anchor", |w| {
            w["limit"]["anchor"]["type"] = json!("wait-opened");
        }),
    ];
    for (name, edit) in refused {
        let mut project = project();
        edit(&mut project["workflow"]);
        assert!(!schema.is_valid(&project), "{name}");
    }
}

type Edit = fn(&mut Value);

#[test]
fn a_limit_that_cannot_be_kept_is_refused_with_what_to_write() {
    let cases: [(&str, Edit, &str, &str, &str); 17] = [
        (
            "both forms for the case",
            |w| w["deadlineSeconds"] = json!(2_592_000),
            "coordinator.definition.deadline",
            "/workflow/limit",
            "Set exactly one of deadlineSeconds",
        ),
        (
            "no form for the case",
            |w| drop(w.as_object_mut().unwrap().remove("limit")),
            "coordinator.definition.deadline",
            "/workflow",
            "Set exactly one of deadlineSeconds",
        ),
        (
            "no time zone",
            |w| drop(w.as_object_mut().unwrap().remove("timezone")),
            "coordinator.definition.timezone",
            "/workflow",
            "timezone: Africa/Dakar",
        ),
        (
            "an unknown time zone",
            |w| w["timezone"] = json!("Paris"),
            "coordinator.definition.timezone",
            "/workflow/timezone",
            "Africa/Dakar",
        ),
        (
            "two units",
            |w| w["limit"]["after"] = json!({"months": 1, "years": 1}),
            "config.invalid-type",
            "/workflow/limit/after",
            "exactly one key, naming one of",
        ),
        (
            "no unit",
            |w| w["limit"]["after"] = json!({}),
            "config.invalid-type",
            "/workflow/limit/after",
            "exactly one key, naming one of",
        ),
        (
            "days, which are periods of 24 hours",
            |w| w["limit"]["after"] = json!({"days": 30}),
            "config.unknown-variant",
            "/workflow/limit/after/days",
            "calendarDays",
        ),
        (
            "working days",
            |w| w["limit"]["after"] = json!({"workingDays": 10}),
            "config.unknown-variant",
            "/workflow/limit/after/workingDays",
            "calendarDays",
        ),
        (
            "a calendar of holidays",
            |w| w["limit"]["calendar"] = json!("national-holidays"),
            "config.unknown-key",
            "/workflow/limit/calendar",
            "calendar",
        ),
        (
            "a time zone of its own",
            |w| w["bindings"]["await-result"]["limit"]["timezone"] = json!("Africa/Dakar"),
            "config.unknown-key",
            "/workflow/bindings/await-result/limit/timezone",
            "timezone",
        ),
        (
            "more than ten years",
            |w| w["limit"]["after"] = json!({"months": 121}),
            "config.out-of-range",
            "/workflow/limit/after/months",
            "months from 1 to 120",
        ),
        (
            "nothing",
            |w| w["bindings"]["await-result"]["limit"]["after"] = json!({"calendarDays": 0}),
            "config.out-of-range",
            "/workflow/bindings/await-result/limit/after/calendarDays",
            "calendar days from 1 to 3650",
        ),
        (
            "no anchor",
            |w| drop(w["limit"].as_object_mut().unwrap().remove("anchor")),
            "config.missing-key",
            "/workflow/limit",
            "anchor",
        ),
        (
            "the case counted from a wait",
            |w| w["limit"]["anchor"]["type"] = json!("wait-opened"),
            "config.unknown-variant",
            "/workflow/limit/anchor/type",
            "case-started",
        ),
        (
            "a wait counted from the decision",
            |w| w["bindings"]["await-result"]["limit"]["anchor"]["type"] = json!("decided"),
            "config.unknown-variant",
            "/workflow/bindings/await-result/limit/anchor/type",
            "wait-opened",
        ),
        (
            "a limit in the drawing alone",
            |w| {
                drop(
                    w["bindings"]["await-result"]
                        .as_object_mut()
                        .unwrap()
                        .remove("limit"),
                )
            },
            "coordinator.procedure.invalid",
            "",
            "Add a limit to the binding of this wait",
        ),
        (
            "a limit on a call",
            |w| w["bindings"]["submit"]["limit"] = after(json!({"months": 1})),
            "config.unknown-key",
            "/workflow/bindings/submit/limit",
            "bind it with type: wait-for and cutoff: completedAt",
        ),
    ];
    for (name, edit, code, path, words) in cases {
        let mut project = project();
        edit(&mut project["workflow"]);
        let error = load(&project).err().unwrap_or_else(|| panic!("{name}"));
        let Some(finding) = error
            .diagnostics
            .iter()
            .find(|finding| finding.code == code && finding.path.starts_with(path))
        else {
            panic!("{name}: {error:?}");
        };
        let text = format!("{} {}", finding.message, finding.suggested_action);
        assert!(text.contains(words), "{name}: {text}");
    }
}

fn refusal(name: &str, result: registry_coordinator::Result<Definition>) -> String {
    let error = result.err().unwrap_or_else(|| panic!("{name} is accepted"));
    format!(
        "{error} {}",
        error
            .diagnostics
            .iter()
            .map(|finding| format!("{} {}", finding.message, finding.suggested_action))
            .collect::<Vec<_>>()
            .join(" ")
    )
}

#[test]
fn the_drawing_and_the_binding_agree_on_who_holds_the_time() {
    let text = refusal("a length and a limit", load_drawn(&project(), DRAWING));
    assert!(text.contains("remove limit from the binding"), "{text}");
    for (timer, words) in [
        (
            "<bpmn:timeDate>waitUntil</bpmn:timeDate>",
            "Set timeDate to limit",
        ),
        // A month written as a length stays refused: it is not 30 days.
        (
            "<bpmn:timeDuration>P1M</bpmn:timeDuration>",
            "set timeDate to limit",
        ),
    ] {
        let text = refusal(
            timer,
            load_drawn(&project(), &DRAWING.replace(LENGTH, timer)),
        );
        assert!(text.contains(words), "{timer}: {text}");
    }
}

/// Without a cutoff an answer that came on the last day may never be read, and
/// only a drawn wait for an office has one.
#[test]
fn only_a_decision_with_a_cutoff_ends_on_a_calendar_date() {
    // An unnamed process is the one drawn form without a cutoff.
    let mut unnamed = project();
    let workflow = unnamed["workflow"].as_object_mut().unwrap();
    workflow.remove("processId");
    workflow["bindings"]["await-result"]
        .as_object_mut()
        .unwrap()
        .remove("cutoff");
    let text = refusal("no cutoff", load(&unnamed));
    assert!(text.contains("set cutoff to completedAt"), "{text}");

    // An edited snapshot does not get around the rule.
    let mut frozen: Value =
        serde_json::from_str(&load(&project()).unwrap().snapshot().unwrap()).unwrap();
    frozen["workflow"]
        .as_object_mut()
        .unwrap()
        .remove("completionCutoffs");
    assert!(Definition::from_snapshot(&frozen.to_string()).is_err());

    // A corrected record.
    let mut project = authored("correction");
    let workflow = project["workflow"].as_object_mut().unwrap();
    workflow.remove("deadlineSeconds");
    workflow.insert("limit".into(), case(json!({"months": 6})));
    workflow.insert("timezone".into(), json!("Europe/Paris"));
    let correction = |edit: &dyn Fn(&mut Value), from: &str, to: &str| {
        let mut project = project.clone();
        edit(&mut project);
        let root = tempfile::tempdir().unwrap();
        let drawing = fs::read_to_string(sealed("correction").join("procedure.bpmn")).unwrap();
        let at = drawing.find("CorrectionLimit").unwrap();
        let (head, tail) = drawing.split_at(at);
        write(
            root.path(),
            &project,
            &format!("{head}{}", tail.replacen(from, to, 1)),
        );
        fs::copy(
            sealed("correction").join("functions.rhai"),
            root.path().join("functions.rhai"),
        )
        .unwrap();
        Definition::load(root.path())
    };
    correction(&|_| {}, "", "").expect("seconds still work inside a calendar case");
    let text = refusal("a correction", correction(&|_| {}, LENGTH, LIMIT));
    assert!(
        text.contains("corrected record cannot end on a calendar date"),
        "{text}"
    );
    let text = refusal(
        "a correction binding",
        correction(
            &|project| {
                project["workflow"]["bindings"]["await-revision"]["limit"] =
                    after(json!({"months": 1}));
            },
            "",
            "",
        ),
    );
    assert!(
        text.contains("Only a wait for an office's decision"),
        "{text}"
    );

    // An inline wait.
    let mut inline = authored_fixture("review-wait");
    inline["workflow"]["steps"]["await-review"]["limit"] = after(json!({"months": 1}));
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("workflow.yaml"), inline.to_string()).unwrap();
    let text = refusal("an inline wait", Definition::load(root.path()));
    assert!(text.contains("draw the wait in procedure.bpmn"), "{text}");
}

fn authored_fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .join("workflow.yaml");
    registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(&fs::read(path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value()
}

/// Set the case and the wait, each in seconds or in calendar units.
fn pair(wait: Value, whole: Value) -> registry_coordinator::Result<Definition> {
    let mut project = project();
    let workflow = project["workflow"].as_object_mut().unwrap();
    if let Some(seconds) = whole.as_u64() {
        workflow.remove("limit");
        workflow.insert("deadlineSeconds".into(), json!(seconds));
    } else {
        workflow.insert("limit".into(), case(whole));
    }
    let Some(seconds) = wait.as_u64() else {
        workflow["bindings"]["await-result"]["limit"] = after(wait);
        return load(&project);
    };
    workflow["bindings"]["await-result"]
        .as_object_mut()
        .unwrap()
        .remove("limit");
    let length = format!("<bpmn:timeDuration>PT{seconds}S</bpmn:timeDuration>");
    load_drawn(&project, &DRAWING.replace(LENGTH, &length))
}

#[test]
fn a_wait_fits_in_its_case_on_every_date_or_is_refused() {
    const DAY: u32 = 86_400;
    for (wait, whole) in [
        (json!({"calendarDays": 24}), json!({"months": 1})),
        (json!({"months": 1}), json!({"months": 2})),
        (json!({"months": 11}), json!({"years": 1})),
        (json!({"years": 1}), json!({"months": 18})),
        (json!({"months": 1}), json!(34 * DAY)),
        (json!(26 * DAY), json!({"months": 1})),
    ] {
        pair(wait.clone(), whole.clone()).unwrap_or_else(|e| panic!("{wait} in {whole}: {e:?}"));
    }
    for (wait, whole) in [
        // These end at the same midnight when the wait opens after the next
        // local midnight, so an answer on the last day would be lost.
        (json!({"calendarDays": 27}), json!({"months": 1})),
        (json!({"calendarDays": 27}), json!({"calendarDays": 28})),
        (json!({"calendarDays": 364}), json!({"years": 1})),
        (json!({"calendarDays": 25}), json!({"months": 1})),
        // These can end after the case.
        (json!({"months": 1}), json!({"months": 1})),
        (json!({"calendarDays": 30}), json!({"months": 1})),
        (json!({"months": 12}), json!({"years": 1})),
        (json!({"months": 1}), json!(33 * DAY)),
        (json!(27 * DAY), json!({"months": 1})),
    ] {
        let text = refusal(&format!("{wait} in {whole}"), pair(wait, whole));
        assert!(
            text.contains("Give the whole case more time, or shorten this wait."),
            "{text}"
        );
    }
}

/// The warnings of `coordinatorctl check` with this code, each with its place
/// and message, for the inline review project under `limit`.
fn check_warnings(project: &Value, limit: &Value, code: &str) -> Vec<(String, String)> {
    let mut project = project.clone();
    let workflow = project["workflow"].as_object_mut().unwrap();
    workflow.remove("deadlineSeconds");
    for (member, value) in limit.as_object().unwrap() {
        workflow.insert(member.clone(), value.clone());
    }
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
    fs::write(
        root.path().join("functions.rhai"),
        include_str!("fixtures/review-wait/functions.rhai"),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "check"])
        .arg(root.path())
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "a warning passes check: {report}");
    report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["code"] == code)
        .map(|finding| {
            assert_eq!(finding["severity"], "warning");
            let text = |member: &str| finding[member].as_str().unwrap().to_owned();
            (text("path"), text("message"))
        })
        .collect()
}

fn dakar(amount: Value) -> Value {
    json!({"limit": case(amount), "timezone": "Africa/Dakar"})
}

/// The step that sends a rejected notice to another office, which has a
/// connection of its own, for a second decision.
fn second_office(project: &mut Value) -> Value {
    project["operations"]["submit-again"] =
        json!({"uses":"casework.submit-review-request/v1","connection":"board"});
    let mut again = project["workflow"]["steps"]["submit-review"].clone();
    again["operation"] = json!("submit-again");
    again["next"] = json!("await-again");
    again
}

/// Two waits that follow each other fit in the case one by one, and can still
/// take longer than the case together.
#[test]
fn check_warns_when_the_waits_of_one_route_take_longer_than_the_case() {
    let mut project = authored_fixture("review-wait");
    let again = second_office(&mut project);
    let steps = project["workflow"]["steps"].as_object_mut().unwrap();
    steps.insert("submit-again".into(), again);
    steps.insert(
        "await-again".into(),
        json!({"type":"wait-for","completion":{"step":"submit-again","name":"result"},
            "timeoutSeconds":1_209_600,"next":"rejected","onTimeout":"rejected"}),
    );
    steps["decide"]["cases"]["rejected"] = json!("submit-again");
    let warnings =
        |limit: Value| check_warnings(&project, &limit, "coordinator.wait.longer-than-case");
    assert!(warnings(json!({"deadlineSeconds": 28 * 86_400 + 1})).is_empty());
    let found = warnings(json!({"deadlineSeconds": 28 * 86_400}));
    assert_eq!(found[0].0, "/workflow/deadlineSeconds");
    assert!(warnings(dakar(json!({"months": 2}))).is_empty());
    let found = warnings(dakar(json!({"months": 1})));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, "/workflow/limit");
    assert!(
        found[0].1.contains("(1 month): await-review, await-again."),
        "{}",
        found[0].1
    );
}

/// More time for the case cannot help a wait that takes all of it, so only the
/// waits beside it are added up.
#[test]
fn a_wait_until_the_case_ends_is_not_added_to_the_others() {
    let mut project = authored_fixture("review-wait");
    let again = second_office(&mut project);
    let steps = project["workflow"]["steps"].as_object_mut().unwrap();
    steps.insert("submit-again".into(), again);
    steps.insert(
        "await-again".into(),
        json!({"type":"wait-for","completion":{"step":"submit-again","name":"result"},
            "timeoutSeconds":864_000,"next":"rejected","onTimeout":"rejected"}),
    );
    steps["decide"]["cases"]["rejected"] = json!("submit-again");
    let case = 30 * 86_400;
    for (seconds, warned) in [(case - 1, false), (case - 2, true)] {
        project["workflow"]["steps"]["await-review"]["timeoutSeconds"] = json!(seconds);
        let found = check_warnings(
            &project,
            &json!({"deadlineSeconds": case}),
            "coordinator.wait.longer-than-case",
        );
        assert_eq!(!found.is_empty(), warned, "{seconds}: {found:?}");
    }
}

/// Open cases do not survive an upgrade that changes the database, so the
/// owner hears about a long case in either form.
#[test]
fn check_warns_when_a_case_can_stay_open_for_more_than_ninety_days() {
    let project = authored_fixture("review-wait");
    let warnings = |limit: Value| check_warnings(&project, &limit, "coordinator.case.long");
    for quiet in [
        json!({"deadlineSeconds": 90 * 86_400}),
        dakar(json!({"months": 2})),
        dakar(json!({"calendarDays": 88})),
    ] {
        assert!(warnings(quiet.clone()).is_empty(), "{quiet}");
    }
    for (limit, path) in [
        (
            json!({"deadlineSeconds": 90 * 86_400 + 1}),
            "/workflow/deadlineSeconds",
        ),
        // Three months can be 92 days.
        (dakar(json!({"months": 3})), "/workflow/limit"),
        (dakar(json!({"years": 2})), "/workflow/limit"),
    ] {
        let found = warnings(limit.clone());
        assert_eq!(found.len(), 1, "{limit}");
        assert_eq!(found[0].0, path);
        assert!(found[0].1.contains("more than 90 days"), "{}", found[0].1);
    }
}

#[test]
fn a_reminder_in_seconds_is_sent_inside_a_wait_in_months() {
    let mut project = authored("correction");
    let workflow = project["workflow"].as_object_mut().unwrap();
    workflow.remove("deadlineSeconds");
    workflow.insert("limit".into(), case(json!({"months": 6})));
    workflow.insert("timezone".into(), json!("Europe/Paris"));
    workflow["bindings"]["await-review"]["limit"] = after(json!({"months": 1}));
    let drawing = fs::read_to_string(sealed("correction").join("procedure.bpmn"))
        .unwrap()
        .replacen(LENGTH, LIMIT, 1);
    for (reminder, accepted) in [("P7D", true), ("P26D", true), ("P27D", false)] {
        let root = tempfile::tempdir().unwrap();
        write(
            root.path(),
            &project,
            &drawing.replace(">P7D<", &format!(">{reminder}<")),
        );
        fs::copy(
            sealed("correction").join("functions.rhai"),
            root.path().join("functions.rhai"),
        )
        .unwrap();
        let result = Definition::load(root.path());
        assert_eq!(result.is_ok(), accepted, "{reminder}: {:?}", result.err());
    }
}

/// Play one case whose decision was recorded at `completed_at`, read long
/// after the limit. The withdrawal finds the same answer.
fn rehearse(definition: &Definition, admitted_at: &str, completed_at: &str) -> Value {
    let answer = approval(completed_at);
    let read_at = completed_at
        .parse::<chrono::DateTime<chrono::Utc>>()
        .unwrap()
        + chrono::Duration::days(1);
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("case.yaml");
    let play = |step: &[&str], outcome: &str, output: Value, replies: Value| {
        let fixture = json!({
            "apiVersion": registry_coordinator::scenarios::API_VERSION,
            "kind": registry_coordinator::scenarios::KIND,
            "id": "one-case",
            "admittedAt": admitted_at,
            "input": input(),
            "replies": replies,
            "waits": {"await-result": {"type":"event","at":read_at,"finalReadAt":read_at,"value":answer}},
            "expect": {"path": step, "state":"completed",
                "outcome":{"type":"named","value":outcome},"output":output}
        });
        fs::write(&path, fixture.to_string()).unwrap();
        let scenarios = registry_coordinator::scenarios::load(&path).unwrap();
        registry_coordinator::scenarios::run(definition, &scenarios.cases[0])
    };
    let submit = json!([{"type":"success","value":accepted()}]);
    let in_time = play(
        &["submit", "await-result", "report-result"],
        "review-result",
        answer.clone(),
        json!({"submit": submit}),
    );
    let late = play(
        &[
            "submit",
            "await-result",
            "withdraw-timeout",
            "report-result",
        ],
        "review-result",
        answer.clone(),
        json!({"submit": submit,
            "withdraw-timeout":[{"type":"success","value":{"outcome":"already-terminal","result":answer}}]}),
    );
    match (in_time, late) {
        (Ok(report), Err(_)) | (Err(_), Ok(report)) => json!(report.path),
        (in_time, late) => panic!("{completed_at}: {:?} {:?}", in_time.err(), late.err()),
    }
}

const IN_TIME: [&str; 3] = ["submit", "await-result", "report-result"];
const LATE: [&str; 4] = [
    "submit",
    "await-result",
    "withdraw-timeout",
    "report-result",
];

#[test]
fn a_rehearsed_month_ends_with_its_last_day() {
    let definition = load(&project()).unwrap();
    for (admitted_at, completed_at, path) in [
        // One month from 31 January ends with 28 February in Paris.
        ("2027-01-31T09:00:00Z", "2027-02-28T22:59:59Z", &IN_TIME[..]),
        ("2027-01-31T09:00:00Z", "2027-02-28T23:00:00Z", &IN_TIME),
        ("2027-01-31T09:00:00Z", "2027-02-28T23:00:01Z", &LATE),
        // 31 January 23:30 in UTC is already 1 February in Paris.
        ("2027-01-31T23:30:00Z", "2027-03-01T23:00:00Z", &IN_TIME),
        ("2027-01-31T23:30:00Z", "2027-03-01T23:00:01Z", &LATE),
        // The clock changes on the last day, 28 March, so it ends at 22:00.
        ("2027-02-28T09:00:00Z", "2027-03-28T22:00:00Z", &IN_TIME),
        ("2027-02-28T09:00:00Z", "2027-03-28T22:00:01Z", &LATE),
    ] {
        assert_eq!(
            rehearse(&definition, admitted_at, completed_at),
            json!(path),
            "{completed_at}"
        );
    }
}

/// Weekends and holidays count like any other day, and the last day stays
/// where it falls. `workflow.timezone` is the zone of every limit: the same
/// project ends the case and the decision on another instant in another zone.
#[test]
fn the_last_day_stays_on_a_weekend_or_a_holiday_in_the_zone_of_the_workflow() {
    use chrono::Datelike;
    let at = |value: &str| value.parse::<chrono::DateTime<chrono::Utc>>().unwrap();
    for (zone, midnight) in [
        ("Africa/Dakar", "T00:00:00Z"),
        ("Asia/Bangkok", "T17:00:00Z"),
    ] {
        let mut project = project();
        project["workflow"]["timezone"] = json!(zone);
        let definition = load(&project).unwrap();
        // Two months from 25 October 2027 end with Saturday 25 December.
        let last = chrono::NaiveDate::from_ymd_opt(2027, 12, 25).unwrap();
        assert_eq!(last.weekday(), chrono::Weekday::Sat);
        let end = definition.deadline_at(at("2027-10-25T09:00:00Z")).unwrap();
        let day = if zone == "Africa/Dakar" {
            "2027-12-26"
        } else {
            "2027-12-25"
        };
        assert_eq!(end, at(&format!("{day}{midnight}")), "{zone}");
        // The month for the decision ends with Sunday 31 January 2027, in the
        // same zone.
        let day = if zone == "Africa/Dakar" {
            "2027-02-01"
        } else {
            "2027-01-31"
        };
        let end = at(&format!("{day}{midnight}"));
        let second = chrono::Duration::seconds(1);
        for (completed_at, path) in [(end, json!(IN_TIME)), (end + second, json!(LATE))] {
            assert_eq!(
                rehearse(
                    &definition,
                    "2026-12-31T09:00:00Z",
                    &completed_at.to_rfc3339()
                ),
                path,
                "{zone}"
            );
        }
    }
}

#[cfg(feature = "postgres-test")]
mod postgres {
    use super::{
        review_office::{work, Office, BINDING},
        *,
    };
    use chrono::{DateTime, Duration, SecondsFormat, Utc};
    use registry_coordinator::store::Store;
    use registry_platform_calendar::CalendarLimit;
    use std::sync::Arc;
    use uuid::Uuid;

    struct Harness {
        client: tokio_postgres::Client,
        url: String,
        namespace: String,
        store: Arc<Store>,
    }

    impl Harness {
        async fn new() -> Self {
            let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
                .expect("COORDINATOR_TEST_DATABASE_URL must name a disposable PostgreSQL database");
            let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(connection);
            let namespace = format!("coordinator_calendar_{}", Uuid::new_v4().simple());
            let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
            store.migrate().await.unwrap();
            Self {
                client,
                url,
                namespace,
                store,
            }
        }

        async fn admit(&self, definition: &Definition, key: &str) -> Uuid {
            self.store
                .admit(definition, input(), "producer", key, BINDING)
                .await
                .unwrap()
        }

        async fn restart(&mut self) {
            self.store = Arc::new(Store::connect(&self.url, &self.namespace).await.unwrap());
        }

        /// Start and end of the case, then start and end of its open wait.
        async fn times(&self, run: Uuid) -> [DateTime<Utc>; 4] {
            let row = self
                .client
                .query_one(
                    &format!("SELECT r.admitted_at,r.deadline_at,w.started_at,w.timeout_at FROM {0}.runs r JOIN {0}.completion_waits w USING (run_id) WHERE run_id=$1", self.namespace),
                    &[&run],
                )
                .await
                .unwrap();
            [row.get(0), row.get(1), row.get(2), row.get(3)]
        }

        /// Move every open wait back until its end was one hour ago.
        async fn pass_the_end(&self) {
            self.client
                .batch_execute(&format!(
                    "UPDATE {0}.completion_waits SET started_at=started_at-(timeout_at-clock_timestamp())-interval '1 hour',
                        timeout_at=clock_timestamp()-interval '1 hour',not_before=clock_timestamp()-interval '1 hour';
                     UPDATE {0}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'",
                    self.namespace
                ))
                .await
                .unwrap();
        }

        async fn steps(&self, run: Uuid) -> Vec<String> {
            self.client
                .query(
                    &format!("SELECT step FROM {}.jobs WHERE run_id=$1", self.namespace),
                    &[&run],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect()
        }

        async fn remove(self) {
            self.client
                .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.namespace))
                .await
                .unwrap();
        }
    }

    fn month(count: u32, start: DateTime<Utc>) -> DateTime<Utc> {
        CalendarLimit::months(count)
            .unwrap()
            .end(start, "Europe/Paris")
            .unwrap()
            .ends_at
    }

    fn text(instant: DateTime<Utc>) -> String {
        instant.to_rfc3339_opts(SecondsFormat::Micros, true)
    }

    /// The stored end is the calendar end. The database and the rehearsal
    /// then agree one second before the end, at the end and one second after
    /// it, with a restart while the case waits.
    #[tokio::test]
    async fn the_store_keeps_the_same_last_day_as_a_rehearsal() {
        let definition = load(&project()).unwrap();
        for seconds in [-1, 0, 1] {
            let mut h = Harness::new().await;
            let run = h.admit(&definition, "one").await;
            work(&h.store, Office::default()).await;
            let [admitted, deadline, opened, end] = h.times(run).await;
            assert_eq!(deadline, month(2, admitted));
            assert_eq!(end, month(1, opened));
            let rehearsed = rehearse(
                &definition,
                &text(opened),
                &text(end + Duration::seconds(seconds)),
            );

            h.pass_the_end().await;
            h.restart().await;
            let [_, _, _, end] = h.times(run).await;
            let answer = approval(&text(end + Duration::seconds(seconds)));
            work(
                &h.store,
                Office {
                    answer: Some(answer.clone()),
                    before_withdrawal: Some(answer.clone()),
                },
            )
            .await;
            let ended = h.store.status(run).await.unwrap();
            assert_eq!(ended.outcome.as_deref(), Some("review-result"), "{seconds}");
            // One second late is late for the wait. The withdrawal that
            // follows still hands on the answer, because it came first.
            assert_eq!(ended.output, Some(answer), "{seconds}");
            let withdrawn = h.steps(run).await.contains(&"withdraw-timeout".to_owned());
            assert_eq!(withdrawn, seconds > 0, "{seconds}");
            assert_eq!(rehearsed == json!(LATE), withdrawn, "{seconds}");
            h.remove().await;
        }
    }

    /// A case that started under seconds goes on beside one with months, in
    /// one database and through one restart.
    #[tokio::test]
    async fn an_older_case_goes_on_beside_a_calendar_case() {
        let stored = fs::read_to_string(sealed("review").join("snapshot.json")).unwrap();
        let older = Definition::from_snapshot(&stored).unwrap();
        let calendar = load(&project()).unwrap();
        let mut h = Harness::new().await;
        let runs = [
            h.admit(&older, "older").await,
            h.admit(&calendar, "calendar").await,
        ];
        work(&h.store, Office::default()).await;
        let [admitted, deadline, opened, end] = h.times(runs[0]).await;
        assert_eq!(deadline, admitted + Duration::days(30));
        assert_eq!(end, opened + Duration::days(14));
        let [_, _, opened, end] = h.times(runs[1]).await;
        assert_eq!(end, month(1, opened));

        h.restart().await;
        h.pass_the_end().await;
        let answer = approval(&text(Utc::now() - Duration::hours(2)));
        work(
            &h.store,
            Office {
                answer: Some(answer.clone()),
                ..Office::default()
            },
        )
        .await;
        for run in runs {
            let ended = h.store.status(run).await.unwrap();
            assert_eq!(ended.outcome.as_deref(), Some("review-result"));
            assert_eq!(ended.output, Some(answer.clone()));
        }
        h.remove().await;
    }
}
