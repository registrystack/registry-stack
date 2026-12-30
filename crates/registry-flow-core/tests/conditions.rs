// SPDX-License-Identifier: Apache-2.0
//! Conditions on every type of value, from the file to the chosen path.
use registry_flow_core::{load, load_sources, Errors, Execution, Index, Project, Stimulus};
use serde_json::{json, Value};

/// The digest of `fixtures/codes` before conditions could compare more than
/// codes. A package that was approved then must keep it.
const CODES: &str = "sha256:2fa9b84d5bad57bd4236d93599cd5f99bde7cc3b8e18e8ba1240c6982afcf6b6";

const INPUTS: &str = r#"{
    "amount": {"type":"decimal","scale":2,"basis":"confirmed"},
    "count": {"type":"integer","minimum":0,"maximum":100,"basis":"confirmed"},
    "place": {"type":"string","maximumLength":40,"basis":"confirmed"},
    "note": {"type":"string","maximumLength":40,"optional":true,"basis":"confirmed"},
    "day": {"type":"date","basis":"confirmed"},
    "due": {"type":"date","optional":true,"basis":"confirmed"},
    "at": {"type":"instant","basis":"confirmed"},
    "urgent": {"type":"boolean","basis":"confirmed"},
    "kind": {"type":"code","codes":["new","renewal","other"],"basis":"confirmed"},
    "ref": {"type":"reference","basis":"confirmed"}
}"#;

fn input() -> Value {
    json!({
        "amount":"10.00", "count":5, "place":"North", "day":"2026-03-01",
        "at":"2026-03-01T09:00:00Z", "urgent":false, "kind":"new", "ref":"A-1"
    })
}

/// One gateway. Each path is its id with its condition, and ends at the end
/// of the same name. An empty condition makes the otherwise path.
fn files(paths: &[(&str, &str)], listed: &[&str]) -> Index<Vec<u8>> {
    let mut body = String::from(r#"<startEvent id="begin"/>"#);
    let mut returns = serde_json::Map::new();
    let mut default = String::new();
    for (path, condition) in paths {
        returns.insert(format!("end_{path}"), json!({}));
        body += &format!(r#"<endEvent id="end_{path}"/>"#);
        let condition = if condition.is_empty() {
            default = format!(r#" default="{path}""#);
            String::new()
        } else {
            let text = condition.replace('&', "&amp;").replace('<', "&lt;");
            format!(
                r#"<conditionExpression xsi:type="tFormalExpression">{text}</conditionExpression>"#
            )
        };
        body += &format!(
            "\n<sequenceFlow id=\"{path}\" sourceRef=\"route\" targetRef=\"end_{path}\">{condition}</sequenceFlow>"
        );
    }
    let mut order = String::new();
    if !listed.is_empty() {
        order += "<incoming>enter</incoming>";
        for path in listed {
            order += &format!("<outgoing>{path}</outgoing>");
        }
    }
    body += &format!(
        r#"<exclusiveGateway id="route"{default}>{order}</exclusiveGateway>
        <sequenceFlow id="enter" sourceRef="begin" targetRef="route"/>"#
    );
    let manifest = json!({
        "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2",
        "kind":"FlowProject","project":{"id":"sorting","version":"1"},
        "processes":{"sort":{"file":"processes/sort.bpmn","callable":{
            "inputs":serde_json::from_str::<Value>(INPUTS).unwrap(),"returns":returns}}}
    });
    let process = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" targetNamespace="urn:example:sorting" expressionLanguage="urn:registry:flow:condition:1"><process id="sort" isExecutable="true">{body}</process></definitions>"#
    );
    Index::from([
        (
            "flow.yaml".to_owned(),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        ),
        ("processes/sort.bpmn".to_owned(), process.into_bytes()),
    ])
}

fn check(paths: &[(&str, &str)]) -> Result<Project, Errors> {
    load_sources(files(paths, &[]))
}

/// The one finding, its code and all of its words.
fn finding(paths: &[(&str, &str)]) -> (String, String, String) {
    let errors = check(paths).expect_err("the check must refuse this gateway");
    assert_eq!(errors.len(), 1, "{errors:?}");
    let e = &errors[0];
    assert_eq!(e.file, "processes/sort.bpmn");
    assert!(e.source.as_ref().unwrap().line.is_some());
    (
        e.code.clone(),
        e.object_id.clone(),
        format!("{} {}", e.message, e.suggested_action),
    )
}

/// The end that a run reaches.
fn end(project: &Project, changes: Value) -> String {
    let mut input = input();
    for (name, value) in changes.as_object().unwrap() {
        input[name] = value.clone();
    }
    let mut state = project.plan.begin("run", "sort", &input, 0).unwrap();
    for _ in 0..8 {
        // A run continues from its stored state after a restart.
        let stored = serde_json::to_vec(&state).unwrap();
        let state_again: Execution = serde_json::from_slice(&stored).unwrap();
        let next = project
            .plan
            .decide(&state_again, 0, Stimulus::Wake)
            .unwrap();
        state = next.state;
        if let Some(end) = &state.progress.end {
            return end.strip_prefix("end_").unwrap().to_owned();
        }
    }
    panic!("the run did not end")
}

/// The path of a value that meets `condition`, or `else`.
fn meets(condition: &str, changes: Value) -> bool {
    let project = check(&[("yes", condition), ("otherwise", "")]).unwrap();
    end(&project, changes) == "yes"
}

#[test]
fn a_gateway_on_codes_keeps_its_plan_and_its_digest() {
    let project = load(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/codes")).unwrap();
    assert_eq!(project.digest().unwrap(), CODES);
    let plan = json!(project.plan);
    let process = &plan["processes"]["visit"];
    assert_eq!(
        process["steps"]["choose"]["outgoing"],
        json!(["alone", "later", "with_adult"])
    );
    assert_eq!(
        process["routes"]["alone"]["condition"],
        json!({"field":"band.category","code":"adult"})
    );
    assert!(project.hints().is_empty());
}

#[test]
fn numbers_are_compared_exactly() {
    for (condition, amount, expected) in [
        ("start.amount > 100", "100.00", false),
        ("start.amount > 100", "100.01", true),
        ("start.amount >= 100", "100.00", true),
        ("start.amount < 1.01", "1.00", true),
        ("start.amount > 1.005", "1.01", true),
        ("start.amount > 1.005", "1.00", false),
        ("start.amount = 1.5", "1.50", true),
        ("start.amount != 1.5", "1.50", false),
        ("start.amount between 1 and 2", "1.00", true),
        ("start.amount between 1 and 2", "2.00", true),
        ("start.amount between 1 and 2", "2.01", false),
        ("start.amount in (1, 2.5)", "2.50", true),
        // More digits than a binary number keeps.
        (
            "start.amount > 9007199254740992.01",
            "9007199254740992.02",
            true,
        ),
        (
            "start.amount > 9007199254740992.01",
            "9007199254740992.01",
            false,
        ),
    ] {
        assert_eq!(
            meets(condition, json!({ "amount": amount })),
            expected,
            "{condition} for {amount}"
        );
    }
    assert!(meets("start.count >= 5", json!({"count":5})));
    assert!(!meets("start.count > 5", json!({"count":5})));
    // A whole number and a decimal are both numbers.
    assert!(meets(
        "start.count > start.amount",
        json!({"count":2,"amount":"1.99"})
    ));
}

#[test]
fn texts_are_compared_character_by_character() {
    for (condition, place, expected) in [
        (r#"start.place = "North Hill""#, "North Hill", true),
        (r#"start.place = "North Hill""#, "north hill", false),
        (r#"start.place = "North Hill""#, "North  Hill", false),
        (r#"start.place = "North Hill""#, "North Hill ", false),
        (r#"start.place = "north""#, "north", true),
        (r#"start.place = "north""#, "North", false),
        (
            r#"start.place in ("North", "South & East")"#,
            "South & East",
            true,
        ),
        (r#"start.place != "North""#, "South", true),
    ] {
        assert_eq!(
            meets(condition, json!({ "place": place })),
            expected,
            "{condition} for {place}"
        );
    }
}

#[test]
fn dates_times_and_answers_have_their_own_comparisons() {
    for (condition, changes, expected) in [
        (
            r#"start.day > date("2026-02-28")"#,
            json!({"day":"2026-03-01"}),
            true,
        ),
        (
            r#"start.day > date("2024-02-28")"#,
            json!({"day":"2024-02-29"}),
            true,
        ),
        (
            r#"start.day <= date("2024-02-29")"#,
            json!({"day":"2024-03-01"}),
            false,
        ),
        // The same instant, written with another offset.
        (
            r#"start.at = date and time("2026-03-01T10:00:00+01:00")"#,
            json!({}),
            true,
        ),
        (
            r#"start.at < date and time("2026-03-01T09:00:00.5Z")"#,
            json!({}),
            true,
        ),
        ("start.urgent = true", json!({"urgent":true}), true),
        ("start.urgent = true", json!({"urgent":false}), false),
        (
            r#"start.kind in ("new", "renewal")"#,
            json!({"kind":"renewal"}),
            true,
        ),
        (
            r#"start.kind != "new" and (start.count > 50 or start.urgent = true)"#,
            json!({"kind":"other","urgent":true}),
            true,
        ),
        (
            r#"start.kind != "new" and (start.count > 50 or start.urgent = true)"#,
            json!({"kind":"other"}),
            false,
        ),
    ] {
        assert_eq!(meets(condition, changes), expected, "{condition}");
    }
}

#[test]
fn a_value_that_can_be_missing_needs_a_named_path() {
    let (code, at, words) = finding(&[("long", r#"start.note = "long""#), ("otherwise", "")]);
    assert_eq!(
        (code.as_str(), at.as_str()),
        ("flow.condition.missing", "long")
    );
    assert!(words.contains("At route"), "{words}");
    assert!(words.contains("start.note is missing"), "{words}");
    assert!(words.contains("start.note = null"), "{words}");
    // The other value decides without the missing one, but not always.
    let (code, ..) = finding(&[
        (
            "late",
            r#"start.count > 50 or start.due < date("2026-01-01")"#,
        ),
        ("otherwise", ""),
    ]);
    assert_eq!(code, "flow.condition.missing");

    let project = check(&[
        (
            "late",
            r#"start.count > 50 or start.due < date("2026-01-01")"#,
        ),
        ("open", "start.due = null"),
        ("otherwise", ""),
    ])
    .unwrap();
    assert_eq!(end(&project, json!({})), "open");
    assert_eq!(end(&project, json!({"count":60})), "late");
    assert_eq!(end(&project, json!({"due":"2025-12-31"})), "late");
    assert_eq!(end(&project, json!({"due":"2026-01-01"})), "otherwise");
}

#[test]
fn the_order_of_the_gateway_decides_and_belongs_to_the_plan() {
    let paths = [
        ("a_large", "start.count > 10"),
        ("b_huge", "start.count > 50"),
        ("c_other", ""),
    ];
    // The larger limit comes second, so it never wins.
    let (code, at, words) = finding(&paths);
    assert_eq!(
        (code.as_str(), at.as_str()),
        ("flow.condition.path", "b_huge")
    );
    assert!(words.contains("never taken"), "{words}");

    let listed = load_sources(files(&paths, &["b_huge", "a_large", "c_other"])).unwrap();
    assert_eq!(end(&listed, json!({"count":60})), "b_huge");
    assert_eq!(end(&listed, json!({"count":20})), "a_large");
    let steps = &json!(listed.plan)["processes"]["sort"]["steps"];
    assert_eq!(
        steps["route"]["outgoing"],
        json!(["b_huge", "a_large", "c_other"])
    );

    // Without a list, the order of the sequence flows in the file counts.
    let mut moved = paths;
    moved.swap(0, 1);
    let unlisted = check(&moved).unwrap();
    assert_eq!(end(&unlisted, json!({"count":60})), "b_huge");
}

#[test]
fn an_overlap_is_a_hint_with_an_example_and_the_winner() {
    let paths = [
        ("urgent", "start.urgent = true"),
        ("large", "start.count > 50"),
        ("otherwise", ""),
    ];
    let project = check(&paths).unwrap();
    let hints = project.hints();
    assert_eq!(hints.len(), 1, "{hints:?}");
    let hint = &hints[0];
    assert_eq!(hint.code, "flow.condition.overlap");
    assert!(hint.is_advisory());
    assert_eq!(hint.object_id, "large");
    assert!(hint.source.as_ref().unwrap().line.is_some());
    for part in [
        "At route",
        "start.count is 51",
        "start.urgent is true",
        "takes urgent",
    ] {
        assert!(hint.message.contains(part), "{}", hint.message);
    }
    assert_eq!(end(&project, json!({"count":60,"urgent":true})), "urgent");
    // Paths that exclude each other give no hint.
    let apart = check(&[("low", "start.count < 10"), ("high", "start.count >= 10")]).unwrap();
    assert!(apart.hints().is_empty());
}

#[test]
fn every_value_takes_a_path() {
    let (code, at, words) = finding(&[("low", "start.count < 10"), ("high", "start.count > 10")]);
    assert_eq!(
        (code.as_str(), at.as_str()),
        ("flow.condition.path", "route")
    );
    assert!(words.contains("start.count is 10"), "{words}");
    let (code, at, _) = finding(&[
        ("low", "start.count < 10"),
        ("high", "start.count >= 10"),
        ("otherwise", ""),
    ]);
    assert_eq!(
        (code.as_str(), at.as_str()),
        ("flow.condition.path", "otherwise")
    );
    // The declared limits of the field count.
    let (code, at, words) = finding(&[("more", "start.count > 100"), ("otherwise", "")]);
    assert_eq!(
        (code.as_str(), at.as_str()),
        ("flow.condition.path", "more")
    );
    assert!(words.contains("never true"), "{words}");
}

#[test]
fn a_wrong_type_names_the_step_the_value_and_the_repair() {
    for (condition, parts) in [
        (
            r#"start.amount > "100""#,
            ["start.amount is a number", "without quotes"],
        ),
        (
            "start.place = 5",
            ["start.place is a text", "double quotes"],
        ),
        (
            r#"start.place > "A""#,
            ["start.place is a text", "Use =, != or in"],
        ),
        (
            r#"start.day > date and time("2026-01-01T00:00:00Z")"#,
            ["start.day is a date", "date(\"2026-02-28\")"],
        ),
        (
            r#"start.at > date("2026-01-01")"#,
            ["start.at is a date and time", "date and time("],
        ),
        (
            r#"start.at > date and time("2026-01-01T00:00:00")"#,
            ["offset", "Z or an offset such as +01:00"],
        ),
        (
            r#"start.day > date("2026-02-29")"#,
            ["not a date of the calendar", "existing day"],
        ),
        (
            "start.colour = 1",
            ["start.colour is not available", "earlier step"],
        ),
        (
            r#"start.colour = "red""#,
            ["start.colour is not available", "earlier step"],
        ),
        (
            r#"start.kind in ("new", "old")"#,
            ["start.kind is a choice", "codes that the choice declares"],
        ),
        (
            r#"start.ref = "A-1""#,
            ["start.ref is a reference", "Compare a text"],
        ),
        ("start.amount + 1 > 5", ["cannot calculate", "earlier step"]),
        (
            r#"start.day < now()"#,
            ["cannot call this function", "Only date"],
        ),
        (
            r#"start.count = 1 and start.place"#,
            ["not a complete comparison", "join comparisons"],
        ),
    ] {
        let (code, at, words) = finding(&[("path", condition), ("otherwise", "")]);
        assert_eq!(code, "flow.condition.invalid", "{condition}: {words}");
        assert_eq!(at, "path", "{condition}");
        assert!(words.starts_with("At route: "), "{words}");
        for part in parts {
            assert!(words.contains(part), "{condition}: {words}");
        }
    }
}

#[test]
fn limits_are_findings_and_not_answers() {
    let long = format!("start.place = \"{}\"", "x".repeat(20_000));
    assert_eq!(
        finding(&[("path", &long), ("otherwise", "")]).0,
        "flow.condition.invalid"
    );
    let deep = format!("{}start.count = 1{}", "(".repeat(5_000), ")".repeat(5_000));
    assert_eq!(
        finding(&[("path", &deep), ("otherwise", "")]).0,
        "flow.condition.invalid"
    );
    // Each value has 26 cases, and 26 * 26 * 26 is above the limit.
    let many = |name: &str| {
        (1..=25)
            .map(|n| format!("start.{name} = {}", 2 * n))
            .collect::<Vec<_>>()
    };
    let (counts, amounts) = (many("count"), many("amount"));
    let paths: Vec<(String, String)> = counts
        .iter()
        .zip(&amounts)
        .enumerate()
        .map(|(n, (a, b))| {
            let day = format!("start.day = date(\"2026-01-{:02}\")", n + 1);
            (format!("p{n:02}"), format!("{a} and {b} and {day}"))
        })
        .collect();
    let mut paths: Vec<(&str, &str)> = paths
        .iter()
        .map(|(id, condition)| (id.as_str(), condition.as_str()))
        .collect();
    paths.push(("otherwise", ""));
    let (code, at, words) = finding(&paths);
    assert_eq!(
        (code.as_str(), at.as_str()),
        ("flow.condition.size", "route")
    );
    for name in ["start.count", "start.amount", "start.day"] {
        assert!(words.contains(name), "{words}");
    }
}

#[test]
fn a_value_of_a_run_never_appears_in_a_message() {
    let project = check(&[("path", "start.amount > 1"), ("otherwise", "")]).unwrap();
    let private = "Ada Example";
    let mut input = input();
    input["amount"] = json!(private);
    let refused = project
        .plan
        .begin("run", "sort", &input, 0)
        .expect_err("the start checks its input");
    assert!(!format!("{refused:?}").contains(private));
}

#[test]
fn the_owner_summary_and_the_review_state_the_order() {
    let before = load_sources(files(
        &[
            ("urgent", "start.urgent = true"),
            ("large", "start.count > 50"),
            ("otherwise", ""),
        ],
        &["urgent", "large", "otherwise"],
    ))
    .unwrap();
    let after = load_sources(files(
        &[
            ("urgent", "start.urgent = true"),
            ("large", "start.count > 50"),
            ("otherwise", ""),
        ],
        &["large", "urgent", "otherwise"],
    ))
    .unwrap();
    assert_ne!(before.digest().unwrap(), after.digest().unwrap());
    let summary = json!(before.plan.owner_summary(None)).to_string();
    assert!(summary.contains("the first of these conditions that is true decides"));
    assert!(summary.contains("when start.count > 50"));
    let review = registry_flow_core::owner_review::proposal(&after, Some(&before))
        .unwrap()
        .text();
    assert!(
        review.contains("asks its paths in another order"),
        "{review}"
    );
}

#[test]
fn a_known_value_can_be_used_behind_its_path() {
    // `note` may be missing, but this end promises it.
    let with_output = |condition: &str| {
        let mut files = files(
            &[
                ("known", condition),
                ("unknown", "start.note = null"),
                ("otherwise", ""),
            ],
            &[],
        );
        let manifest = files.get_mut("flow.yaml").unwrap();
        let mut value: Value = serde_json::from_slice(manifest).unwrap();
        value["processes"]["sort"]["callable"]["returns"]["end_known"] = json!({"fields":{
            "note":{"type":"string","maximumLength":40,"basis":"confirmed","from":"start.note"}}});
        *manifest = serde_json::to_vec(&value).unwrap();
        load_sources(files)
    };
    let project = with_output(r#"start.note = "long""#).unwrap();
    assert_eq!(end(&project, json!({"note":"long"})), "known");
    assert_eq!(end(&project, json!({})), "unknown");
    let errors = with_output("start.count > 5").expect_err("the note can still be missing");
    assert_ne!(errors[0].code, "flow.condition.missing");
}

/// The garden of `fixtures/codes` with a table over a text, a decimal and a
/// date.
#[test]
fn a_decision_table_reads_texts_decimals_and_dates_of_the_process() {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/codes");
    let read = |file: &str| std::fs::read_to_string(format!("{folder}/{file}")).unwrap();
    let manifest = read("flow.yaml")
        .replace(
            "age: {type: integer, minimum: 0, maximum: 110, basis: confirmed}",
            "paid: {type: decimal, scale: 2, basis: confirmed}",
        )
        .replace(
            "season: {type: code, codes: [closed, open], optional: true, basis: confirmed}",
            "area: {type: string, maximumLength: 40, basis: confirmed}\n        day: {type: date, optional: true, basis: confirmed}",
        );
    let process = read("processes/visit.bpmn")
        .replace(r#"name="age" from="start.age""#, r#"name="paid" from="start.paid""#)
        .replace(
            r#"<flow:input name="season" from="start.season"/>"#,
            r#"<flow:input name="area" from="start.area"/><flow:input name="day" from="start.day"/>"#,
        );
    let column = |name: &str, ty: &str| {
        format!(
            r#"<input id="in_{name}"><inputExpression typeRef="{ty}"><text>{name}</text></inputExpression></input>"#
        )
    };
    let rows = [
        ("undated", ["-", "-", "null"], "closed"),
        (
            "garden",
            [
                "\"Rose Garden\"",
                "&gt;= 1.01",
                "&lt;= date(\"2026-02-28\")",
            ],
            "adult",
        ),
        ("others", ["-", "-", "-"], "child"),
    ]
    .map(|(id, tests, result)| {
        let tests = tests.map(|t| format!("<inputEntry><text>{t}</text></inputEntry>"));
        format!(
            r#"<rule id="{id}">{}<outputEntry><text>"{result}"</text></outputEntry></rule>"#,
            tests.concat()
        )
    });
    let table = format!(
        r#"<definitions xmlns="https://www.omg.org/spec/DMN/20191111/MODEL/" namespace="urn:example:garden"><decision id="admission"><decisionTable id="admission_table" hitPolicy="FIRST">{}{}{}<output id="admission_result" name="category" typeRef="string"><outputValues><text>"child","adult","closed"</text></outputValues></output>{}</decisionTable></decision></definitions>"#,
        column("area", "string"),
        column("paid", "number"),
        column("day", "date"),
        rows.concat()
    );
    let files = |table: &str| {
        Index::from([
            ("flow.yaml".to_owned(), manifest.clone().into_bytes()),
            (
                "processes/visit.bpmn".to_owned(),
                process.clone().into_bytes(),
            ),
            (
                "decisions/admission.dmn".to_owned(),
                table.to_owned().into_bytes(),
            ),
        ])
    };
    let project = load_sources(files(&table)).unwrap();
    for (input, end) in [
        (
            json!({"area":"Rose Garden","paid":"1.01","day":"2026-02-28"}),
            "admitted",
        ),
        (
            json!({"area":"Rose Garden","paid":"1.00","day":"2026-02-28"}),
            "accompanied",
        ),
        (
            json!({"area":"Rose Garden","paid":"1.01","day":"2026-03-01"}),
            "accompanied",
        ),
        (
            json!({"area":"rose garden","paid":"1.01","day":"2026-02-28"}),
            "accompanied",
        ),
        (json!({"area":"Rose Garden","paid":"1.01"}), "postponed"),
    ] {
        let mut state = project.plan.begin("run", "visit", &input, 0).unwrap();
        for _ in 0..8 {
            if state.progress.end.is_none() {
                state = project
                    .plan
                    .decide(&state, 0, Stimulus::Wake)
                    .unwrap()
                    .state;
            }
        }
        assert_eq!(state.progress.end.as_deref(), Some(end), "{input}");
    }
    let errors = load_sources(files(&table.replace(">null<", ">-<"))).unwrap_err();
    assert_eq!(errors[0].code, "flow.decision.missing");
    assert_eq!(errors[0].file, "decisions/admission.dmn");
}
