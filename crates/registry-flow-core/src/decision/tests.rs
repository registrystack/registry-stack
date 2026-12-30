// SPDX-License-Identifier: Apache-2.0
use super::*;

const FILE: &str = "decisions/sample.dmn";
const LEVELS: &str = include_str!("../../tests/fixtures/rules/levels.dmn");
const FLAG: &str = r#"<input id="in_flag"><inputExpression typeRef="boolean"><text>flag</text></inputExpression></input>"#;
const CODE: &str = r#"<output id="out_code" name="code" typeRef="string"><outputValues><text>"go","hold"</text></outputValues></output>"#;
const POINTS: &str = r#"<output id="out_points" name="points" typeRef="number"/>"#;

fn row(rule: &str, tests: &[&str], results: &[&str]) -> String {
    let mut xml = format!(r#"<rule id="{rule}">"#);
    for (kind, cells) in [("inputEntry", tests), ("outputEntry", results)] {
        for cell in cells {
            xml.push_str(&format!("<{kind}><text>{cell}</text></{kind}>"));
        }
    }
    format!("{xml}</rule>")
}

fn table(policy: &str, inputs: &str, outputs: &str, rows: &str) -> String {
    format!(
        r#"<definitions xmlns="{DMN}" namespace="urn:example:sample"><decision id="demo">
        <decisionTable id="sample" hitPolicy="{policy}">{inputs}{outputs}{rows}</decisionTable>
        </decision></definitions>"#
    )
}

fn scalar(policy: &str) -> String {
    table(policy, FLAG, CODE, &row("all", &["-"], &["\"go\""]))
}

#[test]
fn legacy_single_output_bytes_and_profile_stay_fixed() {
    let expected = r#"{"id":"demo","file":"decisions/sample.dmn","label":"","inputs":{"flag":"boolean"},"output":"code","codes":["go","hold"],"rules":[{"id":"all","label":"","tests":{"flag":"-"},"result":"go"}]}"#;
    let xml = scalar("UNIQUE");
    let implicit = xml.replace(r#" hitPolicy="UNIQUE""#, "");
    assert!(read(FILE, &implicit).is_err());
    for invalid in [
        xml.replace(">-<", ">not-boolean<"),
        xml.replace(">\"go\"<", ">null<"),
    ] {
        assert_eq!(
            read(FILE, &invalid).unwrap_err().code,
            "flow.xml.unsupported"
        );
    }
    let missing = read(FILE, &xml.replace(">-<", ">false<")).unwrap();
    let err = missing.prove(&flag()).unwrap_err();
    assert_eq!(err.object_id, "demo");
    for d in [
        read(FILE, &xml),
        read_v2(FILE, &xml),
        read_v2(FILE, &implicit),
    ] {
        assert_eq!(serde_json::to_string(&d.unwrap()).unwrap(), expected);
    }
    assert!(read(
        FILE,
        &LEVELS.replace(r#"id="levels""#, r#"id="levels" hitPolicy="UNIQUE""#)
    )
    .is_err());
    for policy in ["ANY", "FIRST", "RULE ORDER"] {
        assert!(read(FILE, &scalar(policy)).is_err());
    }
}

#[test]
fn native_v2_tables_accept_ordered_columns_and_supported_policies_only() {
    let decision = read_v2(
        FILE,
        &LEVELS.replace(r#"id="levels""#, r#"id="_Levels.2026""#),
    )
    .unwrap();
    let table_report = json!(decision.table);
    assert_eq!(table_report["xmlId"], "_Levels.2026");
    assert!(table_report.get("id").is_none());
    assert_eq!(table_report["policy"], "unique");
    for (policy, expected) in [
        ("ANY", "any"),
        ("FIRST", "first"),
        ("RULE ORDER", "rule-order"),
    ] {
        let d = read_v2(FILE, &scalar(policy)).unwrap();
        assert_eq!(json!(d.table)["policy"], expected);
        assert_eq!(json!(d.table)["inputs"][0]["xmlId"], "in_flag");
    }
    for aggregate in ["COUNT", "SUM"] {
        let policy = format!(r#"COLLECT" aggregation="{aggregate}"#);
        let xml = table(&policy, FLAG, POINTS, &row("a", &["-"], &["1"]));
        assert!(read(FILE, &xml).is_err());
        let d = read_v2(FILE, &xml).unwrap();
        assert_eq!(
            json!(d.table)["policy"],
            if aggregate == "COUNT" {
                "collect-count"
            } else {
                "collect-sum"
            }
        );
    }
}

#[test]
fn every_table_and_column_in_v2_has_a_stable_unique_id() {
    let xml = scalar("UNIQUE");
    for id in ["sample", "in_flag", "out_code"] {
        let missing = xml.replace(&format!(r#" id="{id}""#), "");
        read(FILE, &missing).unwrap();
        assert!(read_v2(FILE, &missing).is_err(), "{id}");
        assert!(read_v2(FILE, &xml.replace(id, "all")).is_err());
    }
}

#[test]
fn old_single_code_calls_fail_closed_for_richer_policies() {
    for xml in [
        scalar("FIRST"),
        scalar("ANY"),
        scalar("RULE ORDER"),
        LEVELS.to_string(),
    ] {
        let d = read_v2(FILE, &xml).unwrap();
        let fields = Fields::from([(
            "flag".into(),
            Field {
                kind: Type::Boolean,
                ..Default::default()
            },
        )]);
        assert!(d.prove(&fields).is_err());
        assert!(d
            .evaluate(&Index::from([("flag".into(), json!(true))]))
            .is_err());
    }
}

fn flag() -> Fields {
    serde_json::from_value(json!({"flag":{"type":"boolean","optional":true}})).unwrap()
}

fn run(d: &Decision, input: Value, result: Value, rules: &[&str]) {
    let v = serde_json::from_value(input).unwrap();
    let (outputs, matched) = d.evaluate_outputs(&v).unwrap();
    assert_eq!(json!(outputs), result);
    assert_eq!(matched, rules);
}

#[test]
fn schedule_partitions_absence_and_exact_integer_boundaries() {
    let d = read_v2(FILE, LEVELS).unwrap();
    let levels: Fields = serde_json::from_value(
        json!({"level":{"type":"integer","minimum":-1,"maximum":7,"optional":true}}),
    )
    .unwrap();
    let proof = d.prove_outputs(&levels).unwrap();
    assert_eq!(proof.keys().collect::<Vec<_>>(), ["band", "reason"]);
    assert!(proof
        .values()
        .all(|f| f.basis == crate::Basis::Derived && !f.publish && f.well_formed()));
    let review = d.review(&levels).unwrap();
    assert_eq!(review["table"]["xmlId"], "levels");
    assert_eq!(review["table"]["policy"], "unique");
    assert_eq!(review["table"]["inputs"][0]["label"], "Reported level");
    assert_eq!(review["table"]["outputs"][1]["label"], "Explanation");
    assert_eq!(review["rules"][0]["label"], "Ask for a level");
    run(
        &d,
        json!({}),
        json!({"band":"missing","reason":"information_required"}),
        &["ask"],
    );
    for i in -1..=7 {
        let (rule, band, reason) = match i {
            ..=1 => ("before", "unlisted", "outside_schedule"),
            2 => ("discount", "lower", "concession"),
            3..=5 => ("ordinary", "higher", "standard_rate"),
            _ => ("after", "unlisted", "outside_schedule"),
        };
        run(
            &d,
            json!({"level":i}),
            json!({"band":band,"reason":reason}),
            &[rule],
        );
    }
    for (from, to, code, witness) in [
        ("[3..5]", "[3..4]", "gap", json!({"level":5})),
        ("[3..5]", "[2..5]", "overlap", json!({"level":2})),
        (">null<", ">8<", "gap", json!({})),
    ] {
        let e = read_v2(FILE, &LEVELS.replace(from, to))
            .unwrap()
            .prove_outputs(&levels)
            .unwrap_err();
        assert_eq!(e.code, format!("flow.decision.{code}"));
        assert_eq!(e.file, FILE);
        assert_eq!(e.counterexample.as_ref().unwrap()["inputs"], witness);
        assert!(!e.suggested_action.is_empty());
    }
}

#[test]
fn any_matches_the_entire_tuple_and_keeps_each_private_rule_id() {
    let outputs = format!("{CODE}{POINTS}");
    let narrow = row("narrow", &["false"], &["\"go\"", "2"]);
    let other = row("broad", &["-"], &["\"go\"", "2"]);
    for (rows, ids) in [
        (format!("{narrow}{other}"), ["narrow", "broad"]),
        (format!("{other}{narrow}"), ["broad", "narrow"]),
    ] {
        let xml = table("ANY", FLAG, &outputs, &rows);
        let d = read_v2(FILE, &xml).unwrap();
        d.prove_outputs(&flag()).unwrap();
        run(
            &d,
            json!({"flag":false}),
            json!({"code":"go","points":2}),
            &ids,
        );
        run(&d, json!({}), json!({"code":"go","points":2}), &["broad"]);
        let changed = read_v2(FILE, &xml.replacen(">2<", ">3<", 1)).unwrap();
        let err = changed.prove_outputs(&flag()).unwrap_err();
        assert_eq!(err.code, "flow.decision.overlap");
        assert_eq!(err.counterexample.as_ref().unwrap()["rules"], json!(ids));
        assert!(changed
            .evaluate_outputs(&Index::from([("flag".into(), json!(false))]))
            .is_err());
    }
}

#[test]
fn first_reports_order_dependent_overlaps_and_refuses_a_wholly_shadowed_rule() {
    let a = row("specific", &["false"], &["1"]);
    let b = row("fallback", &["-"], &["2"]);
    let d = read_v2(FILE, &table("FIRST", FLAG, POINTS, &format!("{a}{b}"))).unwrap();
    let review = d.review(&flag()).unwrap();
    let overlap = review["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["inputs"] == json!({"flag":false}))
        .unwrap();
    assert_eq!(overlap["winner"], "specific");
    assert_eq!(overlap["rules"], json!(["specific", "fallback"]));
    run(
        &d,
        json!({"flag":false}),
        json!({"points":1}),
        &["specific"],
    );
    run(&d, json!({}), json!({"points":2}), &["fallback"]);
    let shadowed = read_v2(FILE, &table("FIRST", FLAG, POINTS, &format!("{b}{a}"))).unwrap();
    let e = shadowed.prove_outputs(&flag()).unwrap_err();
    assert_eq!(e.code, "flow.decision.hidden");
    assert_eq!(e.object_id, "specific");
    assert_eq!(e.counterexample.as_ref().unwrap()["winner"], "fallback");
    for policy in ["FIRST", "ANY", "UNIQUE"] {
        let gap = read_v2(FILE, &table(policy, FLAG, POINTS, &a)).unwrap();
        assert_eq!(
            gap.prove_outputs(&flag()).unwrap_err().code,
            "flow.decision.gap"
        );
    }
}

#[test]
fn rule_order_retains_duplicates_and_both_limits_with_proposed_control() {
    let a = row("a", &["true"], &["1"]);
    let b = row("b", &["true"], &["2"]);
    let c = row("c", &["true"], &["1"]);
    for (rows, expected, ids) in [
        (format!("{a}{b}{c}"), [1, 2, 1], ["a", "b", "c"]),
        (format!("{b}{c}{a}"), [2, 1, 1], ["b", "c", "a"]),
    ] {
        let d = read_v2(FILE, &table("RULE ORDER", FLAG, POINTS, &rows)).unwrap();
        let mut f = flag();
        f.get_mut("flag").unwrap().basis = crate::Basis::Proposed;
        let output = d.prove_outputs(&f).unwrap();
        assert!(output
            .values()
            .all(|f| f.basis == crate::Basis::Proposed && !f.publish && f.well_formed()));
        let mut items = output["items"].clone();
        assert_eq!(
            items.items.as_ref().unwrap()["points"].basis,
            crate::Basis::Proposed
        );
        assert_eq!(items.maximum_items.unwrap().get(), 3);
        assert_eq!(output["count"].bounds(), Some((0, 3)));
        let v = json!(expected.map(|n| json!({"points":n})));
        run(&d, json!({"flag":true}), json!({"items":v,"count":3}), &ids);
        run(&d, json!({}), json!({"items":[],"count":0}), &[]);
        assert!(items.accepts(&v));
        assert!(!items.accepts(&json!([{"points":1},{"points":1},{"points":1},{"points":1}])));
        items.maximum_bytes = Some(registry_platform_yaml::BoundedU32::new(2).unwrap());
        assert!(!items.accepts(&v));
        let input = Index::from([("flag".into(), json!(true))]);
        let mut bounded = d;
        bounded.projection.insert("items".into(), items);
        assert!(bounded.evaluate_outputs(&input).is_err());
        let mut two = output["items"].clone();
        two.maximum_items = Some(registry_platform_yaml::BoundedU32::new(2).unwrap());
        bounded.projection.insert("items".into(), two);
        assert!(bounded.evaluate_outputs(&input).is_err());
    }
}

fn collect(op: &str, values: &[i64]) -> Decision {
    let rows: String = values
        .iter()
        .enumerate()
        .map(|(i, v)| row(&format!("r{i}"), &["true"], &[&v.to_string()]))
        .collect();
    read_v2(
        FILE,
        &table(
            &format!(r#"COLLECT" aggregation="{op}"#),
            FLAG,
            POINTS,
            &rows,
        ),
    )
    .unwrap()
}

#[test]
fn collect_is_checked_and_empty_zero_keeps_its_integer_domain() {
    for values in [[-1, -1, 9], [9, -1, -1], [-1, 9, -1]] {
        for op in ["COUNT", "SUM"] {
            let d = collect(op, &values);
            let f = d.prove_outputs(&flag()).unwrap();
            assert!(f["points"].well_formed());
            run(&d, json!({}), json!({"points":0}), &[]);
            run(
                &d,
                json!({"flag":true}),
                json!({"points":if op=="SUM"{7}else{3}}),
                &["r0", "r1", "r2"],
            );
        }
    }
    let d = collect("SUM", &[9_007_199_254_740_992, 1]);
    let fields = d.prove_outputs(&flag()).unwrap();
    assert_eq!(
        fields["points"].maximum_text.as_deref(),
        Some("9007199254740993")
    );
    run(
        &d,
        json!({"flag":true}),
        json!({"points":"9007199254740993"}),
        &["r0", "r1"],
    );
    run(&d, json!({"flag":false}), json!({"points":"0"}), &[]);
    for values in [[i64::MAX, 1], [i64::MIN, -1]] {
        let d = collect("SUM", &values);
        let err = d.prove_outputs(&flag()).unwrap_err();
        assert_eq!(err.code, "flow.decision.overflow");
        assert_eq!(
            err.counterexample.as_ref().unwrap()["inputs"],
            json!({"flag":true})
        );
        assert!(d
            .evaluate_outputs(&Index::from([("flag".into(), json!(true))]))
            .is_err());
    }
}

#[test]
fn separate_missing_false_zero_and_proposed_absence_in_each_result() {
    let n = r#"<input id="in_n"><inputExpression typeRef="integer"><text>n</text></inputExpression></input>"#;
    let ok = r#"<output id="out_ok" name="ok" typeRef="boolean"/>"#;
    let rows = [
        row("missing", &["null", "-"], &["0", "false"]),
        row("zero", &["-", "0"], &["-1", "false"]),
        row("negative", &["false", "null"], &["2", "true"]),
        row("positive", &["true", "null"], &["3", "true"]),
    ]
    .concat();
    let d = read_v2(
        FILE,
        &table(
            "FIRST",
            &format!("{FLAG}{n}"),
            &format!("{POINTS}{ok}"),
            &rows,
        ),
    )
    .unwrap();
    let f = serde_json::from_value(
        json!({"flag":{"type":"boolean","optional":true,"basis":"proposed"},
        "n":{"type":"integer","minimum":0,"maximum":0,"optional":true}}),
    )
    .unwrap();
    let outputs = d.prove_outputs(&f).unwrap();
    assert!(outputs
        .values()
        .all(|v| v.basis == crate::Basis::Proposed && !v.publish));
    assert_eq!(outputs["points"].bounds(), Some((-1, 3)));
    run(
        &d,
        json!({"n":0}),
        json!({"points":0,"ok":false}),
        &["missing"],
    );
    run(
        &d,
        json!({"flag":false,"n":0}),
        json!({"points":-1,"ok":false}),
        &["zero"],
    );
    run(
        &d,
        json!({"flag":false}),
        json!({"points":2,"ok":true}),
        &["negative"],
    );
    for bad in [
        json!({"flag":null}),
        json!({"n":null}),
        json!({"flag":"false"}),
        json!({"n":"00"}),
        json!({"n":false}),
        json!({"n":1.0}),
        json!({"other":"unreviewed-personal-value"}),
    ] {
        let err = d
            .evaluate_outputs(&serde_json::from_value(bad).unwrap())
            .unwrap_err();
        assert_eq!(err.file, FILE);
        assert!(err.counterexample.is_none());
        assert!(!json!(err).to_string().contains("unreviewed-personal-value"));
    }
}

#[test]
fn malformed_cells_and_unsupported_policies_fail_before_proof() {
    for policy in [
        "",
        "unique",
        "PRIORITY",
        "OUTPUT ORDER",
        "COLLECT",
        r#"COLLECT" aggregation="MIN"#,
        r#"UNIQUE" aggregation="SUM"#,
        r#"COLLECT" aggregation="COUNT"#,
    ] {
        assert!(read_v2(FILE, &scalar(policy)).is_err(), "{policy}");
    }
    let bool_out = r#"<output id="ok" name="ok" typeRef="boolean"/>"#;
    for (out, value) in [
        (POINTS, "null"),
        (POINTS, "01"),
        (POINTS, "4.0"),
        (POINTS, "\"7\""),
        (POINTS, "-"),
        (POINTS, "7+5"),
        (POINTS, "9223372036854775808"),
        (bool_out, "1"),
        (bool_out, "\"true\""),
        (CODE, "go"),
        (CODE, "\"unknown\""),
    ] {
        assert!(
            read_v2(
                FILE,
                &table("UNIQUE", FLAG, out, &row("a", &["-"], &[value]))
            )
            .is_err(),
            "{value}"
        );
    }
    for (from, to) in [
        ("[3..5]", "[3..3)"),
        ("[3..5]", "(9223372036854775807..9223372036854775807]"),
        ("[3..5]", "true"),
        ("[3..5]", "1e3"),
        ("[3..5]", "&lt; -9223372036854775808"),
        ("[3..5]", "&gt; 9223372036854775807"),
        (r#"name="reason""#, r#"name="band""#),
        (r#""missing", "unlisted""#, r#""missing", "missing""#),
        (r#"<outputEntry><text>"missing"</text></outputEntry>"#, ""),
        (
            "</outputEntry>",
            r#"</outputEntry><outputEntry><text>"lower"</text></outputEntry>"#,
        ),
        (
            "</inputEntry>",
            "</inputEntry><inputEntry><text>-</text></inputEntry>",
        ),
        ("<inputEntry><text>null</text></inputEntry>", ""),
        ("<inputEntry>", "<inputEntry expressionLanguage=\"FEEL\">"),
    ] {
        let bad = LEVELS.replacen(from, to, 1);
        assert_ne!(bad, LEVELS);
        let err = read_v2(FILE, &bad).unwrap_err();
        assert_eq!(err.file, FILE);
        assert!(err.source.as_ref().unwrap().line.is_some());
    }
    let multiple = table(
        r#"COLLECT" aggregation="SUM"#,
        FLAG,
        &format!("{POINTS}{CODE}"),
        &row("value", &["-"], &["2", "\"go\""]),
    );
    assert!(read_v2(FILE, &multiple).is_err());
}

fn dimensions(columns: usize, outputs: usize, rows: usize) -> String {
    let inputs = (0..columns).map(|i| format!(r#"<input id="c{i}"><inputExpression typeRef="string"><text>c{i}</text></inputExpression></input>"#)).collect::<String>();
    let result = (0..outputs)
        .map(|i| format!(r#"<output id="o{i}" name="o{i}" typeRef="integer"/>"#))
        .collect::<String>();
    let rows = (0..rows)
        .map(|i| row(&format!("r{i}"), &vec!["-"; columns], &vec!["5"; outputs]))
        .collect::<String>();
    table("ANY", &inputs, &result, &rows)
}

fn domains(lengths: &[usize]) -> Fields {
    lengths
        .iter()
        .enumerate()
        .map(|(i, &n)| {
            let codes = (0..n).map(|j| format!("v{j}")).collect::<Vec<_>>();
            (
                format!("c{i}"),
                serde_json::from_value(json!({"type":"code","codes":codes})).unwrap(),
            )
        })
        .collect()
}

#[test]
fn row_column_and_code_bounds_are_inclusive() {
    for (n, m, r) in [
        (0, 1, 1),
        (1, 0, 1),
        (1, 1, 0),
        (9, 1, 1),
        (1, 9, 1),
        (1, 1, 257),
    ] {
        assert!(read_v2(FILE, &dimensions(n, m, r)).is_err());
    }
    read_v2(FILE, &dimensions(8, 8, 1))
        .unwrap()
        .prove_outputs(&domains(&[1; 8]))
        .unwrap();
    read_v2(FILE, &dimensions(1, 1, 256))
        .unwrap()
        .prove_outputs(&domains(&[1]))
        .unwrap();
    for n in [0, 1, 128, 129] {
        let codes = (0..n)
            .map(|i| format!("\"v{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        let xml = scalar("UNIQUE")
            .replace("\"go\",\"hold\"", &codes)
            .replace("\"go\"", "\"v0\"");
        assert_eq!(read_v2(FILE, &xml).is_ok(), (1..=128).contains(&n));
    }
}

#[test]
fn tables_beyond_the_cell_limit_are_proved_by_the_rows_that_stay() {
    let d = read_v2(FILE, &dimensions(3, 1, 1)).unwrap();
    d.prove_outputs(&domains(&[128, 128, 1])).unwrap();
    d.prove_outputs(&domains(&[128, 128, 2])).unwrap();
    let tuples = read_v2(FILE, &dimensions(2, 8, 10)).unwrap();
    // Exactly one million tests and literal comparisons.
    tuples.prove_outputs(&domains(&[100, 100])).unwrap();
    tuples.prove_outputs(&domains(&[100, 101])).unwrap();
    let sum = read_v2(
        FILE,
        &dimensions(2, 1, 34).replace("ANY", r#"COLLECT" aggregation="SUM"#),
    )
    .unwrap();
    sum.prove_outputs(&domains(&[100, 100])).unwrap();
}

fn input(name: &str, ty: &str) -> String {
    format!(
        r#"<input id="in_{name}"><inputExpression typeRef="{ty}"><text>{name}</text></inputExpression></input>"#
    )
}

/// Eight columns with eight codes each are 16,777,216 cells.
fn wide(policy: &str, rows: &[(&str, [&str; 8])]) -> Decision {
    let inputs: String = (0..8).map(|i| input(&format!("c{i}"), "string")).collect();
    let rows: String = rows
        .iter()
        .enumerate()
        .map(|(i, (id, tests))| row(id, tests, &[&i.to_string()]))
        .collect();
    read_v2(FILE, &table(policy, &inputs, POINTS, &rows)).unwrap()
}

#[test]
fn a_wide_table_finds_gaps_overlaps_and_hidden_rows() {
    let any = "-";
    let v1 = "\"v1\"";
    let others = "\"v0\",\"v2\",\"v3\",\"v4\",\"v5\",\"v6\",\"v7\"";
    let fields = domains(&[8; 8]);
    let both = ("both", [v1, any, any, any, any, any, any, v1]);
    let first = ("first", [v1, any, any, any, any, any, any, any]);
    let last = ("last", [any, any, any, any, any, any, any, v1]);
    let rest = ("rest", [any; 8]);
    let d = wide("FIRST", &[both, first, last, rest]);
    let review = d.review(&fields).unwrap();
    let witnesses = review["witnesses"].as_array().unwrap();
    assert_eq!(witnesses.len(), 4);
    for witness in witnesses {
        let inputs = serde_json::from_value(witness["inputs"].clone()).unwrap();
        let (_, matched) = d.evaluate_outputs(&inputs).unwrap();
        assert_eq!(witness["winner"], json!(matched[0]));
    }

    // Two earlier rows can hide a row together.
    let e = wide("FIRST", &[first, last, both, rest])
        .prove_outputs(&fields)
        .unwrap_err();
    assert_eq!(e.code, "flow.decision.hidden");
    assert_eq!(e.object_id, "both");
    assert_eq!(e.counterexample.unwrap()["winner"], "first");

    let e = wide("UNIQUE", &[first, last])
        .prove_outputs(&fields)
        .unwrap_err();
    assert!(e.counterexample.is_some());
    let not_first = ("not_first", [others, any, any, any, any, any, any, any]);
    wide("UNIQUE", &[first, not_first])
        .prove_outputs(&fields)
        .unwrap();
    let e = wide("UNIQUE", &[first, not_first, last])
        .prove_outputs(&fields)
        .unwrap_err();
    assert_eq!(e.code, "flow.decision.overlap");
    assert_eq!(e.counterexample.unwrap()["inputs"]["c7"], "v1");
    let e = wide("FIRST", &[first, last])
        .prove_outputs(&fields)
        .unwrap_err();
    assert_eq!(e.code, "flow.decision.gap");
    let inputs = &e.counterexample.unwrap()["inputs"];
    assert!(inputs["c0"] != "v1" && inputs["c7"] != "v1");
}

#[test]
fn a_table_that_is_too_large_names_its_columns() {
    // Every combination of the columns leaves other rows.
    let codes = (0..7).map(|j| format!("\"v{j}\"")).collect::<Vec<_>>();
    let ids = (0..56).map(|i| format!("r{i}")).collect::<Vec<_>>();
    let rows = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            let mut tests = ["-"; 8];
            tests[i / 7] = &codes[i % 7];
            (id.as_str(), tests)
        })
        .collect::<Vec<_>>();
    let e = wide(r#"COLLECT" aggregation="SUM"#, &rows)
        .prove_outputs(&domains(&[8, 8, 8, 9, 8, 8, 8, 8]))
        .unwrap_err();
    assert_eq!(e.code, "flow.decision.limit");
    assert!(
        e.message.contains("c3 (9), c0 (8), c1 (8)"),
        "{}",
        e.message
    );
}

fn one(kind: Value) -> Fields {
    Fields::from([("x".into(), serde_json::from_value(kind).unwrap())])
}

/// A table over the column `x`. Row `r0` gives 0, row `r1` gives 1 and so on.
fn over(policy: &str, ty: &str, tests: &[&str]) -> Checked<Decision> {
    let rows: String = tests
        .iter()
        .enumerate()
        .map(|(i, test)| {
            let test = test.replace('<', "&lt;");
            row(&format!("r{i}"), &[&test], &[&i.to_string()])
        })
        .collect();
    read_v2(FILE, &table(policy, &input("x", ty), POINTS, &rows))
}

fn gives(d: &Decision, x: Value, rule: usize) {
    let (_, matched) = d
        .evaluate_outputs(&Index::from([("x".into(), x.clone())]))
        .unwrap();
    assert_eq!(matched, [format!("r{rule}")], "{x}");
}

#[test]
fn texts_are_compared_character_by_character() {
    let place = one(json!({"type":"string","maximumLength":40}));
    let tests = ["\"North Hill\"", "\"north hill\", \"South\"", "-"];
    let d = over("FIRST", "string", &tests).unwrap();
    assert_eq!(json!(d.table)["inputs"][0]["type"], "string");
    d.prove_outputs(&place).unwrap();
    for (text, rule) in [
        ("North Hill", 0),
        ("north hill", 1),
        ("South", 1),
        ("North  Hill", 2),
        (" North Hill", 2),
        ("south", 2),
    ] {
        gives(&d, json!(text), rule);
    }
    let e = over("UNIQUE", "string", &tests[..2])
        .unwrap()
        .prove_outputs(&place)
        .unwrap_err();
    assert_eq!(e.code, "flow.decision.gap");
    over(
        "UNIQUE",
        "string",
        &["\"North Hill\"", "not(\"North Hill\")"],
    )
    .unwrap()
    .prove_outputs(&place)
    .unwrap();

    // A text that looks like a code needs no other column type.
    let d = over("FIRST", "string", &["\"north\"", "-"]).unwrap();
    assert_eq!(json!(d.table)["inputs"][0]["type"], "code");
    d.prove_outputs(&place).unwrap();
    gives(&d, json!("North"), 1);
    // A choice still needs codes that it declares.
    let e = d
        .prove_outputs(&one(json!({"type":"code","codes":["south"]})))
        .unwrap_err();
    assert_eq!(e.code, "flow.decision.domain");
}

#[test]
fn decimals_are_compared_exactly() {
    let amount = one(json!({"type":"decimal","scale":3}));
    let d = over("UNIQUE", "number", &["< 1.005", "[1.005..1.01)", ">= 1.01"]).unwrap();
    assert_eq!(json!(d.table)["inputs"][0]["type"], "decimal");
    d.prove_outputs(&amount).unwrap();
    for (n, rule) in [
        ("-7.000", 0),
        ("1.004", 0),
        ("1.005", 1),
        ("1.009", 1),
        ("1.010", 2),
        ("123456789012345678901234567890.001", 2),
    ] {
        gives(&d, json!(n), rule);
    }
    // Whole numbers in the cells leave no hole between them.
    let d = over("UNIQUE", "number", &["< 1", "[1..5]", "> 5"]).unwrap();
    d.prove_outputs(&amount).unwrap();
    for (n, rule) in [("0.999", 0), ("1.000", 1), ("5.000", 1), ("5.001", 2)] {
        gives(&d, json!(n), rule);
    }
    for (last, code, witness) in [("> 5.001", "gap", "5.001"), ("> 4.999", "overlap", "5.000")] {
        let e = over("UNIQUE", "number", &["< 1", "[1..5]", last])
            .unwrap()
            .prove_outputs(&amount)
            .unwrap_err();
        assert_eq!(e.code, format!("flow.decision.{code}"));
        assert_eq!(e.counterexample.unwrap()["inputs"]["x"], witness);
    }
}

#[test]
fn dates_are_days_of_the_calendar() {
    let day = one(json!({"type":"date"}));
    let tests = [
        "< date(\"2024-02-29\")",
        "[date(\"2024-02-29\")..date(\"2024-03-31\")]",
        "> date(\"2024-03-31\")",
    ];
    let d = over("UNIQUE", "date", &tests).unwrap();
    d.prove_outputs(&day).unwrap();
    for (date, rule) in [
        ("2024-02-28", 0),
        ("2024-02-29", 1),
        ("2024-03-31", 1),
        ("2024-04-01", 2),
    ] {
        gives(&d, json!(date), rule);
    }
    let e = over("UNIQUE", "date", &tests[..2])
        .unwrap()
        .prove_outputs(&day)
        .unwrap_err();
    assert_eq!(e.code, "flow.decision.gap");
    assert_eq!(e.counterexample.unwrap()["inputs"]["x"], "2024-04-01");
    // A date never becomes the first moment of its day.
    let e = d
        .prove_outputs(&one(json!({"type":"instant"})))
        .unwrap_err();
    assert_eq!(e.code, "flow.decision.domain");
    for refused in [
        "date(\"2026-02-29\")",
        "date and time(\"2026-02-28T09:00:00Z\")",
        "\"2026-02-28\"",
        "> now()",
        "date(\"2026-02-28\") + 1",
    ] {
        let e = over("UNIQUE", "date", &[refused]).unwrap_err();
        assert_eq!(e.code, "flow.decision.test", "{refused}");
        assert!(e.message.starts_with("In column x: "), "{}", e.message);
        assert!(!e.message.contains("2026"), "{}", e.message);
    }
}

#[test]
fn a_missing_text_number_or_date_needs_its_own_row() {
    for (ty, kind, test, value) in [
        (
            "string",
            json!({"type":"string","maximumLength":9}),
            "\"A b\"",
            "A b",
        ),
        (
            "number",
            json!({"type":"decimal","scale":2}),
            "> 1.50",
            "1.51",
        ),
        (
            "date",
            json!({"type":"date"}),
            "> date(\"2026-02-28\")",
            "2026-03-01",
        ),
    ] {
        let mut optional = kind.clone();
        optional["optional"] = json!(true);
        let d = over("FIRST", ty, &[test, "-"]).unwrap();
        d.prove_outputs(&one(kind)).unwrap();
        let e = d.prove_outputs(&one(optional.clone())).unwrap_err();
        assert_eq!(e.code, "flow.decision.missing");
        assert!(e.message.contains("column x"), "{}", e.message);
        assert!(e.suggested_action.contains("null"));

        let d = over("FIRST", ty, &[test, "null", "-"]).unwrap();
        d.prove_outputs(&one(optional.clone())).unwrap();
        gives(&d, json!(value), 0);
        let (_, matched) = d.evaluate_outputs(&Index::new()).unwrap();
        assert_eq!(matched, ["r1"]);
        // A column that no row tests says nothing about a missing value.
        over("FIRST", ty, &["-"])
            .unwrap()
            .prove_outputs(&one(optional))
            .unwrap();
    }
    // Choices, whole numbers and answers keep the row for any value.
    for (ty, kind, test) in [
        (
            "string",
            json!({"type":"code","codes":["a","b"],"optional":true}),
            "\"a\"",
        ),
        (
            "number",
            json!({"type":"integer","minimum":0,"maximum":9,"optional":true}),
            "> 5",
        ),
        ("boolean", json!({"type":"boolean","optional":true}), "true"),
    ] {
        over("FIRST", ty, &[test, "-"])
            .unwrap()
            .prove_outputs(&one(kind))
            .unwrap();
    }
}

#[test]
fn a_value_of_a_wrong_type_is_refused_without_its_content() {
    for (ty, test, value) in [
        ("string", "\"A b\"", json!(7)),
        ("number", "> 1.50", json!("seven")),
        ("number", "> 1.50", json!(7.25)),
        ("date", "> date(\"2026-02-28\")", json!("2026-02-30")),
    ] {
        let e = over("FIRST", ty, &[test, "-"])
            .unwrap()
            .evaluate_outputs(&Index::from([("x".into(), value.clone())]))
            .unwrap_err();
        assert_eq!(e.code, "flow.decision.input");
        let text = value.to_string();
        assert!(!json!(e).to_string().contains(text.trim_matches('"')));
    }
}

#[test]
fn the_cells_of_a_table_share_one_count() {
    let list = (0..999)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",");
    over("FIRST", "number", &vec![list.as_str(); 10]).unwrap();
    let e = over("FIRST", "number", &vec![list.as_str(); 11]).unwrap_err();
    assert_eq!(e.code, "flow.decision.size");
    let deep = format!("{}1", "(".repeat(100_000));
    let e = over("FIRST", "number", &[&deep]).unwrap_err();
    assert_eq!(e.code, "flow.decision.test");
}

#[test]
fn fields_constrain_integer_and_code_domains_including_wide_canonical_text() {
    let d = read_v2(FILE, LEVELS).unwrap();
    for bad in [
        json!({}),
        json!({"other":{"type":"boolean"}}),
        json!({"level":{"type":"integer","minimum":2,"maximum":1}}),
        json!({"level":{"type":"integer"}}),
        json!({"level":{"type":"boolean"}}),
    ] {
        assert!(d
            .prove_outputs(&serde_json::from_value(bad).unwrap())
            .is_err());
    }
    let wide=serde_json::from_value(json!({"level":{"type":"integer","minimumText":i64::MIN.to_string(),"maximumText":i64::MAX.to_string()}})).unwrap();
    d.prove_outputs(&wide).unwrap();
    run(
        &d,
        json!({"level":i64::MAX.to_string()}),
        json!({"band":"unlisted","reason":"outside_schedule"}),
        &["after"],
    );
    let bad_code = dimensions(1, 1, 1).replace(">-<", ">\"v1\"<");
    let e = read_v2(FILE, &bad_code)
        .unwrap()
        .prove_outputs(&domains(&[1]))
        .unwrap_err();
    assert_eq!(e.code, "flow.decision.domain");
}

#[test]
fn permutations_change_only_order_sensitive_outcomes() {
    let n = r#"<input id="in_n"><inputExpression typeRef="integer"><text>n</text></inputExpression></input>"#;
    let inputs = format!("{FLAG}{n}");
    let domain = serde_json::from_value(json!({"flag":{"type":"boolean"},
        "n":{"type":"integer","minimum":0,"maximum":1}}))
    .unwrap();
    let left = row("left", &["true", "-"], &["7"]);
    let right = row("right", &["-", "1"], &["3"]);
    let other = row("other", &["false", "0"], &["4"]);
    for (rows, point, id) in [
        (format!("{left}{right}{other}"), 7, "left"),
        (format!("{right}{left}{other}"), 3, "right"),
    ] {
        let d = read_v2(FILE, &table("FIRST", &inputs, POINTS, &rows)).unwrap();
        d.prove_outputs(&domain).unwrap();
        run(
            &d,
            json!({"flag":true,"n":1}),
            json!({"points":point}),
            &[id],
        );
    }
    let right = row("right", &["false", "1"], &["3"]);
    for rows in [
        format!("{left}{right}{other}"),
        format!("{right}{left}{other}"),
    ] {
        let d = read_v2(FILE, &table("UNIQUE", &inputs, POINTS, &rows)).unwrap();
        d.prove_outputs(&domain).unwrap();
        run(
            &d,
            json!({"flag":true,"n":1}),
            json!({"points":7}),
            &["left"],
        );
    }
}

#[test]
fn narrow_and_wide_integer_fields_enforce_distinct_wire_encodings() {
    let d = read_v2(FILE, LEVELS).unwrap();
    for (bounds, accepted, refused) in [
        (
            json!({"type":"integer","minimum":0,"maximum":9}),
            json!(2),
            json!("2"),
        ),
        (
            json!({"type":"integer","minimumText":"0","maximumText":i64::MAX.to_string()}),
            json!("2"),
            json!(2),
        ),
    ] {
        let f = Fields::from([("level".into(), serde_json::from_value(bounds).unwrap())]);
        d.prove_outputs(&f).unwrap();
        crate::fields::validate(&f, &json!({"level":accepted}), "entry").unwrap();
        assert!(crate::fields::validate(&f, &json!({"level":refused}), "entry").is_err());
        run(
            &d,
            json!({"level":accepted}),
            json!({"band":"lower","reason":"concession"}),
            &["discount"],
        );
    }
}

/// The three tables of `tables_beyond_the_cell_limit_are_proved_by_the_rows_that_stay`
/// that have more cells than a walk visits.
#[test]
fn every_combination_of_these_large_tables_runs_as_proved() {
    let eight: Index<Value> = (0..8).map(|i| (format!("o{i}"), json!(5))).collect();
    for (xml, lengths, output) in [
        (dimensions(3, 1, 1), vec![128, 128, 2], json!({"o0":5})),
        (dimensions(2, 8, 10), vec![100, 101], json!(eight)),
        (
            dimensions(2, 1, 34).replace("ANY", r#"COLLECT" aggregation="SUM"#),
            vec![100, 100],
            json!({"o0":170}),
        ),
    ] {
        let d = read_v2(FILE, &xml).unwrap();
        d.prove_outputs(&domains(&lengths)).unwrap();
        let every_row: Vec<_> = d.rules.iter().map(|r| r.id.clone()).collect();
        for combination in 0..lengths.iter().product::<usize>() {
            let mut rest = combination;
            let mut inputs = Index::new();
            for (i, length) in lengths.iter().enumerate() {
                inputs.insert(format!("c{i}"), json!(format!("v{}", rest % length)));
                rest /= length;
            }
            let (result, matched) = d.evaluate_outputs(&inputs).unwrap();
            assert_eq!(json!(result), output, "{inputs:?}");
            assert_eq!(matched, every_row, "{inputs:?}");
        }
    }
}

/// A cell, and whether it takes `v0`, `v1`, `v2` and the missing value.
const CELLS: [(&str, [bool; 4]); 8] = [
    ("-", [true, true, true, true]),
    ("\"v0\"", [true, false, false, false]),
    ("\"v1\"", [false, true, false, false]),
    ("\"v2\"", [false, false, true, false]),
    ("\"v0\", \"v2\"", [true, false, true, false]),
    ("not(\"v1\")", [true, false, true, false]),
    ("null", [false, false, false, true]),
    ("\"v1\", \"v2\"", [false, true, true, false]),
];

/// The three cells of a row, as places in `CELLS`, and its result.
type RandomRow = ([usize; 3], i64);

/// Always the same sequence, so that a failure can be repeated.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }

    fn rows(&mut self) -> Vec<RandomRow> {
        let mut rows = Vec::new();
        match self.below(5) {
            // Any rows, half of the time with a last row that takes the rest.
            kind @ (0 | 1) => {
                for _ in 0..=self.below(5) {
                    rows.push([0; 3].map(|any| match self.below(2) {
                        0 => self.below(CELLS.len()),
                        _ => any,
                    }));
                }
                if kind == 1 {
                    rows.push([0; 3]);
                }
            }
            // Two rows that only together can hide the third.
            4 => {
                let column = self.below(3);
                rows = vec![[0; 3]; 4];
                rows[0][column] = 4;
                rows[1][column] = 2;
                rows[2][column] = 7;
                rows[2][(column + 1) % 3] = self.below(CELLS.len());
            }
            // One row split again and again, half of the time with a mistake.
            kind => {
                rows.push([0; 3]);
                for _ in 0..=self.below(3) {
                    let (row, column) = (self.below(rows.len()), self.below(3));
                    if rows[row][column] == 0 {
                        let whole = rows.remove(row);
                        for part in [1, 7, 6] {
                            let mut row = whole;
                            row[column] = part;
                            rows.push(row);
                        }
                    }
                }
                if kind == 3 {
                    let (row, column) = (self.below(rows.len()), self.below(3));
                    rows[row][column] = self.below(CELLS.len());
                }
            }
        }
        rows.into_iter()
            .map(|cells| (cells, self.below(2) as i64))
            .collect()
    }
}

/// The rows that take these three cases, without the code under test.
fn taken(rows: &[RandomRow], cases: [usize; 3]) -> Vec<usize> {
    (0..rows.len())
        .filter(|row| (0..3).all(|column| CELLS[rows[*row].0[column]].1[cases[column]]))
        .collect()
}

/// The finding for these matching rows, if the policy does not allow them.
fn fault(policy: &str, rows: &[RandomRow], matching: &[usize]) -> Option<&'static str> {
    match (policy, matching) {
        ("UNIQUE" | "ANY" | "FIRST", []) => Some("flow.decision.gap"),
        ("UNIQUE", [_, _, ..]) => Some("flow.decision.overlap"),
        ("ANY", [first, rest @ ..]) if rest.iter().any(|r| rows[*r].1 != rows[*first].1) => {
            Some("flow.decision.overlap")
        }
        _ => None,
    }
}

#[test]
fn random_tables_are_proved_as_trying_every_combination_says() {
    let ids = |rows: &[usize]| rows.iter().map(|r| format!("r{r}")).collect::<Vec<_>>();
    let mut seen = Index::<usize>::new();
    let mut random = Random(7);
    for number in 0..150 {
        let rows = random.rows();
        let every: Vec<_> = (0..64)
            .map(|n| [n % 4, n / 4 % 4, n / 16])
            .map(|cases| (cases, taken(&rows, cases)))
            .collect();
        let winners: BTreeSet<_> = every.iter().filter_map(|(_, m)| m.first()).collect();
        let hidden = (0..rows.len()).find(|row| !winners.contains(row));
        for policy in [
            "UNIQUE",
            "ANY",
            "FIRST",
            "RULE ORDER",
            r#"COLLECT" aggregation="COUNT"#,
            r#"COLLECT" aggregation="SUM"#,
        ] {
            let mut faults: BTreeSet<_> = every
                .iter()
                .filter_map(|(_, matching)| fault(policy, &rows, matching))
                .collect();
            let ordered = policy == "FIRST" && faults.is_empty();
            if let Some(row) = hidden.filter(|_| ordered) {
                faults.insert("flow.decision.hidden");
                let alone = (0..row).any(|other| {
                    every
                        .iter()
                        .all(|(_, m)| !m.contains(&row) || m.contains(&other))
                });
                if !alone {
                    *seen.entry("hidden by several rows".into()).or_default() += 1;
                }
            }
            for name in &faults {
                *seen.entry(format!("{policy} {name}")).or_default() += 1;
            }
            if faults.is_empty() {
                *seen.entry(format!("{policy} accepted")).or_default() += 1;
            }

            // Three more columns that no row tests take the same table over
            // the limit of 16,384 cells, and so to the proof by joined cases.
            for joined in [false, true] {
                let at = format!("table {number}, {policy}, joined {joined}: {rows:?}");
                let columns: &[&str] = if joined {
                    &["a0", "a1", "b0", "b1", "b2", "c0"]
                } else {
                    &["b0", "b1", "b2"]
                };
                let mut fields = Fields::new();
                for name in columns {
                    let (count, optional) = match &name[..1] {
                        "a" => (128, false),
                        "b" => (3, true),
                        _ => (2, false),
                    };
                    let codes: Vec<_> = (0..count).map(|i| format!("v{i}")).collect();
                    let field = json!({"type":"code","codes":codes,"optional":optional});
                    fields.insert((*name).into(), serde_json::from_value(field).unwrap());
                }
                let inputs: String = columns.iter().map(|name| input(name, "string")).collect();
                let xml: String = rows
                    .iter()
                    .enumerate()
                    .map(|(i, (cells, result))| {
                        let mut tests: Vec<_> = cells.iter().map(|c| CELLS[*c].0).collect();
                        if joined {
                            tests.splice(0..0, ["-", "-"]);
                            tests.push("-");
                        }
                        row(&format!("r{i}"), &tests, &[&result.to_string()])
                    })
                    .collect();
                let d = read_v2(FILE, &table(policy, &inputs, POINTS, &xml)).unwrap();
                match d.review(&fields) {
                    Ok(review) => {
                        assert!(faults.is_empty(), "accepted {faults:?} in {at}");
                        let witnesses: BTreeSet<Vec<String>> = review["witnesses"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|w| serde_json::from_value(w["rules"].clone()).unwrap())
                            .collect();
                        let expected: BTreeSet<_> = every.iter().map(|(_, m)| ids(m)).collect();
                        assert_eq!(witnesses, expected, "{at}");
                    }
                    Err(e) => {
                        assert!(faults.contains(e.code.as_str()), "{} in {at}", e.code);
                        // The example is real: these rows match, and they are
                        // the fault that the finding names.
                        let example = e.counterexample.as_ref().unwrap();
                        let cases =
                            ["b0", "b1", "b2"].map(|name| match example["inputs"][name].as_str() {
                                None => 3,
                                Some(code) => code[1..].parse().unwrap(),
                            });
                        let matching = taken(&rows, cases);
                        assert_eq!(example["rules"], json!(ids(&matching)), "{at}");
                        if e.code == "flow.decision.hidden" {
                            let row = hidden.unwrap();
                            assert_eq!(e.object_id, format!("r{row}"), "{at}");
                            assert!(matching.contains(&row) && matching[0] != row, "{at}");
                        } else {
                            let found = fault(policy, &rows, &matching);
                            assert_eq!(found, Some(e.code.as_str()), "{at}");
                        }
                    }
                }
                if joined {
                    continue;
                }
                // A run gives what the rows say, for every combination.
                for (cases, matching) in &every {
                    let inputs: Index<Value> = columns
                        .iter()
                        .zip(cases)
                        .filter(|(_, case)| **case < 3)
                        .map(|(name, case)| ((*name).to_owned(), json!(format!("v{case}"))))
                        .collect();
                    let result = d.evaluate_outputs(&inputs);
                    if let Some(code) = fault(policy, &rows, matching) {
                        assert_eq!(result.unwrap_err().code, code, "{at}");
                        continue;
                    }
                    let points: Vec<_> = matching.iter().map(|row| rows[*row].1).collect();
                    let (output, matched) = match policy {
                        "UNIQUE" | "ANY" => (json!({"points":points[0]}), &matching[..]),
                        "FIRST" => (json!({"points":points[0]}), &matching[..1]),
                        "RULE ORDER" => {
                            let items: Vec<_> =
                                points.iter().map(|n| json!({"points":n})).collect();
                            (json!({"items":items,"count":points.len()}), &matching[..])
                        }
                        _ if policy.contains("COUNT") => {
                            (json!({"points":points.len()}), &matching[..])
                        }
                        _ => (json!({"points":points.iter().sum::<i64>()}), &matching[..]),
                    };
                    let (result, trace) = result.unwrap();
                    assert_eq!(json!(result), output, "{at}");
                    assert_eq!(trace, ids(matched), "{at}");
                }
            }
        }
    }
    // The random tables contain every case that this test is about.
    for case in [
        "UNIQUE accepted",
        "UNIQUE flow.decision.gap",
        "UNIQUE flow.decision.overlap",
        "ANY accepted",
        "ANY flow.decision.gap",
        "ANY flow.decision.overlap",
        "FIRST accepted",
        "FIRST flow.decision.gap",
        "FIRST flow.decision.hidden",
        "RULE ORDER accepted",
        r#"COLLECT" aggregation="COUNT accepted"#,
        r#"COLLECT" aggregation="SUM accepted"#,
        "hidden by several rows",
    ] {
        assert!(seen.get(case).is_some_and(|n| *n >= 10), "{case}: {seen:?}");
    }
}

/// The time of a proof is bounded by its count of steps, because a time on
/// the clock depends on the machine. One step is one row, or one set of rows,
/// that is asked for one case.
#[test]
fn a_table_just_inside_the_limit_ends_within_one_million_steps() {
    // Five columns with eight codes and seven rows each, and a last column
    // that no row tests. After `k` columns there are 8^k sets of rows.
    let steps = |last: usize| {
        let columns: usize = (0..5)
            .map(|k| {
                let sets = 8usize.pow(k as u32);
                8 * (sets * (7 * (5 - k) + 1) + 7 * k * sets / 8)
            })
            .sum();
        columns + last * (8usize.pow(5) + 5 * 7 * 8usize.pow(4))
    };
    let inputs: String = (0..6).map(|i| input(&format!("c{i}"), "string")).collect();
    let rows: String = (0..35)
        .map(|i| {
            let code = format!("\"v{}\"", i % 7);
            let mut tests = ["-"; 6];
            tests[i / 7] = &code;
            row(&format!("r{i}"), &tests, &["1"])
        })
        .collect();
    let policy = r#"COLLECT" aggregation="SUM"#;
    let d = read_v2(FILE, &table(policy, &inputs, POINTS, &rows)).unwrap();
    assert_eq!(steps(3), 991_768);
    d.prove_outputs(&domains(&[8, 8, 8, 8, 8, 3])).unwrap();
    assert_eq!(steps(4), 1_167_896);
    let e = d.prove_outputs(&domains(&[8, 8, 8, 8, 8, 4])).unwrap_err();
    assert_eq!(e.code, "flow.decision.limit");
}
