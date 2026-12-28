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
fn refuse_excess_proof_cost_before_visiting_any_cells() {
    let d = read_v2(FILE, &dimensions(3, 1, 1)).unwrap();
    d.prove_outputs(&domains(&[128, 128, 1])).unwrap();
    assert_eq!(
        d.prove_outputs(&domains(&[128, 128, 2])).unwrap_err().code,
        "flow.decision.limit"
    );
    let tuples = read_v2(FILE, &dimensions(2, 8, 10)).unwrap();
    // Exactly one million tests and literal comparisons.
    tuples.prove_outputs(&domains(&[100, 100])).unwrap();
    assert_eq!(
        tuples
            .prove_outputs(&domains(&[100, 101]))
            .unwrap_err()
            .code,
        "flow.decision.limit"
    );
    let sum = read_v2(
        FILE,
        &dimensions(2, 1, 34).replace("ANY", r#"COLLECT" aggregation="SUM"#),
    )
    .unwrap();
    assert_eq!(
        sum.prove_outputs(&domains(&[100, 100])).unwrap_err().code,
        "flow.decision.limit"
    );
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
