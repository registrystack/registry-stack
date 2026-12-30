// SPDX-License-Identifier: Apache-2.0
//! What a condition means. The rows marked feel-scala are adapted from the
//! operator table in NanoBPM, engine-core/src/feel/mod.rs, whose results were
//! captured from Camunda's feel-scala 1.22.1.
use registry_flow_feel::{Answer, Budget, Condition, Reason, Type, Value};
use std::collections::BTreeMap;

fn world() -> BTreeMap<String, Value> {
    BTreeMap::from(
        [
            ("a.one", Value::number("1").unwrap()),
            ("a.score", Value::number("680").unwrap()),
            ("a.price", Value::number("1.005").unwrap()),
            ("a.wide", Value::number(&"9".repeat(60)).unwrap()),
            ("a.name", Value::text("Safe")),
            ("a.first-name", Value::text("Ann Marie")),
            ("a.yes", Value::YesNo(true)),
            ("a.day", Value::date("2024-02-29").unwrap()),
            ("a.at", Value::date_time("2026-03-29T00:30:00Z").unwrap()),
        ]
        .map(|(name, value)| (name.to_owned(), value)),
    )
}

fn kind(name: &str) -> Option<Type> {
    Some(match name {
        "a.one" | "a.score" | "a.price" | "a.wide" | "a.gone" => Type::Number,
        "a.name" | "a.first-name" | "a.goneText" => Type::Text,
        "a.status" => Type::Choice,
        "a.yes" => Type::YesNo,
        "a.day" => Type::Date,
        "a.at" => Type::DateTime,
        _ => return None,
    })
}

fn answer(text: &str) -> Answer {
    let condition = Condition::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
    condition
        .check(kind, |_, code| code == "found")
        .unwrap_or_else(|e| panic!("{text}: {e}"));
    condition
        .answer(&world(), &mut Budget::default())
        .unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn yes(text: &str) {
    assert_eq!(answer(text), Answer::Yes, "{text}");
}

fn no(text: &str) {
    assert_eq!(answer(text), Answer::No, "{text}");
}

fn refused(text: &str) -> Reason {
    match Condition::parse(text) {
        Err(error) => error.reason,
        Ok(condition) => {
            condition
                .check(kind, |_, code| code == "found")
                .expect_err(text)
                .reason
        }
    }
}

#[test]
fn numbers_are_exact_decimals() {
    yes("a.price < 1.01");
    no("a.price >= 1.01");
    yes("a.price = 1.0050");
    no("a.price = 1.00");
    yes("a.price > 1.00499999999999999");
    yes("a.wide > 9999999999999999999");
    yes("a.one > -0.5");
    yes("a.one != 1.000000000000000001");
}

#[test]
fn between_contains_both_ends() {
    yes("a.score between 600 and 700");
    yes("a.score between 680 and 681");
    yes("a.score between 679 and 680");
    no("a.score between 681 and 700");
    no("a.score between 600 and 679");
    yes("a.score between 600 and 700 and a.one = 1");
}

#[test]
fn in_takes_values_intervals_and_comparisons() {
    yes("a.score in [600..680]");
    no("a.score in [600..680)");
    no("a.score in (680..700]");
    yes("a.score in > 600");
    yes("a.score in (1, 2, > 600)");
    yes("a.score in ([1..5], [600..700])");
    yes(r#"a.name in ("Risky", "Safe")"#);
    yes(r#"a.name in ["Risky", "Safe"]"#);
    no(r#"a.name in ("Risky", "Unsafe")"#);
    yes(r#"a.day in [date("2024-02-28")..date("2024-03-01")]"#);
    yes(r#"a.day in (date("2024-02-28"), date("2024-02-29"))"#);
}

#[test]
fn text_is_equal_only_character_by_character() {
    yes(r#"a.name = "Safe""#);
    no(r#"a.name = "safe""#);
    no(r#"a.name = "Safe ""#);
    no(r#"a.name = " Safe""#);
    yes(r#"a.name != "safe""#);
    yes(r#"a.first-name = "Ann Marie""#);
    no(r#"a.first-name = "Ann  Marie""#);
    assert_eq!(refused(r#"a.name > "A""#), Reason::Unordered(Type::Text));
}

#[test]
fn days_follow_the_calendar() {
    yes(r#"a.day = date("2024-02-29")"#);
    yes(r#"a.day > date("2024-02-28")"#);
    yes(r#"a.day < @"2024-03-01""#);
    assert_eq!(refused(r#"a.day = date("2026-02-29")"#), Reason::Date);
    assert_eq!(refused(r#"a.day = date("2026-2-28")"#), Reason::Date);
}

#[test]
fn a_date_time_always_names_its_offset() {
    yes(r#"a.at = date and time("2026-03-29T01:30:00+01:00")"#);
    yes(r#"a.at < date and time("2026-03-29T00:30:00.0000000000001Z")"#);
    yes(r#"a.at >= @"2026-03-28T19:30:00-05:00""#);
    assert_eq!(
        refused(r#"a.at = date and time("2026-03-29T01:30:00")"#),
        Reason::Offset
    );
    assert_eq!(
        refused(r#"a.at = date and time("2026-03-29T01:30:00@Europe/Paris")"#),
        Reason::DateTime
    );
    for text in [
        r#"a.at > date("2026-03-29")"#,
        r#"a.day > date and time("2026-03-29T00:00:00Z")"#,
        "a.day < a.at",
    ] {
        assert!(matches!(refused(text), Reason::Types { .. }), "{text}");
    }
}

#[test]
fn two_values_of_the_process_can_be_compared() {
    yes("a.price > a.one");
    no("a.price < a.one");
    yes("a.one = a.one");
    no("a.name = a.first-name");
    yes("1 < a.price");
    no("2 <= a.price");
}

#[test]
fn and_binds_tighter_than_or() {
    yes("a.one = 1 or a.one = 2 and a.one = 3");
    no("(a.one = 1 or a.one = 2) and a.one = 3");
    yes("= a.yes = true");
    no("a.yes = false");
}

#[test]
fn a_missing_value_is_neither_yes_nor_no() {
    let open = |text: &str| assert_eq!(answer(text), Answer::Missing, "{text}");
    open("a.gone > 5");
    open("a.gone <= 5");
    open("a.gone = 5");
    // feel-scala: true. It would send a person down the path for "is not".
    open("a.gone != 5");
    open(r#"a.goneText != "x""#);
    open("a.gone between 1 and 5");
    open("a.gone in (1, 2)");
    open("a.gone = a.one");
    open("a.gone > 5 and a.one = 1");
    open("a.gone > 5 or a.one = 2");
    no("a.gone > 5 and a.one = 2");
    yes("a.gone > 5 or a.one = 1");
    yes("a.gone = null");
    no("a.gone != null");
    no("a.one = null");
    yes("null != a.one");
    yes("a.gone in (null, 5)");
}

/// feel-scala answers null for these, and an if then takes else. Here the
/// check refuses them before any run.
#[test]
fn a_wrong_type_is_a_finding_and_never_an_answer() {
    for text in [
        r#"a.one < "a""#,
        r#"a.one between "a" and 3"#,
        r#"a.name in (2..5)"#,
        r#"a.one = "1""#,
        r#"a.yes = "ab""#,
        r#"a.one != "a""#,
        "a.one = true",
        "a.yes != 1",
        r#"date("2020-01-01") < a.one"#,
        "a.day = 1",
    ] {
        assert!(matches!(refused(text), Reason::Types { .. }), "{text}");
    }
    for text in ["a.one < null", "null < a.gone", "a.one between null and 3"] {
        assert_eq!(refused(text), Reason::MissingOrder, "{text}");
    }
    assert_eq!(refused("a.yes > false"), Reason::Unordered(Type::YesNo));
    assert_eq!(refused("a.scroe > 5"), Reason::UnknownValue);
    assert_eq!(refused(r#"a.status = "fuond""#), Reason::UnknownCode);
}

/// A value of another type than the checked one stops the evaluation.
#[test]
fn a_wrong_value_at_run_time_is_an_error() {
    let condition = Condition::parse("a.name > 5 or a.one = 1").unwrap();
    let error = condition
        .answer(&world(), &mut Budget::default())
        .unwrap_err();
    assert_eq!(error.reason, Reason::Value);
    assert_eq!(error.value.as_deref(), Some("a.name"));
    assert!(!error.to_string().contains("Safe"));
}

#[test]
fn everything_else_of_feel_is_refused_in_plain_words() {
    for (text, reason) in [
        ("a.one + 1 > 2", Reason::Calculation),
        ("a.one > 1 + 1", Reason::Calculation),
        ("a.one * 2 = 2", Reason::Calculation),
        ("a.one > -a.one", Reason::Calculation),
        ("a.day > now()", Reason::Function),
        ("a.day > today()", Reason::Function),
        ("count(a.one) > 2", Reason::Function),
        ("not(a.one = 1)", Reason::Negation),
        ("a.one", Reason::Syntax),
        ("a.one >", Reason::Syntax),
        ("(a.one > 1", Reason::Syntax),
        ("a.one == 1", Reason::Syntax),
        ("1 < 2", Reason::Syntax),
        ("score > 1", Reason::Syntax),
        ("if a.yes = true then 1 else 2", Reason::Syntax),
        ("a.one > 1 a.one", Reason::Syntax),
        ("", Reason::Syntax),
        ("=", Reason::Syntax),
        ("a.one = 01", Reason::Number),
        ("a.one = 12345678901234567890", Reason::Number),
        ("a.one = 0.1234567890123456789", Reason::Number),
        (r#"a.name = "open"#, Reason::Text),
        (r#"a.name = "\q""#, Reason::Text),
        ("a.one between 5 and 1", Reason::EmptyRange),
        ("a.one in (1..1)", Reason::EmptyRange),
    ] {
        assert_eq!(refused(text), reason, "{text}");
    }
}

#[test]
fn a_condition_names_what_it_reads() {
    let condition = Condition::parse("a.x > 1 and (b.y = null or a.x < c.z)").unwrap();
    assert_eq!(
        condition.values().into_iter().collect::<Vec<_>>(),
        ["a.x", "b.y", "c.z"]
    );
    assert!(condition.asks_missing("b.y"));
    assert!(!condition.asks_missing("a.x"));
    assert_eq!(condition.equals_text(), None);
    // Step names may be words of FEEL.
    let condition = Condition::parse(r#" in.status="found" "#).unwrap();
    assert_eq!(condition.equals_text(), Some(("in.status", "found")));
}

#[test]
fn table_cells_test_their_own_input() {
    let matches = |cell: &str, value: Option<Value>| {
        let world: BTreeMap<_, _> = value.into_iter().map(|v| ("?".to_owned(), v)).collect();
        Condition::parse_cell(cell)
            .unwrap_or_else(|e| panic!("{cell}: {e}"))
            .answer(&world, &mut Budget::default())
            .unwrap()
    };
    let n = |text| Value::number(text);
    assert_eq!(matches("-", None), Answer::Yes);
    assert_eq!(matches("null", None), Answer::Yes);
    assert_eq!(matches("null", n("1")), Answer::No);
    assert_eq!(matches("> 1.005", n("1.01")), Answer::Yes);
    assert_eq!(matches("> 1.005", None), Answer::Missing);
    assert_eq!(matches("[1..10]", n("10")), Answer::Yes);
    assert_eq!(matches("not(4,5)", n("5")), Answer::No);
    assert_eq!(matches("not(4,5)", n("6")), Answer::Yes);
    assert_eq!(matches("-5", n("-5")), Answer::Yes);
    let safe = Some(Value::text("Safe"));
    assert_eq!(matches(r#""Risky", "Safe""#, safe.clone()), Answer::Yes);
    assert_eq!(matches(r#"not("Safe")"#, safe), Answer::No);
    for (cell, reason) in [
        ("a.x", Reason::OtherInput),
        ("> a.x", Reason::OtherInput),
        ("", Reason::Syntax),
        ("1 and 2", Reason::Syntax),
        ("not(not(1))", Reason::Negation),
    ] {
        assert_eq!(Condition::parse_cell(cell).unwrap_err().reason, reason);
    }
}
