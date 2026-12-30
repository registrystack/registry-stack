// SPDX-License-Identifier: Apache-2.0
//! Hostile text. The first two shapes are adapted from NanoBPM,
//! engine-core/src/feel/bounds_tests.rs.
use registry_flow_feel::{
    cell_classes, choose, review, Budget, Condition, Domain, Finding, Kind, Reason, Value,
    MAX_DEPTH, MAX_STEPS, MAX_TEXT_BYTES,
};
use std::collections::BTreeMap;

/// The stack of a worker thread, so that a deep text would overflow it.
fn on_small_stack(work: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(work)
        .unwrap()
        .join()
        .unwrap();
}

fn reason(text: &str) -> Reason {
    Condition::parse(text).unwrap_err().reason
}

fn nested(levels: usize) -> String {
    format!("{}a.x = 1{}", "(".repeat(levels), ")".repeat(levels))
}

#[test]
fn deep_brackets_are_an_error_and_not_an_overflow() {
    on_small_stack(|| {
        assert!(Condition::parse(&nested(MAX_DEPTH)).is_ok());
        assert_eq!(reason(&nested(MAX_DEPTH + 1)), Reason::TooDeep);
        assert_eq!(reason(&nested(MAX_TEXT_BYTES / 2 - 8)), Reason::TooDeep);
        assert_eq!(reason(&"(".repeat(MAX_TEXT_BYTES)), Reason::TooDeep);
        // Alternate the operators, so that no level joins with the next one.
        let mut mixed = "a.x = 1".to_owned();
        for level in 0..MAX_DEPTH {
            let op = if level % 2 == 0 { "and" } else { "or" };
            mixed = format!("(a.x = 1 {op} {mixed})");
        }
        let condition = Condition::parse(&mixed).unwrap();
        let world = BTreeMap::from([("a.x".to_owned(), Value::number("1").unwrap())]);
        condition.answer(&world, &mut Budget::default()).unwrap();
    });
}

#[test]
fn a_long_chain_stays_flat() {
    on_small_stack(|| {
        let chain = vec!["a.x=1"; 1800].join(" or ");
        let condition = Condition::parse(&chain).unwrap();
        let world = BTreeMap::from([("a.x".to_owned(), Value::number("1").unwrap())]);
        condition.answer(&world, &mut Budget::default()).unwrap();
        // Unfinished chains of every operator end with an error.
        for piece in ["a.x=1 and ", "a.x in (", "- ", "a.", "[", "1..", "\"\","] {
            let text = piece.repeat(MAX_TEXT_BYTES / piece.len());
            Condition::parse(&text).unwrap_err();
            Condition::parse_cell(&text).unwrap_err();
        }
    });
}

#[test]
fn the_size_is_checked_before_any_work() {
    let fits = format!("a.x = \"{}\"", "x".repeat(MAX_TEXT_BYTES - 8));
    assert_eq!(fits.len(), MAX_TEXT_BYTES);
    Condition::parse(&fits).unwrap();
    assert_eq!(reason(&format!("{fits} ")), Reason::TooLong);
    for hostile in ["(", "a.x = 1 and ", "\"", "\u{fdfd}", " "] {
        let text = hostile.repeat(1_048_576 / hostile.len() + 1);
        assert_eq!(reason(&text), Reason::TooLong);
        let error = Condition::parse_cell(&text).unwrap_err();
        assert_eq!(error.reason, Reason::TooLong);
    }
}

#[test]
fn all_conditions_of_a_step_share_one_count() {
    // Each condition counts once, and once for each comparison.
    let text = vec!["a.x=1"; 999].join(" or ");
    let condition = Condition::parse(&text).unwrap();
    let world = BTreeMap::from([("a.x".to_owned(), Value::number("2").unwrap())]);
    let most = vec![&condition; MAX_STEPS / 1000];
    choose(&most, &world).unwrap();
    let more = vec![&condition; MAX_STEPS / 1000 + 1];
    assert_eq!(
        choose(&more, &world).unwrap_err().reason,
        Reason::TooManySteps
    );
    let domain = |_: &str| {
        Some(Domain {
            kind: Kind::decimal(0),
            optional: false,
        })
    };
    assert!(matches!(
        review(&more, true, domain),
        Err(Finding::Condition(e)) if e.reason == Reason::TooManySteps
    ));
}

#[test]
fn a_check_that_would_take_too_long_names_the_values() {
    let numbers = |name: &str| {
        (0..60)
            .map(|n| format!("{name} = {n}"))
            .collect::<Vec<_>>()
            .join(" or ")
    };
    let paths: Vec<_> = (0..60)
        .map(|n| Condition::parse(&format!("a.x = {n} and a.y = {n} and a.z = {n}")).unwrap())
        .collect();
    let domain = |_: &str| {
        Some(Domain {
            kind: Kind::decimal(2),
            optional: false,
        })
    };
    let Err(Finding::TooLarge(large)) = review(&paths.iter().collect::<Vec<_>>(), true, domain)
    else {
        panic!("three values with more than 60 classes each");
    };
    let names: Vec<_> = large.values.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["a.x", "a.y", "a.z"]);
    assert!(large.values.iter().all(|(_, size)| *size == 61));
    // The same numbers in one list are two classes for each value.
    let lists = ["a.x", "a.y", "a.z"].map(|name| Condition::parse(&numbers(name)).unwrap());
    review(&lists.iter().collect::<Vec<_>>(), true, domain).unwrap();
}

#[test]
fn a_long_list_in_a_table_cell_is_one_case() {
    let list = (0..200)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let cells = [list.as_str(), "> 500", "null"].map(|cell| Condition::parse_cell(cell).unwrap());
    let domain = Domain {
        kind: Kind::decimal(2),
        optional: true,
    };
    let cases = cell_classes(&cells.iter().collect::<Vec<_>>(), &domain)
        .unwrap()
        .unwrap();
    // Missing, listed, above 500 and every other number.
    assert_eq!(cases.len(), 4);
    assert_eq!(cases.iter().filter(|case| case.is_none()).count(), 1);
}
