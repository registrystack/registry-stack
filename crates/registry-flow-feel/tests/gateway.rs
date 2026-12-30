// SPDX-License-Identifier: Apache-2.0
//! How a gateway chooses, and what its check promises.
use registry_flow_feel::{
    choose, review, Choice, Condition, Domain, Finding, Kind, Overlap, Review, Value,
};
use std::collections::{BTreeMap, BTreeSet};

fn read(paths: &[&str]) -> Vec<Condition> {
    paths
        .iter()
        .map(|text| Condition::parse(text).unwrap())
        .collect()
}

fn domain(name: &str) -> Option<Domain> {
    let kind = match name.trim_end_matches('?') {
        "a.n" | "b.n" => Kind::Number {
            first: 0,
            last: 1000,
            step: 1,
            scale: 0,
        },
        "a.price" => Kind::decimal(2),
        "a.even" => Kind::Number {
            first: 0,
            last: 10,
            step: 2,
            scale: 0,
        },
        "a.text" => Kind::Text { minimum_chars: 3 },
        "a.code" => Kind::Choice(["low", "mid", "high"].map(String::from).to_vec()),
        "a.yes" => Kind::YesNo,
        "a.day" => Kind::Date,
        "a.at" => Kind::DateTime,
        "a.maybe" | "b.maybe" => {
            return Some(Domain {
                kind: Kind::decimal(2),
                optional: true,
            })
        }
        _ => return None,
    };
    Some(Domain {
        kind,
        optional: false,
    })
}

fn check(paths: &[&str], otherwise: bool) -> Result<Review, Finding> {
    let paths = read(paths);
    review(&paths.iter().collect::<Vec<_>>(), otherwise, domain)
}

fn take(paths: &[&str], values: &[(&str, &str)]) -> Choice {
    let paths = read(paths);
    let world: BTreeMap<_, _> = values
        .iter()
        .map(|(name, n)| ((*name).to_owned(), Value::number(n).unwrap()))
        .collect();
    choose(&paths.iter().collect::<Vec<_>>(), &world).unwrap()
}

fn example(values: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<Value>> {
    values
        .iter()
        .map(|(name, n)| ((*name).to_owned(), n.map(|n| Value::number(n).unwrap())))
        .collect()
}

#[test]
fn the_first_path_that_is_true_wins_and_the_overlap_is_shown() {
    let paths = ["a.n > 100", "a.n > 50"];
    assert_eq!(take(&paths, &[("a.n", "101")]), Choice::Path(0));
    assert_eq!(take(&paths, &[("a.n", "100")]), Choice::Path(1));
    assert_eq!(take(&paths, &[("a.n", "50")]), Choice::Otherwise);
    assert_eq!(
        check(&paths, true).unwrap().overlaps,
        [Overlap {
            taken: 0,
            passed_over: 1,
            example: example(&[("a.n", Some("101"))]),
        }]
    );
    let apart = check(&["a.n > 100", "a.n > 50 and a.n <= 100"], true).unwrap();
    assert_eq!(apart.overlaps, []);
}

#[test]
fn a_path_behind_a_wider_one_is_never_taken() {
    assert_eq!(
        check(&["a.n > 50", "a.n > 100"], true),
        Err(Finding::Never {
            path: Some(1),
            covered: true
        })
    );
    // Two paths can cover a third one together.
    assert_eq!(
        check(&["a.n > 50", "a.n < 60", "a.n = 55"], false),
        Err(Finding::Never {
            path: Some(2),
            covered: true
        })
    );
    assert_eq!(
        check(&["a.n > 1000"], true),
        Err(Finding::Never {
            path: Some(0),
            covered: false
        })
    );
    // A value that is always there is never null.
    assert_eq!(
        check(&["a.n = null", "a.n > 5"], true),
        Err(Finding::Never {
            path: Some(0),
            covered: false
        })
    );
    assert_eq!(
        check(&["a.n >= 5", "a.n < 5"], true),
        Err(Finding::Never {
            path: None,
            covered: true
        })
    );
}

#[test]
fn without_an_otherwise_path_every_value_needs_a_path() {
    check(&["a.n >= 5", "a.n < 5"], false).unwrap();
    check(&["a.yes = true", "a.yes = false"], false).unwrap();
    assert_eq!(
        check(&["a.n > 5", "a.n < 5"], false),
        Err(Finding::Uncovered {
            example: example(&[("a.n", Some("5"))])
        })
    );
    // At two decimals nothing lies between these ends.
    check(&["a.price <= 1.00", "a.price >= 1.01"], false).unwrap();
    assert_eq!(
        check(&["a.price < 1.00", "a.price >= 1.01"], false),
        Err(Finding::Uncovered {
            example: example(&[("a.price", Some("1.00"))])
        })
    );
    // 1.005 is no price, but it is a border between two of them.
    check(&["a.price < 1.005", "a.price > 1.005"], false).unwrap();
    // Only even numbers are legal, so 5 needs no path.
    check(&["a.even <= 4", "a.even >= 6"], false).unwrap();
    let text = check(&[r#"a.text = "one""#, r#"a.text = "two""#], false);
    let Err(Finding::Uncovered { example }) = text else {
        panic!("another text exists");
    };
    assert_eq!(example["a.text"], Some(Value::text("aaa")));
}

#[test]
fn days_and_instants_have_no_hidden_gap() {
    check(
        &[
            r#"a.day <= date("2024-02-28")"#,
            r#"a.day >= date("2024-02-29")"#,
        ],
        false,
    )
    .unwrap();
    assert_eq!(
        check(
            &[
                r#"a.day <= date("2024-02-28")"#,
                r#"a.day >= date("2024-03-01")"#
            ],
            false
        ),
        Err(Finding::Uncovered {
            example: BTreeMap::from([("a.day".to_owned(), Value::date("2024-02-29"))])
        })
    );
    // Between two instants there is always another one.
    let instants = check(
        &[
            r#"a.at <= date and time("2024-02-28T00:00:00Z")"#,
            r#"a.at >= date and time("2024-02-28T00:00:00.001Z")"#,
        ],
        false,
    );
    assert_eq!(
        instants,
        Err(Finding::Uncovered {
            example: BTreeMap::from([(
                "a.at".to_owned(),
                Value::date_time("2024-02-28T00:00:00.0001Z")
            )])
        })
    );
}

#[test]
fn a_missing_value_takes_the_path_that_names_it() {
    let paths = ["a.maybe > 100", "b.n > 5", "a.maybe = null"];
    // The second path is true, but the first one could not be answered.
    assert_eq!(take(&paths, &[("b.n", "9")]), Choice::Path(2));
    assert_eq!(
        take(&paths, &[("b.n", "9"), ("a.maybe", "1")]),
        Choice::Path(1)
    );
    assert_eq!(
        take(&paths, &[("b.n", "1"), ("a.maybe", "1")]),
        Choice::Otherwise
    );
    let exits = check(&paths, true).unwrap();
    let behind = |exit: &registry_flow_feel::Exit| exit.present.contains("a.maybe");
    assert!(behind(&exits.exits[0]));
    assert!(behind(&exits.exits[1]));
    assert!(!behind(&exits.exits[2]));
    assert!(behind(exits.otherwise.as_ref().unwrap()));
}

#[test]
fn a_missing_value_without_a_path_is_a_finding() {
    assert_eq!(
        check(&["a.maybe > 100"], true),
        Err(Finding::Unanswered {
            path: 0,
            missing: vec!["a.maybe".to_owned()],
            example: example(&[("a.maybe", None)]),
        })
    );
    // At run time it is no answer either.
    assert_eq!(
        take(&["a.maybe > 100"], &[]),
        Choice::Unanswered {
            path: 0,
            missing: vec!["a.maybe".to_owned()],
        }
    );
    // One path for one missing value does not cover the other.
    let one = check(&["a.maybe > b.maybe", "a.maybe = null"], true);
    assert!(matches!(one, Err(Finding::Unanswered { missing, .. }) if missing == ["b.maybe"]));
    check(
        &["a.maybe > b.maybe", "a.maybe = null or b.maybe = null"],
        true,
    )
    .unwrap();
    // Is it there? Nothing else is asked.
    check(&["a.maybe = null"], true).unwrap();
}

#[test]
fn an_or_that_is_answered_needs_no_missing_value() {
    let paths = ["a.maybe > 100 or b.n > 5", "a.maybe = null"];
    assert_eq!(take(&paths, &[("b.n", "9")]), Choice::Path(0));
    assert_eq!(take(&paths, &[("b.n", "1")]), Choice::Path(1));
    let review = check(&paths, true).unwrap();
    assert!(!review.exits[0].present.contains("a.maybe"));
}

#[test]
fn the_codes_behind_a_path_are_known() {
    let review = check(&[r#"a.code in ("low", "mid")"#], true).unwrap();
    let codes = |codes: &[&str]| {
        codes
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(review.exits[0].codes["a.code"], codes(&["low", "mid"]));
    assert_eq!(review.otherwise.unwrap().codes["a.code"], codes(&["high"]));
}

#[test]
fn the_order_of_two_values_is_covered_but_never_overstated() {
    check(&["a.n > b.n", "a.n < b.n", "a.n = b.n"], false).unwrap();
    check(&["a.n > b.n", "b.n >= a.n"], false).unwrap();
    assert!(matches!(
        check(&["a.n > b.n", "b.n > a.n"], false),
        Err(Finding::Uncovered { .. })
    ));
    assert_eq!(
        check(&["a.n > b.n", "b.n < a.n"], true),
        Err(Finding::Never {
            path: Some(1),
            covered: true
        })
    );
    // An example could be impossible here, so none is claimed.
    let both = check(&["a.n > b.n", "a.n > 5"], true).unwrap();
    assert_eq!(both.overlaps, []);
}

/// The classes against every legal value of small domains.
#[test]
fn classes_agree_with_every_single_value() {
    let tests = [
        "a.even > 3",
        "a.even = 4",
        "a.even != 4",
        "a.even between 2 and 5",
        "a.even in (0, 10)",
        "a.even < 0.5",
        "a.even >= 7.5",
    ];
    for first in tests {
        for second in tests {
            let paths = read(&[first, second]);
            let paths: Vec<_> = paths.iter().collect();
            let mut taken = BTreeSet::new();
            for n in (0..=10).step_by(2) {
                let value = Value::number(&n.to_string()).unwrap();
                let world = BTreeMap::from([("a.even".to_owned(), value)]);
                taken.insert(match choose(&paths, &world).unwrap() {
                    Choice::Path(path) => path,
                    _ => 2,
                });
            }
            let complete = taken.len() == 3;
            let found = review(&paths, true, domain);
            assert_eq!(found.is_ok(), complete, "{first} / {second}: {found:?}");
        }
    }
}
