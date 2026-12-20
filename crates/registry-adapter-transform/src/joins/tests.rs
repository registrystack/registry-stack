// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::Budget;
use serde_json::{json, Value};

fn edge(from: &str, with: &str, alias: &str) -> Join {
    serde_json::from_value(json!({
        "from":from, "with":with, "as":alias, "type":"left",
        "cardinality":"one-to-one", "on":[{"left":"id","right":"id"}]
    }))
    .unwrap()
}

fn refusal(joins: &[Join], source: Value, code: &str, alias: &str) {
    let plan = JoinPlan::compile(joins).unwrap();
    let error = plan
        .evaluate(&source, &mut Budget::default())
        .err()
        .unwrap();
    assert_eq!((error.code, error.target.as_str()), (code, alias));
}

#[test]
fn authoring_is_closed_and_bounded() {
    let join = edge("pupils", "schools", "school");
    for (name, bad) in [
        ("type", "right"),
        ("type", "full"),
        ("cardinality", "many-to-many"),
        ("requireAll", "all"),
        ("where", "condition"),
    ] {
        let mut syntax = serde_json::to_value(&join).unwrap();
        syntax[name] = json!(bad);
        assert!(serde_json::from_value::<Join>(syntax).is_err());
    }
    for bad in [
        edge("pupils", "schools", "pupils"),
        edge("pupils", "schools", "schools"),
        edge("pupils", "pupils", "s"),
        edge("pupils", "school.id", "s"),
        edge("pupils", "schools", "s.id"),
    ] {
        assert!(JoinPlan::compile(&[bad]).is_err());
    }
    for next in [
        edge("school", "pupils", "child"),
        edge("towns", "places", "place"),
        edge("schools", "places", "place"),
        edge("school", "places", "school"),
        edge("pupils", "school", "place"),
    ] {
        assert!(JoinPlan::compile(&[join.clone(), next]).is_err());
    }
    let mut bad = join.clone();
    bad.on.clear();
    assert!(JoinPlan::compile(std::slice::from_ref(&bad)).is_err());
    bad.on = (0..17)
        .map(|i| JoinKey {
            left: format!("id{i}"),
            right: format!("id{i}"),
        })
        .collect();
    assert!(JoinPlan::compile(std::slice::from_ref(&bad)).is_err());
    bad.on.pop();
    assert!(JoinPlan::compile(std::slice::from_ref(&bad)).is_ok());
    bad.on[0].left = "id[k=\"test\"]".into();
    assert!(JoinPlan::compile(&[bad]).is_err());
    let siblings: Vec<_> = (0..9)
        .map(|i| edge("pupils", "schools", &format!("s{i}")))
        .collect();
    assert!(JoinPlan::compile(&siblings[..8]).is_ok());
    assert!(JoinPlan::compile(&siblings).is_err());
}

#[test]
fn keys_are_exact_ordered_tuples_and_matches_borrow_source_rows_in_order() {
    let mut join = edge("pupils", "enrollments", "enrollment");
    join.cardinality = Cardinality::OneToMany;
    join.on = vec![
        JoinKey {
            left: "address.district".into(),
            right: "district".into(),
        },
        JoinKey {
            left: "id".into(),
            right: r#""pupil.id""#.into(),
        },
    ];
    let source = json!({
        "pupils":[{"address":{"district":"a:b"},"id":"c"},{"address":{"district":"A:b"},"id":"c"}],
        "enrollments":[
            {"district":"a","pupil.id":"b:c"},
            {"district":"a:b","pupil.id":"c"},
            {"district":"a:b","pupil.id":" c"},
            {"district":"a:b","pupil.id":"c"}
        ]
    });
    let plan = JoinPlan::compile(&[join]).unwrap();
    let relations = plan.evaluate(&source, &mut Budget::default()).unwrap();
    let roots = relations.roots(true);
    assert_eq!(roots.len(), 2);
    let rows = relations.matches(roots[0], "enrollment", true);
    assert_eq!(rows.len(), 2);
    assert!(std::ptr::eq(rows[0].value, &source["enrollments"][1]));
    assert!(std::ptr::eq(rows[1].value, &source["enrollments"][3]));
    assert!(relations.matches(roots[1], "enrollment", true).is_empty());
}

#[test]
fn all_key_components_must_exist_even_on_unmatched_or_dropped_rows() {
    let mut join = edge("a", "b", "child");
    join.kind = JoinKind::Inner;
    for bad in [
        json!({}),
        json!({"id":""}),
        json!({"id":null}),
        json!({"id":1}),
        json!({"id":true}),
        json!({"id":[]}),
        json!({"id":{}}),
        json!("row"),
    ] {
        for input in [json!({"a":[],"b":[bad]}), json!({"a":[bad],"b":[]})] {
            refusal(
                std::slice::from_ref(&join),
                input,
                "mapping.invalid-key",
                "child",
            );
        }
    }
    refusal(
        std::slice::from_ref(&join),
        json!({"a":[]}),
        "mapping.missing",
        "child",
    );
    refusal(
        &[join],
        json!({"a":[{"id":"x","child":null}],"b":[]}),
        "mapping.alias",
        "child",
    );
}

#[test]
fn every_unique_side_including_unused_rows_is_checked_even_on_index_reuse() {
    let mut join = edge("a", "b", "child");
    let repeated = json!([{"id":"unmatched"},{"id":"unmatched"}]);
    for cardinality in [Cardinality::OneToOne, Cardinality::OneToMany] {
        join.cardinality = cardinality;
        refusal(
            std::slice::from_ref(&join),
            json!({"a":repeated,"b":[]}),
            "mapping.duplicate",
            "child",
        );
    }
    let mut second = edge("a", "b", "second");
    for cardinality in [Cardinality::OneToOne, Cardinality::ManyToOne] {
        second.cardinality = cardinality;
        refusal(
            &[join.clone(), second.clone()],
            json!({"a":[],"b":repeated}),
            "mapping.duplicate",
            "second",
        );
    }
}

#[test]
fn inner_descendants_filter_up_to_the_first_left_edge_and_leave_siblings_independent() {
    let mut ab = edge("a", "b", "child");
    let mut bc = edge("child", "c", "leaf");
    bc.kind = JoinKind::Inner;
    let ad = edge("a", "d", "sibling");
    let input = json!({"a":[{"id":"2"},{"id":"1"}],"b":[{"id":"1"},{"id":"2"}],
        "c":[{"id":"1"}],"d":[{"id":"2"}]});
    for kind in [JoinKind::Left, JoinKind::Inner] {
        ab.kind = kind;
        let plan = JoinPlan::compile(&[ab.clone(), ad.clone(), bc.clone()]).unwrap();
        let graph = plan.evaluate(&input, &mut Budget::default()).unwrap();
        let all = graph.roots(false);
        assert_eq!(all.len(), 2);
        assert_eq!(graph.matches(all[0], "child", false).len(), 1);
        let roots = graph.roots(true);
        if kind == JoinKind::Left {
            assert_eq!(roots.len(), 2);
            assert!(graph.matches(roots[0], "child", true).is_empty());
            assert_eq!(graph.matches(roots[0], "sibling", true).len(), 1);
        } else {
            assert_eq!(roots.len(), 1);
        }
        let kept = *roots.last().unwrap();
        assert_eq!(kept.value["id"], "1");
        assert_eq!(graph.matches(kept, "child", true).len(), 1);
        assert!(graph.matches(kept, "sibling", true).is_empty());
    }
}

#[test]
fn direct_coverage_checks_original_pairs_in_declaration_order() {
    let mut first = edge("a", "b", "first");
    let mut second = edge("first", "c", "second");
    first.kind = JoinKind::Inner;
    second.require_all = Some(Coverage::Right);
    for (coverage, a, b) in [
        (Coverage::Left, true, false),
        (Coverage::Right, false, true),
        (Coverage::Both, true, false),
        (Coverage::Both, false, true),
    ] {
        first.require_all = Some(coverage);
        refusal(
            &[first.clone(), second.clone()],
            json!({
                "a":vec![json!({"id":"x"});a as usize],
                "b":vec![json!({"id":"x"});b as usize],"c":[{"id":"y"}]
            }),
            "mapping.relationship",
            "first",
        );
    }
}

#[test]
fn reachable_coverage_checks_original_rows_deepest_first_then_declaration_order() {
    let mut joins = vec![
        edge("a", "b", "parent"),
        edge("parent", "c", "first"),
        edge("parent", "d", "second"),
        edge("a", "e", "filter"),
    ];
    joins[3].kind = JoinKind::Inner;
    let input = json!({"a":[{"id":"x"}],"b":[{"id":"x"}],"c":[{"id":"x"}],"d":[{"id":"x"}],"e":[]});
    for coverage in [Coverage::Left, Coverage::Right, Coverage::Both] {
        for join in &mut joins[..3] {
            join.require_all = Some(coverage);
        }
        refusal(&joins, input.clone(), "mapping.relationship", "first");
    }
    joins[1].require_all = None;
    joins[2].require_all = None;
    refusal(&joins, input, "mapping.relationship", "parent");
}

#[test]
fn indexes_are_shared_by_dataset_and_ordered_right_paths_with_one_probe_per_left_row() {
    let rows: Vec<_> = (0..100)
        .map(|i| json!({"id":i.to_string(),"other":i.to_string()}))
        .collect();
    let input = json!({"a":rows,"b":rows});
    let mut third = edge("a", "b", "third");
    third.on[0].right = "other".into();
    let plan =
        JoinPlan::compile(&[edge("a", "b", "first"), edge("a", "b", "second"), third]).unwrap();
    let graph = plan.evaluate(&input, &mut Budget::default()).unwrap();
    assert_eq!(graph.indexes_built, 2);
    assert_eq!(graph.indexed_rows, 200);
    assert_eq!(graph.probes, 300);
}

#[test]
fn sibling_aliases_can_share_an_index_without_sharing_their_surviving_rows() {
    let mut primary = edge("a", "b", "primary");
    primary.cardinality = Cardinality::OneToMany;
    let mut secondary = primary.clone();
    secondary.alias = "secondary".into();
    let mut leaf = edge("primary", "c", "detail");
    leaf.kind = JoinKind::Inner;
    leaf.on[0].left = "detailId".into();
    let plan = JoinPlan::compile(&[primary, secondary, leaf]).unwrap();
    let input = json!({
        "a":[{"id":"a","detail":"unrelated"}],
        "b":[{"id":"a","detailId":"first"},{"id":"a","detailId":"second"}],
        "c":[{"id":"second"}],
        "primary":"metadata"
    });
    let graph = plan.evaluate(&input, &mut Budget::default()).unwrap();
    let root = graph.roots(true)[0];
    let kept = graph.matches(root, "primary", true);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].value["detailId"], "second");
    assert_eq!(graph.matches(root, "secondary", true).len(), 2);
    assert_eq!(graph.matches(root, "primary", false).len(), 2);
}

#[test]
fn validation_visits_aliased_left_rows_even_when_no_root_reaches_them() {
    let mut child = edge("parent", "c", "detail");
    child.on[0].left = "detailId".into();
    let joins = [edge("a", "b", "parent"), child];
    let input = json!({"a":[],"b":[{"id":"unused"}],"c":[]});
    refusal(&joins, input, "mapping.invalid-key", "detail");
    let input = json!({"a":[],"b":[{"id":"unused","detailId":"x","detail":null}],"c":[]});
    refusal(&joins, input, "mapping.alias", "detail");
}

#[test]
fn budgets_count_all_matched_paths_even_when_the_middle_row_is_shared() {
    let mut ab = edge("a", "b", "parent");
    ab.cardinality = Cardinality::ManyToOne;
    let mut bc = edge("parent", "c", "child");
    bc.cardinality = Cardinality::OneToMany;
    let plan = JoinPlan::compile(&[ab, bc]).unwrap();
    let row = json!({"id":"x"});
    let mut budget = Budget::default();
    budget.charge(crate::MAXIMUM_OPERATIONS - 1).unwrap();
    let input = json!({"a":[row],"b":[row],"c":[row]});
    assert_eq!(
        plan.evaluate(&input, &mut budget).err().unwrap().code,
        "mapping.budget"
    );
    for (left, right, ok) in [
        (100, 9, true),
        (100, 10, false),
        (101, 0, false),
        (0, 101, false),
    ] {
        let input = json!({"a":vec![row.clone();left],"b":[row],"c":vec![row.clone();right]});
        let result = plan.evaluate(&input, &mut Budget::default());
        if ok {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.err().unwrap().code, "mapping.budget");
        }
    }
}
