// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "runtime")]

use registry_adapter_transform::{
    check_mapping, generate, parse_exact_json, target_tree, AdapterMapping, Budget, CodeMap,
    MappingTarget, Refusal, TransformPlan, MAXIMUM_DOCUMENT_BYTES,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

macro_rules! district {
    ($file:literal) => {
        include_str!(concat!(
            "../../../products/adapter/examples/transform/district/",
            $file
        ))
    };
}

fn plan(a: &AdapterMapping, s: &Value, tables: &[CodeMap]) -> TransformPlan {
    TransformPlan::compile(a, s, tables).unwrap()
}
fn model(assignments: Value) -> AdapterMapping {
    serde_json::from_value(json!({
        "apiVersion": "id.registrystack.org/formats/adapter/mapping/v1alpha1",
        "kind":"AdapterMapping",
        "mapping":{"id":"report","target":"consultation","script":"report.rhai",
                    "targetSchema":"report.json","entrypoint":"project"},
        "assignments": assignments
    }))
    .unwrap()
}
fn schema(properties: Value, required: Value) -> Value {
    json!({"$id":"https://fiction.example/schemas/report/1/schema.json",
        "$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",
        "properties":properties,"required":required,"additionalProperties":false})
}
fn roles(code: Value) -> CodeMap {
    serde_json::from_value(json!({"id":"roles","entries":{"student":code}})).unwrap()
}
fn run(plan: &TransformPlan, source: Value) -> Result<Value, Refusal> {
    plan.apply(&source, Budget::default())
}
fn refuses(plan: &TransformPlan, source: Value, code: &str, target: &str) {
    let problem = run(plan, source).unwrap_err();
    assert_eq!((problem.code, problem.target.as_str()), (code, target));
}
fn district_fixture() -> (AdapterMapping, Value, Value, Value) {
    let mapping = registry_platform_yaml::Reader::new("district.mapping.yaml")
        .decode::<AdapterMapping>(
            district!("district.mapping.yaml").as_bytes(),
            &registry_platform_yaml::Expect::one(
                &registry_adapter_transform::ADAPTER_MAPPING_FORMAT,
            ),
        )
        .unwrap()
        .value;
    let read = |raw: &str| parse_exact_json(raw.as_bytes()).unwrap();
    (
        mapping,
        read(district!("district.schema.json")),
        json!({
        "pupils":read(district!("pupils.json")), "enrollments":read(district!("enrollments.json")),
        "schools":read(district!("schools.json"))}),
        read(district!("expected.json")),
    )
}

#[test]
fn absent_keys_and_explicit_noops_are_distinct_in_new_authoring() {
    let (document, schema, _, _) = district_fixture();
    let invalid = |raw| {
        if let Ok(mapping) = serde_json::from_value::<AdapterMapping>(raw) {
            assert!(
                !check_mapping(&mapping, &schema).is_empty(),
                "accepted incompatible header"
            );
        }
    };
    for (property, value) in [
        ("script", json!("")),
        ("entrypoint", json!("")),
        ("ingestionMode", Value::Null),
    ] {
        let mut raw = serde_json::to_value(&document).unwrap();
        raw["mapping"][property] = value;
        invalid(raw);
    }
    let table = roles(json!("P"));
    let schema = self::schema(json!({"role":{"type":"string"}}), json!(["role"]));
    let plain = model(json!([{"target":"role","from":"role"}]));
    let explicit = model(json!([{"target":"role","from":"role","convert":"none"}]));
    assert_eq!(
        serde_json::to_vec(&plain).unwrap(),
        serde_json::to_vec(&explicit).unwrap()
    );
    for value in [json!("none"), json!("text"), Value::Null] {
        let mut raw = serde_json::to_value(&plain).unwrap();
        raw["assignments"][0]["codeMap"] = json!("roles");
        raw["assignments"][0]["convert"] = value;
        if let Ok(mapping) = serde_json::from_value::<AdapterMapping>(raw) {
            assert!(
                TransformPlan::compile(&mapping, &schema, std::slice::from_ref(&table)).is_err()
            );
        }
    }
}

#[test]
fn district_exact_result_and_reachable_coverage() {
    let (model, schema, source, expected) = district_fixture();
    assert!(check_mapping(&model, &schema).is_empty());
    let tree = target_tree(&schema).unwrap();
    let enrollment = &tree[0]
        .children
        .as_ref()
        .unwrap()
        .iter()
        .find(|t| t.key == "enrollments")
        .unwrap();
    assert!(enrollment
        .children
        .as_ref()
        .unwrap()
        .iter()
        .any(|n| n.path == "pupils[].enrollments[].schoolName"));
    let p = plan(&model, &schema, &[]);
    assert_eq!(run(&p, source.clone()).unwrap(), expected);
    let mut other = source.clone();
    other["schools"].as_array_mut().unwrap().reverse();
    assert_eq!(run(&p, other.clone()).unwrap(), expected);
    other["enrollments"].as_array_mut().unwrap().reverse();
    let mut reversed = expected;
    reversed["pupils"][0]["enrollments"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(run(&p, other).unwrap(), reversed);
    for (key, target) in [("schoolId", "campus"), ("pupilId", "registrations")] {
        let mut broken = source.clone();
        broken["enrollments"][2][key] = json!("unknown");
        refuses(&p, broken, "mapping.relationship", target);
    }
    let mut alternate = model;
    alternate.joins[1].require_all = None;
    let mut broken = source;
    broken["enrollments"][2]["schoolId"] = json!("S9");
    refuses(
        &plan(&alternate, &schema, &[]),
        broken.clone(),
        "mapping.relationship",
        "registrations",
    );
    broken["enrollments"][2]["id"] = json!("E1");
    alternate.joins[0].require_all = None;
    refuses(
        &plan(&alternate, &schema, &[]),
        broken,
        "mapping.duplicate",
        "pupils[].enrollments",
    );
}

#[test]
fn the_engine_cannot_round_an_integer_into_a_float() {
    let mapping = model(json!([{"target":"role","from":"role"}]));
    let schema = schema(json!({"role":{"type":"number"}}), json!(["role"]));
    let p = plan(&mapping, &schema, &[]);
    let largest = json!({"role":i64::MAX});
    assert_eq!(run(&p, largest.clone()).unwrap(), largest);
    assert!(run(&p, json!({"role":u64::MAX})).is_err());
}

#[test]
fn ordinary_generated_helpers_keep_the_declared_spelling_of_quoted_targets() {
    let mapping = model(json!([{"target":r#""role""#,"from":"role"}]));
    let schema = schema(json!({"role":{"type":"string"}}), json!(["role"]));
    refuses(
        &plan(&mapping, &schema, &[]),
        json!({}),
        "mapping.missing",
        r#""role""#,
    );
}

#[test]
fn null_cannot_silently_disable_a_join_or_projection_rule() {
    let (model, _, _, _) = district_fixture();
    for (pointer, field) in [
        ("/joins/0", "requireAll"),
        ("/assignments/0/each", "uniqueBy"),
        ("/assignments/0/each", "requireEqual"),
        ("/assignments/0/each/assignments/0", "each"),
        ("/assignments/0/each/assignments/0", "codeMap"),
    ] {
        let mut raw = serde_json::to_value(&model).unwrap();
        raw.pointer_mut(pointer).unwrap()[field] = Value::Null;
        assert!(
            serde_json::from_value::<AdapterMapping>(raw).is_err(),
            "{field}"
        );
    }
}

#[test]
fn code_tables_check_schema_numeric_equality_without_rounding_or_changing_output_kind() {
    let model = model(json!([{"target":"code","from":"role","codeMap":"roles"}]));
    for check in [
        json!({"type":"number","enum":[5.0]}),
        json!({"type":"number","const":5.0}),
    ] {
        let s = schema(json!({"code":check}), json!(["code"]));
        let p = plan(&model, &s, &[roles(json!(5))]);
        assert_eq!(
            run(&p, json!({"role":"student"})).unwrap(),
            json!({"code":5})
        );
    }
    let s = schema(
        json!({"code":{"type":"number","enum":[9007199254740992.0]}}),
        json!(["code"]),
    );
    assert!(TransformPlan::compile(&model, &s, &[roles(json!(9007199254740993_i64))]).is_err());
}

#[test]
fn nested_require_equal_checks_the_snapshot_root_even_before_inner_filtering() {
    let (mut m, s, mut source, expected) = district_fixture();
    let enrollment = &mut m.assignments[0].each.as_mut().unwrap().assignments[2];
    enrollment.each.as_mut().unwrap().require_equal =
        Some(registry_adapter_transform::RequireEqual {
            item: "exportId".to_owned(),
            root: "id".to_owned(),
        });
    for child in source["enrollments"].as_array_mut().unwrap() {
        child["exportId"] = json!("edition-1");
    }
    source["id"] = json!("edition-1");
    m.joins[0].require_all = None;
    m.joins[1].require_all = None;
    let p = plan(&m, &s, &[]);
    assert_eq!(run(&p, source.clone()).unwrap(), expected);
    source["enrollments"][2]["exportId"] = json!("U1");
    source["enrollments"][2]["schoolId"] = json!("absent");
    refuses(&p, source, "mapping.relationship", "pupils[].enrollments");
}

#[test]
fn a_later_malformed_selector_keeps_the_earlier_missing_target() {
    let mapping = model(json!([
        {"target":"role","from":"role"},
        {"target":"nickname","from":"person.name","whenMissing":"omit"}
    ]));
    let schema = schema(
        json!({"role":{"type":"string"},"nickname":{"type":"string"}}),
        json!(["role"]),
    );
    refuses(
        &plan(&mapping, &schema, &[]),
        json!({"person":7}),
        "mapping.missing",
        "role",
    );
}

#[test]
fn selecting_a_scalar_never_copies_an_object_even_without_a_schema_type() {
    let mapping = model(json!([{"target":"nickname","from":"person.name","whenMissing":"omit"}]));
    for target in [json!({"title":"Nickname"}), json!({"type":"string"})] {
        let schema = schema(json!({"nickname":target}), json!([]));
        let compiled = plan(&mapping, &schema, &[]);
        for value in [json!({"private":1}), json!([{"private":1}])] {
            refuses(
                &compiled,
                json!({"person":{"name":value}}),
                "mapping.conversion",
                "nickname",
            );
        }
    }
}

#[test]
fn optional_selectors_have_the_same_bounds_with_or_without_an_unrelated_table() {
    let schema = schema(
        json!({"role":{"type":"string"}, "nickname":{"type":"string"}, "number":{"type":"string"}}),
        json!(["role"]),
    );
    for mapped_role in [false, true] {
        let mut assignments = json!([
            {"target":"role","from":"role"},
            {"target":"nickname","from":"person.name","whenMissing":"omit"},
            {"target":"number","from":r#"ids[type = "student"].id"#,"whenMissing":"omit"}
        ]);
        if mapped_role {
            assignments[0]["codeMap"] = json!("roles");
        }
        let compiled = plan(&model(assignments), &schema, &[roles(json!("student"))]);
        let mut source = json!({"role":"student","person":{"name":null}});
        assert_eq!(
            run(&compiled, source.clone()).unwrap(),
            json!({"role":"student"})
        );
        source["person"] = json!(7);
        refuses(&compiled, source.clone(), "mapping.conversion", "nickname");
        source["person"] = json!({"name":"Ada"});
        for ids in [json!({}), json!([7]), json!([{}]), json!([{"type":1}])] {
            source["ids"] = ids;
            refuses(&compiled, source.clone(), "mapping.conversion", "number");
        }
        let mut ids = vec![json!({"type":"local"}); 100];
        ids[99] = json!({"type":"student","id":"0007"});
        source["ids"] = json!(ids);
        assert_eq!(
            run(&compiled, source.clone()).unwrap(),
            json!({"role":"student","nickname":"Ada","number":"0007"})
        );
        ids.push(json!({"type":"local"}));
        source["ids"] = json!(ids);
        refuses(&compiled, source, "mapping.budget", "");
    }
}

#[test]
fn exact_code_table_is_checked_and_bound_to_the_field() {
    let mapping = model(json!([
        {"target":"first","from":"role","codeMap":"roles"},
        {"target":"other","from":"person.role","codeMap":"roles","whenMissing":"omit"}
    ]));
    let schema = schema(
        json!({"first":{"type":"string"},"other":{"type":"string"}}),
        json!(["first"]),
    );
    let table = roles(json!("P"));
    for tables in [
        vec![],
        vec![roles(json!(1))],
        vec![table.clone(), table.clone()],
    ] {
        assert!(TransformPlan::compile(&mapping, &schema, &tables).is_err());
    }
    let compiled = plan(&mapping, &schema, &[table]);
    let changed = plan(&mapping, &schema, &[roles(json!("Q"))]);
    assert_ne!(compiled.identity(), changed.identity());
    for s in [
        json!({"role":"student"}),
        json!({"role":"student","person":{"role":null}}),
        json!({"role":"student","person":{}}),
    ] {
        assert_eq!(run(&compiled, s.clone()).unwrap(), json!({"first":"P"}));
        assert_eq!(run(&changed, s).unwrap(), json!({"first":"Q"}));
    }
    for bad in [
        json!("Student"),
        json!("student "),
        json!("P"),
        json!(42),
        json!([]),
    ] {
        refuses(
            &compiled,
            json!({"role":"student","person":{"role":bad}}),
            "mapping.unmapped",
            "other",
        );
    }
    for s in [json!({}), json!({"role":null})] {
        refuses(&compiled, s, "mapping.missing", "first");
    }
    refuses(
        &compiled,
        json!({"role":"student","person":7}),
        "mapping.conversion",
        "other",
    );
    assert_eq!(
        run(
            &compiled,
            json!({"role":"student","person":{"role":"student"}})
        )
        .unwrap(),
        json!({"first":"P","other":"P"})
    );
}

#[test]
fn each_is_closed_ordered_and_atomic() {
    let mapping = model(
        json!([{"target":"contacts","each":{"from":"contacts","uniqueBy":"id",
        "assignments":[{"target":"id","from":"id"},{"target":"name","from":"name"}]}}]),
    );
    let schema = schema(
        json!({"contacts":{"type":"array","minItems":2,"maxItems":8,
        "items":{"type":"object","additionalProperties":false,"required":["id","name"],
        "properties":{"id":{"type":"string"},"name":{"type":"string"}}}}}),
        json!(["contacts"]),
    );
    let p = plan(&mapping, &schema, &[]);
    for n in 1..=9 {
        let mut rows: Vec<_> = (0..n)
            .map(|i| json!({"id":format!("C{i}"),"name":format!("N{i}"),"ignore":"hidden"}))
            .collect();
        if !(2..=8).contains(&n) {
            refuses(
                &p,
                json!({"contacts":rows}),
                "mapping.relationship",
                "contacts",
            );
            continue;
        }
        for _ in 0..n {
            rows.rotate_left(1);
            let expected: Vec<_> = rows
                .iter()
                .map(|r| json!({"id":r["id"],"name":r["name"]}))
                .collect();
            assert_eq!(
                run(&p, json!({"contacts":rows})).unwrap(),
                json!({"contacts":expected})
            );
        }
        for a in 0..n {
            for b in a + 1..n {
                let mut d = rows.clone();
                d[b]["id"] = d[a]["id"].clone();
                refuses(&p, json!({"contacts":d}), "mapping.duplicate", "contacts");
            }
        }
        rows[n - 1]["name"] = Value::Null;
        refuses(
            &p,
            json!({"contacts":rows}),
            "mapping.missing",
            "contacts[].name",
        );
    }
    let mut bad = schema;
    bad["properties"]["contacts"]["items"]["additionalProperties"] = json!(true);
    assert!(!check_mapping(&mapping, &bad).is_empty());
}

#[test]
fn deadlines_limits_and_invalid_bindings_cannot_yield_an_output() {
    let (mut mapping, schema, source, _) = district_fixture();
    let p = plan(&mapping, &schema, &[]);
    for budget in [
        Budget::new(Instant::now(), 100_000, MAXIMUM_DOCUMENT_BYTES),
        Budget::new(
            Instant::now() + Duration::from_secs(5),
            1,
            MAXIMUM_DOCUMENT_BYTES,
        ),
        Budget::new(Instant::now() + Duration::from_secs(5), 100_000, 16),
    ] {
        assert_eq!(p.apply(&source, budget).unwrap_err().code, "mapping.budget");
    }
    mapping.mapping.script = "report.rhai".into();
    mapping.mapping.entrypoint = "transform".into();
    assert!(!check_mapping(&mapping, &schema).is_empty());
    mapping.mapping.target = MappingTarget::SourceRequest;
    assert!(!check_mapping(&mapping, &schema).is_empty());
    mapping.mapping.target = MappingTarget::Consultation;
    let script = generate(
        &mapping,
        &schema,
        "district.mapping.yaml",
        &format!("sha256:{}", "0".repeat(64)),
    )
    .unwrap();
    assert!(script.contains("mapping_bound("));
    assert_eq!(
        run(&plan(&mapping, &schema, &[]), source.clone()),
        run(&p, source)
    );
}
