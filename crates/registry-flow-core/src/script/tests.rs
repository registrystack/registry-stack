// SPDX-License-Identifier: Apache-2.0
use super::{Limits, Pins, Script};
use crate::{Basis, Diagnostic, Type};
use serde_json::{json, Value};

const CREDIT: &[u8] = br#"
fn transform(days) {
    let total = days.attended + days.excused;
    #{credited: min(total, 31)}
}"#;

fn attendance() -> Script {
    let days = json!({"type":"integer","minimum":0,"maximum":31,"basis":"confirmed"});
    serde_json::from_value(json!({
        "runtime":"rhai", "file":"scripts/attendance.rhai",
        "inputs":{"attended":days,"excused":days},
        "outputs":{"credited":{"type":"integer","minimum":0,"maximum":31,"basis":"derived"}}
    }))
    .unwrap()
}

fn run(source: &[u8], limits: Limits, input: Value) -> Result<Value, Diagnostic> {
    attendance()
        .compile(source, &Pins::new(source, limits))?
        .evaluate(&input)
}

#[test]
fn cap_a_total_and_repeat_without_carrying_state() {
    let script = attendance();
    assert_eq!(script.entry.as_str(), "transform");
    let compiled = script
        .compile(CREDIT, &Pins::new(CREDIT, Limits::default()))
        .unwrap();
    for (attended, excused, expected) in [
        (0, 0, 0),
        (12, 3, 15),
        (30, 1, 31),
        (31, 31, 31),
        (12, 3, 15),
    ] {
        let input = json!({"attended": attended, "excused": excused});
        let output = json!({"credited":expected});
        assert_eq!(compiled.evaluate(&input).unwrap(), output);
        assert_eq!(run(CREDIT, Limits::default(), input).unwrap(), output);
    }
}

#[test]
fn a_different_entry_maps_typed_rows_strings_and_optional_values() {
    let script: Script = serde_json::from_value(json!({
        "runtime":"rhai","file":"scripts/stock.rhai","entry":"summarize",
        "inputs":{
            "note":{"type":"string","basis":"derived","optional":true,"maximumLength":8},
            "rows":{"type":"collection","maximumItems":3,"maximumBytes":128,"basis":"derived",
                "items":{"name":{"type":"string","maximumLength":10,"basis":"derived"},
                         "units":{"type":"integer","minimum":0,"maximum":30,"basis":"derived"}}}
        },
        "outputs":{
            "units":{"type":"integer","minimum":0,"maximum":90,"basis":"derived"},
            "noted":{"type":"boolean","basis":"derived"},
            "size":{"type":"integer","minimum":0,"maximum":3,"basis":"derived"}
        }
    }))
    .unwrap();
    let source = br#"
        fn summarize(order) {
            let count = 0;
            for row in order.rows {
                if row.name.starts_with("A") { count += row.units; }
            }
            #{units: count, noted: order.contains("note"), size: order.rows.len()}
        }"#;
    let stock = script
        .compile(source, &Pins::new(source, Limits::default()))
        .unwrap();
    let input = json!({"rows":[{"name":"A4","units":7},{"name":"B2","units":20}],"note":"paper"});
    assert_eq!(
        stock.evaluate(&input).unwrap(),
        json!({"units":7,"noted":true,"size":2})
    );
    assert_eq!(
        stock.evaluate(&json!({"rows":[]})).unwrap(),
        json!({"units":0,"noted":false,"size":0})
    );
    assert!(stock
        .evaluate(&json!({"rows":[{"name":"A4","units":31}]}))
        .is_err());
}

#[test]
fn reject_undeclared_missing_and_out_of_contract_inputs_without_echoing_them() {
    for input in [
        json!({"attended":1}),
        json!({"attended":-1,"excused":2}),
        json!({"attended":1,"excused":32}),
        json!({"attended":2.5,"excused":3}),
        json!({"attended":"MARKER","excused":4}),
        json!({"attended":1,"excused":null}),
        json!({"attended":1,"excused":2,"MARKER":"unused"}),
        json!([1, 2]),
    ] {
        let refusal = run(CREDIT, Limits::default(), input).unwrap_err();
        assert_eq!(refusal.code, "flow.script.input");
        assert!(!serde_json::to_string(&refusal).unwrap().contains("MARKER"));
    }
}

#[test]
fn calculated_data_cannot_supply_identity_or_improve_proposed_data() {
    let mut script = attendance();
    let pins = Pins::new(CREDIT, Limits::default());
    script.inputs.get_mut("excused").unwrap().basis = Basis::Proposed;
    assert!(script.compile(CREDIT, &pins).is_err());
    script.outputs.get_mut("credited").unwrap().basis = Basis::Proposed;
    assert!(script.compile(CREDIT, &pins).is_ok());
    script.inputs.get_mut("excused").unwrap().basis = Basis::Derived;
    script.outputs.get_mut("credited").unwrap().basis = Basis::Confirmed;
    assert!(script.compile(CREDIT, &pins).is_err());
    script.outputs.insert(
        "id".into(),
        crate::Field {
            kind: Type::Reference,
            basis: Basis::Derived,
            ..Default::default()
        },
    );
    script.outputs.remove("credited");
    assert!(script.compile(CREDIT, &pins).is_err());
}

#[test]
fn neither_an_invalid_result_nor_a_failure_has_a_default() {
    for expression in [
        "()",
        "[1]",
        "1",
        "#{}",
        "#{credited: 32}",
        "#{credited: false}",
        "#{credited: 1, MARKER: 2}",
        r#"#{credited: "MARKER"}"#,
    ] {
        let source = format!("fn transform(days) {{ {expression} }}");
        let failure = run(
            source.as_bytes(),
            Limits::default(),
            json!({"attended":1,"excused":0}),
        )
        .unwrap_err();
        assert_eq!(failure.code, "flow.script.output");
        assert!(!serde_json::to_string(&failure).unwrap().contains("MARKER"));
    }
    let failure = run(
        b"fn transform(days) {\n #{credited: 9223372036854775807 + days.attended}\n}",
        Limits::default(),
        json!({"attended":1,"excused":0}),
    )
    .unwrap_err();
    assert_eq!(failure.code, "flow.script.arithmetic");
    assert_eq!(failure.file, "scripts/attendance.rhai");
    assert_eq!(failure.object_id, "transform");
    assert_eq!(failure.source.as_ref().unwrap().line, Some(2));
    assert!(!serde_json::to_string(&failure)
        .unwrap()
        .contains("9223372036854775807"));
}

#[test]
fn plain_source_only_and_explicit_helpers_only() {
    for source in [
        "fn transform(days) { #{credited: unknown(days)} }",
        "fn transform(days) { #{credited: timestamp()} }",
        "fn transform(days) { #{credited: random()} }",
        "fn transform(days) { #{credited: missing} }",
        "fn transform(days) { debug(1); #{credited: 1} }",
        "fn transform(days) { print(1); #{credited: 1} }",
        r#"fn transform(days) { eval("1") }"#,
        r#"import "unused" as module; fn transform(days) { days }"#,
        "fn transform() { #{credited: 1} }",
        "private fn transform(days) { days }",
        "fn transform(days) { days } fn other(days) { days }",
        "let x = 1; fn transform(days) { #{credited: x} }",
        "fn transform(days) { #{credited: 1 + } }",
    ] {
        let bytes = source.as_bytes();
        let pins = Pins::new(bytes, Limits::default());
        assert!(attendance().compile(bytes, &pins).is_err(), "{source}");
    }
}

#[test]
fn declaration_and_installed_profile_are_closed_and_pinned() {
    for (name, value) in [("runtime", "remote"), ("entry", " "), ("command", "other")] {
        let mut declaration = serde_json::to_value(attendance()).unwrap();
        declaration[name] = json!(value);
        assert!(serde_json::from_value::<Script>(declaration).is_err());
    }
    let mut script = attendance();
    let pins = Pins::new(CREDIT, Limits::default());
    for name in ["engine", "helpers"] {
        let mut changed = serde_json::to_value(&pins).unwrap();
        changed[name] = json!("different");
        if let Ok(other) = serde_json::from_value::<Pins>(changed) {
            assert!(script.compile(CREDIT, &other).is_err());
        }
    }
    assert!(script
        .compile(b"fn transform(days) { #{credited:1} }", &pins)
        .is_err());
    for file in [
        "days.rhai",
        "scripts/sub/days.rhai",
        "scripts/../days.rhai",
        "scripts/days.txt",
    ] {
        script.file = file.into();
        assert!(script.compile(CREDIT, &pins).is_err());
    }
    let mut limits = serde_json::to_value(Limits::default()).unwrap();
    let keys: Vec<_> = limits.as_object().unwrap().keys().cloned().collect();
    for key in keys {
        let max = limits[&key].as_u64().unwrap();
        for outside in [0, max + 1] {
            limits[&key] = json!(outside);
            assert!(
                serde_json::from_value::<Limits>(limits.clone()).is_err(),
                "{key}"
            );
        }
        limits[&key] = json!(max);
    }
    limits["unbounded"] = json!(true);
    assert!(serde_json::from_value::<Limits>(limits).is_err());
}

#[test]
fn limits_apply_at_the_pinned_byte_bound_in_both_directions() {
    let input = json!({"attended":8,"excused":2});
    let size = serde_json::to_vec(&input).unwrap().len() as u32;
    let mut limits = Limits {
        maximum_source_bytes: (CREDIT.len() as u32).try_into().unwrap(),
        maximum_input_bytes: size.try_into().unwrap(),
        maximum_output_bytes: 15.try_into().unwrap(),
        ..Limits::default()
    };
    assert_eq!(
        run(CREDIT, limits, input.clone()).unwrap(),
        json!({"credited":10})
    );
    limits.maximum_output_bytes = 14.try_into().unwrap();
    assert_eq!(
        run(CREDIT, limits, input.clone()).unwrap_err().code,
        "flow.script.resource-limit"
    );
    limits.maximum_output_bytes = 15.try_into().unwrap();
    limits.maximum_input_bytes = (size - 1).try_into().unwrap();
    assert_eq!(
        run(CREDIT, limits, input.clone()).unwrap_err().code,
        "flow.script.resource-limit"
    );
    limits.maximum_input_bytes = size.try_into().unwrap();
    limits.maximum_source_bytes = (CREDIT.len() as u32 - 1).try_into().unwrap();
    assert_eq!(
        run(CREDIT, limits, input).unwrap_err().code,
        "flow.script.resource-limit"
    );
}

#[test]
fn budget_exhaustion_stops_without_a_result() {
    let input = json!({"attended":1,"excused":0});
    let mut limits = Limits {
        maximum_operations: 32.try_into().unwrap(),
        ..Limits::default()
    };
    let looped = b"fn transform(days) { let n = 0; loop { n += 1; } }";
    assert_eq!(
        run(looped, limits, input.clone()).unwrap_err().code,
        "flow.script.resource-limit"
    );
    limits.maximum_call_levels = 2.try_into().unwrap();
    let recursive = b"fn transform(days) { transform(days) }";
    assert_eq!(
        run(recursive, limits, input.clone()).unwrap_err().code,
        "flow.script.resource-limit"
    );
    limits.maximum_expression_depth = 1.try_into().unwrap();
    assert!(run(CREDIT, limits, input).is_err());
}

#[test]
fn identify_mapped_fields_and_syntax_positions_without_scalar_values() {
    let invalid = run(CREDIT, Limits::default(), json!({"attended": 1})).unwrap_err();
    assert_eq!(invalid.field, "transform.excused");
    let source = b"fn transform(days) { #{credited: days.attended + 1} }";
    let invalid = run(
        source,
        Limits::default(),
        json!({"attended": 31, "excused": 2}),
    )
    .unwrap_err();
    assert_eq!(invalid.field, "transform.credited");
    let invalid = run(
        b"fn transform(days) {\n let MARKER = ;\n}",
        Limits::default(),
        json!({}),
    )
    .unwrap_err();
    let location = invalid.source.as_ref().unwrap();
    assert_eq!(location.line, Some(2));
    assert!(location.column.is_some());
    assert!(!serde_json::to_string(&invalid).unwrap().contains("MARKER"));
}

#[test]
fn bound_collections_and_utf8_data_even_when_unused() {
    let mut script = attendance();
    script.inputs = serde_json::from_value(json!({
        "rows":{"type":"collection","maximumItems":3,"maximumBytes":128,"basis":"confirmed",
                "items":{"name":{"type":"string","maximumLength":8,"basis":"confirmed"}}}
    }))
    .unwrap();
    let source = b"private fn size(rows) { rows.len() } fn transform(input) { #{credited: size(input.rows)} }";
    let limits = Limits {
        maximum_string_bytes: 3.try_into().unwrap(),
        maximum_array_items: 2.try_into().unwrap(),
        maximum_map_entries: 3.try_into().unwrap(),
        ..Limits::default()
    };
    let run_rows = |rows, limits| {
        script
            .compile(source, &Pins::new(source, limits))?
            .evaluate(&json!({"rows":rows}))
    };
    let at = json!([{"name":"é"},{"name":"a"}]);
    assert_eq!(run_rows(at.clone(), limits).unwrap(), json!({"credited":2}));
    for reduced in [
        Limits {
            maximum_string_bytes: 2.try_into().unwrap(),
            ..limits
        },
        Limits {
            maximum_array_items: 1.try_into().unwrap(),
            ..limits
        },
        Limits {
            maximum_map_entries: 2.try_into().unwrap(),
            ..limits
        },
    ] {
        assert_eq!(
            run_rows(at.clone(), reduced).unwrap_err().code,
            "flow.script.resource-limit"
        );
    }
}

#[cfg(feature = "schema")]
#[test]
fn closed_schemas_share_the_field_type_and_document_the_default() {
    let script = serde_json::to_value(schemars::schema_for!(Script)).unwrap();
    let pins = serde_json::to_value(schemars::schema_for!(Pins)).unwrap();
    assert_eq!(script["additionalProperties"], false);
    assert_eq!(script["properties"]["entry"]["default"], "transform");
    assert_eq!(
        script["properties"]["inputs"]["additionalProperties"]["$ref"],
        "#/$defs/Field"
    );
    assert_eq!(
        script["properties"]["outputs"]["additionalProperties"]["$ref"],
        "#/$defs/Field"
    );
    assert_eq!(pins["additionalProperties"], false);
    assert_eq!(pins["$defs"]["Limits"]["additionalProperties"], false);
}

#[test]
fn an_elapsed_guard_stops_evaluation_without_exposing_a_clock() {
    let limits = Limits::default();
    let script = attendance();
    let program = script.compile(CREDIT, &Pins::new(CREDIT, limits)).unwrap();
    let argument = rhai::serde::to_dynamic(json!({"attended": 1, "excused": 2})).unwrap();
    let engine = limits.engine(Some(std::time::Instant::now()));
    let failure =
        super::platform::call_with_fresh_scope(&engine, &program.ast, &script.entry, (argument,))
            .unwrap_err();
    assert_eq!(
        script.evaluation_error(&failure).code,
        "flow.script.resource-limit"
    );
}

#[test]
fn guard_against_missing_properties_and_undeclared_data() {
    let source = b"fn transform(days) { #{credited: days.missing} }";
    let input = json!({"attended": 1, "excused": 2});
    assert_eq!(
        run(source, Limits::default(), input.clone())
            .unwrap_err()
            .code,
        "flow.script.execution"
    );
    for name in ["variables", "proof", "secret"] {
        let mut extra = input.clone();
        extra[name] = json!({"additional":true});
        assert_eq!(
            run(CREDIT, Limits::default(), extra).unwrap_err().code,
            "flow.script.input"
        );
    }
}

#[test]
fn the_plan_can_keep_a_compiled_program_without_printing_source() {
    let source = br#"fn transform(input) { let text = "MARKER"; #{credited: text.len()} }"#;
    let script = attendance();
    let pins = Pins::new(source, Limits::default());
    let compiled = script.compile(source, &pins).unwrap();
    let description = format!("{compiled:?}");
    assert!(description.contains(&script.file));
    assert!(!description.contains("MARKER"));
    assert_eq!(
        script.compile(CREDIT, &pins).unwrap_err().code,
        "flow.script.pin"
    );
}

#[test]
fn script_task_recovery_checks_exact_projection_and_never_reevaluates_or_defaults() {
    use super::Run;
    let project =
        crate::load(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/script_task"))
            .unwrap();
    let mut plan = project.plan;
    let step = plan.processes["account"].steps["credit"].clone();
    let mut fields = crate::Index::from([
        ("attendance.days".into(), json!(11)),
        ("leave.days".into(), json!(1)),
        ("unused.note".into(), json!("sensitive-canary")),
    ]);
    let result = plan.script_result(&step, &fields, Run::New).unwrap();
    assert_eq!(result.output, json!({"credited":12}));
    let canonical =
        registry_platform_canonical_json::canonicalize_json(&json!({"attended":11,"excused":1}))
            .unwrap();
    assert_eq!(
        result.input_digest.as_str(),
        registry_platform_config::sha256_uri(&canonical)
    );
    assert!(!serde_json::to_string(&result)
        .unwrap()
        .contains("sensitive-canary"));
    let saved = serde_json::from_slice(&serde_json::to_vec(&result).unwrap()).unwrap();
    // Discard the executable cache. Recovery must use the private validated
    // result, not call Rhai even if the script could return the same value.
    plan.composition.as_mut().unwrap().compiled_scripts.clear();
    assert!(plan.script_result(&step, &fields, Run::New).is_err());
    let restore = |saved, values: &crate::Index<Value>| {
        plan.script_result(&step, values, Run::Recover(saved))
    };
    assert_eq!(
        restore(Some(&saved), &fields).unwrap().output,
        result.output
    );
    assert!(restore(None, &fields).is_err());
    let mut bad = result.clone();
    bad.output = json!({"credited":32});
    assert!(restore(Some(&bad), &fields).is_err());
    let mut wrong = result.clone();
    wrong.script = "other".into();
    assert!(restore(Some(&wrong), &fields).is_err());
    fields.insert("leave.days".into(), json!(2));
    assert!(restore(Some(&saved), &fields).is_err());
}
