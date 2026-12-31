// SPDX-License-Identifier: Apache-2.0
#[path = "support/serial.rs"]
mod serial;
use registry_flow_core::load;
use serde_json::{json, Value};
use std::{fs, path::Path};

// A compact native project. The two rules and the checked examples stay
// independent of the owner's partition and membership implementations.
fn project(property: Value, left: i64, right: i64) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/examples/quote"))
        .unwrap()
        .save_sources(root.path())
        .unwrap();
    let write = |p: &str, v: Value| fs::write(root.path().join(p), v.to_string()).unwrap();
    write(
        "contracts/requests/quote.schema.json",
        json!({
            "$schema":"https://json-schema.org/draft/2020-12/schema", "type":"object",
            "properties":{"level":property}, "additionalProperties":false
        }),
    );
    let file = root.path().join("decisions/fee_band.dmn");
    let mut text = fs::read_to_string(&file).unwrap();
    let a = text.find("<rule id=\"low\"").unwrap();
    let b = text.find("<rule id=\"reduced\"").unwrap();
    text.replace_range(a..b, "");
    text = text
        .replace("<text>2</text>", &format!("<text>&lt;= {left}</text>"))
        .replace("[3..5]", &format!("&gt;= {right}"));
    fs::write(file, text).unwrap();
    let path = "examples/quote-ordinary.json";
    let mut sample: Value =
        serde_json::from_slice(&fs::read(root.path().join(path)).unwrap()).unwrap();
    sample["input"]["level"] = json!(right);
    write(path, sample);
    root
}

#[test]
fn native_proof_admission_and_replay_use_the_same_legal_inputs() {
    for (first, step, extra) in [
        (0, 1, json!({})),
        (0, 15, json!({"multipleOf":15})),
        (0, 15, json!({"step":15,"origin":0})),
        (5, 15, json!({"step":15,"origin":5})),
        (-22, 7, json!({"step":7,"origin":-1})),
    ] {
        let left = first + 45 / step * step;
        let last = first + 90 + step;
        let mut property = json!({"type":"integer","minimum":first,"maximum":last});
        property
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let root = project(property, left, left + step);
        let native = load(root.path()).unwrap();
        let digest = native.digest().unwrap();
        assert_eq!(digest, load(root.path()).unwrap().digest().unwrap());
        assert!(native.test().diagnostics.is_empty());
        let objects = native.objects();
        let field = &objects["quote.start"]["outputs"]["level"];
        if step == 1 {
            assert!(field.get("step").is_none());
        } else {
            assert_eq!(field["step"], step);
            assert_eq!(
                field["origin"],
                extra.get("origin").and_then(Value::as_i64).unwrap_or(0)
            );
            assert_eq!(objects["quote.fee"]["inputDomains"]["level"], *field);
        }
        let legal: Vec<_> = (first..=last).step_by(step as usize).collect();
        for n in first - 2..=last + 2 {
            let expected = legal.contains(&n);
            let input = json!({"level":n});
            let plan = &native.plan;
            assert_eq!(
                plan.validate_admission("quote", "counter-intake", &input)
                    .is_ok(),
                expected
            );
            assert_eq!(
                plan.parse_input("quote", input.to_string().as_bytes())
                    .is_ok(),
                expected
            );
            let result = serial::run(plan, "quote", &input, &Default::default());
            assert_eq!(result.is_ok(), expected, "{input}");
            if let Ok(run) = result {
                assert_eq!(
                    run.output["band"],
                    if n <= left { "lower" } else { "higher" }
                );
            }
        }
    }
}

#[test]
fn proof_reports_only_real_members_and_rechecks_changed_contracts() {
    let field = json!({"type":"integer","minimum":-1,"maximum":106,"step":15,"origin":0});
    let base = project(field.clone(), 45, 60);
    let original = load(base.path()).unwrap();
    for (lo, hi, code) in [(45, 61, "gap"), (60, 60, "overlap")] {
        let bad = project(field.clone(), lo, hi);
        let err = load(bad.path()).unwrap_err();
        assert!(err[0].code.ends_with(code), "{err:?}");
        let witness = err[0].counterexample.as_ref().unwrap();
        assert_eq!(witness["inputs"]["level"], 60);
    }
    // Predicates may change between two members without changing coverage.
    let other = project(field, 49, 55);
    assert!(load(other.path()).is_ok());
    let file = base.path().join("contracts/requests/quote.schema.json");
    let mut schema: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    schema["properties"]["level"]["step"] = json!(1);
    fs::write(&file, schema.to_string()).unwrap();
    let err = load(base.path()).unwrap_err();
    assert_eq!(
        err[0].counterexample.as_ref().unwrap()["inputs"]["level"],
        46
    );
    schema["properties"]["level"]["step"] = json!(30);
    fs::write(&file, schema.to_string()).unwrap();
    assert_ne!(
        load(base.path()).unwrap().digest().unwrap(),
        original.digest().unwrap()
    );
}

#[test]
fn invalid_step_origin_and_empty_domains_are_refused() {
    for bad in [
        json!({"step":0}),
        json!({"step":-2}),
        json!({"step":1.5}),
        json!({"step":null}),
        json!({"origin":0}),
        json!({"multipleOf":0}),
        json!({"multipleOf":15,"origin":5}),
        json!({"multipleOf":5,"step":5}),
        json!({"step":15,"origin":null}),
        json!({"step":15,"origin":5,"minimum":6,"maximum":7}),
        json!({"step":9007199254740992i64}),
        json!({"origin":-9007199254740992i64,"step":5}),
        json!({"type":"boolean","step":1}),
        json!({"minimum":null,"step":1}),
    ] {
        let mut p = json!({"type":"integer","minimum":0,"maximum":99});
        p.as_object_mut()
            .unwrap()
            .extend(bad.as_object().unwrap().clone());
        let invalid = project(p, 45, 46);
        assert!(load(invalid.path()).is_err(), "{bad}");
    }
}
