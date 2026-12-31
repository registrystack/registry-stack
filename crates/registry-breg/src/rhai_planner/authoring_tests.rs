// SPDX-License-Identifier: Apache-2.0
use super::authoring::{analyze, Context, Kind};

const SOURCE: &str =
    include_str!("../../../../products/breg/examples/facility/plans/correct-address.rhai");

fn context() -> Context<'static> {
    Context {
        entrypoint: "plan",
        effects: &["facility-address"],
        refusals: &["invalid-postal-code"],
        timezone: None,
        evidence: false,
    }
}

#[test]
fn address_literals_retain_original_offsets_and_different_owners() {
    let source = SOURCE
        .replace("let postal_code", "/* 📦 */ let postal_code")
        .replace('\n', "\r\n");
    let report = analyze(&source, &context());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(!report.partial);
    let mut postal = Vec::new();
    for item in report.literals {
        assert_eq!(&source[item.range], item.key);
        if item.key == "postal-code" {
            postal.push(item.kind);
        }
    }
    assert_eq!(
        postal,
        [
            Kind::Input,
            Kind::RefusalField,
            Kind::Field("facility-address".to_owned())
        ]
    );
}

#[test]
fn analysis_compiles_but_never_evaluates_statements_or_calls() {
    let source = r#"
        throw "top level";
        fn helper(ctx) { ctx.inputs["fake"] }
        fn plan(ctx) {
            throw "first statement";
            let x = ctx.inputs["city"];
            #{ effects: [#{id: "facility-address", set: #{"city":x}}] }
        }"#;
    let report = analyze(source, &context());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.literals.len(), 3);
    assert_eq!(report.literals[0].key, "city");
    assert!(report.helpers.contains(&"join".to_owned()));
    for name in [
        "sleep",
        "timestamp",
        "today",
        "derive",
        "transform",
        "evidence::resolve",
    ] {
        assert!(!report.helpers.iter().any(|helper| helper == name));
    }
    for name in ["eval", "import", "export", "print", "debug", "curry"] {
        assert!(report.disabled_symbols.contains(&name));
    }
    let mut ctx = context();
    ctx.timezone = Some("UTC");
    ctx.evidence = true;
    let enabled = analyze(source, &ctx);
    for name in ["today", "evidence::resolve"] {
        assert!(enabled.helpers.iter().any(|helper| helper == name));
    }
}

#[test]
fn only_direct_accesses_on_the_entry_parameter_and_direct_results_resolve() {
    for body in [
        r#"let ctx=#{}; ctx.inputs["city"]"#,
        r#"ctx = #{}; ctx.inputs["city"]"#,
        r#"ctx.inputs["ci" + "ty"]"#,
        r#"let key = "city"; ctx.inputs[key]"#,
        r#"let alias=ctx; alias.inputs["city"]"#,
        r#"let x = #{effects:[#{id:"facility-address"}]}; x"#,
        r#"#{effects:[#{id:name, set:#{city:x}}]}"#,
    ] {
        let report = analyze(&format!("fn plan(ctx) {{ {body} }}"), &context());
        assert!(
            report.partial && report.literals.is_empty(),
            "{body}: {report:?}"
        );
    }
    let report = analyze(
        r#"fn plan(a) { let x = a.inputs.city; #{ effects:[#{id:"facility-address", clear:["city"]}] } }"#,
        &context(),
    );
    assert_eq!(report.literals.len(), 3, "{report:?}");
}

#[test]
fn compile_findings_follow_the_owners_restrictions_without_source_values() {
    for (body, code) in [
        (
            r#"#{refusal:#{code:"secret-text"}}"#,
            "breg.action.plan-literal-refusal-undeclared",
        ),
        (
            r#"#{effects:[#{id:"secret-text"}]}"#,
            "breg.action.plan-literal-effect-undeclared",
        ),
        (r#"sleep(5)"#, "breg.action.plan-unavailable"),
        (
            r#"evidence::resolve("secret-text",#{})"#,
            "breg.action.handler-helper-contract",
        ),
        (r#"print("secret-text")"#, "breg.action.handler-parse"),
        ("today()", "breg.timezone.required"),
    ] {
        let report = analyze(&format!("fn plan(ctx) {{ {body} }}"), &context());
        assert!(
            report.findings.iter().any(|f| f.code == code),
            "{body}: {report:?}"
        );
        assert!(!format!("{:?}", report.findings).contains("secret-text"));
    }
    assert_eq!(
        analyze("fn transform(input) {}", &context()).findings[0].code,
        "breg.action.handler-entrypoint"
    );
    assert_eq!(
        analyze(&" ".repeat(super::MAXIMUM_SOURCE_BYTES + 1), &context()).findings[0].code,
        "breg.action.handler-source-bound"
    );
}

const PROJECT: &str = include_str!("../../../../products/breg/examples/facility/registry.yaml");

#[test]
fn callers_select_only_bound_inputs_and_each_slots_declared_target_fields() {
    use super::authoring::bindings;
    let project = PROJECT.replace(
        "inputs: [facility, address-line, city, postal-code]",
        "inputs: [facility, postal-code]",
    )
        .replace("fields: [address-line, city, postal-code]\n      refusals:","fields: [postal-code]\n        - id: second-slot\n          target: {recordType: facility}\n          operation: create\n          fields: [city]\n      refusals:");
    let calls = bindings(&project, &Default::default()).unwrap();
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    let names = |kind| {
        call.declarations
            .iter()
            .filter(|d| d.kind == kind)
            .map(|d| d.key.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(Kind::Input), ["facility", "postal-code"]);
    assert_eq!(names(Kind::Effect), ["facility-address", "second-slot"]);
    assert_eq!(
        names(Kind::Field("facility-address".into())),
        ["postal-code"]
    );
    assert_eq!(names(Kind::Field("second-slot".into())), ["city"]);
    assert_eq!(names(Kind::Refusal), ["invalid-postal-code"]);
    let field = call
        .declarations
        .iter()
        .find(|d| matches!(d.kind, Kind::Field(_)) && d.key == "postal-code")
        .unwrap();
    assert_eq!(field.container, "facility");
    assert!(field.pointer.starts_with("/recordTypes/facility/fields/"));
    let input = call
        .declarations
        .iter()
        .find(|d| d.kind == Kind::Input && d.key == "postal-code")
        .unwrap();
    assert_eq!(input.container, "correct-address");
    assert!(input
        .pointer
        .starts_with("/actions/correct-address/inputs/"));
}

#[test]
fn plans_belong_to_the_declaring_module_and_must_not_escape_or_bind_by_filename() {
    use super::authoring::bindings;
    let start = PROJECT.find("actionPlans:").unwrap();
    let end = PROJECT.find("\nactions:").unwrap();
    let module = format!("apiVersion: id.registrystack.org/formats/breg/module/v1\nkind: BRegModule\nid: plans\nversion: 0.1.0\n{}", &PROJECT[start..end]);
    let root = PROJECT.replace(&PROJECT[start..end], "modules: {plans: {version: 0.1.0}}\n");
    assert!(bindings(&root, &Default::default()).is_err());
    let modules = [("plans".into(), module)].into();
    let calls = bindings(&root, &modules).unwrap();
    assert_eq!(calls[0].script, "modules/plans/plans/correct-address.rhai");
    assert!(calls[0].declarations.iter().all(|d| d.module.is_none()));
    for path in [
        "../plan.rhai",
        "/plan.rhai",
        "bad\\plan.rhai",
        "fake.txt",
        "a//plan.rhai",
    ] {
        let root = PROJECT.replace("plans/correct-address.rhai", path);
        assert!(bindings(&root, &Default::default()).is_err(), "{path}");
    }
    let unrelated = PROJECT.replace("actionPlan: correct-address-plan", "actionPlan: another");
    assert!(bindings(&unrelated, &Default::default()).is_err());
}

#[test]
fn patch_targets_require_a_reference_and_exclude_generated_identifier_scopes() {
    use super::authoring::bindings;
    let optional = PROJECT.replace(
        "target: facility\n        required: true",
        "target: facility\n        required: false",
    );
    let generated = PROJECT.replacen(
        "apiName: facilityCode",
        "apiName: facilityCode\n        generate: {type: sequence, minimumDigits: 5, scope: [city]}",1,
    );
    for project in [&generated, &optional] {
        assert!(bindings(project, &Default::default()).is_err());
    }
    let independent = generated.replace("scope: [city]", "scope: [jurisdiction]");
    assert_eq!(
        bindings(&independent, &Default::default()).unwrap().len(),
        1
    );
}
