// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use registry_adapter_core::{
    generate, AdapterMapping, BindingTransform, CodeMap, ProjectSchema, ProjectScript,
};
use registry_adapter_engine::{
    artifacts::ProjectArtifactBytes,
    project_transform::{CompiledProjectTransform, ProjectTransformError},
    scripts::CodeMaps,
};
use registry_platform_config::sha256_uri;
use serde_json::json;

const MODEL: &str = r#"apiVersion: id.registrystack.org/formats/adapter/mapping/v1alpha1
kind: AdapterMapping
mapping:
  id: title
  target: consultation
  targetSchema: schemas/title.json
  script: scripts/title.rhai
  entrypoint: project
assignments:
  - { target: role, from: role, codeMap: roles }
"#;

#[test]
fn model_pin_script_entrypoint_schema_and_tables_form_one_projection() {
    let model = registry_platform_yaml::Reader::new("title.mapping.yaml")
        .decode::<AdapterMapping>(
            MODEL.as_bytes(),
            &registry_platform_yaml::Expect::one(&registry_adapter_core::ADAPTER_MAPPING_FORMAT),
        )
        .unwrap()
        .value;
    let schema = json!({
        "$id":"https://demo.example/role/1/target.json","type":"object","additionalProperties":false,
        "properties":{"role":{"type":"string"},"count":{"type":"integer", "maximum":u64::MAX - 1}},
        "required":["role"]
    });
    let bytes = serde_json::to_vec(&schema).unwrap();
    let digest = sha256_uri(&serde_json::to_vec(&model).unwrap());
    let script = generate(&model, &schema, "../title.mapping.yaml", &digest).unwrap();
    let pin: ProjectScript = serde_json::from_value(json!({
        "id":"script","file":"models/scripts/title.rhai","digest":sha256_uri(script.as_bytes()),
        "mapping":{"file":"models/title.mapping.yaml","digest":sha256_uri(MODEL.as_bytes())}
    }))
    .unwrap();
    let schema: ProjectSchema = serde_json::from_value(
        json!({"id":"title","file":"models/schemas/title.json","digest":sha256_uri(&bytes)}),
    )
    .unwrap();
    let mut files = ProjectArtifactBytes::new([
        (pin.file.clone(), script.as_bytes().to_vec()),
        (
            "models/title.mapping.yaml".into(),
            MODEL.as_bytes().to_vec(),
        ),
        (schema.file.clone(), bytes),
    ]);
    let table = |out: &str| -> CodeMap {
        serde_json::from_value(json!({"id":"roles","entries":{"student":out}})).unwrap()
    };
    let binding = BindingTransform {
        script: pin.id.clone(),
        entrypoint: "project".into(),
    };
    let compile = |pin: &ProjectScript,
                   binding: &BindingTransform,
                   files: &ProjectArtifactBytes,
                   table: CodeMap| {
        CompiledProjectTransform::compile_consultation_parts(pin, binding, &schema, files, &[table])
    };
    let p = compile(&pin, &binding, &files, table("P")).unwrap();
    assert_eq!(
        p.schema().as_value()["properties"]["count"]["maximum"].as_u64(),
        Some(u64::MAX - 1)
    );
    assert!(p
        .schema()
        .validates(&json!({"role":"P","count":u64::MAX-1})));
    assert!(!p.schema().validates(&json!({"role":"P","count":u64::MAX})));
    let q = compile(&pin, &binding, &files, table("Q")).unwrap();
    assert_ne!(p.closure_digest(), q.closure_digest());
    let until = Instant::now() + Duration::from_secs(2);
    let other = std::sync::Arc::new(std::collections::BTreeMap::from([(
        "roles".into(),
        table("Q"),
    )]));
    assert_eq!(
        p.apply(&other, &json!({"role":"student"}), until).unwrap(),
        json!({"role":"P"})
    );
    assert_eq!(
        q.apply(&CodeMaps::default(), &json!({"role":"student"}), until)
            .unwrap(),
        json!({"role":"Q"})
    );
    assert_eq!(
        p.apply(&other, &json!({"role":"Student"}), until),
        Err(ProjectTransformError::Failed)
    );
    assert_eq!(
        p.apply(&other, &json!({"role":"student"}), Instant::now()),
        Err(ProjectTransformError::Budget)
    );
    let mut wrong = binding.clone();
    wrong.entrypoint = "other".into();
    assert!(compile(&pin, &wrong, &files, table("P")).is_err());
    let mut naked = pin.clone();
    naked.mapping = None;
    assert!(compile(&naked, &binding, &files, table("P")).is_err());
    // A bare call is a statement node in Rhai. A user-defined helper
    // with the same name is still a valid legacy script.
    for (source, ok) in [
        ("fn project(source) { mapping_bound(source) }", false),
        ("fn project(source) { source.mapping_bound() }", false),
        (
            "fn project(source) { source.mapping_bound(); source }",
            false,
        ),
        (
            "fn project(source) { /* source.mapping_bound() */ source }",
            true,
        ),
        (
            "fn project(source) { mapping_bound(source); source }",
            false,
        ),
        (
            "fn mapping_bound(row) { row } fn project(source) { mapping_bound(source) }",
            true,
        ),
    ] {
        let mut plain = naked.clone();
        plain.digest = registry_platform_yaml::Digest::new(sha256_uri(source.as_bytes())).unwrap();
        files.insert(pin.file.clone(), source.as_bytes());
        assert_eq!(
            compile(&plain, &binding, &files, table("P")).is_ok(),
            ok,
            "{source}"
        );
    }
    files.insert(pin.file.clone(), script.as_bytes());
    let mut moved = pin.clone();
    moved.mapping.as_mut().unwrap().file = "elsewhere/title.mapping.yaml".to_owned();
    files.insert("elsewhere/title.mapping.yaml", MODEL);
    assert!(compile(&moved, &binding, &files, table("P")).is_err());
    let stripped = script.lines().skip(3).collect::<Vec<_>>().join("\n");
    files.insert(pin.file.clone(), stripped.as_bytes());
    let mut repinned = pin;
    repinned.digest = registry_platform_yaml::Digest::new(sha256_uri(stripped.as_bytes())).unwrap();
    assert!(compile(&repinned, &binding, &files, table("P")).is_err());
}
