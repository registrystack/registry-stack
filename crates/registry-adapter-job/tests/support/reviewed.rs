// SPDX-License-Identifier: Apache-2.0

use super::job_fixture::JobFixture;
use registry_adapter_core::{generate, AdapterMapping};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::fs;

pub fn row() -> Value {
    json!({"id":"one","contacts":[{"id":"2","role":"home","zone":"A","hidden":"omit"},
         {"id":"1","role":"home","zone":"A","hidden":"omit"}],
         "zones":[{"id":"A","label":"North","internal":"omit"}]})
}

pub async fn fixture(mode: &str) -> JobFixture {
    fixture_with_rows(mode, vec![row()]).await
}

pub async fn fixture_with_rows(mode: &str, rows: Vec<Value>) -> JobFixture {
    let fixture = JobFixture::start_direct_breg(
        vec![(200, json!({"data":rows,"nextCursor":null}))],
        "http://127.0.0.1:1",
        "http://127.0.0.1:1/token",
    )
    .await;
    let original =
        registry_adapter_engine::job::compile_job(&fixture.pack, &fixture.job, &fixture.runtime)
            .unwrap();
    let mut job = serde_json::to_value(original.job).unwrap();
    let directory = fixture.job.parent().unwrap().join("mappings");
    let schema = json!({
        "$id":"https://fiction.example/schemas/contacts/1/schema.json",
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "type":"object","required":["contacts"],"additionalProperties":false,
        "properties":{"contacts":{"type":"array","maxItems":100,"items":{
            "type":"object","additionalProperties":false,"required":["id","category","area"],
            "properties":{"id":{"type":"string"},"category":{"type":"string"},"area":{"type":"string"}}
        }}}
    });
    let model:AdapterMapping = serde_json::from_value(json!({
        "apiVersion":"id.registrystack.org/formats/adapter/mapping/v1alpha1","kind":"AdapterMapping",
        "mapping":{"id":"contacts","target":"ingestion","ingestionMode":mode,
            "targetSchema":"target.json","script":"direct-breg.rhai","entrypoint":"map_contacts"},
        "joins":[{"from":"contacts","with":"zones","as":"district","type":"inner",
            "cardinality":"many-to-one","requireAll":"left","on":[{"left":"zone","right":"id"}]}],
        "assignments":[{"target":"contacts","each":{"from":"contacts","uniqueBy":"id",
            "assignments":[{"target":"id","from":"id"},{"target":"category","from":"role","codeMap":"roles"},
                {"target":"area","from":"district.label"}]}}]
    })).unwrap();
    let model_bytes = serde_json::to_vec(&model).unwrap();
    let script = generate(
        &model,
        &schema,
        "contacts.mapping.yaml",
        &sha256_uri(&model_bytes),
    )
    .unwrap();
    let schema = serde_json::to_vec(&schema).unwrap();
    fs::write(directory.join("target.json"), &schema).unwrap();
    fs::write(directory.join("contacts.mapping.yaml"), &model_bytes).unwrap();
    fs::write(directory.join("direct-breg.rhai"), &script).unwrap();
    job["destination"]["mode"] = json!(mode);
    job["destination"]["mapping"] = json!({
        "file":"mappings/direct-breg.rhai","digest":sha256_uri(script.as_bytes()),"entrypoint":"map_contacts",
        "model":{"file":"mappings/contacts.mapping.yaml","digest":sha256_uri(&model_bytes)},
        "schema":{"file":"mappings/target.json","digest":sha256_uri(&schema)}
    });
    job["projection"]["fields"] = json!([
        "contacts[].id",
        "contacts[].zone",
        "contacts[].role",
        "zones[].id",
        "zones[].label"
    ]);
    fs::write(&fixture.job, serde_json::to_vec(&job).unwrap()).unwrap();
    replace_pack(&fixture, |p| {
        format!("{p}\ncodeMaps:\n  - id: roles\n    entries: {{home: H, work: W}}\n")
    });
    fixture
}

pub fn replace_pack(fixture: &JobFixture, edit: impl FnOnce(&str) -> String) {
    let pack = fs::read_to_string(&fixture.pack).unwrap();
    let next = edit(&pack);
    let old = sha256_uri(pack.as_bytes());
    let new = sha256_uri(next.as_bytes());
    fs::write(&fixture.pack, next).unwrap();
    for file in [
        fixture.job.clone(),
        fixture.pack.with_file_name("project.yaml"),
    ] {
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.contains(&old));
        fs::write(file, text.replace(&old, &new)).unwrap();
    }
}
