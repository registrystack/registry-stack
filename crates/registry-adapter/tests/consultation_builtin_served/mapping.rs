// SPDX-License-Identifier: Apache-2.0

//! Exercise generated, model-bound project scripts through the served facade.

use super::served_harness::AuditSink;
use super::{copy_tree, digest_of, header, Response, Served, UpstreamDouble};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

const PUPIL: &str = "/govstack/registries/v1/collections/pupils/records/U1";
const NO_CREDENTIAL: &str = "      type: none\n";
const PRIVATE: &str = "PRIVATE-FIELD-CANARY";

fn pupils() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/adapter/examples/pupil-consultation")
}

fn pupil_reply(key: &str, role: &str) -> Response {
    let mut pupil: Value =
        serde_json::from_slice(&fs::read(pupils().join("preview/good.json")).unwrap()).unwrap();
    pupil["comment"] = json!(PRIVATE);
    pupil["role"] = json!(role);
    Response::json(
        200,
        &json!({"items":[{"key":key,"value":pupil}]}).to_string(),
    )
}

async fn serve_pupils(upstream: &UpstreamDouble, dir: &Path) -> Served {
    Served::start_without_database(
        &upstream.url(""),
        dir,
        &dir.join("pack.yaml"),
        "school",
        NO_CREDENTIAL,
    )
    .await
}

fn exact_pupil(served: &Served, role: &str) {
    let (status, head, body) = served.get(PUPIL, Some(&served.token("records.read")));
    assert_eq!(status, 200, "{body}");
    assert_eq!(header(&head, "cache-control"), Some("no-store"));
    assert_eq!(header(&head, "content-type"), Some("application/json"));
    assert_eq!(
        body,
        json!({"recordId":"U1","data":{"localId":"L-02","number":"0007","role":role}})
    );
    assert!(!head.contains(PRIVATE));
}

fn refused((status, head, body): (u16, String, Value), expected: u16, problem: &str) {
    assert_eq!(status, expected, "{body}");
    assert_eq!(body["status"], expected);
    assert_eq!(
        body["type"],
        format!("https://govstack.global/problems/digital-registries/{problem}")
    );
    for key in [
        "recordId",
        "data",
        "items",
        "pageInfo",
        "nextCursor",
        "cursor",
    ] {
        assert!(body.get(key).is_none());
    }
    assert_eq!(header(&head, "cache-control"), Some("no-store"));
    assert_eq!(
        header(&head, "content-type"),
        Some("application/problem+json")
    );
    assert!(header(&head, "link").is_none());
    for canary in [
        PRIVATE,
        "L-02",
        "Student",
        "\"0007\"",
        "\"U2\"",
        "FIRST-CHILD-CANARY",
        "LAST-CHILD-CANARY",
    ] {
        assert!(!body.to_string().contains(canary));
        assert!(!head.contains(canary));
    }
}

#[tokio::test]
async fn pupil_retrieve_checks_the_requested_key_and_role_before_disclosure() {
    let upstream = UpstreamDouble::start();
    upstream.respond_with(vec![
        pupil_reply("U1", "student"),
        pupil_reply("U2", "student"),
        pupil_reply("U1", "Student"),
    ]);
    let served = serve_pupils(&upstream, &pupils()).await;
    exact_pupil(&served, "P");
    let token = served.token("records.read");
    refused(served.get(PUPIL, Some(&token)), 502, "bad-gateway");
    refused(served.get(PUPIL, Some(&token)), 500, "internal-error");
    assert_eq!(upstream.request_count(), 3);
    for request in upstream.requests() {
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "/pupils/U1");
        assert!(request.header("authorization").is_none());
    }
    assert!(!served.journal_text().await.contains(PRIVATE));
    assert!(!served.stop_and_read_stderr().contains(PRIVATE));
}

fn repin(dir: &Path, old: &[u8], new: &[u8]) {
    let project = dir.join("project.yaml");
    let document = fs::read_to_string(&project).unwrap();
    let prior = digest_of(old);
    assert_eq!(document.matches(&prior).count(), 1);
    fs::write(project, document.replace(&prior, &digest_of(new))).unwrap();
}

#[tokio::test]
async fn pupil_table_changes_require_a_new_pack_pin_and_a_new_served_snapshot() {
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    copy_tree(&pupils(), dir);
    // Allow either reviewed code so only the changed table can affect output.
    let schema = dir.join("schemas/pupil.schema.json");
    let old = fs::read(&schema).unwrap();
    let mut expanded: Value = serde_json::from_slice(&old).unwrap();
    expanded["properties"]["role"]["enum"] = json!(["P", "L"]);
    let new = serde_json::to_vec(&expanded).unwrap();
    fs::write(schema, &new).unwrap();
    repin(dir, &old, &new);
    let upstream = UpstreamDouble::start();
    upstream.respond_with(vec![
        pupil_reply("U1", "student"),
        pupil_reply("U1", "student"),
    ]);
    let original = serve_pupils(&upstream, dir).await;
    let pack = dir.join("pack.yaml");
    let old = fs::read_to_string(&pack).unwrap();
    let new = old.replace("student: P", "student: L");
    assert_ne!(old, new);
    fs::write(&pack, &new).unwrap();
    let mut stale = Served::spawn_stateless(
        &upstream.url(""),
        dir,
        &pack,
        "school",
        NO_CREDENTIAL,
        AuditSink::File,
    )
    .await;
    let refusal = stale.await_refusal();
    assert!(
        refusal.contains("adapter.project.pin-digest-mismatch"),
        "{refusal}"
    );
    assert_eq!(upstream.request_count(), 0);
    repin(dir, old.as_bytes(), new.as_bytes());
    let updated = serve_pupils(&upstream, dir).await;
    exact_pupil(&original, "P");
    exact_pupil(&updated, "L");
    assert_eq!(upstream.request_count(), 2);
}

/// Keep DHIS2 acquisition and continuation handling intact. Replace only
/// the public view in a scratch copy with a generated projection of children.
fn with_attribute_list(dir: &Path) {
    copy_tree(&super::project(), dir);
    let model: registry_adapter_core::AdapterMapping = serde_json::from_value(json!({
        "apiVersion":"id.registrystack.org/formats/adapter/mapping/v1alpha1",
        "kind":"AdapterMapping",
        "mapping":{
            "id":"person-public","target":"consultation",
            "targetSchema":"schemas/person-public.schema.json",
            "script":"scripts/person-public.rhai","entrypoint":"project_person_public"
        },
        "assignments":[{"target":"attributes","each":{
            "from":"attributes","uniqueBy":"attribute",
            "assignments":[{"target":"id","from":"attribute"}]
        }}]
    }))
    .unwrap();
    let schema = json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "$id":"https://registry.example/schemas/person-public/1/schema.json",
        "type":"object","required":["attributes"],"additionalProperties":false,
        "properties":{"attributes":{"type":"array","maxItems":2,"items":{
            "type":"object","properties":{"id":{"type":"string","maxLength":64}},
            "required":["id"],"additionalProperties":false
        }}}
    });
    let model_bytes = serde_json::to_vec(&model).unwrap();
    let file = "person-public.mapping.yaml";
    fs::write(dir.join(file), &model_bytes).unwrap();
    let digest = digest_of(&model_bytes);
    let generated =
        registry_adapter_core::generate(&model, &schema, &format!("../{file}"), &digest).unwrap();
    super::replace_public_projection(dir, &generated);
    let schema_file = dir.join(&model.mapping.target_schema);
    let schema_bytes = serde_json::to_vec(&schema).unwrap();
    repin(dir, &fs::read(&schema_file).unwrap(), &schema_bytes);
    fs::write(schema_file, schema_bytes).unwrap();
    let project = dir.join("project.yaml");
    let document = fs::read_to_string(&project).unwrap();
    let pin = digest_of(generated.as_bytes());
    assert_eq!(document.matches(&pin).count(), 1);
    fs::write(
        project,
        document.replace(
            &pin,
            &format!("{pin}\n      mapping:\n        file: {file}\n        digest: {digest}"),
        ),
    )
    .unwrap();
}

#[tokio::test]
async fn invalid_final_child_withholds_the_whole_page_and_its_continuation() {
    let scratch = tempfile::tempdir().unwrap();
    with_attribute_list(scratch.path());
    let mut page = super::source_page_with_private_canary();
    let entities = page["trackedEntities"].as_array_mut().unwrap();
    assert_eq!(entities.len(), 5);
    for entity in entities.iter_mut() {
        entity["attributes"] = json!([
            {"attribute":"FIRST-CHILD-CANARY","value":PRIVATE},
            {"attribute":"LAST-CHILD-CANARY","value":PRIVATE}
        ]);
    }
    let good = Response::json(200, &page.to_string());
    // The last child alone now violates uniqueBy. Both IDs fit the schema.
    page["trackedEntities"][4]["attributes"][1]["attribute"] = json!("FIRST-CHILD-CANARY");
    let upstream = UpstreamDouble::start();
    upstream.respond_with(vec![good, Response::json(200, &page.to_string())]);
    let served = Served::start_with_project(&upstream.url(""), scratch.path()).await;
    let token = served.token("records.read");
    let path = "/govstack/registries/v1/collections/people/records?pageSize=5";
    let (status, _, body) = served.get(path, Some(&token));
    assert_eq!(status, 200, "{body}");
    let expected: Vec<_> = page["trackedEntities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entity| {
            json!({
                "recordId":entity["trackedEntity"],
                "data":{"attributes":[{"id":"FIRST-CHILD-CANARY"},{"id":"LAST-CHILD-CANARY"}]}
            })
        })
        .collect();
    assert_eq!(body["items"], json!(expected));
    assert!(body["pageInfo"]["nextCursor"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(!body.to_string().contains(PRIVATE));
    refused(served.get(path, Some(&token)), 500, "internal-error");
    assert_eq!(upstream.request_count(), 2);
    let journal = served.journal_text().await;
    let stderr = served.stop_and_read_stderr();
    for canary in [PRIVATE, "FIRST-CHILD-CANARY", "LAST-CHILD-CANARY"] {
        assert!(!journal.contains(canary));
        assert!(!stderr.contains(canary));
    }
}
