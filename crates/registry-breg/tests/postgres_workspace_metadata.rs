// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "support/pilot_acceptance_harness.rs"]
mod pilot_acceptance_harness;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use axum::http::{Method, StatusCode};
use pilot_acceptance_harness::{response_bytes, response_json, PilotHarness};
use registry_breg::mutation::parse_json_patch_document;
use serde_json::{json, Value};

fn operation<'a>(document: &'a Value, id: &str) -> &'a Value {
    document["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|operation| operation["id"] == id)
        .expect("authorized operation")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_workspace_metadata_mutation_and_replay_contract() {
    let harness = PilotHarness::start("asset-site-placement").await;
    let token = harness.token_with_scopes("asset-management", &[], &["asset:manage"]);
    let metadata_response = harness
        .send(Method::GET, "/v1/registry", Some(&token), &[], Vec::new())
        .await;
    assert_eq!(metadata_response.status(), StatusCode::OK);
    assert_eq!(metadata_response.headers()["cache-control"], "no-store");
    let metadata = response_json(metadata_response).await;
    assert_eq!(metadata["revision"], harness.registry.revision());
    let create = operation(&metadata, "records.asset-item.create");
    let patch = operation(&metadata, "records.asset-item.patch");
    let batch = operation(&metadata, "records.asset-item.batch");
    assert_eq!(
        create["createWritableFields"],
        json!(["asset-class", "asset-code", "label"])
    );
    assert_eq!(create["patchWritableFields"], json!([]));
    assert_eq!(patch["patchWritableFields"], create["createWritableFields"]);
    assert_eq!(patch["createWritableFields"], json!([]));
    assert_eq!(patch["request"]["patchPathPrefix"], "/data/");
    assert_eq!(patch["request"]["ifMatchRequired"], true);
    assert_eq!(patch["request"]["idempotencyKeyRequired"], true);
    assert_eq!(patch["request"]["mutationSemantics"], "direct");
    assert_eq!(
        patch["request"]["patchOperations"],
        json!(["add", "replace", "test"])
    );
    assert_eq!(batch["path"], "/v1/records/assets:batch");
    assert_eq!(
        batch["createWritableFields"],
        create["createWritableFields"]
    );
    assert_eq!(batch["patchWritableFields"], patch["patchWritableFields"]);
    assert_eq!(batch["request"]["body"], "batch");
    assert_eq!(batch["request"]["maximumItems"], 4);
    assert_eq!(batch["request"]["maximumBodyBytes"], 16384);
    assert_eq!(batch["request"]["allowCreate"], true);
    assert_eq!(batch["request"]["allowPatch"], true);
    assert_eq!(
        batch["request"]["schema"]["properties"]["items"]["maxItems"],
        batch["request"]["maximumItems"]
    );
    assert!(metadata["operations"]
        .as_array()
        .unwrap()
        .iter()
        .all(|op| op["id"] != "records.inspection-event.patch"));
    let placement = operation(&metadata, "records.asset-placement.patch");
    let end = placement["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["id"] == "valid-to")
        .unwrap();
    assert_eq!(end["apiName"], "validTo");
    assert_eq!(end["nullable"], true);
    assert_eq!(end["removable"], true);
    let nullable = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&end["schema"])
        .unwrap();
    assert!(nullable.is_valid(&Value::Null));
    assert!(nullable.is_valid(&json!("2026-08-31")));
    assert!(!nullable.is_valid(&json!(42)));
    let reference = &placement["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["id"] == "asset")
        .unwrap()["reference"];
    assert_eq!(reference["targetRecordType"], "asset-item");
    assert!(!reference["operations"].as_array().unwrap().is_empty());
    let openapi_response = harness
        .send(Method::GET, "/openapi.json", Some(&token), &[], Vec::new())
        .await;
    assert_eq!(openapi_response.headers()["cache-control"], "no-store");
    let openapi = response_json(openapi_response).await;
    let patch_schema = &openapi["paths"]["/v1/records/assets/{record_id}"]["patch"]["requestBody"]
        ["content"]["application/json-patch+json"]["schema"];
    assert_eq!(patch_schema, &patch["request"]["schema"]);
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(patch_schema)
        .unwrap();
    let placement_validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&placement["request"]["schema"])
        .unwrap();
    assert!(placement_validator.is_valid(&json!([{"op":"remove","path":"/data/validTo"}])));

    for (document, schema_accepts, parser_accepts) in [
        (
            json!([{"op":"add","path":"/data/label","value":"Value"}]),
            true,
            true,
        ),
        (
            json!([{"op":"replace","path":"/data/label","value":"Value"}]),
            true,
            true,
        ),
        (json!([{"op":"remove","path":"/data/label"}]), false, true),
        // The effective Patch schema requires at least one mutation.
        (
            json!([{"op":"test","path":"/data/label","value":"Value"}]),
            false,
            true,
        ),
        (
            json!([
                {"op":"test","path":"/data/label","value":"Value"},
                {"op":"replace","path":"/data/label","value":"Revised"}
            ]),
            true,
            true,
        ),
        (
            json!([{"op":"move","path":"/data/label","from":"/data/assetCode"}]),
            false,
            false,
        ),
        (
            json!([{"op":"copy","path":"/data/label","from":"/data/assetCode"}]),
            false,
            false,
        ),
        (
            json!([{"op":"remove","path":"/data/label","value":null}]),
            false,
            false,
        ),
        (json!([{"op":"replace","path":"/data/label"}]), false, false),
        (
            json!([{"op":"add","path":"/data/label","value":null,"extra":true}]),
            false,
            false,
        ),
        (json!([]), false, false),
    ] {
        assert_eq!(
            validator.is_valid(&document),
            schema_accepts,
            "unexpected effective Patch schema result: {document}"
        );
        assert_eq!(
            parse_json_patch_document(document.clone()).is_ok(),
            parser_accepts,
            "unexpected JSON Patch parser result: {document}"
        );
    }
    let planner_token = harness.token_with_scopes("site-planning", &[], &["asset:plan"]);
    let planner = response_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=site-planner",
                Some(&planner_token),
                &[],
                Vec::new(),
            )
            .await,
    )
    .await;
    assert_eq!(planner["revision"], metadata["revision"]);
    assert!(planner["operations"]
        .as_array()
        .unwrap()
        .iter()
        .all(|op| op["accessProfile"] == "site-planner"));
    assert!(planner["operations"].as_array().unwrap().iter().all(|op| {
        ![
            "records.asset-item.create",
            "records.asset-item.patch",
            "records.inspection-event.create",
        ]
        .contains(&op["id"].as_str().unwrap())
    }));
    let planner_rendered = planner.to_string();
    for hidden in [
        "asset-class",
        "assetClass",
        "inspection-event",
        "inspection-result",
    ] {
        assert!(
            !planner_rendered.contains(hidden),
            "planner metadata leaked {hidden}"
        );
    }
    assert_eq!(
        operation(&planner, "records.asset-placement.patch")["patchWritableFields"],
        json!(["asset", "site", "valid-from", "valid-to"])
    );
    let body = json!({"data":{"assetCode":"META-001","label":"Metadata contract asset","assetClass":"equipment"}});
    assert!(jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&create["request"]["schema"])
        .unwrap()
        .is_valid(&body));
    let created = harness
        .send_json(
            Method::POST,
            "/v1/records/assets",
            Some(&token),
            Some("workspace-meta-create"),
            body.clone(),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(created.headers()["cache-control"], "no-store");
    let etag = created.headers()["etag"].to_str().unwrap().to_owned();
    let location = created.headers()["location"].to_str().unwrap().to_owned();
    let bytes = response_bytes(created).await;
    let replay = harness
        .send_json(
            Method::POST,
            "/v1/records/assets",
            Some(&token),
            Some("workspace-meta-create"),
            body,
        )
        .await;
    assert_eq!(replay.status(), StatusCode::CREATED);
    assert_eq!(replay.headers()["cache-control"], "no-store");
    assert_eq!(replay.headers()["etag"], etag);
    assert_eq!(replay.headers()["location"], location);
    assert_eq!(response_bytes(replay).await, bytes);
    let detail = harness
        .send(Method::GET, &location, Some(&token), &[], Vec::new())
        .await;
    assert_eq!(detail.status(), StatusCode::OK);
    assert_eq!(detail.headers()["cache-control"], "no-store");
    assert_eq!(detail.headers()["etag"], etag);
    let patch_body =
        serde_json::to_vec(&json!([{"op":"replace","path":"/data/label","value":"Revised label"}]))
            .unwrap();
    let headers = [
        ("content-type", "application/json-patch+json"),
        ("idempotency-key", "workspace-meta-patch"),
        ("if-match", etag.as_str()),
    ];
    let patched = harness
        .send(
            Method::PATCH,
            &location,
            Some(&token),
            &headers,
            patch_body.clone(),
        )
        .await;
    assert_eq!(patched.status(), StatusCode::OK);
    assert_eq!(patched.headers()["cache-control"], "no-store");
    let patch_etag = patched.headers()["etag"].to_str().unwrap().to_owned();
    let patched_bytes = response_bytes(patched).await;
    let replay = harness
        .send(
            Method::PATCH,
            &location,
            Some(&token),
            &headers,
            patch_body.clone(),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(replay.headers()["cache-control"], "no-store");
    assert_eq!(replay.headers()["etag"], patch_etag);
    assert_eq!(response_bytes(replay).await, patched_bytes);
    let stale = harness
        .send(
            Method::PATCH,
            &location,
            Some(&token),
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "workspace-meta-stale"),
                ("if-match", etag.as_str()),
            ],
            patch_body,
        )
        .await;
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(stale.headers()["cache-control"], "no-store");
    assert!(stale.headers().contains_key("traceparent"));
    let refused = harness
        .send(
            Method::GET,
            "/v1/registry",
            Some("invalid-bearer"),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(refused.headers()["cache-control"], "no-store");
    harness.finish().await;
}
