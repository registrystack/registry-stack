// SPDX-License-Identifier: Apache-2.0
//! Reads and writes the sealed column `sent` with the key of `Store::connect`.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use registry_platform_crypto::sealed_value::{open, seal, Context};
use serde_json::{json, Value};
use tokio_postgres::Client;
use uuid::Uuid;

const KEY: [u8; 32] = [0x11; 32];

fn in_scope<T>(namespace: &str, run: Uuid, step: &str, act: impl FnOnce(&Context<'_>) -> T) -> T {
    act(&Context {
        domain: "registry-coordinator/state/v1",
        scope: &[namespace, &run.to_string(), "sent", step],
        key_version: 1,
    })
}

/// The record of a step, or nothing when the step was never sent.
pub async fn sent_record(client: &Client, namespace: &str, run: Uuid, step: &str) -> Option<Value> {
    let query = format!("SELECT sent FROM {namespace}.jobs WHERE run_id=$1 AND step=$2");
    let row = client.query_one(&query, &[&run, &step]).await.unwrap();
    let sealed = row.get::<_, Option<Value>>(0)?;
    let envelope = STANDARD
        .decode(sealed["sealedCoordinatorV1"].as_str().unwrap())
        .unwrap();
    let bytes = in_scope(namespace, run, step, |context| {
        open(&KEY, context, &envelope).unwrap()
    });
    Some(serde_json::from_slice(&bytes).unwrap())
}

pub async fn replace_sent_record(
    client: &Client,
    namespace: &str,
    run: Uuid,
    step: &str,
    record: &Value,
) {
    let bytes = serde_json::to_vec(record).unwrap();
    let envelope = in_scope(namespace, run, step, |context| {
        seal(&KEY, context, &bytes).unwrap()
    });
    let sealed = json!({"sealedCoordinatorV1": STANDARD.encode(envelope)});
    let update = format!("UPDATE {namespace}.jobs SET sent=$3 WHERE run_id=$1 AND step=$2");
    let changed = client.execute(&update, &[&run, &step, &sealed]).await;
    assert_eq!(changed.unwrap(), 1);
}
