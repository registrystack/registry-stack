// SPDX-License-Identifier: Apache-2.0

//! Canonical Batch Record positions and the retained ingestion receipt reader.

use serde_json::Value;
#[cfg(feature = "runtime")]
use serde_json::{json, Map};
use uuid::Uuid;

#[cfg(feature = "runtime")]
pub(crate) fn record(id: &str, revision: i64, data: Map<String, Value>) -> Value {
    json!({"recordId": id, "revisionId": revision.to_string(), "domainData": data})
}

pub(crate) fn results(batch: &Value) -> Option<&[Value]> {
    let results = batch.get("results")?.as_array()?;
    (1..=usize::from(crate::compiler::MAX_BATCH_ITEMS))
        .contains(&results.len())
        .then_some(results)
}

pub(crate) fn position(item: &Value) -> Option<(Uuid, i64)> {
    let record = item.get("record")?.as_object()?;
    if record.len() != 3 || !record.get("domainData")?.is_object() {
        return None;
    }
    Some((
        canonical_id(record.get("recordId")?)?,
        canonical_revision(record.get("revisionId")?)?,
    ))
}

fn canonical_id(value: &Value) -> Option<Uuid> {
    let value = value.as_str()?;
    Uuid::parse_str(value)
        .ok()
        .filter(|id| id.to_string() == value)
}

fn canonical_revision(value: &Value) -> Option<i64> {
    let value = value.as_str()?;
    value
        .parse::<i64>()
        .ok()
        .filter(|revision| *revision > 0 && revision.to_string() == value)
}

#[cfg(feature = "runtime")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Generation {
    Numeric,
    Flat,
    Nested,
}

#[cfg(feature = "runtime")]
fn generation(item: &Value) -> Option<Generation> {
    let object = item.as_object()?;
    if !matches!(object.get("operation")?.as_str()?, "create" | "patch")
        || !crate::mutation::valid_strong_etag(object.get("etag")?.as_str()?)
    {
        return None;
    }
    match object.len() {
        3 if position(item).is_some() => Some(Generation::Nested),
        5 if object.get("recordId").and_then(canonical_id).is_some()
            && object
                .get("revisionIdentifier")
                .and_then(canonical_revision)
                .is_some()
            && object.get("domainData").is_some_and(Value::is_object) =>
        {
            Some(Generation::Flat)
        }
        5 if object.get("id").and_then(canonical_id).is_some()
            && object
                .get("revision")
                .and_then(Value::as_i64)
                .is_some_and(|revision| revision > 0)
            && object.get("data").is_some_and(Value::is_object) =>
        {
            Some(Generation::Numeric)
        }
        _ => None,
    }
}

/// Normalize one homogeneous retained generation in memory before projection
/// or decryption. The caller retains the original stored bytes and bindings.
#[cfg(feature = "runtime")]
pub(crate) fn normalize_receipt(batch: &mut Value) -> Option<()> {
    let object = batch.as_object()?;
    if object.len() != 2 {
        return None;
    }
    crate::history_reference::SnapshotReference::parse(object.get("snapshot")?.as_str()?).ok()?;
    let items = results(batch)?;
    let shape = generation(&items[0])?;
    if items.iter().any(|item| generation(item) != Some(shape)) {
        return None;
    }
    let (id, revision, data) = match shape {
        Generation::Nested => return Some(()),
        Generation::Flat => ("recordId", "revisionIdentifier", "domainData"),
        Generation::Numeric => ("id", "revision", "data"),
    };
    for item in batch.get_mut("results")?.as_array_mut()? {
        let item = item.as_object_mut()?;
        let id = item.remove(id)?;
        let revision = item.remove(revision)?;
        let revision = match shape {
            Generation::Numeric => revision.as_i64()?,
            _ => canonical_revision(&revision)?,
        };
        let Value::Object(data) = item.remove(data)? else {
            return None;
        };
        item.insert("record".to_owned(), record(id.as_str()?, revision, data));
    }
    Some(())
}

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use super::*;

    #[test]
    fn retained_receipts_normalize_both_historical_generations() {
        let id = "11111111-1111-4111-8111-111111111111";
        let snapshot = crate::history_reference::SnapshotReference::for_uuid(Uuid::new_v4());
        let snapshot = snapshot.to_string();
        let etag = "\"breg-test\"";
        let revision = 9_007_199_254_740_993_i64;
        let expected = json!({
            "snapshot": snapshot,
            "results": [{
                "operation": "patch",
                "etag": etag,
                "record": {"recordId": id, "revisionId": revision.to_string(), "domainData": {"label": "example"}},
            }],
        });
        for historical in [
            json!({"operation": "patch", "etag": etag, "id": id, "revision": revision, "data": {"label": "example"}}),
            json!({"operation": "patch", "etag": etag, "recordId": id, "revisionIdentifier": revision.to_string(), "domainData": {"label": "example"}}),
        ] {
            let mut mixed =
                json!({"snapshot": snapshot, "results": [historical, expected["results"][0]]});
            let retained = mixed.clone();
            assert_eq!(normalize_receipt(&mut mixed), None);
            assert_eq!(mixed, retained);
            let mut receipt = json!({"snapshot": snapshot, "results": [historical]});
            assert_eq!(normalize_receipt(&mut receipt), Some(()));
            assert_eq!(receipt, expected);
        }
        let mut current = expected.clone();
        assert_eq!(normalize_receipt(&mut current), Some(()));
        assert_eq!(current, expected);
    }
}
