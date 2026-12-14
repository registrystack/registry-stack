// SPDX-License-Identifier: Apache-2.0

//! Read only public data service advertisements from a rendered Manifest
//! catalog. No dataset contents, links or policy objects are resolved.

use std::collections::BTreeSet;

use registry_discovery::{
    valid_identifier, validate_data_service, validate_operation_set, DataServiceKind,
    DataServiceRecord, ManifestParticipant, OperationSet, OriginSummary, PublicOperation,
    MAXIMUM_OPERATIONS_PER_SERVICE, MAXIMUM_TEXT_CHARACTERS,
};
use registry_platform_canonical_json::parse_json_strict;
use reqwest::header::HeaderValue;
use serde::Deserialize;

use super::{record_id, BuildError, CollectedOrigins, RecordBudget};

pub(super) const MEDIA_TYPE: &str = "application/json";

pub(super) fn accepts(value: &HeaderValue) -> bool {
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';');
    if !parts
        .next()
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(MEDIA_TYPE))
    {
        return false;
    }
    let Some(parameter) = parts.next() else {
        return true;
    };
    let Some((name, charset)) = parameter.split_once('=') else {
        return false;
    };
    parts.next().is_none()
        && name.trim().eq_ignore_ascii_case("charset")
        && (charset.trim().eq_ignore_ascii_case("utf-8")
            || charset.trim().eq_ignore_ascii_case("\"utf-8\""))
}

// Only this part of the catalog is interpreted. The rest is strict JSON,
// including duplicate member checks, but is neither copied nor indexed.
#[derive(Deserialize)]
struct Catalog {
    publisher: String,
    participant_id: String,
    #[serde(default)]
    data_services: Vec<serde_json::Value>,
}

// Manifest can add metadata without changing the public projection. Copy
// only the fields below, and reject invalid values for every known field.
#[derive(Deserialize)]
struct Service {
    id: String,
    iri: String,
    title: String,
    description: String,
    serves_datasets: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    endpoint_url: Option<String>,
    #[serde(default, deserialize_with = "present")]
    endpoint_description: Option<String>,
    #[serde(default, deserialize_with = "present")]
    conforms_to: Option<String>,
    #[serde(default, deserialize_with = "present")]
    openapi_digest: Option<String>,
    #[serde(default, deserialize_with = "present")]
    operations: Option<Vec<serde_json::Value>>,
}

// Like Service, accept additive fields but project only known public metadata.
#[derive(Deserialize)]
struct Operation {
    operation_id: String,
    method: String,
    path: String,
    #[serde(default, deserialize_with = "present")]
    summary: Option<String>,
}

// A rendered optional member is either absent or a value of its declared type.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn operation_set(
    record: &DataServiceRecord,
    digest: Option<String>,
    values: Option<Vec<serde_json::Value>>,
) -> Result<Option<OperationSet>, BuildError> {
    let (openapi_digest, values) = match (digest, values) {
        (None, None) => return Ok(None),
        (Some(digest), Some(values)) if record.endpoint_url.is_some() => (digest, values),
        _ => return Err(BuildError::Description),
    };
    if values.len() > MAXIMUM_OPERATIONS_PER_SERVICE {
        return Err(BuildError::Description);
    }
    let mut operations = Vec::with_capacity(values.len());
    for value in values {
        if !value.is_object() {
            return Err(BuildError::Description);
        }
        let operation: Operation =
            serde_json::from_value(value).map_err(|_| BuildError::Description)?;
        operations.push(PublicOperation {
            operation_id: operation.operation_id,
            method: operation.method,
            path: operation.path,
            summary: operation.summary,
        });
    }
    operations.sort_by(|left, right| left.operation_id.cmp(&right.operation_id));
    let set = OperationSet {
        record_id: record.record_id.clone(),
        openapi_digest,
        operations,
    };
    validate_operation_set(&set).map_err(|_| BuildError::Description)?;
    Ok(Some(set))
}

// Manifest local IDs have no 64-character limit, unlike project origin IDs.
fn valid_manifest_id(id: &str) -> bool {
    id.starts_with(|c: char| c.is_ascii_lowercase())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

pub(super) fn collect(
    bytes: &[u8],
    origin: &OriginSummary,
    budget: &mut RecordBudget,
    collected: &mut CollectedOrigins,
) -> Result<ManifestParticipant, BuildError> {
    let value = parse_json_strict(bytes).map_err(|_| BuildError::Description)?;
    if value["schema_version"] != "registry-manifest-catalog/v1" {
        return Err(BuildError::Description);
    }
    let catalog: Catalog = serde_json::from_value(value).map_err(|_| BuildError::Description)?;
    if catalog.data_services.len() > registry_discovery_profile::MAX_SERVICES
        || !valid_identifier(&catalog.participant_id)
        || catalog.publisher.is_empty()
        || catalog.publisher.chars().count() > MAXIMUM_TEXT_CHARACTERS
        || catalog.publisher.chars().any(char::is_control)
    {
        return Err(BuildError::Description);
    }
    let mut ids = BTreeSet::new();
    let mut iris = BTreeSet::new();
    for value in catalog.data_services {
        if !value.is_object() {
            return Err(BuildError::Description);
        }
        let service: Service =
            serde_json::from_value(value).map_err(|_| BuildError::Description)?;
        let mut datasets = BTreeSet::new();
        if !valid_manifest_id(&service.id)
            || !ids.insert(service.id)
            || !iris.insert(service.iri.clone())
            || service.serves_datasets.is_empty()
            || !service
                .serves_datasets
                .iter()
                .all(|id| valid_manifest_id(id) && datasets.insert(id))
        {
            return Err(BuildError::Description);
        }
        let record = DataServiceRecord {
            record_id: record_id(&origin.origin_id, "dataServiceId", &service.iri)?,
            service_id: service.iri,
            service_kind: DataServiceKind::DataService,
            title: service.title,
            description: service.description,
            publisher: catalog.publisher.clone(),
            participant_id: catalog.participant_id.clone(),
            endpoint_url: service.endpoint_url,
            endpoint_description: service.endpoint_description,
            conforms_to: service.conforms_to.into_iter().collect(),
            origin_id: origin.origin_id.clone(),
            origin_url: origin.catalog_url.clone(),
            origin_content_digest: origin.content_digest.clone(),
            origin_fetched_at: origin.fetched_at.clone(),
        };
        validate_data_service(&record).map_err(|_| BuildError::Description)?;
        budget.include(&record)?;
        if let Some(set) = operation_set(&record, service.openapi_digest, service.operations)? {
            budget.include_bytes(&set)?;
            collected.operation_sets.push(set);
        }
        collected.data_services.push(record);
    }
    Ok(ManifestParticipant {
        publisher: catalog.publisher,
        participant_id: catalog.participant_id,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn catalog() -> Value {
        json!({
            "schema_version": "registry-manifest-catalog/v1",
            "publisher": "Civil registration",
            "participant_id": "civil",
            "data_services": [{
                "id": "events", "iri": "urn:example:events",
                "title": "Vital events", "description": "",
                "serves_datasets": ["events"]
            }]
        })
    }

    fn origin(bytes: &[u8]) -> OriginSummary {
        OriginSummary {
            origin_id: "civil".into(),
            catalog_url: "https://civil.example/catalog.json".into(),
            content_digest: super::super::sha256_digest(bytes),
            fetched_at: "2026-08-14T00:00:00Z".into(),
            manifest: None,
        }
    }

    fn project(bytes: &[u8]) -> Result<Vec<DataServiceRecord>, BuildError> {
        let mut collected = CollectedOrigins::default();
        collect(
            bytes,
            &origin(bytes),
            &mut RecordBudget::default(),
            &mut collected,
        )?;
        Ok(collected.data_services)
    }

    #[test]
    fn manifest_keeps_only_declared_services_and_never_fabricates_an_endpoint() {
        let mut value = catalog();
        value["public_services"] = json!([{"id": "unrelated"}]);
        value["data_services"][0]["future_metadata"] = json!({"notes": "unindexed-canary"});
        let records = project(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(records.len(), 1);
        assert!(!serde_json::to_string(&records)
            .unwrap()
            .contains("unindexed-canary"));
        let record = &records[0];
        assert!(record.description.is_empty());
        assert!(record.endpoint_url.is_none());
        assert!(record.endpoint_description.is_none());
        assert!(record.conforms_to.is_empty());
        assert_ne!(
            record.record_id,
            super::super::record_id("civil", "bindingId", &record.service_id).unwrap()
        );
        value["data_services"][0]["conforms_to"] = json!("urn:example:profile:events");
        let records = project(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(records[0].conforms_to, ["urn:example:profile:events"]);
        value.as_object_mut().unwrap().remove("data_services");
        assert!(project(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn manifest_rejects_duplicate_json_members_and_ambiguous_services() {
        let value = catalog().to_string();
        let duplicate = format!(r#"{{"ignored":{{"id":1,"id":2}},{}"#, &value[1..]);
        assert!(matches!(
            project(duplicate.as_bytes()),
            Err(BuildError::Description)
        ));
        for (field, other) in [("id", "other"), ("iri", "urn:example:other")] {
            let mut value = catalog();
            let mut another = value["data_services"][0].clone();
            another[field] = json!(other);
            value["data_services"].as_array_mut().unwrap().push(another);
            assert!(matches!(
                project(&serde_json::to_vec(&value).unwrap()),
                Err(BuildError::Description)
            ));
        }
    }

    fn with_operations() -> Value {
        let mut value = catalog();
        let service = &mut value["data_services"][0];
        service["endpoint_url"] = json!("https://api.example/events");
        service["openapi_digest"] = json!(format!("sha256:{}", "a".repeat(64)));
        service["operations"] = json!([{
            "operation_id": "lookup", "method": "GET", "path": "/{id}"
        }]);
        value
    }

    #[test]
    fn additive_operation_metadata_never_enters_the_index() {
        let mut value = with_operations();
        value["data_services"][0]["operations"][0]["parameters"] = json!(["unindexed-canary"]);
        let bytes = serde_json::to_vec(&value).unwrap();
        let mut collected = CollectedOrigins::default();
        collect(
            &bytes,
            &origin(&bytes),
            &mut RecordBudget::default(),
            &mut collected,
        )
        .unwrap();
        assert_eq!(
            collected.operation_sets[0].operations[0].operation_id,
            "lookup"
        );
        assert!(!serde_json::to_string(&collected.operation_sets)
            .unwrap()
            .contains("unindexed-canary"));
    }

    #[test]
    fn manifest_operation_sets_use_index_bytes_without_counting_as_extra_services() {
        let bytes = serde_json::to_vec(&with_operations()).unwrap();
        let mut collected = CollectedOrigins::default();
        let mut budget = RecordBudget {
            records: 1,
            ..RecordBudget::default()
        };
        assert_eq!(budget.bytes, 64 * 1024 * 1024);
        collect(&bytes, &origin(&bytes), &mut budget, &mut collected).unwrap();
        assert_eq!(budget.records, 0);
        let record = serde_json::to_vec(&collected.data_services[0]).unwrap();
        let operations = serde_json::to_vec(&collected.operation_sets[0]).unwrap();
        let charged = u64::try_from(record.len() + operations.len()).unwrap();
        assert_eq!(RecordBudget::default().bytes - budget.bytes, charged);
        let mut short = RecordBudget {
            records: 1,
            bytes: charged - 1,
        };
        assert!(matches!(
            collect(
                &bytes,
                &origin(&bytes),
                &mut short,
                &mut CollectedOrigins::default()
            ),
            Err(BuildError::Compile)
        ));
    }

    #[test]
    fn manifest_operations_require_an_endpoint_digest_and_closed_public_projection() {
        let mut value = with_operations();
        let refuses = |invalid: &Value, case: &str| {
            assert!(
                matches!(
                    project(&serde_json::to_vec(invalid).unwrap()),
                    Err(BuildError::Description)
                ),
                "{case}"
            );
        };
        for key in ["endpoint_url", "openapi_digest", "operations"] {
            let mut invalid = value.clone();
            invalid["data_services"][0]
                .as_object_mut()
                .unwrap()
                .remove(key);
            refuses(&invalid, key);
            invalid["data_services"][0][key] = Value::Null;
            refuses(&invalid, key);
        }
        for (key, invalid_field) in [
            ("summary", Value::Null),
            ("method", json!("get")),
            ("operation_id", json!("not a valid ID")),
            ("path", json!("https://other.example/")),
        ] {
            let mut invalid = value.clone();
            invalid["data_services"][0]["operations"][0][key] = invalid_field;
            refuses(&invalid, key);
        }
        let operation = value["data_services"][0]["operations"][0].clone();
        for invalid_ops in [
            json!([]),
            json!([operation, operation]),
            json!([["lookup", "GET", "/{id}", "Summary"]]),
            json!([operation, {"operation_id": "other", "method": "GET", "path": "/{id}"}]),
            (0..257).map(|i| {
                json!({"operation_id": format!("o{i}"), "method": "GET", "path": format!("/{i}")})
            }).collect(),
        ] {
            let mut invalid = value.clone();
            invalid["data_services"][0]["operations"] = invalid_ops;
            refuses(&invalid, "operations");
        }
        value["data_services"][0]["openapi_digest"] = json!("bad");
        refuses(&value, "openapi_digest");
    }

    #[test]
    fn manifest_refuses_invalid_profiles_records_and_excessive_collections() {
        for (pointer, invalid) in [
            ("/schema_version", json!("registry-discovery-v1")),
            ("/publisher", json!("")),
            ("/participant_id", json!(null)),
            ("/data_services", Value::Null),
            ("/data_services/0/id", json!("Bad id")),
            ("/data_services/0/iri", json!("relative")),
            ("/data_services/0/serves_datasets", json!([])),
            ("/data_services/0", json!({"id": "incomplete"})),
        ] {
            let mut value = catalog();
            *value.pointer_mut(pointer).unwrap() = invalid;
            assert!(
                matches!(
                    project(&serde_json::to_vec(&value).unwrap()),
                    Err(BuildError::Description)
                ),
                "{pointer}"
            );
        }
        for (key, invalid) in [
            ("endpoint_url", json!("https://api.example/?private=value")),
            ("endpoint_description", Value::Null),
            ("conforms_to", json!(["urn:example:one"])),
            ("title", json!(null)),
        ] {
            let mut value = catalog();
            value["data_services"][0][key] = invalid;
            assert!(
                matches!(
                    project(&serde_json::to_vec(&value).unwrap()),
                    Err(BuildError::Description)
                ),
                "{key}"
            );
        }
        let mut value = catalog();
        value["data_services"] = (0..=registry_discovery_profile::MAX_SERVICES)
            .map(|i| {
                json!({
                    "id": format!("s{i}"), "iri": format!("urn:example:{i}"), "title": "Test",
                    "description": "", "serves_datasets": ["events"]
                })
            })
            .collect();
        assert!(matches!(
            project(&serde_json::to_vec(&value).unwrap()),
            Err(BuildError::Description)
        ));
    }
}
