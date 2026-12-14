// SPDX-License-Identifier: Apache-2.0

//! Read only public data service advertisements from a rendered Manifest
//! catalog. No dataset contents, links or policy objects are resolved.

use std::collections::BTreeSet;

use registry_discovery::{
    valid_identifier, validate_data_service, DataServiceKind, DataServiceRecord, OriginSummary,
    MAXIMUM_TEXT_CHARACTERS,
};
use registry_platform_canonical_json::parse_json_strict;
use reqwest::header::HeaderValue;
use serde::Deserialize;

use super::{record_id, BuildError, RecordBudget};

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
    #[serde(default, deserialize_with = "present_string")]
    endpoint_url: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    endpoint_description: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    conforms_to: Option<String>,
}

// The renderer omits absent members. Explicit null is not a string.
fn present_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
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
    records: &mut Vec<DataServiceRecord>,
) -> Result<(), BuildError> {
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
        records.push(record);
    }
    Ok(())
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

    fn project(bytes: &[u8]) -> Result<Vec<DataServiceRecord>, BuildError> {
        let origin = OriginSummary {
            origin_id: "civil".into(),
            catalog_url: "https://civil.example/catalog.json".into(),
            content_digest: super::super::sha256_digest(bytes),
            fetched_at: "2026-08-14T00:00:00Z".into(),
        };
        let mut records = Vec::new();
        collect(bytes, &origin, &mut RecordBudget::default(), &mut records)?;
        Ok(records)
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
