// SPDX-License-Identifier: Apache-2.0
//! Public DCAT 3 JSON-LD catalog consumer and operator-approved OpenAPI
//! contract extractor.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read as _;
use std::path::Path;

use registry_discovery::{
    valid_language_tag, valid_public_url, valid_text, valid_uri_identifier, validate_data_service,
    validate_operation_set, CatalogDatasetRef, DataServiceKind, DataServiceRecord, OperationSet,
    OriginKind, OriginSummary, PublicOperation, PublisherClaim, MAXIMUM_VALUES_PER_FIELD,
};
use registry_manifest_core::dcat_reader::{
    parse_dcat_catalog, DcatLocalizedText, DcatPublisher, MAX_DCAT_INPUT_BYTES,
};
use registry_manifest_core::openapi::{extract_public_openapi, MAX_OPENAPI_BYTES};
use reqwest::header::HeaderValue;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use super::{
    fetch_get_bytes, media_type_matches, record_id, sha256_digest, BuildError, CollectedOrigins,
    FetchContext, RecordBudget,
};
use crate::project::{resolve_contract_file, ApprovedContract, ApprovedOrigin};

pub(super) const ACCEPT_HEADER: &str = "application/ld+json, application/json";
const URI_RULE: &str = "Use an absolute URI without whitespace or control characters.";
const OPENAPI_ACCEPT_HEADER: &str = "application/openapi+json, application/json";

pub(super) fn accepts_dcat_media_type(value: &HeaderValue) -> bool {
    media_type_matches(value, &["application/ld+json", "application/json"])
}

fn accepts_openapi_media_type(value: &HeaderValue) -> bool {
    media_type_matches(value, &["application/openapi+json", "application/json"])
}

pub(super) async fn collect(
    project_root: &Path,
    approved: &ApprovedOrigin,
    fetch: &FetchContext<'_>,
    collected: &mut CollectedOrigins,
    budget: &mut RecordBudget,
    record_ids: &mut BTreeSet<String>,
) -> Result<(), BuildError> {
    let bytes = fetch_get_bytes(
        &approved.catalog_url.to_url(),
        ACCEPT_HEADER,
        fetch,
        MAX_DCAT_INPUT_BYTES,
        accepts_dcat_media_type,
    )
    .await?;
    let fetched_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| BuildError::Compile)?;
    let doc = parse_dcat_catalog(&bytes, approved.catalog_url.as_str())?;

    let catalog_publisher = extract_publisher(doc.publisher.as_ref())?;
    let origin = OriginSummary {
        origin_id: approved.id.to_string(),
        catalog_url: approved.catalog_url.to_string(),
        content_digest: sha256_digest(&bytes),
        fetched_at,
        source_kind: Some(OriginKind::Dcat),
        publisher: catalog_publisher,
        participant_id: None,
    };

    let approved_contracts: BTreeMap<&str, &ApprovedContract> = approved
        .contracts
        .iter()
        .map(|contract| (contract.url.as_str(), contract))
        .collect();
    let mut matched_contracts: BTreeSet<&str> = BTreeSet::new();
    let mut loaded_contracts: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for service in &doc.services {
        if !valid_uri_identifier(&service.id) {
            return Err(BuildError::DcatField("dcat:DataService @id", URI_RULE));
        }
        let rec_id = record_id(&origin.origin_id, "dataServiceId", &service.id)?;
        if !record_ids.insert(rec_id.clone()) {
            return Err(BuildError::DcatField(
                "dcat:DataService @id",
                "Use a distinct identifier for each service in an origin.",
            ));
        }
        let (title, title_language) = extract_required_text(&service.title, "dct:title")?;
        let (description, description_language) =
            extract_optional_text(service.description.as_ref(), "dct:description")?;
        let effective_publisher =
            extract_publisher(service.publisher.as_ref().or(doc.publisher.as_ref()))?;
        let (publisher, publisher_id, publisher_language) = match effective_publisher {
            Some(claim) => (claim.name, claim.id, claim.name_language),
            None => (None, None, None),
        };
        let endpoint_url = match &service.endpoint_url {
            Some(url) => {
                if !valid_public_url(url) {
                    return Err(BuildError::DcatEndpoint("dcat:endpointURL"));
                }
                Some(url.clone())
            }
            None => None,
        };
        let endpoint_description = match &service.endpoint_description {
            Some(url) => {
                if !valid_public_url(url) {
                    return Err(BuildError::DcatEndpoint("dcat:endpointDescription"));
                }
                Some(url.clone())
            }
            None => None,
        };
        let mut conforms_set = BTreeSet::new();
        for uri in &service.conforms_to {
            if !valid_uri_identifier(uri) {
                return Err(BuildError::DcatField("dct:conformsTo", URI_RULE));
            }
            conforms_set.insert(uri.clone());
        }
        if conforms_set.len() > MAXIMUM_VALUES_PER_FIELD {
            return Err(BuildError::DcatLimit("dct:conformsTo"));
        }
        let conforms_to: Vec<String> = conforms_set.into_iter().collect();

        let mut dataset_ids = BTreeSet::new();
        let mut serves_datasets = Vec::with_capacity(service.serves_datasets.len());
        for ds in &service.serves_datasets {
            if !valid_uri_identifier(&ds.id) {
                return Err(BuildError::DcatField("dcat:servesDataset @id", URI_RULE));
            }
            if !dataset_ids.insert(ds.id.as_str()) {
                continue;
            }
            let (ds_title, ds_title_language) =
                extract_optional_text(ds.title.as_ref(), "dcat:servesDataset dct:title")?;
            serves_datasets.push(CatalogDatasetRef {
                id: ds.id.clone(),
                title: ds_title,
                title_language: ds_title_language,
            });
        }
        if serves_datasets.len() > MAXIMUM_VALUES_PER_FIELD {
            return Err(BuildError::DcatLimit("dcat:servesDataset"));
        }
        serves_datasets.sort_by(|left, right| left.id.cmp(&right.id));

        let record = DataServiceRecord {
            record_id: rec_id,
            service_id: service.id.clone(),
            service_kind: DataServiceKind::DataService,
            title,
            title_language,
            description,
            description_language,
            publisher,
            publisher_id,
            publisher_language,
            participant_id: None,
            endpoint_url,
            endpoint_description,
            conforms_to,
            serves_datasets,
            origin_id: origin.origin_id.clone(),
            origin_url: origin.catalog_url.clone(),
            origin_content_digest: origin.content_digest.clone(),
            origin_fetched_at: origin.fetched_at.clone(),
        };
        validate_data_service(&record).map_err(|_| {
            BuildError::DcatField(
                "dcat:DataService",
                "Check the service record and origin URL against the Discovery index constraints.",
            )
        })?;
        budget.include(&record)?;

        // Read OpenAPI operations ONLY when endpointDescription exactly matches
        // an operator-approved contract entry for this origin.
        if let Some(desc_url) = record.endpoint_description.as_deref() {
            if let Some(contract) = approved_contracts.get(desc_url) {
                matched_contracts.insert(contract.url.as_str());
                if record.endpoint_url.is_none() {
                    return Err(BuildError::Contract);
                }
                let contract_bytes =
                    load_contract_bytes(project_root, contract, fetch, &mut loaded_contracts)
                        .await?;
                let set = build_operation_set(
                    &record.record_id,
                    contract.url.as_str(),
                    record.endpoint_url.as_deref(),
                    &contract_bytes,
                )?;
                budget.include_bytes(&set)?;
                collected.operation_sets.push(set);
            }
        }
        collected.data_services.push(record);
    }

    // Fail the build if any operator-approved contract was not referenced by
    // any service's dcat:endpointDescription in this origin.
    if matched_contracts.len() != approved_contracts.len() {
        return Err(BuildError::Contract);
    }

    budget.include_bytes(&origin)?;
    collected.origins.push(origin);
    Ok(())
}

async fn load_contract_bytes(
    project_root: &Path,
    contract: &ApprovedContract,
    fetch: &FetchContext<'_>,
    cache: &mut BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, BuildError> {
    if let Some(cached) = cache.get(contract.url.as_str()) {
        return Ok(cached.clone());
    }
    let bytes = if let Some(relative) = &contract.contract_file {
        let resolved =
            resolve_contract_file(project_root, relative).map_err(|_| BuildError::Contract)?;
        let file = fs::File::open(resolved).map_err(|_| BuildError::Contract)?;
        let mut bytes = Vec::new();
        let limit = u64::try_from(MAX_OPENAPI_BYTES)
            .map_err(|_| BuildError::Compile)?
            .saturating_add(1);
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(|_| BuildError::Contract)?;
        if bytes.len() > MAX_OPENAPI_BYTES {
            return Err(BuildError::Contract);
        }
        bytes
    } else {
        fetch_get_bytes(
            &contract.url.to_url(),
            OPENAPI_ACCEPT_HEADER,
            fetch,
            MAX_OPENAPI_BYTES,
            accepts_openapi_media_type,
        )
        .await
        .map_err(|error| match error {
            BuildError::DevelopmentPeer => BuildError::DevelopmentPeer,
            _ => BuildError::Contract,
        })?
    };
    cache.insert(contract.url.to_string(), bytes.clone());
    Ok(bytes)
}

fn build_operation_set(
    record_id: &str,
    contract_url: &str,
    expected_endpoint_url: Option<&str>,
    openapi_bytes: &[u8],
) -> Result<OperationSet, BuildError> {
    let extracted = extract_public_openapi(openapi_bytes, contract_url, expected_endpoint_url)
        .map_err(|_| BuildError::Contract)?;
    let mut operations: Vec<PublicOperation> = extracted
        .operations
        .into_iter()
        .map(|op| PublicOperation {
            operation_id: op.operation_id,
            method: op.method,
            path: op.path,
            summary: op.summary,
        })
        .collect();
    operations.sort_by(|left, right| {
        left.method
            .cmp(&right.method)
            .then_with(|| left.path.cmp(&right.path))
    });
    let set = OperationSet {
        record_id: record_id.to_owned(),
        contract_url: contract_url.to_owned(),
        openapi_digest: extracted.openapi_digest,
        operations,
    };
    validate_operation_set(&set).map_err(|_| BuildError::Contract)?;
    Ok(set)
}

fn extract_required_text(
    text: &DcatLocalizedText,
    field: &'static str,
) -> Result<(String, Option<String>), BuildError> {
    if !valid_text(&text.value) {
        return Err(BuildError::DcatText(field));
    }
    let language = extract_language(text.language.as_deref(), field)?;
    Ok((text.value.clone(), language))
}

fn extract_optional_text(
    text: Option<&DcatLocalizedText>,
    field: &'static str,
) -> Result<(Option<String>, Option<String>), BuildError> {
    let Some(text) = text.filter(|t| !t.value.is_empty()) else {
        return Ok((None, None));
    };
    let (value, language) = extract_required_text(text, field)?;
    Ok((Some(value), language))
}

fn extract_language(
    language: Option<&str>,
    field: &'static str,
) -> Result<Option<String>, BuildError> {
    match language {
        Some(tag) => {
            if !valid_language_tag(tag) {
                return Err(BuildError::DcatField(
                    field,
                    "Supply a valid language tag such as en or en-GB.",
                ));
            }
            Ok(Some(tag.to_owned()))
        }
        None => Ok(None),
    }
}

fn extract_publisher(
    publisher: Option<&DcatPublisher>,
) -> Result<Option<PublisherClaim>, BuildError> {
    let Some(publisher) = publisher else {
        return Ok(None);
    };
    let id = match &publisher.id {
        Some(id) => {
            if !valid_uri_identifier(id) {
                return Err(BuildError::DcatField("dct:publisher @id", URI_RULE));
            }
            Some(id.clone())
        }
        None => None,
    };
    let (name, name_language) =
        extract_optional_text(publisher.name.as_ref(), "dct:publisher name")?;
    if id.is_none() && name.is_none() {
        return Ok(None);
    }
    Ok(Some(PublisherClaim {
        id,
        name,
        name_language,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_publisher_and_language_have_value_free_field_errors() {
        let publisher = DcatPublisher {
            id: Some("private-canary".into()),
            name: None,
        };
        let error = extract_publisher(Some(&publisher)).unwrap_err().to_string();
        assert!(error.contains("dct:publisher"));
        assert!(!error.contains("private-canary"));
        let bad_name = DcatPublisher {
            id: None,
            name: Some(DcatLocalizedText {
                value: "private-canary".into(),
                language: Some("bad_tag".into()),
            }),
        };
        let error = extract_publisher(Some(&bad_name)).unwrap_err().to_string();
        assert!(error.contains("dct:publisher") && error.contains("language"));
        assert!(!error.contains("private-canary") && !error.contains("bad_tag"));
    }

    #[test]
    fn dcat_and_openapi_media_type_checks_allow_optional_utf8_only() {
        for accepted in [
            "application/ld+json",
            "application/ld+json; charset=utf-8",
            "Application/LD+JSON ; CHARSET=\"UTF-8\"",
            "application/json",
            "application/json; charset=UTF-8",
        ] {
            assert!(
                accepts_dcat_media_type(&HeaderValue::from_static(accepted)),
                "{accepted}"
            );
        }
        for rejected in [
            "text/plain",
            "application/ld+json; charset=latin1",
            "application/ld+json; profile=\"https://example.org/p\"",
            "application/openapi+json",
        ] {
            assert!(
                !accepts_dcat_media_type(&HeaderValue::from_static(rejected)),
                "{rejected}"
            );
        }
        for accepted in [
            "application/openapi+json",
            "application/openapi+json; charset=utf-8",
            "application/json",
        ] {
            assert!(
                accepts_openapi_media_type(&HeaderValue::from_static(accepted)),
                "{accepted}"
            );
        }
        assert!(!accepts_openapi_media_type(&HeaderValue::from_static(
            "application/ld+json"
        )));
    }
}
