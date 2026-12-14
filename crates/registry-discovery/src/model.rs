// SPDX-License-Identifier: Apache-2.0
//! Strict immutable index and public wire models.

use std::collections::{BTreeMap, BTreeSet};

use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;

pub use registry_discovery_profile::ServiceKind;

/// The `apiVersion` every index carries.
pub const INDEX_API_VERSION: &str = "id.registrystack.org/formats/discovery/index/v1";
const RETIRED_INDEX_API_VERSION: &str = "id.registrystack.org/formats/discovery/index/v1alpha1";
/// The `kind` every index carries.
pub const INDEX_KIND: &str = "DiscoveryIndex";
/// Conformance identifier for Eclipse Dataspace Protocol 2025-1 connectors.
pub const DSP_CONFORMS_TO: &str = "https://w3id.org/dspace/2025/1";
/// The member an index built before it carried `apiVersion` and `kind`
/// opened with. It is read only to name the rebuild.
pub const RETIRED_INDEX_HEADER: &str = "schemaVersion";
pub const MAXIMUM_INDEX_BYTES: u64 = 64 * 1024 * 1024;
pub const MAXIMUM_ORIGINS: usize = 1_024;
pub const MAXIMUM_SERVICES: usize = 100_000;
pub const MAXIMUM_OPERATIONS_PER_SERVICE: usize = 256;
pub const MAXIMUM_MAPPINGS: usize = 10_000;
pub const MAXIMUM_ALTERNATIVES_PER_MAPPING: usize = 128;
pub const MAXIMUM_EVIDENCE_TYPES_PER_ALTERNATIVE: usize = 128;
pub const MAXIMUM_VALUES_PER_FIELD: usize = 256;
pub const MAXIMUM_IDENTIFIER_CHARACTERS: usize = 4_096;
pub const MAXIMUM_TEXT_CHARACTERS: usize = 16 * 1024;
pub const MAXIMUM_LANGUAGE_TAG_CHARACTERS: usize = 64;
pub const MAXIMUM_FILTER_VALUES: usize = 100;
pub const MAXIMUM_QUERY_BYTES: usize = 64 * 1024;
const MAXIMUM_QUERY_PARAMETERS: usize = (5 * MAXIMUM_FILTER_VALUES) + 1;
const MAXIMUM_QUERY_PARAMETER_NAME_BYTES: usize = "evidenceType".len();
const MAXIMUM_PERCENT_ENCODED_SCALAR_BYTES: usize = 12;
const MAXIMUM_QUERY_PARAMETER_OVERHEAD_BYTES: usize =
    MAXIMUM_QUERY_PARAMETERS * (MAXIMUM_QUERY_PARAMETER_NAME_BYTES + 2);
/// Aggregate Unicode scalar-value budget shared by every decoded query value.
///
/// A Unicode scalar can occupy four UTF-8 bytes and each byte can require a
/// three-byte percent escape. Reserving the maximum parameter-name, equals,
/// and separator overhead proves that any accepted value aggregate can still
/// fit the encoded 64 KiB query ceiling.
pub const MAXIMUM_QUERY_VALUE_CHARACTERS: usize = (MAXIMUM_QUERY_BYTES
    - MAXIMUM_QUERY_PARAMETER_OVERHEAD_BYTES)
    / MAXIMUM_PERCENT_ENCODED_SCALAR_BYTES;
const _: () = assert!(
    (MAXIMUM_QUERY_VALUE_CHARACTERS * MAXIMUM_PERCENT_ENCODED_SCALAR_BYTES)
        + MAXIMUM_QUERY_PARAMETER_OVERHEAD_BYTES
        <= MAXIMUM_QUERY_BYTES
);
pub const MAXIMUM_RESULT_RECORDS: usize = 10_000;
pub const MAXIMUM_RESULT_ALTERNATIVES: usize = 1_000;
pub const MINIMUM_HTTP_RESPONSE_BYTES: usize = 64 * 1024;
pub const MAXIMUM_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DiscoveryIndex {
    pub api_version: String,
    pub kind: String,
    pub catalog_revision: String,
    pub mapping_revision: String,
    pub built_at: String,
    pub origins: Vec<OriginSummary>,
    pub services: Vec<ServiceRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_services: Vec<DataServiceRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dsp_datasets: Vec<DspDatasetRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operation_sets: Vec<OperationSet>,
    pub mappings: Vec<CompiledEvidenceMapping>,
}

/// Source kind of an approved origin collected into a Discovery index.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum OriginKind {
    Evidence,
    Dcat,
    Dsp,
}

/// Optional publisher claim published by a DCAT or DSP origin.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PublisherClaim {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_language: Option<String>,
}

/// Non-Evidence service kind indexed from public DCAT 3 or DSP 2025-1 origins.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum DataServiceKind {
    DataService,
    DspConnector,
}

/// Dataset reference served by an ordinary DCAT data service.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CatalogDatasetRef {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_language: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DataServiceRecord {
    pub record_id: String,
    pub service_id: String,
    pub service_kind: DataServiceKind,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description_language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_description: Option<String>,
    pub conforms_to: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serves_datasets: Vec<CatalogDatasetRef>,
    pub origin_id: String,
    pub origin_url: String,
    pub origin_content_digest: String,
    pub origin_fetched_at: String,
}

/// Distribution entry advertised by a DSP 2025-1 dataset, bound to a connector record
/// from the same origin.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DspDistributionRecord {
    pub format: String,
    pub access_service_id: String,
    pub access_service_record_id: String,
}

/// Public dataset metadata collected from a DSP 2025-1 connector. Offers and
/// policy terms remain with the provider and are never stored in the index.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DspDatasetRecord {
    pub record_id: String,
    pub dataset_id: String,
    pub dataset_iri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description_language: Option<String>,
    pub participant_id: String,
    pub distributions: Vec<DspDistributionRecord>,
    pub origin_id: String,
    pub origin_url: String,
    pub origin_content_digest: String,
    pub origin_fetched_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OriginSummary {
    pub origin_id: String,
    pub catalog_url: String,
    pub content_digest: String,
    pub fetched_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<OriginKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<PublisherClaim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant_id: Option<String>,
}

impl OriginSummary {
    /// Source kind of this origin; omitted `source_kind` denotes an Evidence origin.
    #[must_use]
    pub fn effective_kind(&self) -> OriginKind {
        self.source_kind.unwrap_or(OriginKind::Evidence)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OperationSet {
    pub record_id: String,
    pub contract_url: String,
    pub openapi_digest: String,
    pub operations: Vec<PublicOperation>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PublicOperation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ServiceRecord {
    pub record_id: String,
    pub binding_id: String,
    pub service_id: String,
    pub service_kind: ServiceKind,
    pub title: String,
    pub description: String,
    pub endpoint_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_authority_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_issuer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub technical_provider_id: Option<String>,
    pub jurisdictions: Vec<String>,
    pub conforms_to: Vec<String>,
    pub evidence_type_ids: Vec<String>,
    pub semantic_class_ids: Vec<String>,
    pub operation_family_ids: Vec<String>,
    pub origin_id: String,
    pub origin_url: String,
    pub origin_content_digest: String,
    pub origin_fetched_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledEvidenceMapping {
    pub mapping_id: String,
    pub mapping_authority_id: String,
    pub requirement_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction: Option<String>,
    pub alternatives: Vec<EvidenceTypeAlternative>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EvidenceTypeAlternative {
    pub evidence_type_list_id: String,
    pub evidence_type_ids: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EvidenceTypeResolveRequest {
    pub requirement_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ResolvedAlternative {
    pub evidence_type_list_id: String,
    pub evidence_type_ids: Vec<String>,
    pub mapping_id: String,
    pub mapping_authority_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EvidenceTypeResolveResponse {
    pub requirement_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction: Option<String>,
    pub mapping_revision: String,
    pub alternatives: Vec<ResolvedAlternative>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct ServiceFilters {
    pub record_id: Vec<String>,
    pub service_id: Vec<String>,
    pub service_kind: Vec<ServiceKind>,
    pub jurisdiction: Vec<String>,
    pub conforms_to: Vec<String>,
    pub evidence_type: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ServiceSearchResponse {
    pub catalog_revision: String,
    pub items: Vec<ServiceRecord>,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndexError {
    #[error("the Discovery index is not valid")]
    Invalid,
    #[error("the Discovery index exceeds a compiled bound")]
    BoundExceeded,
    #[error("the Discovery index is not canonical")]
    NotCanonical,
    #[error(
        "the Discovery index carries a retired format header; rebuild it with `discoveryctl package`"
    )]
    RetiredHeader,
}

impl IndexError {
    /// The diagnostic code that names this refusal (CFG-DIAG-3).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "discovery.index.invalid",
            Self::BoundExceeded => "discovery.index.bound-exceeded",
            Self::NotCanonical => "discovery.index.not-canonical",
            Self::RetiredHeader => "discovery.index.retired-header",
        }
    }

    /// What was refused, without repeating any of the index's contents.
    #[must_use]
    pub fn finding(self) -> &'static str {
        match self {
            Self::Invalid => "the file is not a valid Discovery index",
            Self::BoundExceeded => "the index is empty or exceeds a compiled bound",
            Self::NotCanonical => {
                "the index is not in the canonical form `discoveryctl package` writes"
            }
            Self::RetiredHeader => "the index carries a retired format header",
        }
    }

    /// The step that fixes it.
    #[must_use]
    pub fn suggested_action(self) -> &'static str {
        match self {
            Self::Invalid | Self::NotCanonical => {
                "Rebuild the index with `discoveryctl package`; never edit or reformat it by hand."
            }
            Self::BoundExceeded => {
                "Approve fewer origins or write fewer mappings so the index fits its bounds, then rebuild it with `discoveryctl package`."
            }
            Self::RetiredHeader => {
                "Rebuild the package with `discoveryctl package` for id.registrystack.org/formats/discovery/index/v1, then update package.expectedDigest in runtime.yaml if you pin it."
            }
        }
    }
}

pub fn parse_index(bytes: &[u8]) -> Result<DiscoveryIndex, IndexError> {
    if bytes.is_empty() || u64::try_from(bytes.len()).map_or(true, |len| len > MAXIMUM_INDEX_BYTES)
    {
        return Err(IndexError::BoundExceeded);
    }
    let value = parse_json_strict(bytes).map_err(|_| IndexError::Invalid)?;
    let api_version = value.get("apiVersion");
    if api_version.and_then(serde_json::Value::as_str) == Some(RETIRED_INDEX_API_VERSION)
        || (api_version.is_none() && value.get(RETIRED_INDEX_HEADER).is_some())
    {
        return Err(IndexError::RetiredHeader);
    }
    let index: DiscoveryIndex = serde_json::from_value(value).map_err(|_| IndexError::Invalid)?;
    validate_index(&index)?;
    let canonical = canonical_index_bytes(&index)?;
    if bytes != canonical {
        return Err(IndexError::NotCanonical);
    }
    Ok(index)
}

#[cfg(feature = "runtime-config")]
pub static LOOPBACK_CATALOG_URL: registry_platform_config::DevelopmentSetting =
    registry_platform_config::DevelopmentSetting {
        code: "discovery.posture.loopback-catalog-url",
        key: "catalogUrl",
        summary: "The index advertises an address on the reader's own machine",
        production: "Publish HTTPS URLs on non-loopback hosts.",
    };

/// Record each loopback address advertised by the index at its wire pointer.
#[cfg(feature = "runtime-config")]
pub fn record_index_posture(
    index: &DiscoveryIndex,
    report: &mut registry_platform_config::PostureReport,
    is_loopback_host: impl Fn(&str) -> bool,
) {
    use registry_platform_config::{FoundSetting, SettingOrigin};

    let mut record = |value: &str, pointer| {
        if Url::parse(value)
            .ok()
            .and_then(|url| url.host_str().map(&is_loopback_host))
            .unwrap_or(false)
        {
            report.record(FoundSetting {
                setting: &LOOPBACK_CATALOG_URL,
                pointer: Some(pointer),
                position: None,
                origin: SettingOrigin::Package,
            });
        }
    };
    for (i, origin) in index.origins.iter().enumerate() {
        record(&origin.catalog_url, format!("/origins/{i}/catalogUrl"));
    }
    for (i, service) in index.services.iter().enumerate() {
        record(&service.endpoint_url, format!("/services/{i}/endpointUrl"));
        record(&service.origin_url, format!("/services/{i}/originUrl"));
    }
    for (i, service) in index.data_services.iter().enumerate() {
        if let Some(url) = &service.endpoint_url {
            record(url, format!("/dataServices/{i}/endpointUrl"));
        }
        if let Some(url) = &service.endpoint_description {
            record(url, format!("/dataServices/{i}/endpointDescription"));
        }
        record(&service.origin_url, format!("/dataServices/{i}/originUrl"));
    }
    for (i, dataset) in index.dsp_datasets.iter().enumerate() {
        record(&dataset.origin_url, format!("/dspDatasets/{i}/originUrl"));
    }
    for (i, set) in index.operation_sets.iter().enumerate() {
        record(&set.contract_url, format!("/operationSets/{i}/contractUrl"));
    }
}

pub fn canonical_index_bytes(index: &DiscoveryIndex) -> Result<Vec<u8>, IndexError> {
    validate_index(index)?;
    let value = serde_json::to_value(index).map_err(|_| IndexError::Invalid)?;
    let bytes = canonicalize_json(&value).map_err(|_| IndexError::Invalid)?;
    enforce_index_byte_bound(bytes, MAXIMUM_INDEX_BYTES)
}

fn enforce_index_byte_bound(bytes: Vec<u8>, maximum: u64) -> Result<Vec<u8>, IndexError> {
    if u64::try_from(bytes.len()).map_or(true, |length| length > maximum) {
        return Err(IndexError::BoundExceeded);
    }
    Ok(bytes)
}

pub fn catalog_revision(services: &[ServiceRecord]) -> Result<String, IndexError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SemanticService<'a> {
        record_id: &'a str,
        binding_id: &'a str,
        service_id: &'a str,
        service_kind: ServiceKind,
        title: &'a str,
        description: &'a str,
        endpoint_url: &'a str,
        publisher_id: &'a Option<String>,
        operator_id: &'a Option<String>,
        registry_authority_id: &'a Option<String>,
        legal_issuer_id: &'a Option<String>,
        technical_provider_id: &'a Option<String>,
        jurisdictions: &'a [String],
        conforms_to: &'a [String],
        evidence_type_ids: &'a [String],
        semantic_class_ids: &'a [String],
        operation_family_ids: &'a [String],
        origin_id: &'a str,
        origin_url: &'a str,
    }
    let semantic = services
        .iter()
        .map(|service| SemanticService {
            record_id: &service.record_id,
            binding_id: &service.binding_id,
            service_id: &service.service_id,
            service_kind: service.service_kind,
            title: &service.title,
            description: &service.description,
            endpoint_url: &service.endpoint_url,
            publisher_id: &service.publisher_id,
            operator_id: &service.operator_id,
            registry_authority_id: &service.registry_authority_id,
            legal_issuer_id: &service.legal_issuer_id,
            technical_provider_id: &service.technical_provider_id,
            jurisdictions: &service.jurisdictions,
            conforms_to: &service.conforms_to,
            evidence_type_ids: &service.evidence_type_ids,
            semantic_class_ids: &service.semantic_class_ids,
            operation_family_ids: &service.operation_family_ids,
            origin_id: &service.origin_id,
            origin_url: &service.origin_url,
        })
        .collect::<Vec<_>>();
    semantic_revision(&semantic)
}

/// Keep the original v1 digest when a package carries only Evidence origins.
/// Fetch times and publication byte digests describe provenance, not semantics.
pub fn index_catalog_revision(
    services: &[ServiceRecord],
    data_services: &[DataServiceRecord],
    dsp_datasets: &[DspDatasetRecord],
    origins: &[OriginSummary],
    operation_sets: &[OperationSet],
) -> Result<String, IndexError> {
    let evidence = catalog_revision(services)?;
    let origin_claims: Vec<_> = origins
        .iter()
        .filter(|origin| origin.effective_kind() != OriginKind::Evidence)
        .map(|origin| {
            (
                &origin.origin_id,
                &origin.catalog_url,
                origin.effective_kind(),
                &origin.publisher,
                &origin.participant_id,
            )
        })
        .collect();
    if data_services.is_empty()
        && dsp_datasets.is_empty()
        && origin_claims.is_empty()
        && operation_sets.is_empty()
    {
        return Ok(evidence);
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SemanticDataService<'a> {
        record_id: &'a str,
        service_id: &'a str,
        service_kind: DataServiceKind,
        title: &'a str,
        title_language: &'a Option<String>,
        description: &'a Option<String>,
        description_language: &'a Option<String>,
        publisher: &'a Option<String>,
        publisher_id: &'a Option<String>,
        publisher_language: &'a Option<String>,
        participant_id: &'a Option<String>,
        endpoint_url: &'a Option<String>,
        endpoint_description: &'a Option<String>,
        conforms_to: &'a [String],
        serves_datasets: &'a [CatalogDatasetRef],
        origin_id: &'a str,
        origin_url: &'a str,
    }
    let semantic_services: Vec<_> = data_services
        .iter()
        .map(|service| SemanticDataService {
            record_id: &service.record_id,
            service_id: &service.service_id,
            service_kind: service.service_kind,
            title: &service.title,
            title_language: &service.title_language,
            description: &service.description,
            description_language: &service.description_language,
            publisher: &service.publisher,
            publisher_id: &service.publisher_id,
            publisher_language: &service.publisher_language,
            participant_id: &service.participant_id,
            endpoint_url: &service.endpoint_url,
            endpoint_description: &service.endpoint_description,
            conforms_to: &service.conforms_to,
            serves_datasets: &service.serves_datasets,
            origin_id: &service.origin_id,
            origin_url: &service.origin_url,
        })
        .collect();
    let semantic_datasets: Vec<_> = dsp_datasets
        .iter()
        .map(|dataset| {
            (
                &dataset.record_id,
                &dataset.dataset_id,
                &dataset.dataset_iri,
                &dataset.title,
                &dataset.title_language,
                &dataset.description,
                &dataset.description_language,
                &dataset.participant_id,
                &dataset.distributions,
                &dataset.origin_id,
                &dataset.origin_url,
            )
        })
        .collect();
    semantic_revision(&(
        evidence,
        semantic_services,
        semantic_datasets,
        origin_claims,
        operation_sets,
    ))
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn valid_operation_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    let Some(relative) = path.strip_prefix('/') else {
        return false;
    };
    let mut names = BTreeSet::new();
    path.len() <= 2048
        && relative.split('/').all(|segment| {
            if let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                !matches!(name, "" | "." | "..")
                    && name.len() <= 128
                    && name.bytes().all(unreserved)
                    && names.insert(name)
            } else {
                !matches!(segment, "" | "." | "..") && segment.bytes().all(unreserved)
            }
        })
}

pub fn validate_operation_set(set: &OperationSet) -> Result<(), IndexError> {
    if set.operations.len() > MAXIMUM_OPERATIONS_PER_SERVICE {
        return Err(IndexError::BoundExceeded);
    }
    if !valid_identifier(&set.record_id)
        || !valid_public_url(&set.contract_url)
        || !valid_digest(&set.openapi_digest)
        || set.operations.is_empty()
        || !set
            .operations
            .windows(2)
            .all(|pair| (&pair[0].method, &pair[0].path) < (&pair[1].method, &pair[1].path))
    {
        return Err(IndexError::Invalid);
    }
    let mut routes = BTreeSet::new();
    let mut operation_ids = BTreeSet::new();
    let mut templates = BTreeMap::new();
    for operation in &set.operations {
        if let Some(operation_id) = &operation.operation_id {
            if !(1..=128).contains(&operation_id.len())
                || !operation_id.bytes().all(|b| unreserved(b) && b != b'~')
                || !operation_ids.insert(operation_id.as_str())
            {
                return Err(IndexError::Invalid);
            }
        }
        if !matches!(
            operation.method.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "TRACE"
        ) || !valid_operation_path(&operation.path)
            || !routes.insert((&operation.method, &operation.path))
            || operation.summary.as_deref().is_some_and(|s| {
                s.trim().is_empty()
                    || s.chars().count() > 512
                    || s.chars()
                        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
            })
        {
            return Err(IndexError::Invalid);
        }
        // Distinct paths with the same template hierarchy are ambiguous in OpenAPI.
        let shape = operation
            .path
            .split('/')
            .map(|part| if part.starts_with('{') { "{}" } else { part })
            .collect::<Vec<_>>();
        if templates
            .insert(shape, &operation.path)
            .is_some_and(|previous| previous != &operation.path)
        {
            return Err(IndexError::Invalid);
        }
    }
    Ok(())
}

fn validate_operation_sets(index: &DiscoveryIndex) -> Result<(), IndexError> {
    if index.operation_sets.len() > index.data_services.len()
        || !index
            .operation_sets
            .windows(2)
            .all(|p| p[0].record_id < p[1].record_id)
    {
        return Err(IndexError::Invalid);
    }
    for set in &index.operation_sets {
        validate_operation_set(set)?;
        let pos = index
            .data_services
            .binary_search_by(|s| s.record_id.cmp(&set.record_id))
            .map_err(|_| IndexError::Invalid)?;
        let service = &index.data_services[pos];
        if service.service_kind != DataServiceKind::DataService || service.endpoint_url.is_none() {
            return Err(IndexError::Invalid);
        }
    }
    Ok(())
}

pub fn mapping_revision(mappings: &[CompiledEvidenceMapping]) -> Result<String, IndexError> {
    semantic_revision(mappings)
}

fn semantic_revision<T: Serialize + ?Sized>(value: &T) -> Result<String, IndexError> {
    let value = serde_json::to_value(value).map_err(|_| IndexError::Invalid)?;
    let bytes = canonicalize_json(&value).map_err(|_| IndexError::Invalid)?;
    Ok(format!("sha256:{}", hex_digest(&bytes)))
}

pub(crate) fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

pub fn validate_index(index: &DiscoveryIndex) -> Result<(), IndexError> {
    if index.api_version != INDEX_API_VERSION
        || index.kind != INDEX_KIND
        || !valid_digest(&index.catalog_revision)
        || !valid_digest(&index.mapping_revision)
        || !valid_timestamp(&index.built_at)
    {
        return Err(IndexError::Invalid);
    }
    if index.origins.len() > MAXIMUM_ORIGINS
        || index
            .services
            .len()
            .saturating_add(index.data_services.len())
            .saturating_add(index.dsp_datasets.len())
            > MAXIMUM_SERVICES
        || index.mappings.len() > MAXIMUM_MAPPINGS
    {
        return Err(IndexError::BoundExceeded);
    }

    let mut origin_ids = BTreeSet::new();
    let mut origin_urls = BTreeSet::new();
    for origin in &index.origins {
        validate_origin(origin)?;
        if !origin_ids.insert(origin.origin_id.as_str())
            || !origin_urls.insert(origin.catalog_url.as_str())
        {
            return Err(IndexError::Invalid);
        }
    }
    if !index
        .origins
        .windows(2)
        .all(|pair| pair[0].origin_id < pair[1].origin_id)
    {
        return Err(IndexError::Invalid);
    }

    let lookup_source = |id: &str, url: &str, digest: &str, fetched: &str| {
        let position = index
            .origins
            .binary_search_by(|origin| origin.origin_id.as_str().cmp(id))
            .map_err(|_| IndexError::Invalid)?;
        let origin = &index.origins[position];
        if origin.catalog_url != url
            || origin.content_digest != digest
            || origin.fetched_at != fetched
        {
            return Err(IndexError::Invalid);
        }
        Ok(origin)
    };
    let mut record_ids = BTreeSet::new();
    for service in &index.services {
        validate_service(service)?;
        let origin = lookup_source(
            &service.origin_id,
            &service.origin_url,
            &service.origin_content_digest,
            &service.origin_fetched_at,
        )?;
        if origin.effective_kind() != OriginKind::Evidence || !record_ids.insert(&service.record_id)
        {
            return Err(IndexError::Invalid);
        }
    }
    for service in &index.data_services {
        validate_data_service(service)?;
        let origin = lookup_source(
            &service.origin_id,
            &service.origin_url,
            &service.origin_content_digest,
            &service.origin_fetched_at,
        )?;
        let expected_origin_kind = match service.service_kind {
            DataServiceKind::DataService => OriginKind::Dcat,
            DataServiceKind::DspConnector => OriginKind::Dsp,
        };
        if origin.effective_kind() != expected_origin_kind || !record_ids.insert(&service.record_id)
        {
            return Err(IndexError::Invalid);
        }
        if service.service_kind == DataServiceKind::DspConnector
            && origin.participant_id != service.participant_id
        {
            return Err(IndexError::Invalid);
        }
    }
    if !index
        .services
        .windows(2)
        .all(|pair| pair[0].record_id < pair[1].record_id)
        || !index
            .data_services
            .windows(2)
            .all(|pair| pair[0].record_id < pair[1].record_id)
    {
        return Err(IndexError::Invalid);
    }
    for dataset in &index.dsp_datasets {
        validate_dsp_dataset(dataset)?;
        let origin = lookup_source(
            &dataset.origin_id,
            &dataset.origin_url,
            &dataset.origin_content_digest,
            &dataset.origin_fetched_at,
        )?;
        if origin.effective_kind() != OriginKind::Dsp
            || origin.participant_id.as_deref() != Some(dataset.participant_id.as_str())
            || !record_ids.insert(&dataset.record_id)
        {
            return Err(IndexError::Invalid);
        }
        for dist in &dataset.distributions {
            let pos = index
                .data_services
                .binary_search_by(|s| s.record_id.cmp(&dist.access_service_record_id))
                .map_err(|_| IndexError::Invalid)?;
            let connector = &index.data_services[pos];
            if connector.service_kind != DataServiceKind::DspConnector
                || connector.origin_id != dataset.origin_id
                || connector.service_id != dist.access_service_id
            {
                return Err(IndexError::Invalid);
            }
        }
    }
    if !index
        .dsp_datasets
        .windows(2)
        .all(|pair| pair[0].record_id < pair[1].record_id)
    {
        return Err(IndexError::Invalid);
    }

    validate_operation_sets(index)?;
    let mut mapping_keys = BTreeSet::new();
    let mut mapping_ids = BTreeSet::new();
    for mapping in &index.mappings {
        validate_mapping(mapping)?;
        if !mapping_ids.insert(mapping.mapping_id.as_str())
            || !mapping_keys.insert((
                mapping.requirement_id.as_str(),
                mapping.jurisdiction.as_deref(),
            ))
        {
            return Err(IndexError::Invalid);
        }
    }
    if !index
        .mappings
        .windows(2)
        .all(|pair| mapping_sort_key(&pair[0]) < mapping_sort_key(&pair[1]))
    {
        return Err(IndexError::Invalid);
    }
    if index_catalog_revision(
        &index.services,
        &index.data_services,
        &index.dsp_datasets,
        &index.origins,
        &index.operation_sets,
    )? != index.catalog_revision
        || mapping_revision(&index.mappings)? != index.mapping_revision
    {
        return Err(IndexError::Invalid);
    }
    Ok(())
}

fn validate_publisher_claim(claim: &PublisherClaim) -> bool {
    (claim.id.is_some() || claim.name.is_some())
        && claim.id.as_deref().is_none_or(valid_uri_identifier)
        && claim.name.as_deref().is_none_or(valid_text)
        && (claim.name_language.is_none()
            || (claim.name.is_some()
                && claim
                    .name_language
                    .as_deref()
                    .is_some_and(valid_language_tag)))
}

fn validate_origin(origin: &OriginSummary) -> Result<(), IndexError> {
    if !valid_identifier(&origin.origin_id)
        || !valid_public_url(&origin.catalog_url)
        || !valid_digest(&origin.content_digest)
        || !valid_timestamp(&origin.fetched_at)
    {
        return Err(IndexError::Invalid);
    }
    match origin.effective_kind() {
        OriginKind::Evidence => {
            if origin.publisher.is_some() || origin.participant_id.is_some() {
                return Err(IndexError::Invalid);
            }
        }
        OriginKind::Dcat => {
            if origin.participant_id.is_some()
                || origin
                    .publisher
                    .as_ref()
                    .is_some_and(|claim| !validate_publisher_claim(claim))
            {
                return Err(IndexError::Invalid);
            }
        }
        OriginKind::Dsp => {
            if !origin
                .participant_id
                .as_deref()
                .is_some_and(valid_identifier)
                || origin
                    .publisher
                    .as_ref()
                    .is_some_and(|claim| !validate_publisher_claim(claim))
            {
                return Err(IndexError::Invalid);
            }
        }
    }
    Ok(())
}

pub fn validate_service(service: &ServiceRecord) -> Result<(), IndexError> {
    if !valid_identifier(&service.record_id)
        || !valid_uri_identifier(&service.binding_id)
        || !valid_uri_identifier(&service.service_id)
        || !valid_text(&service.title)
        || !valid_text(&service.description)
        || !valid_public_url(&service.endpoint_url)
        || !valid_optional_uri_identifier(&service.publisher_id)
        || !valid_optional_uri_identifier(&service.operator_id)
        || !valid_optional_uri_identifier(&service.registry_authority_id)
        || !valid_optional_uri_identifier(&service.legal_issuer_id)
        || !valid_optional_uri_identifier(&service.technical_provider_id)
        || !valid_sorted_identifiers(&service.jurisdictions, false)
        || !valid_sorted_identifiers(&service.conforms_to, false)
        || !valid_sorted_identifiers(&service.evidence_type_ids, true)
        || !valid_sorted_identifiers(&service.semantic_class_ids, true)
        || !valid_sorted_identifiers(&service.operation_family_ids, true)
        || !valid_identifier(&service.origin_id)
        || !valid_public_url(&service.origin_url)
        || !valid_digest(&service.origin_content_digest)
        || !valid_timestamp(&service.origin_fetched_at)
    {
        return Err(IndexError::Invalid);
    }
    if service.evidence_type_ids.is_empty()
        || !service.semantic_class_ids.is_empty()
        || !service.operation_family_ids.is_empty()
    {
        Err(IndexError::Invalid)
    } else {
        Ok(())
    }
}

pub fn validate_data_service(service: &DataServiceRecord) -> Result<(), IndexError> {
    if !valid_identifier(&service.record_id)
        || !valid_uri_identifier(&service.service_id)
        || !valid_text(&service.title)
        || !service
            .title_language
            .as_deref()
            .is_none_or(valid_language_tag)
        || !service.description.as_deref().is_none_or(valid_text)
        || (service.description_language.is_some()
            && (service.description.is_none()
                || !service
                    .description_language
                    .as_deref()
                    .is_some_and(valid_language_tag)))
        || !service.publisher.as_deref().is_none_or(valid_text)
        || !service
            .publisher_id
            .as_deref()
            .is_none_or(valid_uri_identifier)
        || (service.publisher_language.is_some()
            && (service.publisher.is_none()
                || !service
                    .publisher_language
                    .as_deref()
                    .is_some_and(valid_language_tag)))
        || !service.endpoint_url.as_deref().is_none_or(valid_public_url)
        || !service
            .endpoint_description
            .as_deref()
            .is_none_or(valid_public_url)
        || !valid_sorted_identifiers(&service.conforms_to, true)
        || !valid_serves_datasets(&service.serves_datasets)
        || !valid_identifier(&service.origin_id)
        || !valid_public_url(&service.origin_url)
        || !valid_digest(&service.origin_content_digest)
        || !valid_timestamp(&service.origin_fetched_at)
    {
        return Err(IndexError::Invalid);
    }
    let advertises_dsp = service
        .conforms_to
        .iter()
        .any(|profile| profile == DSP_CONFORMS_TO);
    match service.service_kind {
        DataServiceKind::DataService => {
            if service.participant_id.is_some() || advertises_dsp {
                return Err(IndexError::Invalid);
            }
        }
        DataServiceKind::DspConnector => {
            if !service
                .participant_id
                .as_deref()
                .is_some_and(valid_identifier)
                || service.endpoint_url.is_none()
                || !advertises_dsp
            {
                return Err(IndexError::Invalid);
            }
        }
    }
    Ok(())
}

fn valid_serves_datasets(datasets: &[CatalogDatasetRef]) -> bool {
    datasets.len() <= MAXIMUM_VALUES_PER_FIELD
        && datasets.iter().all(|dataset| {
            valid_uri_identifier(&dataset.id)
                && dataset.title.as_deref().is_none_or(valid_text)
                && (dataset.title_language.is_none()
                    || (dataset.title.is_some()
                        && dataset
                            .title_language
                            .as_deref()
                            .is_some_and(valid_language_tag)))
        })
        && datasets.windows(2).all(|pair| pair[0].id < pair[1].id)
}

pub fn validate_dsp_dataset(dataset: &DspDatasetRecord) -> Result<(), IndexError> {
    if dataset.distributions.len() > MAXIMUM_VALUES_PER_FIELD {
        return Err(IndexError::BoundExceeded);
    }
    if !valid_identifier(&dataset.record_id)
        || !valid_identifier(&dataset.dataset_id)
        || !valid_uri_identifier(&dataset.dataset_iri)
        || !dataset.title.as_deref().is_none_or(valid_text)
        || (dataset.title_language.is_some()
            && (dataset.title.is_none()
                || !dataset
                    .title_language
                    .as_deref()
                    .is_some_and(valid_language_tag)))
        || !dataset.description.as_deref().is_none_or(valid_text)
        || (dataset.description_language.is_some()
            && (dataset.description.is_none()
                || !dataset
                    .description_language
                    .as_deref()
                    .is_some_and(valid_language_tag)))
        || !valid_identifier(&dataset.participant_id)
        || dataset.distributions.is_empty()
        || !dataset.distributions.iter().all(|dist| {
            valid_identifier(&dist.format)
                && valid_uri_identifier(&dist.access_service_id)
                && valid_identifier(&dist.access_service_record_id)
        })
        || !dataset.distributions.windows(2).all(|pair| {
            (
                &pair[0].format,
                &pair[0].access_service_id,
                &pair[0].access_service_record_id,
            ) < (
                &pair[1].format,
                &pair[1].access_service_id,
                &pair[1].access_service_record_id,
            )
        })
        || !valid_identifier(&dataset.origin_id)
        || !valid_public_url(&dataset.origin_url)
        || !valid_digest(&dataset.origin_content_digest)
        || !valid_timestamp(&dataset.origin_fetched_at)
    {
        return Err(IndexError::Invalid);
    }
    Ok(())
}

fn validate_mapping(mapping: &CompiledEvidenceMapping) -> Result<(), IndexError> {
    if !valid_uri_identifier(&mapping.mapping_id)
        || !valid_uri_identifier(&mapping.mapping_authority_id)
        || !valid_uri_identifier(&mapping.requirement_id)
        || !valid_optional_uri_identifier(&mapping.jurisdiction)
        || mapping.alternatives.is_empty()
    {
        return Err(IndexError::Invalid);
    }
    if mapping.alternatives.len() > MAXIMUM_ALTERNATIVES_PER_MAPPING {
        return Err(IndexError::BoundExceeded);
    }
    for alternative in &mapping.alternatives {
        if !valid_uri_identifier(&alternative.evidence_type_list_id)
            || !valid_sorted_identifiers(&alternative.evidence_type_ids, false)
        {
            return Err(IndexError::Invalid);
        }
        if alternative.evidence_type_ids.len() > MAXIMUM_EVIDENCE_TYPES_PER_ALTERNATIVE {
            return Err(IndexError::BoundExceeded);
        }
    }
    if !mapping
        .alternatives
        .windows(2)
        .all(|pair| pair[0].evidence_type_list_id < pair[1].evidence_type_list_id)
    {
        return Err(IndexError::Invalid);
    }
    Ok(())
}

fn mapping_sort_key(mapping: &CompiledEvidenceMapping) -> (&str, Option<&str>, &str) {
    (
        mapping.requirement_id.as_str(),
        mapping.jurisdiction.as_deref(),
        mapping.mapping_id.as_str(),
    )
}

pub fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAXIMUM_IDENTIFIER_CHARACTERS
        && value.trim() == value
        && !value.chars().any(char::is_whitespace)
        && !value.bytes().any(|byte| byte.is_ascii_control())
}

pub fn valid_uri_identifier(value: &str) -> bool {
    if !valid_identifier(value) {
        return false;
    }
    Url::parse(value).is_ok_and(|url| !url.scheme().is_empty())
}

fn valid_optional_uri_identifier(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(valid_uri_identifier)
}

pub fn valid_text(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAXIMUM_TEXT_CHARACTERS
        && !value.chars().any(|character| character.is_control())
}

pub fn valid_language_tag(value: &str) -> bool {
    if value.is_empty() || value.len() > MAXIMUM_LANGUAGE_TAG_CHARACTERS {
        return false;
    }
    let mut parts = value.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    (1..=8).contains(&primary.len())
        && primary.bytes().all(|b| b.is_ascii_alphabetic())
        && parts.all(|subtag| {
            (1..=8).contains(&subtag.len()) && subtag.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

fn valid_sorted_identifiers(values: &[String], allow_empty: bool) -> bool {
    (allow_empty || !values.is_empty())
        && values.len() <= MAXIMUM_VALUES_PER_FIELD
        && values.iter().all(|value| valid_uri_identifier(value))
        && values.windows(2).all(|pair| pair[0] < pair[1])
}

pub fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_timestamp(value: &str) -> bool {
    value.len() <= 64 && OffsetDateTime::parse(value, &Rfc3339).is_ok()
}

pub fn valid_public_url(value: &str) -> bool {
    value.chars().count() <= MAXIMUM_IDENTIFIER_CHARACTERS
        && registry_discovery_profile::is_valid_endpoint_url(value, true)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn example_index() -> DiscoveryIndex {
        let origin = OriginSummary {
            origin_id: "origin-a".into(),
            catalog_url: "https://provider.example/catalog.jsonld".into(),
            content_digest: format!("sha256:{}", "1".repeat(64)),
            fetched_at: "2026-08-14T00:00:00Z".into(),
            source_kind: None,
            publisher: None,
            participant_id: None,
        };
        let services = vec![ServiceRecord {
            record_id: "record-a".into(),
            binding_id: "urn:example:binding:a".into(),
            service_id: "urn:example:service:a".into(),
            service_kind: ServiceKind::Evidence,
            title: "Evidence service".into(),
            description: "Issues minimum-disclosure evidence".into(),
            endpoint_url: "https://provider.example/evidence".into(),
            publisher_id: Some("urn:example:publisher".into()),
            operator_id: None,
            registry_authority_id: None,
            legal_issuer_id: Some("urn:example:issuer".into()),
            technical_provider_id: Some("urn:example:provider".into()),
            jurisdictions: vec!["urn:example:jurisdiction".into()],
            conforms_to: vec!["urn:example:evidence-profile".into()],
            evidence_type_ids: vec!["urn:example:evidence-type".into()],
            semantic_class_ids: Vec::new(),
            operation_family_ids: Vec::new(),
            origin_id: origin.origin_id.clone(),
            origin_url: origin.catalog_url.clone(),
            origin_content_digest: origin.content_digest.clone(),
            origin_fetched_at: origin.fetched_at.clone(),
        }];
        let mappings = vec![CompiledEvidenceMapping {
            mapping_id: "urn:example:mapping".into(),
            mapping_authority_id: "urn:example:authority".into(),
            requirement_id: "urn:example:requirement".into(),
            jurisdiction: Some("urn:example:jurisdiction".into()),
            alternatives: vec![EvidenceTypeAlternative {
                evidence_type_list_id: "urn:example:list".into(),
                evidence_type_ids: vec!["urn:example:evidence-type".into()],
            }],
        }];
        DiscoveryIndex {
            api_version: INDEX_API_VERSION.into(),
            kind: INDEX_KIND.into(),
            catalog_revision: catalog_revision(&services).unwrap(),
            mapping_revision: mapping_revision(&mappings).unwrap(),
            built_at: "2026-08-14T00:00:01Z".into(),
            origins: vec![origin],
            services,
            data_services: Vec::new(),
            dsp_datasets: Vec::new(),
            operation_sets: Vec::new(),
            mappings,
        }
    }

    #[test]
    fn canonical_index_round_trips_through_strict_startup_parser() {
        let index = example_index();
        let bytes = canonical_index_bytes(&index).unwrap();
        assert_eq!(parse_index(&bytes).unwrap(), index);
    }

    #[test]
    fn duplicate_members_and_noncanonical_indexes_are_refused() {
        assert_eq!(
            parse_index(br#"{"apiVersion":"a","apiVersion":"b"}"#),
            Err(IndexError::Invalid)
        );
        let pretty = serde_json::to_vec_pretty(&example_index()).unwrap();
        assert_eq!(parse_index(&pretty), Err(IndexError::NotCanonical));
    }

    #[test]
    fn an_index_with_the_retired_header_is_refused_with_rebuild_guidance() {
        let mut value = serde_json::to_value(example_index()).unwrap();
        let members = value.as_object_mut().unwrap();
        members.remove("apiVersion");
        members.remove("kind");
        members.insert(
            RETIRED_INDEX_HEADER.into(),
            "registry-discovery/index/v1alpha1".into(),
        );
        let bytes = canonicalize_json(&value).unwrap();
        let refusal = parse_index(&bytes).unwrap_err();
        assert_eq!(refusal, IndexError::RetiredHeader);
        assert_eq!(refusal.code(), "discovery.index.retired-header");
        assert!(refusal.suggested_action().contains("discoveryctl package"));
        assert!(refusal
            .suggested_action()
            .contains("package.expectedDigest"));
    }

    #[test]
    fn an_index_of_another_kind_or_version_is_invalid() {
        let mut index = example_index();
        index.kind = "DiscoveryOrigins".into();
        assert_eq!(validate_index(&index), Err(IndexError::Invalid));
        let mut index = example_index();
        index.api_version = "id.registrystack.org/formats/discovery/index/v2".into();
        assert_eq!(validate_index(&index), Err(IndexError::Invalid));
    }

    #[test]
    fn every_refusal_has_a_code_and_a_fix() {
        for refusal in [
            IndexError::Invalid,
            IndexError::BoundExceeded,
            IndexError::NotCanonical,
            IndexError::RetiredHeader,
        ] {
            assert!(refusal.code().starts_with("discovery.index."));
            assert!(!refusal.finding().is_empty());
            assert!(refusal.suggested_action().ends_with('.'));
        }
    }

    #[test]
    fn canonical_index_output_enforces_the_runtime_byte_bound() {
        assert_eq!(
            enforce_index_byte_bound(vec![0; 5], 4),
            Err(IndexError::BoundExceeded)
        );
        assert_eq!(enforce_index_byte_bound(vec![0; 4], 4).unwrap().len(), 4);
    }

    #[test]
    fn record_and_origin_identifiers_refuse_surrounding_whitespace() {
        assert!(valid_identifier("origin-a"));
        assert!(!valid_identifier(" origin-a"));
        assert!(!valid_identifier("origin-a "));
        assert!(!valid_identifier("origin a"));
        assert!(!valid_identifier("origin\u{00a0}a"));
    }

    #[test]
    fn semantic_uri_identifiers_accept_rdf_fragment_iris() {
        let fragment = "https://example.org/vocabulary#AdultStatus";
        assert!(valid_uri_identifier(fragment));

        let mut index = example_index();
        index.services[0].service_id = "https://example.org/services#evidence".into();
        index.services[0].jurisdictions = vec!["https://example.org/areas#north".into()];
        index.services[0].conforms_to = vec!["https://example.org/profiles#signed".into()];
        index.services[0].evidence_type_ids = vec![fragment.into()];
        index.mappings[0].mapping_id = "https://example.org/mappings#adult".into();
        index.mappings[0].mapping_authority_id = "https://example.org/authorities#one".into();
        index.mappings[0].requirement_id = "https://example.org/requirements#adult".into();
        index.mappings[0].jurisdiction = Some("https://example.org/areas#north".into());
        index.mappings[0].alternatives[0].evidence_type_list_id =
            "https://example.org/lists#adult".into();
        index.mappings[0].alternatives[0].evidence_type_ids = vec![fragment.into()];
        index.catalog_revision = catalog_revision(&index.services).unwrap();
        index.mapping_revision = mapping_revision(&index.mappings).unwrap();

        validate_index(&index).expect("fragment IRIs are valid semantic identifiers");
    }

    #[test]
    fn public_string_bounds_count_unicode_characters_not_utf8_bytes() {
        let text = "é".repeat(MAXIMUM_TEXT_CHARACTERS);
        assert!(text.len() > MAXIMUM_TEXT_CHARACTERS);
        assert!(valid_text(&text));
        assert!(!valid_text(&format!("{text}é")));

        let prefix = "https://example.org/vocabulary#";
        let identifier = format!(
            "{prefix}{}",
            "界".repeat(MAXIMUM_IDENTIFIER_CHARACTERS - prefix.chars().count())
        );
        assert!(identifier.len() > MAXIMUM_IDENTIFIER_CHARACTERS);
        assert!(valid_uri_identifier(&identifier));
        assert!(!valid_uri_identifier(&format!("{identifier}界")));
    }

    #[test]
    fn public_urls_refuse_raw_whitespace_and_controls_before_url_parsing() {
        for value in [
            "https://provider.example/catalog.jsonld",
            "http://localhost:8080/catalog.jsonld",
            "http://127.0.0.1:8080/catalog.jsonld",
            "http://[::1]:8080/catalog.jsonld",
        ] {
            assert!(valid_public_url(value), "{value:?}");
        }
        for value in [
            "http://127.0.0.2:8080/catalog.jsonld",
            "http://[::2]:8080/catalog.jsonld",
            " https://provider.example/catalog.jsonld",
            "https://provider.example/catalog.jsonld ",
            "https://provider.example/catalog path",
            "https://provider.example/catalog\npath",
            "https://provider.example/catalog\u{0085}path",
        ] {
            assert!(!valid_public_url(value), "{value:?}");
        }
    }

    #[test]
    fn pre_retirement_mixed_index_is_refused_as_a_whole() {
        let bytes = include_bytes!(
            "../../../products/discovery/fixtures/compatibility/pre-retirement-mixed-index.json"
        );
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        assert_eq!(parse_index(bytes), Err(IndexError::RetiredHeader));
    }

    #[test]
    fn alpha_index_api_version_requires_rebuilding_with_the_stable_format() {
        let mut value = serde_json::to_value(example_index()).unwrap();
        value["apiVersion"] =
            serde_json::json!("id.registrystack.org/formats/discovery/index/v1alpha1");
        let refusal = parse_index(&canonicalize_json(&value).unwrap()).unwrap_err();
        assert_eq!(refusal, IndexError::RetiredHeader);
        assert!(refusal.suggested_action().contains("discoveryctl package"));
        assert!(refusal
            .suggested_action()
            .contains("package.expectedDigest"));
    }

    #[test]
    fn relay_is_an_invalid_service_kind_in_a_stable_index() {
        let mut value = serde_json::to_value(example_index()).unwrap();
        value["services"][0]["serviceKind"] = serde_json::json!("relay");
        assert_eq!(
            parse_index(&canonicalize_json(&value).unwrap()),
            Err(IndexError::Invalid)
        );
    }

    #[test]
    fn duplicate_exact_mapping_keys_are_refused() {
        let mut index = example_index();
        let mut duplicate = index.mappings[0].clone();
        duplicate.mapping_id = "urn:example:mapping:duplicate".into();
        index.mappings.push(duplicate);
        index.mapping_revision = mapping_revision(&index.mappings).unwrap();
        assert_eq!(validate_index(&index), Err(IndexError::Invalid));
    }

    #[test]
    fn build_time_provenance_does_not_change_semantic_revisions() {
        let mut later = example_index();
        later.built_at = "2026-08-15T00:00:00Z".into();
        later.origins[0].fetched_at = "2026-08-15T00:00:00Z".into();
        later.services[0].origin_fetched_at = later.origins[0].fetched_at.clone();
        assert_eq!(
            catalog_revision(&later.services).unwrap(),
            example_index().catalog_revision
        );
    }

    #[test]
    fn records_from_distinct_origins_never_merge() {
        let mut index = example_index();
        let mut second_origin = index.origins[0].clone();
        second_origin.origin_id = "origin-b".into();
        second_origin.catalog_url = "https://other.example/catalog.jsonld".into();
        index.origins.push(second_origin.clone());
        let mut second = index.services[0].clone();
        second.record_id = "record-b".into();
        second.origin_id = second_origin.origin_id;
        second.origin_url = second_origin.catalog_url;
        index.services.push(second);
        index.catalog_revision = catalog_revision(&index.services).unwrap();
        validate_index(&index).unwrap();
        assert_eq!(index.services[0].service_id, index.services[1].service_id);
        assert_ne!(index.services[0].origin_id, index.services[1].origin_id);
    }
}
