// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use registry_discovery::{
    canonical_index_bytes, index_catalog_revision, mapping_revision, record_index_posture,
    validate_index, CompiledEvidenceMapping, DataServiceRecord, DiscoveryIndex, DspDatasetRecord,
    EvidenceTypeAlternative, OperationSet, OriginSummary, ServiceRecord, INDEX_API_VERSION,
    INDEX_FILE, INDEX_KIND, MAXIMUM_INDEX_BYTES, MAXIMUM_PACKAGE_BYTES, MAXIMUM_PACKAGE_DEPTH,
    MAXIMUM_PACKAGE_FILES, MAXIMUM_SERVICES, PACKAGE_COMMAND,
};
use registry_manifest_core::dcat_reader::DcatReadError;
use registry_platform_config::{
    write_package, DeclaredPosture, PackageError, PackageLimits, Posture, PostureReport,
    VerifiedPackage,
};
use registry_platform_httputil::select::{select_destination, validate_selected_fetch};
use registry_platform_httputil::{
    read_bounded, validate_response_headers, FetchUrlPolicy, PeerPolicy, ResponseHeaderError,
};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_ENCODING, CONTENT_TYPE};
use reqwest::StatusCode;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;

use crate::project::{
    check_project, ApprovedOrigin, AuthoredEvidenceMapping, CheckedProject, OriginProfile,
    ProjectError,
};

mod dcat;
mod dsp;
mod dsp_schemas;

pub use dsp::{
    fetch_dsp_dataset, FetchedDspDataset, FetchedDspDistribution, DSP_WIRE_VERSION, MAX_DSP_PAGES,
};

pub(super) const DNS_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

fn package_limits() -> PackageLimits {
    PackageLimits {
        max_files: MAXIMUM_PACKAGE_FILES,
        max_file_bytes: MAXIMUM_INDEX_BYTES,
        max_total_bytes: MAXIMUM_PACKAGE_BYTES,
        max_depth: MAXIMUM_PACKAGE_DEPTH,
        ..PackageLimits::default()
    }
}

#[derive(Debug, Error)]
pub enum BuildError {
    #[error("{0}")]
    Project(#[from] ProjectError),
    #[error("an approved Discovery origin could not be fetched safely")]
    Fetch,
    #[error("the Discovery dataset runtime could not start")]
    DatasetRuntime,
    #[error(
        "an approved Discovery origin requires authentication; public Discovery only consumes \
         unauthenticated catalog endpoints"
    )]
    UnsupportedAuthentication,
    #[error(
        "an approved Discovery origin answers as a development service, and this run declares \
         production. Run the provider in production, or declare development with \
         REGISTRY_STACK_POSTURE=development or --posture development"
    )]
    DevelopmentPeer,
    #[error("an approved Discovery origin returned an invalid public description")]
    Description,
    #[error("[{code}] {0}", code = .0.code())]
    Dcat(#[from] DcatReadError),
    #[error(
        "Discovery cannot publish {0}. Supply a public HTTPS URL without credentials, query, \
         fragment or empty path segments."
    )]
    DcatEndpoint(&'static str),
    #[error("Discovery cannot publish {0}. {1}")]
    DcatField(&'static str, &'static str),
    #[error(
        "Discovery accepts up to {limit} distinct values for {0} per service.",
        limit = registry_discovery::MAXIMUM_VALUES_PER_FIELD
    )]
    DcatLimit(&'static str),
    #[error("Discovery cannot publish {0}. Supply 1 to {limit} characters without control characters.", limit = registry_discovery::MAXIMUM_TEXT_CHARACTERS)]
    DcatText(&'static str),
    #[error("the connector returned HTTP 404 for the requested dataset")]
    DatasetNotFound,
    #[error("an approved Discovery origin referenced an unexpected remote JSON-LD context")]
    RemoteContext,
    #[error("an operator-approved OpenAPI contract could not be matched, fetched, or validated")]
    Contract,
    #[error(
        "an approved DSP origin must announce one matching 2025-1 HTTPS protocol entry at \
         <root>/.well-known/dspace-version and use a consistent connector version"
    )]
    DspVersionMismatch,
    #[error(
        "an approved DSP 2025-1 origin returned an invalid, off-origin, conflicting, looping, or \
         oversized pagination link"
    )]
    DspPagination,
    #[error(
        "an approved Discovery origin returned the retired catalog media type; republish with \
         registry-discovery-v1, then run `discoveryctl package`"
    )]
    RetiredMediaType,
    #[error("the Discovery index could not be compiled")]
    Compile,
    #[error("{0}")]
    Package(#[from] PackageError),
}

/// The index and shared package identity produced from one collection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackagedDiscovery {
    pub index: DiscoveryIndex,
    pub package_digest: String,
    pub posture_diagnostics: Vec<registry_platform_yaml::Diagnostic>,
}

/// Expose only the operator's local origin name in CLI diagnostics.
/// Library callers continue to receive the original typed failure category.
#[derive(Debug, Error)]
pub(super) enum PackageFailure {
    #[error(transparent)]
    Build(#[from] BuildError),
    #[error("Check origin '{id}' in origins.yaml. {source}")]
    Origin { id: String, source: BuildError },
}

impl PackageFailure {
    fn category(self) -> BuildError {
        let error = match self {
            Self::Build(error) | Self::Origin { source: error, .. } => error,
        };
        // Library consumers handle forbidden remote contexts across both
        // profiles. The CLI also has the DCAT reader's specific diagnostic.
        match error {
            BuildError::Dcat(DcatReadError::RemoteContextNotAllowed) => BuildError::RemoteContext,
            other => other,
        }
    }
}

pub async fn package_project(
    project_root: &Path,
    output: &Path,
    declared: DeclaredPosture,
    revision: Option<&str>,
) -> Result<PackagedDiscovery, BuildError> {
    package_with_context(project_root, output, declared, revision)
        .await
        .map_err(PackageFailure::category)
}

pub(super) async fn package_with_context(
    project_root: &Path,
    output: &Path,
    declared: DeclaredPosture,
    revision: Option<&str>,
) -> Result<PackagedDiscovery, PackageFailure> {
    package_project_with_timeouts(
        project_root,
        output,
        declared,
        revision,
        None,
        DNS_TIMEOUT,
        FETCH_TIMEOUT,
    )
    .await
}

pub async fn package_project_at(
    project_root: &Path,
    output: &Path,
    declared: DeclaredPosture,
    revision: Option<&str>,
    built_at: OffsetDateTime,
) -> Result<PackagedDiscovery, BuildError> {
    package_project_with_timeouts(
        project_root,
        output,
        declared,
        revision,
        Some(built_at),
        DNS_TIMEOUT,
        FETCH_TIMEOUT,
    )
    .await
    .map_err(PackageFailure::category)
}

async fn package_project_with_timeouts(
    project_root: &Path,
    output: &Path,
    declared: DeclaredPosture,
    revision: Option<&str>,
    fixed_built_at: Option<OffsetDateTime>,
    dns_timeout: Duration,
    fetch_timeout: Duration,
) -> Result<PackagedDiscovery, PackageFailure> {
    let checked = check_project(project_root, declared).map_err(BuildError::Project)?;
    let policy = match declared.posture {
        Posture::Production => FetchUrlPolicy::strict(),
        Posture::Development => FetchUrlPolicy::https_or_loopback(),
    };
    let CollectedOrigins {
        mut origins,
        mut services,
        mut data_services,
        mut dsp_datasets,
        mut operation_sets,
    } = fetch_origins(
        project_root,
        &checked,
        declared,
        &policy,
        dns_timeout,
        fetch_timeout,
    )
    .await?;
    origins.sort_by(|left, right| left.origin_id.cmp(&right.origin_id));
    services.sort_by(|left, right| left.record_id.cmp(&right.record_id));
    data_services.sort_by(|left, right| left.record_id.cmp(&right.record_id));
    dsp_datasets.sort_by(|left, right| left.record_id.cmp(&right.record_id));
    operation_sets.sort_by(|left, right| left.record_id.cmp(&right.record_id));
    let mut mappings = compile_mappings(checked.mappings);
    mappings.sort_by(|left, right| {
        left.requirement_id
            .cmp(&right.requirement_id)
            .then(left.jurisdiction.cmp(&right.jurisdiction))
            .then(left.mapping_id.cmp(&right.mapping_id))
    });
    let catalog_revision = index_catalog_revision(
        &services,
        &data_services,
        &dsp_datasets,
        &origins,
        &operation_sets,
    )
    .map_err(|_| BuildError::Compile)?;
    let mapping_revision = mapping_revision(&mappings).map_err(|_| BuildError::Compile)?;
    let timestamp = fixed_built_at
        .unwrap_or_else(OffsetDateTime::now_utc)
        .format(&Rfc3339)
        .map_err(|_| BuildError::Compile)?;

    let index = DiscoveryIndex {
        api_version: INDEX_API_VERSION.to_owned(),
        kind: INDEX_KIND.to_owned(),
        catalog_revision,
        mapping_revision,
        built_at: timestamp,
        origins,
        services,
        data_services,
        dsp_datasets,
        operation_sets,
        mappings,
    };
    let mut posture = PostureReport::new(declared);
    record_index_posture(&index, &mut posture, |host| {
        registry_platform_httputil::loopback::loopback_host(host).is_some()
    });
    let index_path = output.join(INDEX_FILE);
    posture.decide(&index_path).map_err(|error| {
        BuildError::Project(ProjectError {
            report: registry_platform_yaml::Report::new(error.diagnostics().to_vec()),
            unavailable: false,
        })
    })?;
    let package = write_index_package(&index, output, revision, MAXIMUM_INDEX_BYTES)?;
    Ok(PackagedDiscovery {
        index,
        package_digest: package.digest().to_owned(),
        posture_diagnostics: posture.diagnostics(&index_path),
    })
}

fn write_index_package(
    index: &DiscoveryIndex,
    output: &Path,
    revision: Option<&str>,
    maximum_index_bytes: u64,
) -> Result<VerifiedPackage, BuildError> {
    validate_index(index).map_err(|_| BuildError::Compile)?;
    let bytes = canonical_index_bytes(index).map_err(|_| BuildError::Compile)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > maximum_index_bytes) {
        return Err(BuildError::Compile);
    }
    let files = BTreeMap::from([(INDEX_FILE.to_owned(), bytes)]);
    write_package(output, &files, revision, &package_limits(), PACKAGE_COMMAND)
        .map_err(BuildError::from)
}

// Account for repeated origin and publisher metadata before collecting
// records for revision hashing. The complete package is bounded separately.
pub(super) struct RecordBudget {
    records: usize,
    bytes: u64,
}

impl Default for RecordBudget {
    fn default() -> Self {
        Self {
            records: MAXIMUM_SERVICES,
            bytes: MAXIMUM_INDEX_BYTES,
        }
    }
}

impl RecordBudget {
    pub(super) fn include(
        &mut self,
        record: &(impl serde::Serialize + ?Sized),
    ) -> Result<(), BuildError> {
        self.records = self.records.checked_sub(1).ok_or(BuildError::Compile)?;
        self.include_bytes(record)
    }

    pub(super) fn include_bytes(
        &mut self,
        record: &(impl serde::Serialize + ?Sized),
    ) -> Result<(), BuildError> {
        let bytes = serde_json::to_vec(record).map_err(|_| BuildError::Compile)?;
        let len = u64::try_from(bytes.len()).map_err(|_| BuildError::Compile)?;
        self.bytes = self.bytes.checked_sub(len).ok_or(BuildError::Compile)?;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub(super) struct CollectedOrigins {
    pub(super) origins: Vec<OriginSummary>,
    pub(super) services: Vec<ServiceRecord>,
    pub(super) data_services: Vec<DataServiceRecord>,
    pub(super) dsp_datasets: Vec<DspDatasetRecord>,
    pub(super) operation_sets: Vec<OperationSet>,
}

pub(super) struct FetchContext<'a> {
    pub(super) policy: &'a FetchUrlPolicy,
    pub(super) peer_policy: PeerPolicy,
    pub(super) dns_timeout: Duration,
    pub(super) fetch_timeout: Duration,
}

pub(super) struct RawHttpResponse {
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
    pub(super) body: Vec<u8>,
}

async fn fetch_origins(
    project_root: &Path,
    project: &CheckedProject,
    declared: DeclaredPosture,
    policy: &FetchUrlPolicy,
    dns_timeout: Duration,
    fetch_timeout: Duration,
) -> Result<CollectedOrigins, PackageFailure> {
    let peer_policy = match declared.posture {
        Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
        Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
    };
    let fetch = FetchContext {
        policy,
        peer_policy,
        dns_timeout,
        fetch_timeout,
    };
    let mut collected = CollectedOrigins::default();
    let mut budget = RecordBudget::default();
    let mut record_ids = BTreeSet::new();

    for approved in project.origins.iter().filter(|origin| origin.enabled) {
        let failure = |source| PackageFailure::Origin {
            id: approved.id.to_string(),
            source,
        };
        match approved.profile {
            OriginProfile::RegistryDiscoveryV1 => {
                let bytes = fetch_evidence_origin(approved, &fetch)
                    .await
                    .map_err(failure)?;
                collect_evidence_origin(
                    approved,
                    &bytes,
                    &mut collected,
                    &mut budget,
                    &mut record_ids,
                )
                .map_err(failure)?;
            }
            OriginProfile::DcatJsonLd => {
                dcat::collect(
                    project_root,
                    approved,
                    &fetch,
                    &mut collected,
                    &mut budget,
                    &mut record_ids,
                )
                .await
                .map_err(failure)?;
            }
            OriginProfile::Dsp2025_1 => {
                dsp::collect(
                    approved,
                    &fetch,
                    &mut collected,
                    &mut budget,
                    &mut record_ids,
                )
                .await
                .map_err(failure)?;
            }
        }
    }
    Ok(collected)
}

pub(super) async fn send_get(
    url: &Url,
    accept: &'static str,
    fetch: &FetchContext<'_>,
    max_bytes: usize,
) -> Result<RawHttpResponse, BuildError> {
    // Named hosts and HTTPS keep their DNS-pinned admission policy.
    let response = if fetch.policy.allow_localhost
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
    {
        let selected = select_destination(url, None, &[]).map_err(|_| BuildError::Fetch)?;
        validate_selected_fetch(&selected)
            .map_err(|_| BuildError::Fetch)?
            .get(&HeaderValue::from_static(accept), fetch.fetch_timeout)
            .await
            .map_err(|_| BuildError::Fetch)?
    } else {
        fetch
            .policy
            .validate_dns_pinned_for_immediate_fetch_with_timeout(url, fetch.dns_timeout)
            .await
            .map_err(|_| BuildError::Fetch)?
            .immediate_get_with_timeout(fetch.fetch_timeout)
            .map_err(|_| BuildError::Fetch)?
            .header(ACCEPT, accept)
            .send()
            .await
            .map_err(|_| BuildError::Fetch)?
    };
    finish_response(response, fetch.peer_policy, max_bytes).await
}

pub(super) async fn send_post_json(
    url: &Url,
    body: &[u8],
    accept: &'static str,
    fetch: &FetchContext<'_>,
    max_bytes: usize,
) -> Result<RawHttpResponse, BuildError> {
    let response = fetch
        .policy
        .validate_dns_pinned_for_immediate_fetch_with_timeout(url, fetch.dns_timeout)
        .await
        .map_err(|_| BuildError::Fetch)?
        .immediate_request_with_timeout(reqwest::Method::POST, fetch.fetch_timeout)
        .map_err(|_| BuildError::Fetch)?
        .header(ACCEPT, accept)
        .header(CONTENT_TYPE, "application/json")
        .body(body.to_vec())
        .send()
        .await
        .map_err(|_| BuildError::Fetch)?;
    finish_response(response, fetch.peer_policy, max_bytes).await
}

async fn finish_response(
    response: reqwest::Response,
    peer_policy: PeerPolicy,
    max_bytes: usize,
) -> Result<RawHttpResponse, BuildError> {
    validate_response_headers(response.headers(), peer_policy).map_err(|error| match error {
        ResponseHeaderError::DevelopmentPeer => BuildError::DevelopmentPeer,
        _ => BuildError::Fetch,
    })?;
    if response
        .headers()
        .get(CONTENT_ENCODING)
        .is_some_and(|value| value.as_bytes() != b"identity")
    {
        return Err(BuildError::Fetch);
    }
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_bounded(
        response,
        u64::try_from(max_bytes).map_err(|_| BuildError::Compile)?,
    )
    .await
    .map_err(|_| BuildError::Fetch)?;
    Ok(RawHttpResponse {
        status,
        headers,
        body,
    })
}

pub(super) async fn fetch_get_bytes(
    url: &Url,
    accept: &'static str,
    fetch: &FetchContext<'_>,
    max_bytes: usize,
    accepts_media_type: fn(&HeaderValue) -> bool,
) -> Result<Vec<u8>, BuildError> {
    let response = send_get(url, accept, fetch, max_bytes).await?;
    if response.status != StatusCode::OK {
        return Err(BuildError::Fetch);
    }
    let mut values = response.headers.get_all(CONTENT_TYPE).iter();
    match (values.next(), values.next()) {
        (Some(value), None) if accepts_media_type(value) => Ok(response.body),
        _ => Err(BuildError::Fetch),
    }
}

async fn fetch_evidence_origin(
    approved: &ApprovedOrigin,
    fetch: &FetchContext<'_>,
) -> Result<Vec<u8>, BuildError> {
    let response = send_get(
        &approved.catalog_url.to_url(),
        registry_discovery_profile::MEDIA_TYPE,
        fetch,
        registry_discovery_profile::MAX_DESCRIPTION_BYTES,
    )
    .await?;
    if response.status != StatusCode::OK {
        return Err(BuildError::Fetch);
    }
    validate_evidence_media_type(&response.headers)?;
    Ok(response.body)
}

fn validate_evidence_media_type(headers: &HeaderMap) -> Result<(), BuildError> {
    const RETIRED_MEDIA_TYPE: &[u8] =
        b"application/ld+json;profile=\"https://registrystack.org/discovery/profile/v1alpha1\"";
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(BuildError::Fetch);
    };
    if value == registry_discovery_profile::MEDIA_TYPE {
        Ok(())
    } else if value.as_bytes() == RETIRED_MEDIA_TYPE {
        Err(BuildError::RetiredMediaType)
    } else {
        Err(BuildError::Fetch)
    }
}

pub(super) fn media_type_matches(value: &HeaderValue, accepted_essences: &[&str]) -> bool {
    let Ok(raw) = value.to_str() else {
        return false;
    };
    let mut parts = raw.split(';');
    let Some(essence) = parts.next() else {
        return false;
    };
    let trimmed = essence.trim();
    if !accepted_essences
        .iter()
        .any(|expected| trimmed.eq_ignore_ascii_case(expected))
    {
        return false;
    }
    let Some(parameter) = parts.next() else {
        return true;
    };
    if parts.next().is_some() {
        return false;
    }
    let Some((name, param_value)) = parameter.split_once('=') else {
        return false;
    };
    if !name.trim().eq_ignore_ascii_case("charset") {
        return false;
    }
    let value = param_value.trim();
    let unquoted = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(value);
    unquoted.eq_ignore_ascii_case("utf-8")
}

fn collect_evidence_origin(
    approved: &ApprovedOrigin,
    bytes: &[u8],
    collected: &mut CollectedOrigins,
    budget: &mut RecordBudget,
    record_ids: &mut BTreeSet<String>,
) -> Result<(), BuildError> {
    // Bind provenance to this origin's completed fetch, not to the start
    // of a potentially long sequential build.
    let fetched_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| BuildError::Compile)?;
    let origin = OriginSummary {
        origin_id: approved.id.to_string(),
        catalog_url: approved.catalog_url.to_string(),
        content_digest: sha256_digest(bytes),
        fetched_at,
        source_kind: None,
        publisher: None,
        participant_id: None,
    };
    let description = registry_discovery_profile::parse_description(bytes)
        .map_err(|_| BuildError::Description)?;
    for advertised in description.services() {
        let record_id = record_id(&origin.origin_id, "bindingId", advertised.binding_id())?;
        if !record_ids.insert(record_id.clone()) {
            return Err(BuildError::Compile);
        }
        let roles = advertised.roles();
        let record = ServiceRecord {
            record_id,
            binding_id: advertised.binding_id().to_owned(),
            service_id: advertised.service_id().to_owned(),
            service_kind: advertised.service_kind(),
            title: advertised.title().to_owned(),
            description: advertised.description().to_owned(),
            endpoint_url: advertised.endpoint_url().to_owned(),
            publisher_id: roles.publisher_id.clone(),
            operator_id: roles.operator_id.clone(),
            registry_authority_id: roles.registry_authority_id.clone(),
            legal_issuer_id: roles.legal_issuer_id.clone(),
            technical_provider_id: roles.technical_provider_id.clone(),
            jurisdictions: advertised.jurisdictions().to_vec(),
            conforms_to: advertised.conforms_to().to_vec(),
            evidence_type_ids: advertised.evidence_type_ids().to_vec(),
            semantic_class_ids: advertised.semantic_class_ids().to_vec(),
            operation_family_ids: advertised.operation_family_ids().to_vec(),
            origin_id: origin.origin_id.clone(),
            origin_url: origin.catalog_url.clone(),
            origin_content_digest: origin.content_digest.clone(),
            origin_fetched_at: origin.fetched_at.clone(),
        };
        budget.include(&record)?;
        collected.services.push(record);
    }
    budget.include_bytes(&origin)?;
    collected.origins.push(origin);
    Ok(())
}

fn compile_mappings(mappings: Vec<AuthoredEvidenceMapping>) -> Vec<CompiledEvidenceMapping> {
    mappings
        .into_iter()
        .map(|mapping| CompiledEvidenceMapping {
            mapping_id: mapping.mapping_id,
            mapping_authority_id: mapping.mapping_authority_id,
            requirement_id: mapping.requirement_id,
            jurisdiction: mapping.jurisdiction,
            alternatives: mapping
                .alternatives
                .into_iter()
                .map(|alternative| EvidenceTypeAlternative {
                    evidence_type_list_id: alternative.evidence_type_list_id,
                    evidence_type_ids: alternative.evidence_type_ids.into_vec(),
                })
                .collect(),
        })
        .collect()
}

pub(super) fn record_id(origin_id: &str, member: &str, id: &str) -> Result<String, BuildError> {
    // The hash input keeps the label `originId`, the index member name, so a
    // record id stays the same however the authored origins file spells the
    // origin's key.
    let value = serde_json::json!({
        "originId": origin_id,
        (member): id,
    });
    let bytes = registry_platform_canonical_json::canonicalize_json(&value)
        .map_err(|_| BuildError::Compile)?;
    Ok(format!(
        "urn:registrystack:discovery:record:sha256:{}",
        hex::encode(Sha256::digest(bytes))
    ))
}

pub(super) fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::header::CONTENT_TYPE;
    use axum::http::{Response, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use registry_discovery::{catalog_revision, mapping_revision};
    use registry_discovery_profile::{
        render_description, DiscoveryDescription, ServiceDescription, ServiceKind, ServiceRoles,
        MEDIA_TYPE,
    };
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn evidence_media_type_only_accepts_the_stable_profile_and_reports_retired_profile() {
        let mut headers = reqwest::header::HeaderMap::new();
        assert!(validate_evidence_media_type(&headers).is_err());
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        validate_evidence_media_type(&headers).unwrap();

        headers.append(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        assert!(validate_evidence_media_type(&headers).is_err());

        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(
                "application/ld+json;profile=\"https://registrystack.org/discovery/profile/v1alpha1\"",
            ),
        );
        assert!(matches!(
            validate_evidence_media_type(&headers),
            Err(BuildError::RetiredMediaType)
        ));

        for rejected in ["application/json", "application/ld+json", "text/json"] {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(rejected));
            assert!(
                validate_evidence_media_type(&headers).is_err(),
                "{rejected}"
            );
        }
    }

    #[test]
    fn record_budget_counts_records_and_projected_bytes_across_origins() {
        let mut budget = RecordBudget {
            records: 1,
            bytes: 10,
        };
        budget.include("one").unwrap();
        assert!(matches!(budget.include("two"), Err(BuildError::Compile)));
        budget.include_bytes("ops").unwrap();
        assert!(matches!(
            budget.include_bytes("ops"),
            Err(BuildError::Compile)
        ));
        let mut budget = RecordBudget {
            records: 2,
            bytes: 9,
        };
        budget.include("one").unwrap();
        assert!(matches!(budget.include("two"), Err(BuildError::Compile)));
    }

    #[test]
    fn compiled_index_byte_overflow_preserves_the_previous_output() {
        let services = Vec::new();
        let mappings = Vec::new();
        let index = DiscoveryIndex {
            api_version: INDEX_API_VERSION.into(),
            kind: INDEX_KIND.into(),
            catalog_revision: catalog_revision(&services).expect("catalog revision"),
            mapping_revision: mapping_revision(&mappings).expect("mapping revision"),
            built_at: "2026-08-14T00:00:00Z".into(),
            origins: Vec::new(),
            services,
            data_services: Vec::new(),
            dsp_datasets: Vec::new(),
            operation_sets: Vec::new(),
            mappings,
        };
        let directory = TempDir::new().expect("temporary directory");
        let output = directory.path().join("index.json");
        fs::write(&output, b"previous-index-canary").expect("previous index");

        assert!(matches!(
            write_index_package(&index, &output, None, 1),
            Err(BuildError::Compile)
        ));
        assert_eq!(
            fs::read(&output).expect("previous output"),
            b"previous-index-canary"
        );
    }

    #[test]
    fn packaging_the_same_compiled_index_twice_is_repeatable() {
        let services = Vec::new();
        let mappings = Vec::new();
        let index = DiscoveryIndex {
            api_version: INDEX_API_VERSION.into(),
            kind: INDEX_KIND.into(),
            catalog_revision: catalog_revision(&services).expect("catalog revision"),
            mapping_revision: mapping_revision(&mappings).expect("mapping revision"),
            built_at: "2026-08-14T00:00:00Z".into(),
            origins: Vec::new(),
            services,
            data_services: Vec::new(),
            dsp_datasets: Vec::new(),
            operation_sets: Vec::new(),
            mappings,
        };
        let directory = TempDir::new().expect("temporary directory");
        let first = directory.path().join("first-package");
        let second = directory.path().join("second-package");

        let first_package = write_index_package(
            &index,
            &first,
            Some("example-revision"),
            MAXIMUM_INDEX_BYTES,
        )
        .expect("first package");
        let second_package = write_index_package(
            &index,
            &second,
            Some("example-revision"),
            MAXIMUM_INDEX_BYTES,
        )
        .expect("second package");

        assert_eq!(first_package.digest(), second_package.digest());
        assert_eq!(
            fs::read(first.join("SHA256SUMS")).unwrap(),
            fs::read(second.join("SHA256SUMS")).unwrap()
        );
        assert_eq!(
            fs::read(first.join(INDEX_FILE)).unwrap(),
            fs::read(second.join(INDEX_FILE)).unwrap()
        );
    }

    #[tokio::test]
    async fn package_fetch_refuses_a_development_peer_in_production() {
        let service = ServiceDescription::new(
            "urn:example:service:evidence".into(),
            ServiceKind::Evidence,
            "Example Evidence".into(),
            "Public minimum-disclosure assertions".into(),
            "https://evidence.example.org".into(),
            ServiceRoles::default(),
            vec!["urn:example:jurisdiction".into()],
            vec!["https://registrystack.org/evidence/profile/v1".into()],
            vec!["urn:example:evidence-type:adult-status".into()],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let body = render_description(&DiscoveryDescription::new(vec![service]).unwrap()).unwrap();
        let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = requests.clone();
        let app = Router::new().route(
            "/catalog.jsonld",
            get(move || {
                let body = body.clone();
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    Response::builder()
                        .header(CONTENT_TYPE, MEDIA_TYPE)
                        .header("Registry-Posture", "development")
                        .body(Body::from(body))
                        .unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let project = TempDir::new().unwrap();
        fs::write(project.path().join("origins.yaml"), format!(
            "apiVersion: id.registrystack.org/formats/discovery/origins/v1\nkind: DiscoveryOrigins\norigins:\n  evidence:\n    catalogUrl: http://{address}/catalog.jsonld\n    profile: registry-discovery-v1\n"
        )).unwrap();
        fs::create_dir(project.path().join("mappings")).unwrap();
        let development = DeclaredPosture {
            posture: Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        };
        let production = DeclaredPosture {
            posture: Posture::Production,
            ..development
        };
        let checked = check_project(project.path(), development).unwrap();
        // Admit the loopback fixture at the network layer so the response reaches the peer check.
        let result = fetch_origins(
            project.path(),
            &checked,
            production,
            &FetchUrlPolicy::https_or_loopback(),
            DNS_TIMEOUT,
            FETCH_TIMEOUT,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(PackageFailure::Origin {
                    source: BuildError::DevelopmentPeer,
                    ..
                })
            ),
            "{result:?}"
        );
        // The provider answered, so the refusal came from its development
        // marking and not from a failure to connect.
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
        let package = package_project(
            project.path(),
            &project.path().join("package"),
            development,
            None,
        )
        .await
        .unwrap();
        assert_eq!(package.index.services.len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn origin_fetch_timeout_leaves_the_previous_output_untouched() {
        let service = ServiceDescription::new(
            "urn:example:service:evidence".into(),
            ServiceKind::Evidence,
            "Example Evidence".into(),
            "Public minimum-disclosure assertions".into(),
            "https://evidence.example.org".into(),
            ServiceRoles::default(),
            vec!["urn:example:jurisdiction".into()],
            vec!["https://registrystack.org/evidence/profile/v1".into()],
            vec!["urn:example:evidence-type:adult-status".into()],
            Vec::new(),
            Vec::new(),
        )
        .expect("service");
        let body =
            render_description(&DiscoveryDescription::new(vec![service]).expect("description"))
                .expect("render");
        let counter = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let app = Router::new().route(
            "/catalog.jsonld",
            get({
                let counter = Arc::clone(&counter);
                let entered = Arc::clone(&entered);
                move || {
                    let body = body.clone();
                    let counter = Arc::clone(&counter);
                    let entered = Arc::clone(&entered);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        entered.notify_one();
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, MEDIA_TYPE)
                            .body(Body::from(body))
                            .expect("response")
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("provider server");
        });

        let project = TempDir::new().expect("project");
        fs::write(
            project.path().join("origins.yaml"),
            format!(
                "apiVersion: id.registrystack.org/formats/discovery/origins/v1\nkind: DiscoveryOrigins\norigins:\n  evidence:\n    catalogUrl: http://{address}/catalog.jsonld\n    profile: registry-discovery-v1\n"
            ),
        )
        .expect("origins");
        fs::create_dir(project.path().join("mappings")).expect("mappings");
        let output = project.path().join("package");
        fs::write(&output, b"previous-index-canary").expect("previous index");

        let project_path = project.path().to_path_buf();
        let package_output = output.clone();
        let mut package = tokio::spawn(async move {
            package_project_with_timeouts(
                &project_path,
                &package_output,
                DeclaredPosture {
                    posture: Posture::Development,
                    source: registry_platform_config::PostureSource::Flag,
                },
                None,
                Some(OffsetDateTime::UNIX_EPOCH),
                DNS_TIMEOUT,
                // Leaves a loaded machine time to reach the provider first.
                Duration::from_secs(3),
            )
            .await
        });
        tokio::select! {
            () = entered.notified() => {}
            result = &mut package => panic!("fetch ended before the provider received it: {result:?}"),
            () = tokio::time::sleep(Duration::from_secs(60)) => panic!("provider was not reached"),
        }
        let result = tokio::time::timeout(Duration::from_secs(30), package)
            .await
            .expect("fetch timeout elapsed")
            .expect("package task");

        assert!(matches!(
            result,
            Err(PackageFailure::Origin {
                source: BuildError::Fetch,
                ..
            })
        ));
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        assert_eq!(
            fs::read(&output).expect("previous output"),
            b"previous-index-canary"
        );
        server.abort();
    }
}
