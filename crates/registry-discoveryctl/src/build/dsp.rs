// SPDX-License-Identifier: Apache-2.0
//! Public Eclipse Dataspace Protocol (DSP) 2025-1 catalog and dataset consumer.
//!
//! Discovery acts as an unauthenticated public catalog consumer only: it
//! discovers the DSP 2025-1 HTTPS base path from `/.well-known/dspace-version`,
//! retrieves paginated `Catalog` responses via `POST <base>/catalog/request`,
//! validates every response against pinned Draft 2019-09 schemas and pinned
//! JSON-LD 1.1 contexts before indexing, and never persists ODRL offers,
//! policies, or continuation URLs.

use std::collections::{BTreeMap, BTreeSet};

use oxiri::{Iri, IriRef};
use oxjsonld::JsonLdParser;
use oxrdf::{NamedOrBlankNode, Term};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use registry_discovery::{
    valid_identifier, valid_language_tag, valid_public_url, valid_text, valid_uri_identifier,
    validate_data_service, validate_dsp_dataset, DataServiceKind, DataServiceRecord,
    DspDatasetRecord, DspDistributionRecord, OriginKind, OriginSummary, DSP_CONFORMS_TO,
    MAXIMUM_VALUES_PER_FIELD,
};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use registry_platform_config::{DeclaredPosture, Posture};
use registry_platform_httputil::client::is_loopback_host;
use registry_platform_httputil::{FetchUrlPolicy, PeerPolicy};
use reqwest::header::{HeaderMap, HeaderValue, LINK};
use reqwest::StatusCode;
use serde::Serialize;
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;

use super::dsp_schemas::{
    load_pinned_dsp_context, validate_catalog_error, validate_catalog_response,
    validate_dataset_response, validate_version_response, verify_dsp_contexts, DSP_CONTEXT,
};
use super::{
    media_type_matches, record_id, send_get, send_post_json, sha256_digest, BuildError,
    CollectedOrigins, FetchContext, RecordBudget, DNS_TIMEOUT, FETCH_TIMEOUT,
};
use crate::project::{valid_dsp_path, ApprovedOrigin, DspOriginConfig};

pub const DSP_WIRE_VERSION: &str = "2025-1";
pub const MAX_DSP_PAGES: usize = 64;
const MAX_DSP_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_DSP_QUADS: usize = 65_536;
const JSON_ACCEPT: &str = "application/json";

const DCT_TITLE: &str = "http://purl.org/dc/terms/title";
const DCT_DESCRIPTION: &str = "http://purl.org/dc/terms/description";
const DCT_CONFORMS_TO: &str = "http://purl.org/dc/terms/conformsTo";
const ODRL_TARGET: &str = "http://www.w3.org/ns/odrl/2/target";

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`)
/// remain unencoded; every other UTF-8 byte is percent-encoded so an arbitrary
/// `dataset_id` occupies exactly one path segment.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// One distribution returned by `discoveryctl dsp-dataset`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchedDspDistribution {
    pub format: String,
    pub access_service_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
}

/// Verified public dataset metadata returned by `fetch_dsp_dataset` (zero offers/policies).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchedDspDataset {
    pub dataset_id: String,
    pub dataset_iri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title_language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description_language: Option<String>,
    pub distributions: Vec<FetchedDspDistribution>,
}

fn accepts_json_media_type(value: &HeaderValue) -> bool {
    media_type_matches(value, &["application/json"])
}

fn catalog_request_body() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "@context": [DSP_CONTEXT],
        "@type": "CatalogRequestMessage",
    }))
    .expect("static CatalogRequestMessage serializes")
}

fn normalize_dsp_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/"
    } else {
        trimmed
    }
}

fn append_dsp_path(root: &Url, suffix: &str) -> Url {
    let prefix = root.path().trim_end_matches('/');
    let mut url = root.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.set_path(&format!("{prefix}{suffix}"));
    url
}

struct DspEndpoints {
    base: Url,
    incompatible_paths: BTreeSet<String>,
}

fn root_origin_key(url: &Url) -> Option<(&str, &str, u16)> {
    Some((url.scheme(), url.host_str()?, url.port_or_known_default()?))
}

fn encode_path_segment(dataset_id: &str) -> String {
    match dataset_id {
        "." => "%2E".to_owned(),
        ".." => "%2E%2E".to_owned(),
        other => utf8_percent_encode(other, PATH_SEGMENT_ENCODE_SET).to_string(),
    }
}

/// Step 1: resolve the connector's DSP 2025-1 HTTPS base path from
/// `<root>/.well-known/dspace-version`.
async fn resolve_dsp_base(
    root: &Url,
    dsp: &DspOriginConfig,
    fetch: &FetchContext<'_>,
) -> Result<DspEndpoints, BuildError> {
    if !valid_dsp_path(&dsp.path) {
        return Err(BuildError::DspVersionMismatch);
    }
    let well_known = append_dsp_path(root, "/.well-known/dspace-version");

    let response = send_get(&well_known, JSON_ACCEPT, fetch, MAX_DSP_RESPONSE_BYTES).await?;
    if matches!(
        response.status,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return Err(BuildError::UnsupportedAuthentication);
    }
    if response.status != StatusCode::OK {
        return Err(BuildError::Fetch);
    }
    validate_single_json_content_type(&response.headers)?;
    let value = parse_json_strict(&response.body).map_err(|_| BuildError::DspVersionMismatch)?;
    if !validate_version_response(&value) {
        return Err(BuildError::DspVersionMismatch);
    }
    select_protocol_version(root, &value, dsp)
}

fn select_protocol_version(
    root: &Url,
    value: &Value,
    dsp: &DspOriginConfig,
) -> Result<DspEndpoints, BuildError> {
    let expected_path = normalize_dsp_path(&dsp.path);
    let versions = value["protocolVersions"]
        .as_array()
        .ok_or(BuildError::DspVersionMismatch)?;
    let mut matched = None;
    let mut supported_paths = BTreeSet::new();
    let mut incompatible_paths = BTreeSet::new();
    for entry in versions {
        if entry.get("binding").and_then(Value::as_str) != Some("HTTPS") {
            continue;
        }
        let Some(path) = entry.get("path").and_then(Value::as_str) else {
            continue;
        };
        let supported = entry.get("version").and_then(Value::as_str) == Some(DSP_WIRE_VERSION);
        if !valid_dsp_path(path) {
            if !supported {
                continue;
            }
            return Err(BuildError::DspVersionMismatch);
        }
        let endpoint = append_dsp_path(root, path);
        let endpoint_path = normalize_dsp_path(endpoint.path()).to_owned();
        if !supported {
            incompatible_paths.insert(endpoint_path);
            continue;
        }
        supported_paths.insert(endpoint_path);
        if normalize_dsp_path(path) != expected_path {
            continue;
        }
        if let Some(expected_service_id) = dsp.service_id.as_deref() {
            if entry.get("serviceId").and_then(Value::as_str) != Some(expected_service_id) {
                continue;
            }
        }
        if matched.replace(endpoint).is_some() {
            return Err(BuildError::DspVersionMismatch);
        }
    }
    incompatible_paths.retain(|path| !supported_paths.contains(path));
    Ok(DspEndpoints {
        base: matched.ok_or(BuildError::DspVersionMismatch)?,
        incompatible_paths,
    })
}

fn validate_single_json_content_type(headers: &HeaderMap) -> Result<(), BuildError> {
    let mut values = headers.get_all(reqwest::header::CONTENT_TYPE).iter();
    match (values.next(), values.next()) {
        (Some(value), None) if accepts_json_media_type(value) => Ok(()),
        _ => Err(BuildError::Fetch),
    }
}

type ExpandedLiteralMap = BTreeMap<(String, String), Vec<(String, Option<String>)>>;

struct ExpandedGraph {
    literals: ExpandedLiteralMap,
    iris: BTreeMap<(String, String), Vec<String>>,
}

impl ExpandedGraph {
    fn first_text(
        &self,
        subject: &str,
        predicate: &str,
    ) -> Result<Option<(String, Option<String>)>, BuildError> {
        let Some(values) = self
            .literals
            .get(&(subject.to_owned(), predicate.to_owned()))
        else {
            return Ok(None);
        };
        for (value, language) in values {
            if value.is_empty() {
                continue;
            }
            if !valid_text(value) {
                return Err(BuildError::Description);
            }
            if let Some(lang) = language.as_deref() {
                if !valid_language_tag(lang) {
                    return Err(BuildError::Description);
                }
            }
            return Ok(Some((value.clone(), language.clone())));
        }
        Ok(None)
    }

    fn has_predicate(&self, subject: &str, predicate: &str) -> bool {
        let key = (subject.to_owned(), predicate.to_owned());
        self.iris.contains_key(&key) || self.literals.contains_key(&key)
    }

    fn iris_for(&self, subject: &str, predicate: &str) -> &[String] {
        self.iris
            .get(&(subject.to_owned(), predicate.to_owned()))
            .map_or(&[], Vec::as_slice)
    }
}

fn expand_dsp_jsonld(bytes: &[u8], base_url: &str) -> Result<ExpandedGraph, BuildError> {
    let parser = JsonLdParser::new()
        .with_base_iri(base_url)
        .map_err(|_| BuildError::Description)?
        .for_slice(bytes)
        .with_load_document_callback(load_pinned_dsp_context);
    let mut literals: ExpandedLiteralMap = BTreeMap::new();
    let mut iris: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut count = 0usize;
    for quad in parser {
        let quad = quad.map_err(|_| BuildError::Description)?;
        count += 1;
        if count > MAX_DSP_QUADS {
            return Err(BuildError::Description);
        }
        let NamedOrBlankNode::NamedNode(subject) = quad.subject else {
            continue;
        };
        let key = (
            subject.as_str().to_owned(),
            quad.predicate.as_str().to_owned(),
        );
        match quad.object {
            Term::Literal(literal) => {
                literals.entry(key).or_default().push((
                    literal.value().to_owned(),
                    literal.language().map(ToOwned::to_owned),
                ));
            }
            Term::NamedNode(node) => {
                iris.entry(key).or_default().push(node.as_str().to_owned());
            }
            Term::BlankNode(_) => {}
        }
    }
    for values in literals.values_mut() {
        values.sort();
        values.dedup();
    }
    for values in iris.values_mut() {
        values.sort();
        values.dedup();
    }
    Ok(ExpandedGraph { literals, iris })
}

fn resolve_iri(base: &Iri<String>, raw: &str) -> Result<String, BuildError> {
    let reference = IriRef::parse(raw).map_err(|_| BuildError::Description)?;
    let resolved = base
        .resolve(&reference)
        .map_err(|_| BuildError::Description)?
        .into_inner();
    if !valid_uri_identifier(&resolved) {
        return Err(BuildError::Description);
    }
    Ok(resolved)
}

#[derive(Eq, PartialEq)]
struct ConnectorMeta {
    record_id: String,
    service_iri: String,
    title: String,
    title_language: Option<String>,
    description: Option<String>,
    description_language: Option<String>,
    endpoint_url: String,
    endpoint_description: Option<String>,
    conforms_to: Vec<String>,
}

fn extract_fallback_text(
    obj: &Value,
    prefixed_key: &str,
    plain_key: &str,
) -> Result<Option<(String, Option<String>)>, BuildError> {
    let Some(raw) = obj.get(prefixed_key).or_else(|| obj.get(plain_key)) else {
        return Ok(None);
    };
    let candidates: Vec<&Value> = match raw {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    for candidate in candidates {
        match candidate {
            Value::String(text) if !text.is_empty() => {
                if !valid_text(text) {
                    return Err(BuildError::Description);
                }
                return Ok(Some((text.clone(), None)));
            }
            Value::Object(map) => {
                let Some(text) = map
                    .get("@value")
                    .or_else(|| map.get("value"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                if !valid_text(text) {
                    return Err(BuildError::Description);
                }
                let language = match map.get("@language").and_then(Value::as_str) {
                    Some(lang) => {
                        if !valid_language_tag(lang) {
                            return Err(BuildError::Description);
                        }
                        Some(lang.to_owned())
                    }
                    None => None,
                };
                return Ok(Some((text.to_owned(), language)));
            }
            _ => {}
        }
    }
    Ok(None)
}

fn resolve_optional_text(
    graph: &ExpandedGraph,
    subject_iri: &str,
    predicate: &str,
    obj: &Value,
    prefixed_key: &str,
    plain_key: &str,
) -> Result<(Option<String>, Option<String>), BuildError> {
    if let Some((text, lang)) = graph.first_text(subject_iri, predicate)? {
        return Ok((Some(text), lang));
    }
    match extract_fallback_text(obj, prefixed_key, plain_key)? {
        Some((text, lang)) => Ok((Some(text), lang)),
        None => Ok((None, None)),
    }
}

fn extract_connector(
    service_obj: &Value,
    origin_id: &str,
    base_iri: &Iri<String>,
    graph: &ExpandedGraph,
    policy: &FetchUrlPolicy,
    endpoints: &DspEndpoints,
) -> Result<(String, ConnectorMeta), BuildError> {
    let raw_id = service_obj
        .get("@id")
        .and_then(Value::as_str)
        .filter(|id| valid_identifier(id))
        .ok_or(BuildError::Description)?;
    let service_iri = resolve_iri(base_iri, raw_id)?;
    let endpoint_url = service_obj
        .get("endpointURL")
        .and_then(Value::as_str)
        .filter(|url| valid_public_url(url))
        .ok_or(BuildError::Description)?;
    let parsed_endpoint = Url::parse(endpoint_url).map_err(|_| BuildError::Description)?;
    // A connector may publish a different host. Preserve its exact URL, but
    // reject paths advertised exclusively for a different wire version.
    if endpoints
        .incompatible_paths
        .contains(normalize_dsp_path(parsed_endpoint.path()))
    {
        return Err(BuildError::DspVersionMismatch);
    }
    if !policy.allow_localhost
        && (parsed_endpoint.scheme() != "https"
            || parsed_endpoint
                .host()
                .is_some_and(|host| is_loopback_host(&host)))
    {
        return Err(BuildError::Description);
    }
    let endpoint_description = service_obj
        .get("endpointDescription")
        .and_then(Value::as_str)
        .filter(|url| valid_public_url(url))
        .map(ToOwned::to_owned);
    let (title, title_language) = match resolve_optional_text(
        graph,
        &service_iri,
        DCT_TITLE,
        service_obj,
        "dct:title",
        "title",
    )? {
        (Some(title), lang) => (title, lang),
        (None, _) => {
            if !valid_text(raw_id) {
                return Err(BuildError::Description);
            }
            (raw_id.to_owned(), None)
        }
    };
    let (description, description_language) = resolve_optional_text(
        graph,
        &service_iri,
        DCT_DESCRIPTION,
        service_obj,
        "dct:description",
        "description",
    )?;
    let mut conforms = BTreeSet::new();
    conforms.insert(DSP_CONFORMS_TO.to_owned());
    for uri in graph.iris_for(&service_iri, DCT_CONFORMS_TO) {
        if valid_uri_identifier(uri) {
            conforms.insert(uri.clone());
        }
    }
    if conforms.len() > MAXIMUM_VALUES_PER_FIELD {
        return Err(BuildError::Description);
    }
    let rec_id = record_id(origin_id, "dataServiceId", &service_iri)?;
    Ok((
        raw_id.to_owned(),
        ConnectorMeta {
            record_id: rec_id,
            service_iri,
            title,
            title_language,
            description,
            description_language,
            endpoint_url: endpoint_url.to_owned(),
            endpoint_description,
            conforms_to: conforms.into_iter().collect(),
        },
    ))
}

fn check_offers(
    offers: &[Value],
    dataset_id: &str,
    base_iri: &Iri<String>,
    graph: &ExpandedGraph,
    offer_ids_by_dataset: &mut BTreeMap<String, String>,
) -> Result<(), BuildError> {
    if offers.is_empty() {
        return Err(BuildError::Description);
    }
    for offer in offers {
        let Some(obj) = offer.as_object() else {
            return Err(BuildError::Description);
        };
        if obj.contains_key("target")
            || obj.contains_key("odrl:target")
            || obj.contains_key(ODRL_TARGET)
        {
            return Err(BuildError::Description);
        }
        let offer_id = obj
            .get("@id")
            .and_then(Value::as_str)
            .filter(|id| valid_identifier(id))
            .ok_or(BuildError::Description)?;
        // Relative and absolute spellings can identify the same offer, even
        // when the two enclosing datasets came from different pages.
        let offer_iri = resolve_iri(base_iri, offer_id)?;
        if graph.has_predicate(&offer_iri, ODRL_TARGET) {
            return Err(BuildError::Description);
        }
        let owner = offer_ids_by_dataset
            .entry(offer_iri)
            .or_insert_with(|| dataset_id.to_owned());
        if owner != dataset_id {
            return Err(BuildError::Description);
        }
    }
    Ok(())
}

struct CatalogAccumulator<'a> {
    origin_id: &'a str,
    origin_url: &'a str,
    policy: &'a FetchUrlPolicy,
    endpoints: &'a DspEndpoints,
    participant_id: Option<String>,
    connectors_by_iri: BTreeMap<String, ConnectorMeta>,
    datasets: Vec<DspDatasetRecord>,
    seen_dataset_iris: BTreeSet<String>,
    offer_ids_by_dataset: BTreeMap<String, String>,
}

impl CatalogAccumulator<'_> {
    fn register_connector(&mut self, meta: ConnectorMeta) -> Result<(), BuildError> {
        if let Some(existing) = self.connectors_by_iri.get(&meta.service_iri) {
            if existing != &meta {
                return Err(BuildError::Description);
            }
            return Ok(());
        }
        self.connectors_by_iri
            .insert(meta.service_iri.clone(), meta);
        Ok(())
    }

    fn process_page(&mut self, page_url: &Url, body: &[u8]) -> Result<(), BuildError> {
        let value = parse_json_strict(body).map_err(|_| BuildError::Description)?;
        verify_dsp_contexts(&value)?;
        if !validate_catalog_response(&value) {
            return Err(BuildError::Description);
        }
        let graph = expand_dsp_jsonld(body, page_url.as_str())?;
        let base_iri =
            Iri::parse(page_url.as_str().to_owned()).map_err(|_| BuildError::Description)?;

        let page_participant = value["participantId"]
            .as_str()
            .filter(|id| valid_identifier(id))
            .ok_or(BuildError::Description)?;
        match &self.participant_id {
            None => self.participant_id = Some(page_participant.to_owned()),
            Some(expected) if expected == page_participant => {}
            Some(_) => return Err(BuildError::Description),
        }

        // Normative DSP rule: catalog MUST advertise at least one connector service.
        let services = value
            .get("service")
            .and_then(Value::as_array)
            .filter(|services| !services.is_empty())
            .ok_or(BuildError::Description)?;
        let mut by_raw_id = BTreeMap::new();
        let mut by_iri = BTreeMap::new();
        for service_obj in services {
            let (raw_id, meta) = extract_connector(
                service_obj,
                self.origin_id,
                &base_iri,
                &graph,
                self.policy,
                self.endpoints,
            )?;
            by_raw_id.insert(raw_id, (meta.service_iri.clone(), meta.record_id.clone()));
            by_iri.insert(meta.service_iri.clone(), meta.record_id.clone());
            self.register_connector(meta)?;
        }

        if let Some(datasets) = value.get("dataset").and_then(Value::as_array) {
            for dataset_obj in datasets {
                self.extract_dataset(
                    dataset_obj,
                    page_participant,
                    &base_iri,
                    &graph,
                    &by_raw_id,
                    &by_iri,
                )?;
            }
        }
        Ok(())
    }

    fn extract_dataset(
        &mut self,
        dataset_obj: &Value,
        participant_id: &str,
        base_iri: &Iri<String>,
        graph: &ExpandedGraph,
        page_services_by_raw_id: &BTreeMap<String, (String, String)>,
        page_services_by_iri: &BTreeMap<String, String>,
    ) -> Result<(), BuildError> {
        let raw_dataset_id = dataset_obj
            .get("@id")
            .and_then(Value::as_str)
            .filter(|id| valid_identifier(id))
            .ok_or(BuildError::Description)?;
        let dataset_iri = resolve_iri(base_iri, raw_dataset_id)?;
        if !self.seen_dataset_iris.insert(dataset_iri.clone()) {
            return Err(BuildError::Description);
        }
        let offers = dataset_obj
            .get("hasPolicy")
            .and_then(Value::as_array)
            .ok_or(BuildError::Description)?;
        check_offers(
            offers,
            raw_dataset_id,
            base_iri,
            graph,
            &mut self.offer_ids_by_dataset,
        )?;

        let raw_distributions = dataset_obj
            .get("distribution")
            .and_then(Value::as_array)
            .filter(|d| !d.is_empty())
            .ok_or(BuildError::Description)?;
        let mut distributions = Vec::with_capacity(raw_distributions.len());
        for dist_obj in raw_distributions {
            let dist = self.extract_distribution(
                dist_obj,
                raw_dataset_id,
                base_iri,
                graph,
                page_services_by_raw_id,
                page_services_by_iri,
            )?;
            if !distributions.contains(&dist) {
                distributions.push(dist);
            }
        }
        if distributions.is_empty() || distributions.len() > MAXIMUM_VALUES_PER_FIELD {
            return Err(BuildError::Description);
        }
        distributions.sort_by(|a, b| {
            (&a.format, &a.access_service_id, &a.access_service_record_id).cmp(&(
                &b.format,
                &b.access_service_id,
                &b.access_service_record_id,
            ))
        });
        let (title, title_language) = resolve_optional_text(
            graph,
            &dataset_iri,
            DCT_TITLE,
            dataset_obj,
            "dct:title",
            "title",
        )?;
        let (description, description_language) = resolve_optional_text(
            graph,
            &dataset_iri,
            DCT_DESCRIPTION,
            dataset_obj,
            "dct:description",
            "description",
        )?;
        let ds_record_id = record_id(self.origin_id, "dspDatasetId", &dataset_iri)?;
        self.datasets.push(DspDatasetRecord {
            record_id: ds_record_id,
            dataset_id: raw_dataset_id.to_owned(),
            dataset_iri,
            title,
            title_language,
            description,
            description_language,
            participant_id: participant_id.to_owned(),
            distributions,
            origin_id: self.origin_id.to_owned(),
            origin_url: self.origin_url.to_owned(),
            origin_content_digest: String::new(),
            origin_fetched_at: String::new(),
        });
        Ok(())
    }

    fn extract_distribution(
        &mut self,
        dist_obj: &Value,
        raw_dataset_id: &str,
        base_iri: &Iri<String>,
        graph: &ExpandedGraph,
        page_services_by_raw_id: &BTreeMap<String, (String, String)>,
        page_services_by_iri: &BTreeMap<String, String>,
    ) -> Result<DspDistributionRecord, BuildError> {
        if let Some(dist_offers) = dist_obj.get("hasPolicy").and_then(Value::as_array) {
            check_offers(
                dist_offers,
                raw_dataset_id,
                base_iri,
                graph,
                &mut self.offer_ids_by_dataset,
            )?;
        }
        let format = dist_obj
            .get("format")
            .and_then(Value::as_str)
            .filter(|fmt| valid_identifier(fmt))
            .ok_or(BuildError::Description)?;
        let (access_service_id, access_service_record_id) = match dist_obj.get("accessService") {
            Some(Value::String(ref_id)) => {
                if let Some((iri, rec)) = page_services_by_raw_id.get(ref_id) {
                    (iri.clone(), rec.clone())
                } else if let Ok(resolved) = resolve_iri(base_iri, ref_id) {
                    let rec = page_services_by_iri
                        .get(&resolved)
                        .ok_or(BuildError::Description)?;
                    (resolved, rec.clone())
                } else {
                    return Err(BuildError::Description);
                }
            }
            Some(inline @ Value::Object(_)) => {
                let (_, meta) = extract_connector(
                    inline,
                    self.origin_id,
                    base_iri,
                    graph,
                    self.policy,
                    self.endpoints,
                )?;
                let pair = (meta.service_iri.clone(), meta.record_id.clone());
                self.register_connector(meta)?;
                pair
            }
            _ => return Err(BuildError::Description),
        };
        Ok(DspDistributionRecord {
            format: format.to_owned(),
            access_service_id,
            access_service_record_id,
        })
    }
}

/// Step 2 & 3: collect a paginated DSP 2025-1 catalog from an approved origin.
pub(super) async fn collect(
    approved: &ApprovedOrigin,
    fetch: &FetchContext<'_>,
    collected: &mut CollectedOrigins,
    budget: &mut RecordBudget,
    record_ids: &mut BTreeSet<String>,
) -> Result<(), BuildError> {
    let dsp = approved
        .dsp
        .as_ref()
        .ok_or(BuildError::DspVersionMismatch)?;
    let root = approved.catalog_url.to_url();
    let endpoints = resolve_dsp_base(&root, dsp, fetch).await?;
    let catalog_url = append_dsp_path(&endpoints.base, "/catalog/request");
    let mut current_url = catalog_url.clone();
    let request_body = catalog_request_body();

    let mut visited_urls = BTreeSet::new();
    let mut page_digests = Vec::new();
    let mut acc = CatalogAccumulator {
        origin_id: approved.id.as_str(),
        origin_url: approved.catalog_url.as_str(),
        policy: fetch.policy,
        endpoints: &endpoints,
        participant_id: None,
        connectors_by_iri: BTreeMap::new(),
        datasets: Vec::new(),
        seen_dataset_iris: BTreeSet::new(),
        offer_ids_by_dataset: BTreeMap::new(),
    };

    for page_index in 0..MAX_DSP_PAGES {
        visited_urls.insert(current_url.as_str().to_owned());
        let response = send_post_json(
            &current_url,
            &request_body,
            JSON_ACCEPT,
            fetch,
            MAX_DSP_RESPONSE_BYTES,
        )
        .await?;
        if matches!(
            response.status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            return Err(BuildError::UnsupportedAuthentication);
        }
        if response.status != StatusCode::OK {
            if let Ok(err_val) = parse_json_strict(&response.body) {
                let _ = validate_catalog_error(&err_val);
            }
            return Err(BuildError::Description);
        }
        validate_single_json_content_type(&response.headers)?;
        page_digests.push(sha256_digest(&response.body));
        // Continuation URLs are transport state. A fragment-only @id would
        // otherwise inherit the opaque continuation query in the public graph.
        acc.process_page(&catalog_url, &response.body)?;

        match parse_link_headers(&response.headers)? {
            None => break,
            Some(raw_next) => {
                if page_index + 1 >= MAX_DSP_PAGES {
                    return Err(BuildError::DspPagination);
                }
                current_url =
                    validate_next_url(&current_url, &endpoints.base, &raw_next, &visited_urls)?;
            }
        }
    }

    let participant_id = acc.participant_id.ok_or(BuildError::Description)?;
    let fetched_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| BuildError::Compile)?;
    let content_digest = if page_digests.len() == 1 {
        page_digests.remove(0)
    } else {
        let canonical = canonicalize_json(&json!(page_digests)).map_err(|_| BuildError::Compile)?;
        sha256_digest(&canonical)
    };

    let origin = OriginSummary {
        origin_id: approved.id.to_string(),
        catalog_url: approved.catalog_url.to_string(),
        content_digest: content_digest.clone(),
        fetched_at: fetched_at.clone(),
        source_kind: Some(OriginKind::Dsp),
        publisher: None,
        participant_id: Some(participant_id.clone()),
    };

    for meta in acc.connectors_by_iri.into_values() {
        if !record_ids.insert(meta.record_id.clone()) {
            return Err(BuildError::Description);
        }
        let record = DataServiceRecord {
            record_id: meta.record_id,
            service_id: meta.service_iri,
            service_kind: DataServiceKind::DspConnector,
            title: meta.title,
            title_language: meta.title_language,
            description: meta.description,
            description_language: meta.description_language,
            publisher: None,
            publisher_id: None,
            publisher_language: None,
            participant_id: Some(participant_id.clone()),
            endpoint_url: Some(meta.endpoint_url),
            endpoint_description: meta.endpoint_description,
            conforms_to: meta.conforms_to,
            serves_datasets: Vec::new(),
            origin_id: origin.origin_id.clone(),
            origin_url: origin.catalog_url.clone(),
            origin_content_digest: content_digest.clone(),
            origin_fetched_at: fetched_at.clone(),
        };
        validate_data_service(&record).map_err(|_| BuildError::Description)?;
        budget.include(&record)?;
        collected.data_services.push(record);
    }

    for mut dataset in acc.datasets {
        if !record_ids.insert(dataset.record_id.clone()) {
            return Err(BuildError::Description);
        }
        dataset.origin_content_digest.clone_from(&content_digest);
        dataset.origin_fetched_at.clone_from(&fetched_at);
        validate_dsp_dataset(&dataset).map_err(|_| BuildError::Description)?;
        budget.include(&dataset)?;
        collected.dsp_datasets.push(dataset);
    }

    budget.include_bytes(&origin)?;
    collected.origins.push(origin);
    Ok(())
}

/// Step 4: fetch and verify one dataset from a public DSP 2025-1 connector via
/// `GET <base>/catalog/datasets/{encoded_id}`.
pub async fn fetch_dsp_dataset(
    root_url: &str,
    dsp: &DspOriginConfig,
    dataset_id: &str,
    declared: DeclaredPosture,
) -> Result<FetchedDspDataset, BuildError> {
    if !registry_discovery_profile::is_valid_endpoint_url(root_url, true)
        || !valid_dsp_path(&dsp.path)
        || !valid_identifier(dataset_id)
    {
        return Err(BuildError::Description);
    }
    let root = Url::parse(root_url).map_err(|_| BuildError::Description)?;
    let policy = match declared.posture {
        Posture::Production => FetchUrlPolicy::strict(),
        Posture::Development => FetchUrlPolicy::https_or_loopback(),
    };
    let peer_policy = match declared.posture {
        Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
        Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
    };
    if !policy.allow_localhost && root.host().is_some_and(|host| is_loopback_host(&host)) {
        return Err(BuildError::Fetch);
    }
    let fetch = FetchContext {
        policy: &policy,
        peer_policy,
        dns_timeout: DNS_TIMEOUT,
        fetch_timeout: FETCH_TIMEOUT,
    };
    let endpoints = resolve_dsp_base(&root, dsp, &fetch).await?;
    let encoded_id = encode_path_segment(dataset_id);
    let dataset_url = append_dsp_path(&endpoints.base, &format!("/catalog/datasets/{encoded_id}"));

    let response = send_get(&dataset_url, JSON_ACCEPT, &fetch, MAX_DSP_RESPONSE_BYTES).await?;
    if matches!(
        response.status,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return Err(BuildError::UnsupportedAuthentication);
    }
    if response.status != StatusCode::OK {
        if let Ok(err_val) = parse_json_strict(&response.body) {
            let _ = validate_catalog_error(&err_val);
        }
        return Err(BuildError::Description);
    }
    validate_single_json_content_type(&response.headers)?;
    parse_verified_dataset(
        &dataset_url,
        &response.body,
        dataset_id,
        &policy,
        &endpoints,
    )
}

fn parse_verified_dataset(
    dataset_url: &Url,
    body: &[u8],
    expected_dataset_id: &str,
    policy: &FetchUrlPolicy,
    endpoints: &DspEndpoints,
) -> Result<FetchedDspDataset, BuildError> {
    let value = parse_json_strict(body).map_err(|_| BuildError::Description)?;
    verify_dsp_contexts(&value)?;
    if !validate_dataset_response(&value) {
        return Err(BuildError::Description);
    }
    let graph = expand_dsp_jsonld(body, dataset_url.as_str())?;
    let base_iri =
        Iri::parse(dataset_url.as_str().to_owned()).map_err(|_| BuildError::Description)?;

    let returned_id = value
        .get("@id")
        .and_then(Value::as_str)
        .ok_or(BuildError::Description)?;
    if returned_id != expected_dataset_id {
        return Err(BuildError::Description);
    }
    let dataset_iri = resolve_iri(&base_iri, returned_id)?;

    let offers = value
        .get("hasPolicy")
        .and_then(Value::as_array)
        .ok_or(BuildError::Description)?;
    let mut offer_ids = BTreeMap::new();
    check_offers(
        offers,
        expected_dataset_id,
        &base_iri,
        &graph,
        &mut offer_ids,
    )?;

    let raw_distributions = value
        .get("distribution")
        .and_then(Value::as_array)
        .filter(|d| !d.is_empty())
        .ok_or(BuildError::Description)?;
    let mut distributions = Vec::with_capacity(raw_distributions.len());
    for dist_obj in raw_distributions {
        if let Some(dist_offers) = dist_obj.get("hasPolicy").and_then(Value::as_array) {
            check_offers(
                dist_offers,
                expected_dataset_id,
                &base_iri,
                &graph,
                &mut offer_ids,
            )?;
        }
        let format = dist_obj
            .get("format")
            .and_then(Value::as_str)
            .filter(|fmt| valid_identifier(fmt))
            .ok_or(BuildError::Description)?;
        let (access_service_id, endpoint_url) = match dist_obj.get("accessService") {
            Some(Value::String(ref_id)) => {
                if !valid_identifier(ref_id) {
                    return Err(BuildError::Description);
                }
                (resolve_iri(&base_iri, ref_id)?, None)
            }
            Some(inline @ Value::Object(_)) => {
                let (_, meta) =
                    extract_connector(inline, "dsp-dataset", &base_iri, &graph, policy, endpoints)?;
                (meta.service_iri, Some(meta.endpoint_url))
            }
            _ => return Err(BuildError::Description),
        };
        distributions.push(FetchedDspDistribution {
            format: format.to_owned(),
            access_service_id,
            endpoint_url,
        });
    }
    let (title, title_language) = resolve_optional_text(
        &graph,
        &dataset_iri,
        DCT_TITLE,
        &value,
        "dct:title",
        "title",
    )?;
    let (description, description_language) = resolve_optional_text(
        &graph,
        &dataset_iri,
        DCT_DESCRIPTION,
        &value,
        "dct:description",
        "description",
    )?;
    Ok(FetchedDspDataset {
        dataset_id: returned_id.to_owned(),
        dataset_iri,
        title,
        title_language,
        description,
        description_language,
        distributions,
    })
}

/// Strictly parse RFC 8288 `Link` headers for DSP pagination.
/// Recognizes `next` and `previous` (case-insensitive, quoted or unquoted),
/// refuses malformed headers and conflicting `next` links, and returns the
/// single `next` target URI reference if present.
fn parse_link_headers(headers: &HeaderMap) -> Result<Option<String>, BuildError> {
    let mut next_target: Option<String> = None;
    for value in headers.get_all(LINK) {
        let text = value.to_str().map_err(|_| BuildError::DspPagination)?;
        parse_one_link_header(text, &mut next_target)?;
    }
    Ok(next_target)
}

fn parse_one_link_header(input: &str, next_target: &mut Option<String>) -> Result<(), BuildError> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut saw_entry = false;
    while pos < bytes.len() {
        skip_ows(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if saw_entry {
            if bytes[pos] != b',' {
                return Err(BuildError::DspPagination);
            }
            pos += 1;
            skip_ows(bytes, &mut pos);
            if pos >= bytes.len() {
                return Err(BuildError::DspPagination);
            }
        }
        let target = parse_link_target(input, bytes, &mut pos)?;
        let rel_values = parse_link_params(input, bytes, &mut pos)?;
        if let Some(rel) = rel_values {
            let has_next = rel
                .split_ascii_whitespace()
                .any(|token| token.eq_ignore_ascii_case("next"));
            if has_next {
                match next_target {
                    None => *next_target = Some(target.to_owned()),
                    Some(existing) if existing == target => {}
                    Some(_) => return Err(BuildError::DspPagination),
                }
            }
        }
        saw_entry = true;
    }
    if !saw_entry {
        return Err(BuildError::DspPagination);
    }
    Ok(())
}

fn parse_link_target<'a>(
    input: &'a str,
    bytes: &[u8],
    pos: &mut usize,
) -> Result<&'a str, BuildError> {
    if *pos >= bytes.len() || bytes[*pos] != b'<' {
        return Err(BuildError::DspPagination);
    }
    *pos += 1;
    let uri_start = *pos;
    while *pos < bytes.len() && bytes[*pos] != b'>' {
        if bytes[*pos] < 0x21 || bytes[*pos] == 0x7f || bytes[*pos] == b'<' {
            return Err(BuildError::DspPagination);
        }
        *pos += 1;
    }
    if *pos >= bytes.len() || *pos == uri_start {
        return Err(BuildError::DspPagination);
    }
    let target = &input[uri_start..*pos];
    *pos += 1; // consume '>'
    Ok(target)
}

fn parse_link_params(
    input: &str,
    bytes: &[u8],
    pos: &mut usize,
) -> Result<Option<String>, BuildError> {
    let mut rel_values: Option<String> = None;
    loop {
        skip_ows(bytes, pos);
        if *pos >= bytes.len() || bytes[*pos] == b',' {
            break;
        }
        if bytes[*pos] != b';' {
            return Err(BuildError::DspPagination);
        }
        *pos += 1;
        skip_ows(bytes, pos);
        let name_start = *pos;
        while *pos < bytes.len() && is_token_char(bytes[*pos]) {
            *pos += 1;
        }
        if *pos == name_start {
            return Err(BuildError::DspPagination);
        }
        let param_name = &input[name_start..*pos];
        skip_ows(bytes, pos);
        if *pos >= bytes.len() || bytes[*pos] != b'=' {
            return Err(BuildError::DspPagination);
        }
        *pos += 1;
        skip_ows(bytes, pos);
        let param_value = parse_param_value(input, bytes, pos)?;
        if param_name.eq_ignore_ascii_case("rel") && rel_values.is_none() {
            rel_values = Some(param_value);
        }
    }
    Ok(rel_values)
}

fn parse_param_value(input: &str, bytes: &[u8], pos: &mut usize) -> Result<String, BuildError> {
    if *pos >= bytes.len() {
        return Err(BuildError::DspPagination);
    }
    if bytes[*pos] == b'"' {
        *pos += 1;
        let mut out = String::new();
        while *pos < bytes.len() {
            match bytes[*pos] {
                b'"' => {
                    *pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    *pos += 1;
                    if *pos >= bytes.len() {
                        return Err(BuildError::DspPagination);
                    }
                    let ch = input[*pos..]
                        .chars()
                        .next()
                        .ok_or(BuildError::DspPagination)?;
                    out.push(ch);
                    *pos += ch.len_utf8();
                }
                b if b < 0x20 && b != b'\t' => return Err(BuildError::DspPagination),
                0x7f => return Err(BuildError::DspPagination),
                _ => {
                    let ch = input[*pos..]
                        .chars()
                        .next()
                        .ok_or(BuildError::DspPagination)?;
                    out.push(ch);
                    *pos += ch.len_utf8();
                }
            }
        }
        Err(BuildError::DspPagination)
    } else {
        let start = *pos;
        while *pos < bytes.len()
            && !matches!(bytes[*pos], b';' | b',' | b' ' | b'\t' | b'"')
            && bytes[*pos] >= 0x21
            && bytes[*pos] != 0x7f
        {
            *pos += 1;
        }
        if *pos == start {
            return Err(BuildError::DspPagination);
        }
        Ok(input[start..*pos].to_owned())
    }
}

fn skip_ows(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_next_url(
    current_url: &Url,
    base: &Url,
    raw_next: &str,
    visited: &BTreeSet<String>,
) -> Result<Url, BuildError> {
    let next = current_url
        .join(raw_next)
        .map_err(|_| BuildError::DspPagination)?;
    if next.fragment().is_some() || !next.username().is_empty() || next.password().is_some() {
        return Err(BuildError::DspPagination);
    }
    if root_origin_key(&next) != root_origin_key(base) {
        return Err(BuildError::DspPagination);
    }
    let prefix = base.path().trim_end_matches('/');
    let catalog_path = format!("{prefix}/catalog");
    let catalog_request_path = format!("{prefix}/catalog/request");
    if next.path() != catalog_path && next.path() != catalog_request_path {
        return Err(BuildError::DspPagination);
    }
    if visited.contains(next.as_str()) {
        return Err(BuildError::DspPagination);
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_selection_distinguishes_services_and_rejects_only_incompatible_paths() {
        let root = Url::parse("https://connector.example/exchange").unwrap();
        let versions = json!({"protocolVersions": [
            {"version": "2024-1", "path": "/legacy", "binding": "HTTPS"},
            {"version": "2024-1", "path": "/shared", "binding": "HTTPS"},
            {"version": "2025-1", "path": "/shared/", "binding": "HTTPS", "serviceId": "urn:a"},
            {"version": "2025-1", "path": "/shared", "binding": "HTTPS", "serviceId": "urn:b"}
        ]});
        let mut dsp = DspOriginConfig {
            path: "/shared".into(),
            service_id: None,
        };
        assert!(matches!(
            select_protocol_version(&root, &versions, &dsp),
            Err(BuildError::DspVersionMismatch)
        ));
        dsp.service_id = Some("urn:b".into());
        let endpoints = select_protocol_version(&root, &versions, &dsp).unwrap();
        assert_eq!(endpoints.base.path(), "/exchange/shared");
        assert_eq!(
            endpoints.incompatible_paths,
            BTreeSet::from(["/exchange/legacy".to_owned()])
        );
        let current = append_dsp_path(&endpoints.base, "/catalog/request");
        let visited = BTreeSet::from([current.to_string()]);
        assert!(validate_next_url(&current, &endpoints.base, "?page=2", &visited).is_ok());
        assert!(validate_next_url(
            &current,
            &endpoints.base,
            "/shared/catalog/request?page=2",
            &visited
        )
        .is_err());
    }

    #[test]
    fn link_header_parser_supports_rfc8288_and_refuses_conflicts_or_malformed_values() {
        let mut headers = HeaderMap::new();
        headers.append(
            LINK,
            HeaderValue::from_static(
                "</protocol/catalog/request?cursor=2>; rel=\"next\", </protocol/catalog/request?cursor=0>; rel=previous",
            ),
        );
        assert_eq!(
            parse_link_headers(&headers).unwrap().as_deref(),
            Some("/protocol/catalog/request?cursor=2")
        );

        let mut headers = HeaderMap::new();
        headers.append(
            LINK,
            HeaderValue::from_static("</protocol/catalog?page=2>; REL=NEXT"),
        );
        assert_eq!(
            parse_link_headers(&headers).unwrap().as_deref(),
            Some("/protocol/catalog?page=2")
        );

        let mut headers = HeaderMap::new();
        headers.append(
            LINK,
            HeaderValue::from_static("</protocol/catalog?page=1>; rel=\"previous\""),
        );
        assert_eq!(parse_link_headers(&headers).unwrap(), None);

        // Conflicting next links are refused.
        let mut headers = HeaderMap::new();
        headers.append(
            LINK,
            HeaderValue::from_static("</protocol/catalog?page=2>; rel=\"next\""),
        );
        headers.append(
            LINK,
            HeaderValue::from_static("</protocol/catalog?page=3>; rel=\"next\""),
        );
        assert!(matches!(
            parse_link_headers(&headers),
            Err(BuildError::DspPagination)
        ));

        for malformed in [
            "",
            "not-a-link",
            "<>; rel=next",
            "</a; rel=next",
            "</a>; rel=\"unterminated",
            "</a>; rel",
            "</a>; rel=next,",
        ] {
            let mut headers = HeaderMap::new();
            headers.append(LINK, HeaderValue::from_static(malformed));
            assert!(
                matches!(parse_link_headers(&headers), Err(BuildError::DspPagination)),
                "{malformed}"
            );
        }
    }

    #[test]
    fn next_url_validation_confines_pagination_to_origin_and_catalog_paths() {
        let base = Url::parse("https://connector.example/protocol").unwrap();
        let current = Url::parse("https://connector.example/protocol/catalog/request").unwrap();
        let mut visited = BTreeSet::new();
        visited.insert(current.as_str().to_owned());

        let ok = validate_next_url(
            &current,
            &base,
            "/protocol/catalog/request?cursor=abc",
            &visited,
        )
        .unwrap();
        assert_eq!(
            ok.as_str(),
            "https://connector.example/protocol/catalog/request?cursor=abc"
        );
        assert!(validate_next_url(
            &current,
            &base,
            "/protocol/catalog?continuationToken=xyz",
            &visited,
        )
        .is_ok());

        for bad in [
            "https://attacker.example/protocol/catalog/request?cursor=1",
            "http://connector.example/protocol/catalog/request?cursor=1",
            "https://connector.example:8443/protocol/catalog/request?cursor=1",
            "https://connector.example/other/catalog/request?cursor=1",
            "https://connector.example/protocol/catalog/request#frag",
            "https://user:pass@connector.example/protocol/catalog/request",
            "https://connector.example/protocol/catalog/request",
        ] {
            assert!(
                matches!(
                    validate_next_url(&current, &base, bad, &visited),
                    Err(BuildError::DspPagination)
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn dataset_id_path_segment_encoding_preserves_one_segment() {
        assert_eq!(encode_path_segment("dataset-1"), "dataset-1");
        assert_eq!(
            encode_path_segment("urn:example:ds/1?a=b#c"),
            "urn%3Aexample%3Ads%2F1%3Fa%3Db%23c"
        );
        assert_eq!(encode_path_segment("."), "%2E");
        assert_eq!(encode_path_segment(".."), "%2E%2E");
    }
}
