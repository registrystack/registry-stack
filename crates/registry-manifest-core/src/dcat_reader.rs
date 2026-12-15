// SPDX-License-Identifier: Apache-2.0
//! Pure, bounded, offline DCAT 3 JSON-LD catalog reader.

use std::collections::{BTreeMap, BTreeSet};

use oxiri::{Iri, IriRef};
use oxjsonld::{JsonLdErrorCode, JsonLdParser};
use oxrdf::{NamedOrBlankNode, Term};
use registry_platform_canonical_json::parse_json_strict;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Maximum accepted byte length for one DCAT JSON-LD document.
pub const MAX_DCAT_INPUT_BYTES: usize = 1024 * 1024;
/// Maximum accepted JSON container nesting depth.
pub const MAX_DCAT_JSON_DEPTH: usize = 64;
/// Maximum number of expanded RDF quads accepted from one document.
pub const MAX_DCAT_QUADS: usize = 100_000;
/// Maximum number of `dcat:DataService` entries accepted per catalog.
pub const MAX_DCAT_SERVICES: usize = 1_024;
/// Maximum number of `dcat:Dataset` entries accepted per catalog or service.
pub const MAX_DCAT_DATASETS: usize = 4_096;

const MAX_CONFORMS_TO_PER_SERVICE: usize = 256;

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const RDF_LANG_STRING: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

const DCAT_CATALOG: &str = "http://www.w3.org/ns/dcat#Catalog";
const DCAT_SERVICE: &str = "http://www.w3.org/ns/dcat#service";
const DCAT_DATASET_PROP: &str = "http://www.w3.org/ns/dcat#dataset";
const DCAT_SERVES_DATASET: &str = "http://www.w3.org/ns/dcat#servesDataset";
const DCAT_ENDPOINT_URL: &str = "http://www.w3.org/ns/dcat#endpointURL";
const DCAT_ENDPOINT_DESCRIPTION: &str = "http://www.w3.org/ns/dcat#endpointDescription";

const DCT_TITLE: &str = "http://purl.org/dc/terms/title";
const DCT_DESCRIPTION: &str = "http://purl.org/dc/terms/description";
const DCT_PUBLISHER: &str = "http://purl.org/dc/terms/publisher";
const DCT_CONFORMS_TO: &str = "http://purl.org/dc/terms/conformsTo";

const FOAF_NAME: &str = "http://xmlns.com/foaf/0.1/name";

const ODRL_HAS_POLICY: &str = "http://www.w3.org/ns/odrl/2/hasPolicy";
const ODRL_OFFER: &str = "http://www.w3.org/ns/odrl/2/Offer";
const ODRL_POLICY: &str = "http://www.w3.org/ns/odrl/2/Policy";
const ODRL_PERMISSION: &str = "http://www.w3.org/ns/odrl/2/permission";
const ODRL_PROHIBITION: &str = "http://www.w3.org/ns/odrl/2/prohibition";

/// One string literal extracted from RDF, preserving its optional BCP 47 language tag.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DcatLocalizedText {
    pub value: String,
    pub language: Option<String>,
}

/// A catalog or data service publisher claim extracted from `dct:publisher`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcatPublisher {
    pub id: Option<String>,
    pub name: Option<DcatLocalizedText>,
}

/// A dataset entry referenced by `dcat:dataset` or `dcat:servesDataset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcatDataset {
    pub id: String,
    pub title: Option<DcatLocalizedText>,
    pub description: Option<DcatLocalizedText>,
}

/// A `dcat:DataService` entry linked from the catalog via `dcat:service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcatService {
    pub id: String,
    pub title: DcatLocalizedText,
    pub description: Option<DcatLocalizedText>,
    pub publisher: Option<DcatPublisher>,
    pub endpoint_url: Option<String>,
    pub endpoint_description: Option<String>,
    pub conforms_to: Vec<String>,
    pub serves_datasets: Vec<DcatDataset>,
}

/// Normalized catalog extracted from one offline DCAT 3 JSON-LD document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcatCatalogDocument {
    pub catalog_id: Option<String>,
    pub title: Option<DcatLocalizedText>,
    pub publisher: Option<DcatPublisher>,
    pub datasets: Vec<DcatDataset>,
    pub services: Vec<DcatService>,
    pub has_policy_claims: bool,
}

/// Bounded offline DCAT JSON-LD reading failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DcatReadError {
    #[error("DCAT JSON-LD input exceeds the 1 MiB size limit.")]
    TooLarge,
    #[error(
        "DCAT JSON-LD input must be valid duplicate-free JSON within the 64-level nesting limit."
    )]
    InvalidJson,
    #[error("DCAT JSON-LD documents must embed contexts inline; remote @context and @import references are not allowed.")]
    RemoteContextNotAllowed,
    #[error("DCAT JSON-LD document URL and @base entries must resolve to supported http, https, or urn IRIs.")]
    UnsupportedBase,
    #[error("DCAT JSON-LD expansion failed.")]
    InvalidJsonLd,
    #[error("DCAT JSON-LD expansion exceeded the 100,000-quad limit.")]
    ExpansionBoundExceeded,
    #[error("DCAT JSON-LD document must describe exactly one dcat:Catalog.")]
    MissingOrAmbiguousCatalog,
    #[error("DCAT JSON-LD catalog structure is invalid or ambiguous.")]
    InvalidCatalogStructure,
    #[error("DCAT JSON-LD catalog exceeded a dataset or data service collection limit.")]
    CollectionBoundExceeded,
}

impl DcatReadError {
    /// Stable diagnostic code shared by offline validators and package builders.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "manifest.dcat.too-large",
            Self::InvalidJson => "manifest.dcat.invalid-json",
            Self::RemoteContextNotAllowed => "manifest.dcat.remote-context-not-allowed",
            Self::UnsupportedBase => "manifest.dcat.unsupported-base",
            Self::InvalidJsonLd => "manifest.dcat.invalid-jsonld",
            Self::ExpansionBoundExceeded => "manifest.dcat.expansion-bound-exceeded",
            Self::MissingOrAmbiguousCatalog => "manifest.dcat.missing-or-ambiguous-catalog",
            Self::InvalidCatalogStructure => "manifest.dcat.invalid-catalog-structure",
            Self::CollectionBoundExceeded => "manifest.dcat.collection-bound-exceeded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SubjectKey {
    Named(String),
    Blank(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ObjectValue {
    Named(String),
    Blank(String),
    Literal {
        value: String,
        language: Option<String>,
        datatype: String,
    },
}

struct RdfGraph {
    triples: BTreeMap<SubjectKey, BTreeMap<String, BTreeSet<ObjectValue>>>,
}

impl RdfGraph {
    fn new() -> Self {
        Self {
            triples: BTreeMap::new(),
        }
    }

    fn insert(&mut self, subject: SubjectKey, predicate: String, object: ObjectValue) {
        self.triples
            .entry(subject)
            .or_default()
            .entry(predicate)
            .or_default()
            .insert(object);
    }

    fn objects(&self, subject: &SubjectKey, predicate: &str) -> Option<&BTreeSet<ObjectValue>> {
        self.triples
            .get(subject)
            .and_then(|predicates| predicates.get(predicate))
    }

    fn subjects_with_type(&self, rdf_type: &str) -> Vec<SubjectKey> {
        let target = ObjectValue::Named(rdf_type.to_owned());
        self.triples
            .iter()
            .filter(|(_, predicates)| {
                predicates
                    .get(RDF_TYPE)
                    .is_some_and(|types| types.contains(&target))
            })
            .map(|(subject, _)| subject.clone())
            .collect()
    }
}

/// Parse one offline DCAT 3 JSON-LD catalog document using `document_url` as its base IRI.
///
/// Remote `@context` URLs and `@import` directives are refused before and during expansion.
/// Equivalent JSON-LD serializations of the same RDF graph produce identical results.
pub fn parse_dcat_catalog(
    bytes: &[u8],
    document_url: &str,
) -> Result<DcatCatalogDocument, DcatReadError> {
    if bytes.len() > MAX_DCAT_INPUT_BYTES {
        return Err(DcatReadError::TooLarge);
    }
    if bytes.is_empty() {
        return Err(DcatReadError::InvalidJson);
    }

    let document_base = parse_supported_base_iri(document_url)?;
    let parsed = parse_json_strict(bytes).map_err(|_| DcatReadError::InvalidJson)?;
    check_json_depth(&parsed, 0)?;
    if !matches!(parsed, Value::Object(_) | Value::Array(_)) {
        return Err(DcatReadError::InvalidJsonLd);
    }
    validate_contexts(&parsed, &document_base, &document_base)?;

    let parser = JsonLdParser::new()
        .with_base_iri(document_url)
        .map_err(|_| DcatReadError::UnsupportedBase)?
        .for_slice(bytes)
        .with_load_document_callback(|_, _| {
            let err: Box<dyn std::error::Error + Send + Sync> =
                Box::new(std::io::Error::other("remote JSON-LD context disabled"));
            Err(err)
        });

    let mut graph = RdfGraph::new();
    let mut quad_count = 0usize;
    let mut has_policy_claims = false;

    for quad_result in parser {
        let quad = quad_result.map_err(map_jsonld_error)?;
        quad_count += 1;
        if quad_count > MAX_DCAT_QUADS {
            return Err(DcatReadError::ExpansionBoundExceeded);
        }

        let predicate = quad.predicate.as_str();
        if predicate == ODRL_HAS_POLICY
            || predicate == ODRL_PERMISSION
            || predicate == ODRL_PROHIBITION
            || matches!(
                &quad.object,
                Term::NamedNode(node) if node.as_str() == ODRL_OFFER || node.as_str() == ODRL_POLICY
            )
        {
            has_policy_claims = true;
        }

        if !quad.graph_name.is_default_graph() {
            continue;
        }

        let subject = match quad.subject {
            NamedOrBlankNode::NamedNode(node) => SubjectKey::Named(node.into_string()),
            NamedOrBlankNode::BlankNode(node) => SubjectKey::Blank(node.into_string()),
        };
        let object = match quad.object {
            Term::NamedNode(node) => ObjectValue::Named(node.into_string()),
            Term::BlankNode(node) => ObjectValue::Blank(node.into_string()),
            Term::Literal(literal) => {
                let value = literal.value().to_owned();
                let language = literal.language().map(str::to_owned);
                let datatype = literal.datatype().as_str().to_owned();
                ObjectValue::Literal {
                    value,
                    language,
                    datatype,
                }
            }
        };
        graph.insert(subject, quad.predicate.into_string(), object);
    }

    extract_catalog(&graph, has_policy_claims)
}

fn map_jsonld_error(error: oxjsonld::JsonLdSyntaxError) -> DcatReadError {
    match error.code() {
        Some(
            JsonLdErrorCode::LoadingRemoteContextFailed
            | JsonLdErrorCode::InvalidRemoteContext
            | JsonLdErrorCode::InvalidImportValue,
        ) => DcatReadError::RemoteContextNotAllowed,
        Some(JsonLdErrorCode::InvalidBaseIri) => DcatReadError::UnsupportedBase,
        _ => DcatReadError::InvalidJsonLd,
    }
}

fn parse_supported_base_iri(value: &str) -> Result<Iri<String>, DcatReadError> {
    let iri = Iri::parse(value.to_owned()).map_err(|_| DcatReadError::UnsupportedBase)?;
    if is_supported_base_iri(&iri) {
        Ok(iri)
    } else {
        Err(DcatReadError::UnsupportedBase)
    }
}

fn is_supported_base_iri(iri: &Iri<String>) -> bool {
    let scheme = iri.scheme();
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        iri.authority()
            .is_some_and(|authority| !authority.trim().is_empty())
    } else if scheme.eq_ignore_ascii_case("urn") {
        iri.as_str()
            .get(4..)
            .is_some_and(|nss| !nss.trim().is_empty())
    } else {
        false
    }
}

fn check_json_depth(value: &Value, depth: usize) -> Result<(), DcatReadError> {
    match value {
        Value::Object(map) => {
            let next = depth + 1;
            if next > MAX_DCAT_JSON_DEPTH {
                return Err(DcatReadError::InvalidJson);
            }
            for child in map.values() {
                check_json_depth(child, next)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            let next = depth + 1;
            if next > MAX_DCAT_JSON_DEPTH {
                return Err(DcatReadError::InvalidJson);
            }
            for item in items {
                check_json_depth(item, next)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

fn validate_contexts(
    value: &Value,
    document_base: &Iri<String>,
    inherited_base: &Iri<String>,
) -> Result<(), DcatReadError> {
    match value {
        Value::Object(map) => {
            let mut active_base = inherited_base.clone();
            if let Some(context) = map.get("@context") {
                validate_context_entry(context, document_base, &mut active_base)?;
            }
            for (key, child) in map {
                if key == "@context" {
                    continue;
                }
                validate_contexts(child, document_base, &active_base)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_contexts(item, document_base, inherited_base)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

fn validate_context_entry(
    context: &Value,
    document_base: &Iri<String>,
    active_base: &mut Iri<String>,
) -> Result<(), DcatReadError> {
    match context {
        Value::Null => {
            *active_base = document_base.clone();
            Ok(())
        }
        Value::String(_) => Err(DcatReadError::RemoteContextNotAllowed),
        Value::Array(entries) => {
            for entry in entries {
                validate_context_entry(entry, document_base, active_base)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            if map.contains_key("@import") {
                return Err(DcatReadError::RemoteContextNotAllowed);
            }
            if let Some(base_value) = map.get("@base") {
                let Some(base_str) = base_value.as_str() else {
                    return Err(DcatReadError::UnsupportedBase);
                };
                let iri_ref =
                    IriRef::parse(base_str).map_err(|_| DcatReadError::UnsupportedBase)?;
                let resolved = active_base
                    .resolve(&iri_ref)
                    .map_err(|_| DcatReadError::UnsupportedBase)?;
                if !is_supported_base_iri(&resolved) {
                    return Err(DcatReadError::UnsupportedBase);
                }
                *active_base = resolved;
            }
            for (key, child) in map {
                if key == "@base" || key == "@import" {
                    continue;
                }
                validate_contexts(child, document_base, active_base)?;
            }
            Ok(())
        }
        Value::Bool(_) | Value::Number(_) => Err(DcatReadError::InvalidJsonLd),
    }
}

fn extract_catalog(
    graph: &RdfGraph,
    has_policy_claims: bool,
) -> Result<DcatCatalogDocument, DcatReadError> {
    let catalogs = graph.subjects_with_type(DCAT_CATALOG);
    if catalogs.len() != 1 {
        return Err(DcatReadError::MissingOrAmbiguousCatalog);
    }
    let catalog_subject = &catalogs[0];
    let catalog_id = match catalog_subject {
        SubjectKey::Named(iri) => Some(iri.clone()),
        SubjectKey::Blank(_) => None,
    };

    let title = extract_optional_non_empty_text(graph, catalog_subject, DCT_TITLE)?;
    let publisher = extract_publisher(graph, catalog_subject)?;
    let datasets = extract_linked_datasets(graph, catalog_subject, DCAT_DATASET_PROP)?;
    let services = extract_services(graph, catalog_subject)?;

    Ok(DcatCatalogDocument {
        catalog_id,
        title,
        publisher,
        datasets,
        services,
        has_policy_claims,
    })
}

fn extract_linked_datasets(
    graph: &RdfGraph,
    subject: &SubjectKey,
    predicate: &str,
) -> Result<Vec<DcatDataset>, DcatReadError> {
    let Some(objects) = graph.objects(subject, predicate) else {
        return Ok(Vec::new());
    };
    let mut dataset_iris = BTreeSet::new();
    for object in objects {
        let ObjectValue::Named(iri) = object else {
            return Err(DcatReadError::InvalidCatalogStructure);
        };
        dataset_iris.insert(iri.clone());
        if dataset_iris.len() > MAX_DCAT_DATASETS {
            return Err(DcatReadError::CollectionBoundExceeded);
        }
    }
    let mut datasets = Vec::with_capacity(dataset_iris.len());
    for iri in dataset_iris {
        datasets.push(extract_dataset(graph, &iri)?);
    }
    Ok(datasets)
}

fn extract_dataset(graph: &RdfGraph, iri: &str) -> Result<DcatDataset, DcatReadError> {
    let key = SubjectKey::Named(iri.to_owned());
    let title = extract_optional_non_empty_text(graph, &key, DCT_TITLE)?;
    let description = extract_optional_text(graph, &key, DCT_DESCRIPTION)?
        .filter(|text| !text.value.trim().is_empty());
    Ok(DcatDataset {
        id: iri.to_owned(),
        title,
        description,
    })
}

fn extract_services(
    graph: &RdfGraph,
    catalog_subject: &SubjectKey,
) -> Result<Vec<DcatService>, DcatReadError> {
    let Some(objects) = graph.objects(catalog_subject, DCAT_SERVICE) else {
        return Ok(Vec::new());
    };
    let mut service_iris = BTreeSet::new();
    for object in objects {
        let ObjectValue::Named(iri) = object else {
            return Err(DcatReadError::InvalidCatalogStructure);
        };
        service_iris.insert(iri.clone());
        if service_iris.len() > MAX_DCAT_SERVICES {
            return Err(DcatReadError::CollectionBoundExceeded);
        }
    }

    let mut services = Vec::with_capacity(service_iris.len());
    for service_iri in service_iris {
        let key = SubjectKey::Named(service_iri.clone());
        let title = extract_optional_non_empty_text(graph, &key, DCT_TITLE)?
            .ok_or(DcatReadError::InvalidCatalogStructure)?;
        let description = extract_optional_text(graph, &key, DCT_DESCRIPTION)?
            .filter(|text| !text.value.trim().is_empty());
        let publisher = extract_publisher(graph, &key)?;
        let endpoint_url = extract_optional_single_iri(graph, &key, DCAT_ENDPOINT_URL)?;
        let endpoint_description =
            extract_optional_single_iri(graph, &key, DCAT_ENDPOINT_DESCRIPTION)?;
        let conforms_to = extract_iri_list(graph, &key, DCT_CONFORMS_TO)?;
        let serves_datasets = extract_linked_datasets(graph, &key, DCAT_SERVES_DATASET)?;

        services.push(DcatService {
            id: service_iri,
            title,
            description,
            publisher,
            endpoint_url,
            endpoint_description,
            conforms_to,
            serves_datasets,
        });
    }
    Ok(services)
}

fn extract_publisher(
    graph: &RdfGraph,
    subject: &SubjectKey,
) -> Result<Option<DcatPublisher>, DcatReadError> {
    let Some(objects) = graph.objects(subject, DCT_PUBLISHER) else {
        return Ok(None);
    };
    if objects.len() > 1 {
        return Err(DcatReadError::InvalidCatalogStructure);
    }
    let Some(object) = objects.iter().next() else {
        return Ok(None);
    };
    match object {
        ObjectValue::Named(iri) => {
            let key = SubjectKey::Named(iri.clone());
            let name = match extract_optional_non_empty_text(graph, &key, FOAF_NAME)? {
                Some(name) => Some(name),
                None => extract_optional_non_empty_text(graph, &key, DCT_TITLE)?,
            };
            Ok(Some(DcatPublisher {
                id: Some(iri.clone()),
                name,
            }))
        }
        ObjectValue::Blank(bnode) => {
            let key = SubjectKey::Blank(bnode.clone());
            let name = match extract_optional_non_empty_text(graph, &key, FOAF_NAME)? {
                Some(name) => Some(name),
                None => extract_optional_non_empty_text(graph, &key, DCT_TITLE)?,
            };
            if name.is_none() {
                return Err(DcatReadError::InvalidCatalogStructure);
            }
            Ok(Some(DcatPublisher { id: None, name }))
        }
        ObjectValue::Literal {
            value,
            language,
            datatype,
        } => {
            if (datatype != XSD_STRING && datatype != RDF_LANG_STRING) || value.trim().is_empty() {
                return Err(DcatReadError::InvalidCatalogStructure);
            }
            Ok(Some(DcatPublisher {
                id: None,
                name: Some(DcatLocalizedText {
                    value: value.clone(),
                    language: language.clone(),
                }),
            }))
        }
    }
}

fn extract_optional_single_iri(
    graph: &RdfGraph,
    subject: &SubjectKey,
    predicate: &str,
) -> Result<Option<String>, DcatReadError> {
    let Some(objects) = graph.objects(subject, predicate) else {
        return Ok(None);
    };
    if objects.len() > 1 {
        return Err(DcatReadError::InvalidCatalogStructure);
    }
    match objects.iter().next() {
        Some(ObjectValue::Named(iri)) => Ok(Some(iri.clone())),
        Some(_) => Err(DcatReadError::InvalidCatalogStructure),
        None => Ok(None),
    }
}

fn extract_iri_list(
    graph: &RdfGraph,
    subject: &SubjectKey,
    predicate: &str,
) -> Result<Vec<String>, DcatReadError> {
    let Some(objects) = graph.objects(subject, predicate) else {
        return Ok(Vec::new());
    };
    let mut iris = BTreeSet::new();
    for object in objects {
        let ObjectValue::Named(iri) = object else {
            return Err(DcatReadError::InvalidCatalogStructure);
        };
        iris.insert(iri.clone());
        if iris.len() > MAX_CONFORMS_TO_PER_SERVICE {
            return Err(DcatReadError::CollectionBoundExceeded);
        }
    }
    Ok(iris.into_iter().collect())
}

fn extract_optional_non_empty_text(
    graph: &RdfGraph,
    subject: &SubjectKey,
    predicate: &str,
) -> Result<Option<DcatLocalizedText>, DcatReadError> {
    let text = extract_optional_text(graph, subject, predicate)?;
    if text
        .as_ref()
        .is_some_and(|localized| localized.value.trim().is_empty())
    {
        return Err(DcatReadError::InvalidCatalogStructure);
    }
    Ok(text)
}

fn extract_optional_text(
    graph: &RdfGraph,
    subject: &SubjectKey,
    predicate: &str,
) -> Result<Option<DcatLocalizedText>, DcatReadError> {
    let Some(objects) = graph.objects(subject, predicate) else {
        return Ok(None);
    };
    let mut by_language: BTreeMap<Option<String>, String> = BTreeMap::new();
    for object in objects {
        let ObjectValue::Literal {
            value,
            language,
            datatype,
        } = object
        else {
            return Err(DcatReadError::InvalidCatalogStructure);
        };
        if datatype != XSD_STRING && datatype != RDF_LANG_STRING {
            return Err(DcatReadError::InvalidCatalogStructure);
        }
        match by_language.get(language) {
            Some(existing) if existing != value => {
                return Err(DcatReadError::InvalidCatalogStructure);
            }
            Some(_) => {}
            None => {
                by_language.insert(language.clone(), value.clone());
            }
        }
    }
    if let Some(value) = by_language.remove(&None) {
        return Ok(Some(DcatLocalizedText {
            value,
            language: None,
        }));
    }
    if let Some(value) = by_language.remove(&Some("en".to_owned())) {
        return Ok(Some(DcatLocalizedText {
            value,
            language: Some("en".to_owned()),
        }));
    }
    Ok(by_language
        .into_iter()
        .next()
        .map(|(language, value)| DcatLocalizedText { value, language }))
}
