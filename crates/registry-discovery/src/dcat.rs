// SPDX-License-Identifier: Apache-2.0
//! Public DCAT 3 catalogue export using JSON-LD 1.1 Catalogue Records and named graphs.
//!
//! Each indexed record gets its own named graph so distinct origins describing
//! the same service or dataset IRI remain isolated under full RDF dataset
//! expansion while preserving their original IRIs. Dataset offers and access
//! policies remain with the provider and are never emitted.

use std::collections::BTreeSet;

use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use serde_json::{json, Map, Value};
use thiserror::Error;

use crate::model::{
    hex_digest, valid_uri_identifier, DataServiceRecord, DiscoveryIndex, DspDatasetRecord,
};
use crate::query::{CatalogItem, CatalogResponse, Directory};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoundedJsonError {
    ExceedsLimit,
    Serialize,
}

pub(crate) fn write_bounded_json<T: Serialize>(
    maximum_response_bytes: usize,
    value: &T,
) -> Result<Vec<u8>, BoundedJsonError> {
    struct BoundedBody {
        bytes: Vec<u8>,
        remaining: usize,
    }

    impl std::io::Write for BoundedBody {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.remaining = self
                .remaining
                .checked_sub(data.len())
                .ok_or(std::io::ErrorKind::WriteZero)?;
            self.bytes.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut body = BoundedBody {
        bytes: Vec::new(),
        remaining: maximum_response_bytes,
    };
    serde_json::to_writer(&mut body, value).map_err(|error| {
        if error.io_error_kind() == Some(std::io::ErrorKind::WriteZero) {
            BoundedJsonError::ExceedsLimit
        } else {
            BoundedJsonError::Serialize
        }
    })?;
    Ok(body.bytes)
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExportBoundError {
    #[error(
        "the full Discovery catalogue exceeds limits.maximumResultRecords; raise \
         limits.maximumResultRecords or reduce the packaged catalogue"
    )]
    ResultRecords,
    #[error(
        "the full Discovery catalogue export exceeds limits.maximumResponseBytes; raise \
         limits.maximumResponseBytes or reduce the packaged catalogue"
    )]
    ResponseBytes,
}

impl ExportBoundError {
    #[must_use]
    pub const fn pointer(&self) -> &'static str {
        match self {
            Self::ResultRecords => "/limits/maximumResultRecords",
            Self::ResponseBytes => "/limits/maximumResponseBytes",
        }
    }

    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ResultRecords => "discovery.runtime.export-record-limit-exceeded",
            Self::ResponseBytes => "discovery.runtime.export-response-limit-exceeded",
        }
    }

    #[must_use]
    pub const fn suggested_action(&self) -> &'static str {
        match self {
            Self::ResultRecords => {
                "Raise limits.maximumResultRecords so the full catalogue export fits, or reduce \
                 the packaged catalogue."
            }
            Self::ResponseBytes => {
                "Raise limits.maximumResponseBytes so the full /v1/catalog and /v1/catalog.jsonld \
                 exports fit, or reduce the packaged catalogue."
            }
        }
    }
}

/// Verify before activating a package that an unfiltered read of the full
/// catalogue fits both `limits.maximumResultRecords` and
/// `limits.maximumResponseBytes` in JSON and JSON-LD export form.
pub fn verify_full_directory_export_bounds(
    directory: &Directory,
    maximum_response_bytes: usize,
) -> Result<(), ExportBoundError> {
    let catalog = directory
        .search_catalog("")
        .map_err(|_| ExportBoundError::ResultRecords)?;
    write_bounded_json(maximum_response_bytes, &catalog)
        .map_err(|_| ExportBoundError::ResponseBytes)?;
    write_bounded_json(maximum_response_bytes, &catalog.to_dcat())
        .map_err(|_| ExportBoundError::ResponseBytes)?;
    Ok(())
}

impl CatalogResponse<'_> {
    /// Serialize one record and named graph at a time so the HTTP writer can
    /// stop at its byte limit without materializing the entire expanded dataset.
    pub fn to_dcat(&self) -> impl Serialize + '_ {
        #[derive(Serialize)]
        struct Export<'a> {
            #[serde(rename = "@context")]
            context: Value,
            #[serde(rename = "@graph")]
            graph: DatasetGraph<'a>,
        }
        Export {
            context: json!({
                "dcat": "http://www.w3.org/ns/dcat#",
                "dct": "http://purl.org/dc/terms/",
                "foaf": "http://xmlns.com/foaf/0.1/",
                "prov": "http://www.w3.org/ns/prov#",
                "spdx": "http://spdx.org/rdf/terms#",
                "xsd": "http://www.w3.org/2001/XMLSchema#",
            }),
            graph: DatasetGraph { response: self },
        }
    }
}

struct DatasetGraph<'a> {
    response: &'a CatalogResponse<'a>,
}

impl Serialize for DatasetGraph<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let total = 1 + self.response.items.len() + self.response.dsp_datasets.len();
        let mut seq = serializer.serialize_seq(Some(total))?;
        seq.serialize_element(&CatalogNode {
            response: self.response,
        })?;
        for item in &self.response.items {
            seq.serialize_element(&item_named_graph(item))?;
        }
        for dataset in &self.response.dsp_datasets {
            seq.serialize_element(&dsp_dataset_named_graph(dataset, self.response.index))?;
        }
        seq.end()
    }
}

struct CatalogNode<'a> {
    response: &'a CatalogResponse<'a>,
}

impl Serialize for CatalogNode<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct DefaultCatalog<'a> {
            #[serde(rename = "@type")]
            kind: &'static str,
            #[serde(rename = "dcat:version")]
            revision: &'a str,
            #[serde(rename = "dcat:record")]
            records: CatalogRecords<'a>,
        }
        DefaultCatalog {
            kind: "dcat:Catalog",
            revision: self.response.catalog_revision,
            records: CatalogRecords {
                response: self.response,
            },
        }
        .serialize(serializer)
    }
}

struct CatalogRecords<'a> {
    response: &'a CatalogResponse<'a>,
}

impl Serialize for CatalogRecords<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let count = self.response.items.len() + self.response.dsp_datasets.len();
        let mut seq = serializer.serialize_seq(Some(count))?;
        for item in &self.response.items {
            seq.serialize_element(&item_catalog_record(item))?;
        }
        for dataset in &self.response.dsp_datasets {
            seq.serialize_element(&dsp_dataset_catalog_record(dataset))?;
        }
        seq.end()
    }
}

fn record_graph_iri(record_id: &str) -> String {
    if valid_uri_identifier(record_id) {
        record_id.to_owned()
    } else {
        format!(
            "urn:registrystack:discovery:record:local:{}",
            hex_digest(record_id.as_bytes())
        )
    }
}

fn source_node(
    origin_url: &str,
    origin_id: &str,
    origin_content_digest: &str,
    participant_id: Option<&str>,
) -> Value {
    let mut source = Map::new();
    source.insert("@id".into(), json!(origin_url));
    source.insert("dct:identifier".into(), json!(origin_id));
    source.insert(
        "spdx:checksum".into(),
        json!({
            "@type": "spdx:Checksum",
            "spdx:algorithm": {"@id": "spdx:checksumAlgorithm_sha256"},
            "spdx:checksumValue": {
                "@type": "xsd:hexBinary",
                "@value": origin_content_digest.trim_start_matches("sha256:")
            }
        }),
    );
    if let Some(participant_id) = participant_id {
        source.insert(
            "prov:wasAttributedTo".into(),
            json!({"dct:identifier": participant_id}),
        );
    }
    Value::Object(source)
}

fn catalog_record_node(
    record_id: &str,
    primary_topic_iri: &str,
    source: Value,
    fetched_at: &str,
) -> Value {
    json!({
        "@id": record_graph_iri(record_id),
        "@type": "dcat:CatalogRecord",
        "dct:identifier": record_id,
        "dct:source": source,
        "foaf:primaryTopic": {"@id": primary_topic_iri},
        "prov:generatedAtTime": {"@type": "xsd:dateTime", "@value": fetched_at},
    })
}

fn item_catalog_record(item: &CatalogItem<'_>) -> Value {
    match item {
        CatalogItem::Evidence(row) => catalog_record_node(
            &row.record_id,
            &row.service_id,
            source_node(
                &row.origin_url,
                &row.origin_id,
                &row.origin_content_digest,
                None,
            ),
            &row.origin_fetched_at,
        ),
        CatalogItem::DataService(row) => catalog_record_node(
            &row.record_id,
            &row.service_id,
            source_node(
                &row.origin_url,
                &row.origin_id,
                &row.origin_content_digest,
                row.participant_id.as_deref(),
            ),
            &row.origin_fetched_at,
        ),
    }
}

fn dsp_dataset_catalog_record(dataset: &DspDatasetRecord) -> Value {
    catalog_record_node(
        &dataset.record_id,
        &dataset.dataset_iri,
        source_node(
            &dataset.origin_url,
            &dataset.origin_id,
            &dataset.origin_content_digest,
            Some(&dataset.participant_id),
        ),
        &dataset.origin_fetched_at,
    )
}

fn item_named_graph(item: &CatalogItem<'_>) -> Value {
    match item {
        CatalogItem::Evidence(row) => {
            let mut node = Map::new();
            node.insert("@id".into(), json!(&row.service_id));
            node.insert("@type".into(), json!("dcat:DataService"));
            node.insert("dct:title".into(), json!(&row.title));
            if !row.description.is_empty() {
                node.insert("dct:description".into(), json!(&row.description));
            }
            node.insert("dcat:endpointURL".into(), json!({"@id": &row.endpoint_url}));
            if let Some(publisher) = &row.publisher_id {
                node.insert("dct:publisher".into(), json!({"@id": publisher}));
            }
            node.insert("dct:spatial".into(), iris(&row.jurisdictions));
            node.insert("dct:subject".into(), iris(&row.evidence_type_ids));
            node.insert("dct:relation".into(), json!({"@id": &row.binding_id}));
            if !row.conforms_to.is_empty() {
                node.insert("dct:conformsTo".into(), iris(&row.conforms_to));
            }
            json!({
                "@id": record_graph_iri(&row.record_id),
                "@graph": [Value::Object(node)],
            })
        }
        CatalogItem::DataService(row) => {
            let mut graph_nodes = Vec::with_capacity(1 + row.serves_datasets.len());
            graph_nodes.push(data_service_node(row));
            for dataset in &row.serves_datasets {
                let mut ds = Map::new();
                ds.insert("@id".into(), json!(&dataset.id));
                ds.insert("@type".into(), json!("dcat:Dataset"));
                if let Some(title) = &dataset.title {
                    ds.insert(
                        "dct:title".into(),
                        localized_text(title, dataset.title_language.as_deref()),
                    );
                }
                graph_nodes.push(Value::Object(ds));
            }
            json!({
                "@id": record_graph_iri(&row.record_id),
                "@graph": graph_nodes,
            })
        }
    }
}

fn data_service_node(row: &DataServiceRecord) -> Value {
    let mut node = Map::new();
    node.insert("@id".into(), json!(&row.service_id));
    node.insert("@type".into(), json!("dcat:DataService"));
    node.insert(
        "dct:title".into(),
        localized_text(&row.title, row.title_language.as_deref()),
    );
    if let Some(description) = &row.description {
        node.insert(
            "dct:description".into(),
            localized_text(description, row.description_language.as_deref()),
        );
    }
    if row.publisher_id.is_some() || row.publisher.is_some() {
        let mut agent = Map::new();
        agent.insert("@type".into(), json!("foaf:Agent"));
        if let Some(id) = &row.publisher_id {
            agent.insert("@id".into(), json!(id));
        }
        if let Some(name) = &row.publisher {
            agent.insert(
                "foaf:name".into(),
                localized_text(name, row.publisher_language.as_deref()),
            );
        }
        node.insert("dct:publisher".into(), Value::Object(agent));
    }
    if let Some(url) = &row.endpoint_url {
        node.insert("dcat:endpointURL".into(), json!({"@id": url}));
    }
    if let Some(url) = &row.endpoint_description {
        node.insert("dcat:endpointDescription".into(), json!({"@id": url}));
    }
    if !row.conforms_to.is_empty() {
        node.insert("dct:conformsTo".into(), iris(&row.conforms_to));
    }
    if !row.serves_datasets.is_empty() {
        node.insert(
            "dcat:servesDataset".into(),
            Value::Array(
                row.serves_datasets
                    .iter()
                    .map(|ds| json!({"@id": &ds.id}))
                    .collect(),
            ),
        );
    }
    Value::Object(node)
}

fn dsp_dataset_named_graph(dataset: &DspDatasetRecord, index: Option<&DiscoveryIndex>) -> Value {
    let mut node = Map::new();
    node.insert("@id".into(), json!(&dataset.dataset_iri));
    node.insert("@type".into(), json!("dcat:Dataset"));
    node.insert("dct:identifier".into(), json!(&dataset.dataset_id));
    if let Some(title) = &dataset.title {
        node.insert(
            "dct:title".into(),
            localized_text(title, dataset.title_language.as_deref()),
        );
    }
    if let Some(description) = &dataset.description {
        node.insert(
            "dct:description".into(),
            localized_text(description, dataset.description_language.as_deref()),
        );
    }
    node.insert(
        "dcat:distribution".into(),
        Value::Array(
            dataset
                .distributions
                .iter()
                .map(|dist| {
                    json!({
                        "@type": "dcat:Distribution",
                        "dct:format": &dist.format,
                        "dcat:accessService": {"@id": &dist.access_service_id},
                    })
                })
                .collect(),
        ),
    );
    let mut graph_nodes = vec![Value::Object(node)];
    if let Some(index) = index {
        let mut emitted = BTreeSet::new();
        for dist in &dataset.distributions {
            if emitted.insert(dist.access_service_record_id.as_str()) {
                if let Ok(pos) = index
                    .data_services
                    .binary_search_by(|s| s.record_id.cmp(&dist.access_service_record_id))
                {
                    graph_nodes.push(data_service_node(&index.data_services[pos]));
                }
            }
        }
    }
    json!({
        "@id": record_graph_iri(&dataset.record_id),
        "@graph": graph_nodes,
    })
}

fn localized_text(value: &str, language: Option<&str>) -> Value {
    match language {
        Some(language) => json!({"@value": value, "@language": language}),
        None => json!(value),
    }
}

fn iris(values: &[String]) -> Value {
    Value::Array(values.iter().map(|value| json!({"@id": value})).collect())
}
