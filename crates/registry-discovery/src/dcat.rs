// SPDX-License-Identifier: Apache-2.0
//! Public DCAT service metadata. Dataset offers and terms belong to the provider.

use serde::{Serialize, Serializer};
use serde_json::{json, Value};

use crate::query::{CatalogItem, CatalogResponse};

impl CatalogResponse<'_> {
    /// Serialize one row at a time so the HTTP writer can stop at its byte
    /// limit without first materializing the entire expanded catalogue.
    pub fn to_dcat(&self) -> impl Serialize + '_ {
        #[derive(Serialize)]
        struct Export<'a> {
            #[serde(rename = "@context")]
            context: Value,
            #[serde(rename = "@type")]
            kind: &'static str,
            #[serde(rename = "dcat:version")]
            revision: &'a str,
            #[serde(rename = "dcat:service", serialize_with = "services")]
            services: &'a [CatalogItem<'a>],
            #[serde(rename = "dcat:record", serialize_with = "records")]
            records: &'a [CatalogItem<'a>],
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
            kind: "dcat:Catalog",
            revision: self.catalog_revision,
            services: &self.items,
            records: &self.items,
        }
    }
}

// Document-local nodes keep different sources for one service IRI separate
// even after an RDF consumer expands the graph.
fn services<S: Serializer>(items: &[CatalogItem<'_>], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(items.iter().enumerate().map(|(i, item)| {
        let mut node = json!({"@id": format!("_:service{i}"), "@type": "dcat:DataService"});
        let (id, title, description, endpoint, conforms) = match item {
            CatalogItem::Evidence(row) => {
                if let Some(publisher) = &row.publisher_id {
                    node["dct:publisher"] = json!({"@id": publisher});
                }
                node["dct:spatial"] = iris(&row.jurisdictions);
                node["dct:subject"] = iris(&row.evidence_type_ids);
                node["dct:relation"] = json!({"@id": row.binding_id});
                (
                    &row.service_id,
                    &row.title,
                    &row.description,
                    Some(&row.endpoint_url),
                    &row.conforms_to,
                )
            }
            CatalogItem::DataService(row) => {
                if let Some(url) = &row.endpoint_description {
                    node["dcat:endpointDescription"] = json!({"@id": url});
                }
                (
                    &row.service_id,
                    &row.title,
                    &row.description,
                    row.endpoint_url.as_ref(),
                    &row.conforms_to,
                )
            }
        };
        node["dct:identifier"] = json!(id);
        node["dct:title"] = json!(title);
        if !description.is_empty() {
            node["dct:description"] = json!(description);
        }
        if let Some(url) = endpoint {
            node["dcat:endpointURL"] = json!({"@id": url});
        }
        if !conforms.is_empty() {
            node["dct:conformsTo"] = iris(conforms);
        }
        node
    }))
}

fn records<S: Serializer>(items: &[CatalogItem<'_>], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(items.iter().enumerate().map(|(i, item)| {
        let mut source = json!({});
        let (url, origin, digest, fetched) = match item {
            CatalogItem::Evidence(row) => (
                &row.origin_url, &row.origin_id, &row.origin_content_digest, &row.origin_fetched_at,
            ),
            CatalogItem::DataService(row) => {
                // Manifest identifies the publication participant, who may
                // differ from the operator of the described service.
                source["dct:publisher"] = json!({"foaf:name": row.publisher});
                source["prov:wasAttributedTo"] = json!({"dct:identifier": row.participant_id});
                (&row.origin_url, &row.origin_id, &row.origin_content_digest, &row.origin_fetched_at)
            }
        };
        source["@id"] = json!(url);
        source["dct:identifier"] = json!(origin);
        source["spdx:checksum"] = json!({
            "@type": "spdx:Checksum",
            "spdx:algorithm": {"@id": "spdx:checksumAlgorithm_sha256"},
            "spdx:checksumValue": {"@type":"xsd:hexBinary", "@value": digest.trim_start_matches("sha256:")}
        });
        json!({
            "@type": "dcat:CatalogRecord",
            "dct:identifier": item.record_id(),
            "dct:source": source,
            "foaf:primaryTopic": {"@id": format!("_:service{i}")},
            "prov:generatedAtTime": {"@type": "xsd:dateTime", "@value": fetched},
        })
    }))
}

fn iris(values: &[String]) -> Value {
    Value::Array(values.iter().map(|value| json!({"@id": value})).collect())
}
