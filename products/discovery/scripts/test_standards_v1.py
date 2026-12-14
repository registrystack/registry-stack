#!/usr/bin/env python3
"""Verify the current Evidence-only profile and DCAT 3 named-graph export offline."""
from __future__ import annotations

import json
import socket
import unittest
import unittest.mock
from pathlib import Path

from pyshacl import validate
from rdflib import Dataset, Graph, Literal, Namespace, URIRef
from rdflib.namespace import DCTERMS, FOAF, PROV, RDF

from products.discovery.scripts.test_standards_oracle import (
    _deny_network,
    expected_ntriples,
    normalized_ntriples,
)

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "registry-discovery-v1"
CONTEXT_URL = "https://registrystack.org/discovery/context/v1"
VOCABULARY = "https://registrystack.org/discovery/vocab/v1#"
CONTEXT = ROOT / f"profile/context/{PROFILE}.jsonld"
SHAPES = ROOT / f"profile/shapes/{PROFILE}.shacl.ttl"
DESCRIPTION = ROOT / "fixtures/descriptions/v1/evidence.jsonld"
EXPECTED_RDF = ROOT / "fixtures/rdf/v1/evidence.nt"

DCAT = Namespace("http://www.w3.org/ns/dcat#")
ODRL = Namespace("http://www.w3.org/ns/odrl/2/")
DSP_PROFILE_IRI = URIRef("https://w3id.org/dspace/2025/1")


class StableStandardsOracleTest(unittest.TestCase):
    def test_stable_jsonld_and_shacl_accept_evidence_and_refuse_relay(self) -> None:
        document = json.loads(DESCRIPTION.read_text(encoding="utf-8"))
        self.assertEqual(document["@context"], CONTEXT_URL)
        document["@context"] = json.loads(CONTEXT.read_text(encoding="utf-8"))["@context"]
        with unittest.mock.patch.object(socket.socket, "connect", _deny_network):
            shapes = Graph().parse(SHAPES, format="turtle")
            graph = Graph().parse(
                data=json.dumps(document),
                format="json-ld",
                publicID="https://registrystack.org/discovery/offline-fixture",
            )
            self.assertEqual(normalized_ntriples(graph), expected_ntriples(EXPECTED_RDF))
            conforms, _, report = validate(data_graph=graph, shacl_graph=shapes)
            self.assertTrue(conforms, report)

            kind = URIRef(f"{VOCABULARY}serviceKind")
            binding = URIRef(document["services"][0]["bindingId"])
            graph.set((binding, kind, Literal("relay")))
            conforms, _, _ = validate(data_graph=graph, shacl_graph=shapes)
            self.assertFalse(conforms)

    def test_named_graph_dcat_export_isolates_origins_and_recovers_dsp_datasets(self) -> None:
        """Offline RDFLib Dataset oracle for GET /v1/catalog.jsonld named-graph export."""
        shared_service_iri = "https://shared.example/api/service"
        connector_iri = "https://connector.example/service/1"
        dataset_iri = "https://connector.example/datasets/vital-events"
        rec_a = "urn:registrystack:discovery:record:sha256:" + ("a" * 64)
        rec_b = "urn:registrystack:discovery:record:sha256:" + ("b" * 64)
        rec_conn = "urn:registrystack:discovery:record:sha256:" + ("c" * 64)
        rec_ds = "urn:registrystack:discovery:record:sha256:" + ("d" * 64)

        export = {
            "@context": {
                "dcat": "http://www.w3.org/ns/dcat#",
                "dct": "http://purl.org/dc/terms/",
                "foaf": "http://xmlns.com/foaf/0.1/",
                "prov": "http://www.w3.org/ns/prov#",
                "spdx": "http://spdx.org/rdf/terms#",
                "xsd": "http://www.w3.org/2001/XMLSchema#",
            },
            "@graph": [
                {
                    "@type": "dcat:Catalog",
                    "dcat:version": "sha256:" + ("1" * 64),
                    "dcat:record": [
                        {
                            "@id": rec_a,
                            "@type": "dcat:CatalogRecord",
                            "dct:identifier": rec_a,
                            "dct:source": {
                                "@id": "https://origin-a.example/catalog.jsonld",
                                "dct:identifier": "origin-a",
                                "spdx:checksum": {
                                    "@type": "spdx:Checksum",
                                    "spdx:algorithm": {"@id": "spdx:checksumAlgorithm_sha256"},
                                    "spdx:checksumValue": {"@type": "xsd:hexBinary", "@value": "2" * 64},
                                },
                            },
                            "foaf:primaryTopic": {"@id": shared_service_iri},
                            "prov:generatedAtTime": {"@type": "xsd:dateTime", "@value": "2026-08-14T00:00:00Z"},
                        },
                        {
                            "@id": rec_b,
                            "@type": "dcat:CatalogRecord",
                            "dct:identifier": rec_b,
                            "dct:source": {
                                "@id": "https://origin-b.example/catalog.jsonld",
                                "dct:identifier": "origin-b",
                                "spdx:checksum": {
                                    "@type": "spdx:Checksum",
                                    "spdx:algorithm": {"@id": "spdx:checksumAlgorithm_sha256"},
                                    "spdx:checksumValue": {"@type": "xsd:hexBinary", "@value": "3" * 64},
                                },
                            },
                            "foaf:primaryTopic": {"@id": shared_service_iri},
                            "prov:generatedAtTime": {"@type": "xsd:dateTime", "@value": "2026-08-14T00:00:00Z"},
                        },
                        {
                            "@id": rec_conn,
                            "@type": "dcat:CatalogRecord",
                            "dct:identifier": rec_conn,
                            "dct:source": {
                                "@id": "https://connector.example",
                                "dct:identifier": "origin-dsp",
                                "prov:wasAttributedTo": {"dct:identifier": "urn:example:participant:civil"},
                                "spdx:checksum": {
                                    "@type": "spdx:Checksum",
                                    "spdx:algorithm": {"@id": "spdx:checksumAlgorithm_sha256"},
                                    "spdx:checksumValue": {"@type": "xsd:hexBinary", "@value": "4" * 64},
                                },
                            },
                            "foaf:primaryTopic": {"@id": connector_iri},
                            "prov:generatedAtTime": {"@type": "xsd:dateTime", "@value": "2026-08-14T00:00:00Z"},
                        },
                        {
                            "@id": rec_ds,
                            "@type": "dcat:CatalogRecord",
                            "dct:identifier": rec_ds,
                            "dct:source": {
                                "@id": "https://connector.example",
                                "dct:identifier": "origin-dsp",
                                "prov:wasAttributedTo": {"dct:identifier": "urn:example:participant:civil"},
                                "spdx:checksum": {
                                    "@type": "spdx:Checksum",
                                    "spdx:algorithm": {"@id": "spdx:checksumAlgorithm_sha256"},
                                    "spdx:checksumValue": {"@type": "xsd:hexBinary", "@value": "4" * 64},
                                },
                            },
                            "foaf:primaryTopic": {"@id": dataset_iri},
                            "prov:generatedAtTime": {"@type": "xsd:dateTime", "@value": "2026-08-14T00:00:00Z"},
                        },
                    ],
                },
                {
                    "@id": rec_a,
                    "@graph": [
                        {
                            "@id": shared_service_iri,
                            "@type": "dcat:DataService",
                            "dct:title": {"@value": "Origin A Service", "@language": "en"},
                            "dcat:endpointURL": {"@id": "https://origin-a.example/api"},
                            "dcat:servesDataset": [{"@id": "https://origin-a.example/datasets/1"}],
                        },
                        {
                            "@id": "https://origin-a.example/datasets/1",
                            "@type": "dcat:Dataset",
                            "dct:title": "Origin A Dataset",
                        },
                    ],
                },
                {
                    "@id": rec_b,
                    "@graph": [
                        {
                            "@id": shared_service_iri,
                            "@type": "dcat:DataService",
                            "dct:title": "Origin B Mirror",
                            "dcat:endpointURL": {"@id": "https://origin-b.example/api"},
                        }
                    ],
                },
                {
                    "@id": rec_conn,
                    "@graph": [
                        {
                            "@id": connector_iri,
                            "@type": "dcat:DataService",
                            "dct:title": "Civil DSP Connector",
                            "dcat:endpointURL": {"@id": "https://connector.example/protocol"},
                            "dct:conformsTo": [{"@id": str(DSP_PROFILE_IRI)}],
                        }
                    ],
                },
                {
                    "@id": rec_ds,
                    "@graph": [
                        {
                            "@id": dataset_iri,
                            "@type": "dcat:Dataset",
                            "dct:identifier": "vital-events",
                            "dct:title": {"@value": "Vital Events", "@language": "en"},
                            "dcat:distribution": [
                                {
                                    "@type": "dcat:Distribution",
                                    "dct:format": "HttpData-PULL",
                                    "dcat:accessService": {"@id": connector_iri},
                                }
                            ],
                        },
                        {
                            "@id": connector_iri,
                            "@type": "dcat:DataService",
                            "dct:title": "Civil DSP Connector",
                            "dcat:endpointURL": {"@id": "https://connector.example/protocol"},
                            "dct:conformsTo": [{"@id": str(DSP_PROFILE_IRI)}],
                        },
                    ],
                },
            ],
        }

        with unittest.mock.patch.object(socket.socket, "connect", _deny_network):
            ds = Dataset()
            ds.parse(data=json.dumps(export), format="json-ld")

            # Default graph holds the catalog and all four catalog records.
            default = ds.default_context
            catalogs = list(default.subjects(RDF.type, DCAT.Catalog))
            self.assertEqual(len(catalogs), 1)
            records = set(default.objects(catalogs[0], DCAT.record))
            self.assertEqual(records, {URIRef(rec_a), URIRef(rec_b), URIRef(rec_conn), URIRef(rec_ds)})

            # Multi-origin same service IRI remains isolated across named graphs.
            graph_a = ds.graph(URIRef(rec_a))
            graph_b = ds.graph(URIRef(rec_b))
            titles_a = set(graph_a.objects(URIRef(shared_service_iri), DCTERMS.title))
            titles_b = set(graph_b.objects(URIRef(shared_service_iri), DCTERMS.title))
            self.assertEqual(titles_a, {Literal("Origin A Service", lang="en")})
            self.assertEqual(titles_b, {Literal("Origin B Mirror")})
            self.assertIn(
                URIRef("https://origin-a.example/datasets/1"),
                set(graph_a.objects(URIRef(shared_service_iri), DCAT.servesDataset)),
            )

            # DCAT sources carry no fabricated prov:wasAttributedTo; DSP sources carry it.
            source_a = next(default.objects(URIRef(rec_a), DCTERMS.source))
            self.assertEqual(list(default.objects(source_a, PROV.wasAttributedTo)), [])
            source_dsp = next(default.objects(URIRef(rec_ds), DCTERMS.source))
            attributed = list(default.objects(source_dsp, PROV.wasAttributedTo))
            self.assertGreaterEqual(len(attributed), 1)
            attributed_ids = {
                ident
                for agent in attributed
                for ident in default.objects(agent, DCTERMS.identifier)
            }
            self.assertEqual(attributed_ids, {Literal("urn:example:participant:civil")})

            # DSP dataset named graph recovers dataset, distribution, accessService, endpointURL, and DSP profile.
            graph_ds = ds.graph(URIRef(rec_ds))
            self.assertIn((URIRef(dataset_iri), RDF.type, DCAT.Dataset), graph_ds)
            self.assertIn((URIRef(dataset_iri), DCTERMS.identifier, Literal("vital-events")), graph_ds)
            dists = list(graph_ds.objects(URIRef(dataset_iri), DCAT.distribution))
            self.assertEqual(len(dists), 1)
            self.assertIn((dists[0], DCTERMS.format, Literal("HttpData-PULL")), graph_ds)
            access_svcs = list(graph_ds.objects(dists[0], DCAT.accessService))
            self.assertEqual(access_svcs, [URIRef(connector_iri)])
            self.assertIn((URIRef(connector_iri), RDF.type, DCAT.DataService), graph_ds)
            self.assertIn(
                (URIRef(connector_iri), DCAT.endpointURL, URIRef("https://connector.example/protocol")),
                graph_ds,
            )
            self.assertIn((URIRef(connector_iri), DCTERMS.conformsTo, DSP_PROFILE_IRI), graph_ds)

            # Zero ODRL policy or offer triples anywhere across all graphs in the dataset.
            for _, p, o, _ in ds.quads((None, None, None, None)):
                self.assertNotEqual(p, ODRL.hasPolicy)
                self.assertNotEqual(o, ODRL.Offer)
            self.assertEqual(
                set(default.objects(URIRef(rec_a), FOAF.primaryTopic)),
                {URIRef(shared_service_iri)},
            )
