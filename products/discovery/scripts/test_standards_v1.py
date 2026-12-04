#!/usr/bin/env python3
"""Verify the current Evidence-only profile against local RDF and SHACL."""
from __future__ import annotations

import json
import socket
import unittest
import unittest.mock
from pathlib import Path

from pyshacl import validate
from rdflib import Graph, Literal, URIRef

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
