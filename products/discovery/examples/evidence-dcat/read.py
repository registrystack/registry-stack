# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["rdflib==7.1.4", "openapi-pydantic==0.5.1", "pydantic==2.13.5"]
# ///
"""Read the two reviewed files locally, without any Registry Stack software."""

import json
import unittest
from hashlib import sha256
from pathlib import Path

from openapi_pydantic import OpenAPI
from rdflib import Graph, Literal, URIRef
from rdflib.namespace import DCAT, DCTERMS, RDF
from rdflib.plugins.parsers.jsonld import to_rdf

PUBLIC = Path(__file__).parent / "public"
BASE = "https://evidence.example.org"
CATALOG = f"{BASE}/public/catalog.jsonld"
CONTRACT = f"{BASE}/public/create-evidence.openapi.json"
REVIEWED = {
    CATALOG: (
        "catalog.jsonld",
        "6892fa383daadf09f265b7bec7fd4a6af31202905af08e485742ec890707252b",
    ),
    CONTRACT: (
        "create-evidence.openapi.json",
        "3e48f18cc717304f9daa1bd7fb67511d50133ca3822718a509cd1f653af66827",
    ),
}


class EvidencePublication(unittest.TestCase):
    def reviewed(self, iri):
        # Check the entire file before parsing, including fields readers might ignore.
        name, digest = REVIEWED[iri]
        data = (PUBLIC / name).read_bytes()
        self.assertEqual(sha256(data).hexdigest(), digest, f"Review changes to {name}")
        return data

    def test_operation(self):
        catalog = self.reviewed(CATALOG)
        graph = to_rdf(json.loads(catalog), Graph(), base=CATALOG, version=1.1)
        (catalog_id,) = graph.subjects(RDF.type, DCAT.Catalog)
        self.assertEqual(catalog_id, URIRef(CATALOG))
        (service,) = graph.objects(catalog_id, DCAT.service)
        self.assertEqual(service, URIRef("urn:example:service:evidence"))
        self.assertIn((service, RDF.type, DCAT.DataService), graph)
        self.assertIn((service, DCTERMS.title, Literal("Example Evidence")), graph)
        (base,) = graph.objects(service, DCAT.endpointURL)
        (description,) = graph.objects(service, DCAT.endpointDescription)
        self.assertEqual(base, URIRef(BASE))
        self.assertEqual(description, URIRef(CONTRACT))

        # Resolve only this exact public IRI to its reviewed local copy.
        document = self.reviewed(str(description))
        api = OpenAPI.model_validate_json(document)
        (server,) = api.servers
        self.assertEqual(server.url, str(base))
        ((path, item),) = api.paths.items()
        self.assertEqual(item.model_fields_set, {"post"})
        operation = item.post
        self.assertEqual(operation.operationId, "createEvidence")
        self.assertIsNone(operation.servers)
        target = server.url + path
        self.assertEqual(target, "https://evidence.example.org/v1/evidence")
        (media_type,) = operation.responses["200"].content
        self.assertEqual(media_type, "application/jose+json")
        print(f"POST {target} ({operation.operationId}) -> 200 {media_type}")


if __name__ == "__main__":
    unittest.main()
