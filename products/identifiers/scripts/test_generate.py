from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("generate.py")
SPEC = importlib.util.spec_from_file_location("identifier_catalog_generate", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
generate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(generate)


class FunctionProblemCatalogTest(unittest.TestCase):
    def test_catalog_covers_function_binding_problem_codes(self) -> None:
        client = generate.REPO_ROOT / "clients/typescript"
        sources = "\n".join(
            (client / name).read_text(encoding="utf-8")
            for name in ("core.ts", "generate-service.ts")
        )
        codes = set(re.findall(r"""['"](function\.[a-z][a-z0-9-]*)['"]""", sources))
        # The generated binding's problem helper takes the code suffix separately.
        suffixes = re.findall(
            r"""\bproblem\(\s*\d+\s*,\s*['"]([a-z][a-z0-9-]*)['"]""", sources
        )
        self.assertTrue(suffixes, "No function binding problem calls found")
        codes.update(f"function.{suffix}" for suffix in suffixes)
        entries = generate.read_json(generate.GENERATED_CATALOG)["entries"]
        active = {
            entry["problem"]["code"]
            for entry in entries
            if entry["kind"] == "problem" and entry["status"] == "active"
        }
        self.assertEqual(sorted(codes - active), [])


class ProductCatalogTest(unittest.TestCase):
    def test_historical_notifications_prefix_is_limited_to_the_release_note(self) -> None:
        root = generate.REPO_ROOT
        changelog = root / "products/notifications/CHANGELOG.md"
        previous = f"{generate.BASE_URL}/problems/registry-messaging/"
        exclusions = generate.load_source_config(generate.SOURCE_CONFIG)["referenceExclusions"]
        self.assertTrue(generate.reference_is_excluded(root, changelog, previous, exclusions))
        self.assertFalse(generate.reference_is_excluded(root, changelog, previous + "new", exclusions))
        self.assertFalse(
            generate.reference_is_excluded(root, changelog.with_name("README.md"), previous, exclusions)
        )

    def test_predecessor_records_schema_is_limited_to_the_upgrade_fixture(self) -> None:
        root = generate.REPO_ROOT
        fixture = root / "release/scripts/fixtures/scheduling-v0.55.1/records.yaml"
        previous = f"{generate.BASE_URL}/schemas/scheduling/records/records.v1alpha1.schema.json"
        exclusions = generate.load_source_config(generate.SOURCE_CONFIG)["referenceExclusions"]
        self.assertIn(previous, generate.reference_uris(fixture))
        self.assertTrue(generate.reference_is_excluded(root, fixture, previous, exclusions))
        self.assertFalse(generate.reference_is_excluded(root, fixture, previous + ".new", exclusions))
        self.assertFalse(
            generate.reference_is_excluded(root, fixture.with_name("runtime.yaml"), previous, exclusions)
        )

    def test_renamed_products_publish_under_their_own_identifiers(self) -> None:
        entries = generate.read_json(generate.GENERATED_CATALOG)["entries"]
        current = {e["uri"]: e for e in entries if e["status"] == "active"}
        for previous, owner in (
            ("scheduling", "booking"),
            ("messaging", "notifications"),
            ("render", "document-generation"),
        ):
            with self.subTest(product=owner):
                for pattern in ("/schemas/{}/", "/problems/registry-{}/"):
                    self.assertFalse(any(pattern.format(previous) in uri for uri in current))
                root = f"{generate.BASE_URL}/schemas/{owner}/"
                for kind in ("project", "runtime"):
                    uri = f"{root}{kind}/{kind}.v1alpha1.schema.json"
                    self.assertEqual(current[uri]["owner"], owner)
                if owner != "document-generation":
                    prefix = f"{generate.BASE_URL}/problems/registry-{owner}/"
                    problems = [e for uri, e in current.items() if uri.startswith(prefix)]
                    self.assertTrue(problems)
                    self.assertEqual({e["owner"] for e in problems}, {owner})


class FlowCatalogTest(unittest.TestCase):
    def test_schemas_bind_their_generators_and_artifacts(self) -> None:
        entries = generate.read_json(generate.GENERATED_CATALOG)["entries"]
        schemas = {
            entry["uri"]: entry
            for entry in entries
            if entry["kind"] == "schema" and entry["owner"] == "flow"
        }
        sources = {
            "authoring": "crates/registry-flow-core/src/schema.rs",
            "installation": "crates/registry-flow-host/src/installation.rs",
            "runtime": "crates/registry-flow/src/schema.rs",
        }
        artifacts = generate.REPO_ROOT / "products/flow/generated"
        paths = [
            path
            for path in generate.repository_files(generate.REPO_ROOT)
            if artifacts in path.parents and path.name.endswith(".schema.json")
        ]
        self.assertCountEqual(
            [path.name for path in paths],
            [
                "example.schema.json",
                "example.v1alpha2.schema.json",
                "mapping.schema.json",
                "mapping.v1alpha2.schema.json",
                "project.schema.json",
                "project.v1alpha2.schema.json",
                "provider.schema.json",
                "provider.v1alpha2.schema.json",
                "report.schema.json",
                "report.v1alpha2.schema.json",
                "target.schema.json",
                "installation.v1alpha1.schema.json",
                "installation.v1alpha2.schema.json",
                "runtime.v1alpha1.schema.json",
            ],
        )
        for path in paths:
            with self.subTest(path=path.name):
                uri = generate.read_schema_header(path)["$id"]
                self.assertIn(uri, schemas)
                entry = schemas[uri]
                line = "v1alpha2" if ".v1alpha2." in path.name else "v1alpha1"
                self.assertEqual(entry["compatibilityLine"], line)
                source = (
                    "crates/registry-flow-core/src/target/schema.rs"
                    if path.name == "target.schema.json"
                    else sources[path.parent.name]
                )
                self.assertEqual(entry["source"]["path"], source)
                self.assertEqual(
                    entry["artifact"]["path"],
                    generate.relative_path(generate.REPO_ROOT, path),
                )
                self.assertEqual(entry["artifact"]["sha256"], generate.sha256(path))

    def test_problem_types_preserve_runtime_codes_and_statuses(self) -> None:
        model = "crates/registry-flow/src/model.rs"
        source = (generate.REPO_ROOT / model).read_text(encoding="utf-8")
        error_enum = source.split("pub enum Error {", 1)[1].split("\n}", 1)[0]
        codes = re.findall(r'#\[error\("([^"]+)"\)\]', error_enum)
        statuses = {
            "flow.request.malformed": 400,
            "idempotency.key-invalid": 400,
            "flow.request.invalid": 422,
            "flow.lookup.page-required": 422,
            "flow.access.unauthenticated": 401,
            "flow.access.denied": 403,
            "flow.run.not-visible": 404,
            "flow.reconcile.nothing-to-ask": 409,
            "flow.reconcile.nothing-to-send": 409,
            "flow.request.conflict": 409,
            "flow.run.changed": 409,
            "flow.run.end-reached": 409,
            "call-context.invalid": 400,
            "flow.start.person-required": 403,
            "flow.start.role-required": 403,
            "flow.start.person-not-allowed": 403,
            "flow.start.person-acting-for": 403,
            "flow.start.person-external": 403,
            "flow.start.context-used": 409,
            "flow.deployment.incompatible": 503,
            "flow.deployment.history-unsupported": 503,
            "flow.runtime.unavailable": 503,
            "flow.token.unavailable": 503,
        }
        self.assertCountEqual(codes, statuses)
        entries = generate.read_json(generate.GENERATED_CATALOG)["entries"]
        problems = {
            entry["uri"]: entry
            for entry in entries
            if entry["kind"] == "problem" and entry["owner"] == "flow"
        }
        self.assertEqual(len(problems), len(codes))
        for code, status in statuses.items():
            with self.subTest(code=code):
                uri = f"{generate.BASE_URL}/problems/flow/{code}"
                self.assertIn(uri, problems)
                self.assertEqual(problems[uri]["source"]["path"], model)
                self.assertEqual(
                    problems[uri]["problem"], {"code": code, "httpStatuses": [status]}
                )


class ProvisionReportCatalogTest(unittest.TestCase):
    def test_function_and_product_reports_have_distinct_sources(self) -> None:
        crate = "crates/registry-platform-provision"
        entries = generate.read_json(generate.GENERATED_CATALOG)["entries"]
        by_uri = {entry["uri"]: entry for entry in entries}
        base = f"{generate.BASE_URL}/schemas/platform"
        function = "cli-function-database-provision-report"
        product = "cli-database-provision-report"
        functions = by_uri[f"{base}/{function}/{function}.v1alpha1.schema.json"]
        ordinary = by_uri[f"{base}/{product}/{product}.v1alpha1.schema.json"]

        self.assertEqual(functions["source"]["path"], f"{crate}/src/cli/functions.rs")
        self.assertEqual(
            functions["artifact"]["path"], f"{crate}/schema/function-provision-report.schema.json"
        )
        self.assertIn("`rstack service provision`", functions["description"])
        self.assertIn("exported functions", functions["description"])
        self.assertNotIn("extensions", functions["description"])
        self.assertEqual(ordinary["source"]["path"], f"{crate}/src/cli.rs")
        self.assertEqual(
            ordinary["artifact"]["path"], f"{crate}/schema/provision-report.schema.json"
        )
        self.assertIn("shared `provision` command", ordinary["description"])
        self.assertIn("extensions", ordinary["description"])


class DiscoverySchemaSourcesTest(unittest.TestCase):
    def test_live_schema_sources_exclude_the_frozen_archive(self) -> None:
        root = generate.REPO_ROOT
        schema_dir = root / "products/discovery/schemas"
        paths = tuple(
            path for path in generate.repository_files(root) if schema_dir in path.parents
        )
        config = generate.load_source_config(generate.SOURCE_CONFIG)
        groups = [
            group for group in config["schemaSources"] if group["owner"] == "discovery"
        ]
        exclusions = config["referenceExclusions"]
        expected = {
            schema_dir / name
            for name in (
                "evidence-mapping.schema.json",
                "index.schema.json",
                "origins.schema.json",
                "runtime.schema.json",
            )
        }

        entries = generate.schema_entries(root, groups, paths, exclusions)
        self.assertCountEqual(
            [root / entry["artifact"]["path"] for entry in entries], expected
        )
        self.assertEqual(
            set(generate.public_schema_files(root, paths, exclusions).values()), expected
        )


class CatalogGeneratorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "schemas").mkdir()
        (self.root / "src").mkdir()
        (self.root / "src" / "fixture-problem.rs").write_text("fixture problem source\n")
        (self.root / "src" / "evidence-problem.rs").write_text(
            "evidence problem source\n"
        )
        (self.root / "src" / "vocab.rs").write_text("vocabulary source\n")
        self.schema_uri = f"{generate.BASE_URL}/schemas/example/v1.json"
        (self.root / "schemas" / "v1.json").write_text(
            json.dumps({"$id": self.schema_uri, "title": "Example schema"})
        )
        self.fixture_problem_catalog = self.root / "fixture-problems.json"
        self.fixture_problem_catalog.write_text(
            json.dumps(
                {
                    "entries": [
                        {
                            "uri": f"{generate.BASE_URL}/problems/registry-fixture/example/failed",
                            "code": "example.failed",
                            "title": "Example failed",
                            "description": "the example failed",
                            "httpStatuses": [400],
                        }
                    ]
                }
            )
        )
        self.evidence_problem_catalog = self.root / "evidence-problems.json"
        self.config = self.root / "source.json"
        self.write_config()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.track(".")

    def write_evidence_problem_catalog(self) -> None:
        self.evidence_problem_catalog.write_text(
            json.dumps(
                {
                    "entries": [
                        {
                            "uri": f"{generate.BASE_URL}/problems/registry-evidence/example/failed",
                            "code": "example.failed",
                            "title": "Evidence example failed",
                            "description": "the Evidence example failed",
                            "httpStatuses": [422],
                        }
                    ]
                }
            )
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_config(self, records=None, exclusions=None, problem_sources=None) -> None:
        self.config.write_text(
            json.dumps(
                {
                    "version": 1,
                    "baseUrl": generate.BASE_URL,
                    "problemSources": problem_sources
                    if problem_sources is not None
                    else [
                        {
                            "owner": "fixture-product",
                            "status": "active",
                            "compatibilityLine": "v2",
                            "uriPrefix": f"{generate.BASE_URL}/problems/registry-fixture/",
                            "sourcePath": "src/fixture-problem.rs",
                            "exporterPath": "examples/fixture-problem-catalog.rs",
                            "cargoPackage": "fixture-example",
                            "cargoExample": "problem-catalog",
                        }
                    ],
                    "referenceExclusions": exclusions or [],
                    "schemaSources": [
                        {
                            "glob": "schemas/*.json",
                            "owner": "example",
                            "status": "active",
                            "compatibilityLine": "v1",
                            "description": "Example schema.",
                        }
                    ],
                    "records": records
                    if records is not None
                    else [
                        {
                            "uri": f"{generate.BASE_URL}/vocab/example",
                            "kind": "vocabulary",
                            "status": "active",
                            "compatibilityLine": "v1",
                            "owner": "example",
                            "title": "Example vocabulary",
                            "description": "Example terms.",
                            "sourcePath": "src/vocab.rs",
                        }
                    ],
                }
            )
        )

    def track(self, *paths: str) -> None:
        subprocess.run(
            ["git", "-C", str(self.root), "add", "--", *paths],
            check=True,
        )

    def build(self):
        return generate.build_catalog(
            self.root,
            self.config,
            {"src/fixture-problem.rs": self.fixture_problem_catalog},
        )

    def test_catalog_binds_problem_schema_and_vocabulary_sources(self) -> None:
        catalog = self.build()
        self.assertEqual(catalog["version"], 1)
        self.assertEqual([entry["uri"] for entry in catalog["entries"]], sorted(
            entry["uri"] for entry in catalog["entries"]
        ))
        schema = next(entry for entry in catalog["entries"] if entry["kind"] == "schema")
        self.assertEqual(schema["uri"], self.schema_uri)
        self.assertEqual(schema["compatibilityLine"], "v1")
        self.assertEqual(schema["source"]["sha256"], schema["artifact"]["sha256"])

    def test_schema_outside_closed_groups_is_rejected(self) -> None:
        outside = self.root / "outside.json"
        outside.write_text(
            json.dumps({"$id": f"{generate.BASE_URL}/schemas/outside.json"})
        )
        self.track("outside.json")
        with self.assertRaisesRegex(generate.CatalogError, "outside the closed source groups"):
            self.build()

    def test_yaml_schema_outside_closed_groups_is_rejected(self) -> None:
        outside = self.root / "outside.schema.yaml"
        outside.write_text(
            "$schema: https://json-schema.org/draft/2020-12/schema\n"
            f"$id: {generate.BASE_URL}/schemas/outside/yaml.schema.json\n"
            "title: Outside YAML schema\n"
            "properties:\n"
            "  $id:\n"
            "    type: string\n"
        )
        self.track("outside.schema.yaml")
        with self.assertRaisesRegex(generate.CatalogError, "outside.schema.yaml"):
            self.build()

    def test_yaml_schema_in_a_closed_group_is_catalogued(self) -> None:
        (self.root / "yaml-schemas").mkdir()
        uri = f"{generate.BASE_URL}/schemas/example/yaml.schema.json"
        (self.root / "yaml-schemas" / "one.schema.yaml").write_text(
            f"$schema: https://json-schema.org/draft/2020-12/schema\n$id: {uri}\n"
            'title: "Example YAML schema"\n'
        )
        self.track("yaml-schemas/one.schema.yaml")
        document = json.loads(self.config.read_text())
        document["schemaSources"].append(
            {
                "glob": "yaml-schemas/*.schema.yaml",
                "owner": "example",
                "status": "active",
                "compatibilityLine": "v1",
                "description": "Example YAML schema.",
            }
        )
        self.config.write_text(json.dumps(document))
        entry = next(e for e in self.build()["entries"] if e["uri"] == uri)
        self.assertEqual(entry["title"], "Example YAML schema")
        self.assertEqual(entry["artifact"]["mediaType"], "application/yaml")

    def test_a_yaml_schema_identifier_nested_below_the_top_level_is_not_read(self) -> None:
        nested = self.root / "nested.schema.yaml"
        nested.write_text(
            "properties:\n"
            "  $id: https://example.org/nested.json\n"
            "  title: Nested\n"
        )
        self.assertEqual(generate.read_schema_header(nested), {})

    def test_a_yaml_file_that_is_not_text_is_ignored(self) -> None:
        (self.root / "binary.yaml").write_bytes(b"\xff\xfe\x00")
        self.track("binary.yaml")
        self.build()

    def test_generated_schema_binds_distinct_source_and_artifact(self) -> None:
        document = json.loads(self.config.read_text())
        document["schemaSources"][0]["sourcePath"] = "src/vocab.rs"
        self.config.write_text(json.dumps(document))
        schema = next(
            entry for entry in self.build()["entries"] if entry["kind"] == "schema"
        )
        self.assertEqual(schema["source"]["path"], "src/vocab.rs")
        self.assertEqual(schema["artifact"]["path"], "schemas/v1.json")
        self.assertNotEqual(schema["source"]["sha256"], schema["artifact"]["sha256"])

    def test_profile_record_binds_source_and_artifact(self) -> None:
        profile = self.root / "profile.md"
        profile.write_text("Registry Record profile source\n")
        self.track("profile.md")
        self.write_config(
            [
                {
                    "uri": f"{generate.BASE_URL}/profiles/example/v1",
                    "kind": "profile",
                    "status": "active",
                    "compatibilityLine": "v1",
                    "owner": "example",
                    "title": "Example profile",
                    "description": "Example profile artifact.",
                    "sourcePath": "src/vocab.rs",
                    "artifactPath": "profile.md",
                    "mediaType": "text/markdown",
                }
            ]
        )
        entry = next(
            entry
            for entry in self.build()["entries"]
            if entry["kind"] == "profile"
        )
        self.assertEqual(entry["source"]["path"], "src/vocab.rs")
        self.assertEqual(entry["artifact"]["path"], "profile.md")
        self.assertNotEqual(entry["source"]["sha256"], entry["artifact"]["sha256"])

    def test_profile_record_requires_an_artifact(self) -> None:
        self.write_config(
            [
                {
                    "uri": f"{generate.BASE_URL}/profiles/example/v1",
                    "kind": "profile",
                    "status": "active",
                    "compatibilityLine": "v1",
                    "owner": "example",
                    "title": "Example profile",
                    "description": "Example profile artifact.",
                    "sourcePath": "src/vocab.rs",
                }
            ]
        )
        with self.assertRaisesRegex(generate.CatalogError, "requires an artifact"):
            self.build()

    def test_slash_terminated_record_cannot_carry_an_artifact(self) -> None:
        profile = self.root / "profile.md"
        profile.write_text("Example vocabulary terms\n")
        self.track("profile.md")
        self.write_config(
            [
                {
                    "uri": f"{generate.BASE_URL}/vocab/example/",
                    "kind": "vocabulary",
                    "status": "active",
                    "compatibilityLine": "v1",
                    "owner": "example",
                    "title": "Example vocabulary",
                    "description": "Example vocabulary base.",
                    "sourcePath": "profile.md",
                    "artifactPath": "profile.md",
                    "mediaType": "text/markdown",
                }
            ]
        )
        with self.assertRaisesRegex(
            generate.CatalogError, "slash-terminated URI cannot carry an artifact"
        ):
            self.build()

    def test_duplicate_identifier_is_rejected(self) -> None:
        self.write_config(
            [
                {
                    "uri": self.schema_uri,
                    "kind": "vocabulary",
                    "status": "active",
                    "compatibilityLine": "v1",
                    "owner": "example",
                    "title": "Duplicate",
                    "description": "Duplicate identifier.",
                    "sourcePath": "src/vocab.rs",
                }
            ]
        )
        with self.assertRaisesRegex(generate.CatalogError, "duplicated"):
            self.build()

    def test_problem_code_must_match_its_uri(self) -> None:
        document = json.loads(self.fixture_problem_catalog.read_text())
        document["entries"][0]["uri"] = f"{generate.BASE_URL}/problems/wrong"
        self.fixture_problem_catalog.write_text(json.dumps(document))
        with self.assertRaisesRegex(generate.CatalogError, "URI and code disagree"):
            self.build()

    def test_problem_code_grammar_even_when_the_uri_matches(self) -> None:
        document = json.loads(self.fixture_problem_catalog.read_text())
        for code in (
            "example.bad_spelling",
            "Example.failed",
            "example..failed",
            "example.bad--spelling",
            "example.failed-",
            "example.bad/spelling",
            "invalid-request",
        ):
            with self.subTest(code=code):
                suffix = code.replace(".", "/")
                document["entries"][0].update(
                    uri=f"{generate.BASE_URL}/problems/registry-fixture/{suffix}",
                    code=code,
                )
                self.fixture_problem_catalog.write_text(json.dumps(document))
                with self.assertRaisesRegex(generate.CatalogError, "invalid problem code"):
                    self.build()

    def test_oid4vp_single_segment_codes_still_require_kebab_case(self) -> None:
        prefix = f"{generate.BASE_URL}/problems/registry-evidence-oid4vp/"
        config = json.loads(self.config.read_text())
        config["problemSources"][0]["uriPrefix"] = prefix
        self.config.write_text(json.dumps(config))
        document = json.loads(self.fixture_problem_catalog.read_text())
        entry = document["entries"][0]
        entry.update(uri=prefix + "invalid-request", code="invalid-request")
        self.fixture_problem_catalog.write_text(json.dumps(document))
        self.assertIn(entry["uri"], {item["uri"] for item in self.build()["entries"]})

        entry.update(uri=prefix + "invalid_request", code="invalid_request")
        self.fixture_problem_catalog.write_text(json.dumps(document))
        with self.assertRaisesRegex(generate.CatalogError, "invalid problem code"):
            self.build()

    def test_discovery_qualified_codes_keep_the_published_problem_uris(self) -> None:
        prefix = f"{generate.BASE_URL}/problems/registry-discovery/"
        spellings = {
            "request.invalid": "invalid-request",
            "request.not-found": "not-found",
            "request.result-bound-exceeded": "result-bound-exceeded",
            "service.unavailable": "unavailable",
        }
        config = json.loads(self.config.read_text())
        config["problemSources"][0]["uriPrefix"] = prefix
        self.config.write_text(json.dumps(config))
        template = json.loads(self.fixture_problem_catalog.read_text())["entries"][0]
        self.fixture_problem_catalog.write_text(
            json.dumps({
                "entries": [
                    {**template, "uri": prefix + suffix, "code": code}
                    for code, suffix in spellings.items()
                ]
            })
        )
        problems = {
            entry["problem"]["code"]: entry["uri"]
            for entry in self.build()["entries"]
            if entry["kind"] == "problem"
        }
        self.assertEqual(
            problems, {code: prefix + suffix for code, suffix in spellings.items()}
        )

    def test_discovery_mapping_rejects_uri_drift_and_does_not_relax_other_products(self) -> None:
        for namespace, code, suffix in [
            ("registry-discovery", "request.invalid", "request/invalid"),
            ("registry-discovery", "invalid-request", "invalid-request"),
            ("registry-fixture", "request.invalid", "invalid-request"),
        ]:
            with self.subTest(namespace=namespace, code=code):
                prefix = f"{generate.BASE_URL}/problems/{namespace}/"
                config = json.loads(self.config.read_text())
                config["problemSources"][0]["uriPrefix"] = prefix
                self.config.write_text(json.dumps(config))
                document = json.loads(self.fixture_problem_catalog.read_text())
                document["entries"][0].update(uri=prefix + suffix, code=code)
                self.fixture_problem_catalog.write_text(json.dumps(document))
                with self.assertRaisesRegex(generate.CatalogError, "URI and code disagree"):
                    self.build()

    def test_adapter_problem_uris_use_the_registered_dotted_code(self) -> None:
        prefix = generate.ADAPTER_PROBLEM_URI_PREFIX
        code = "adapter.payment.authentication-required"
        config = json.loads(self.config.read_text())
        config["problemSources"][0]["uriPrefix"] = prefix
        self.config.write_text(json.dumps(config))
        document = json.loads(self.fixture_problem_catalog.read_text())
        entry = document["entries"][0]
        entry.update(uri=prefix + code, code=code)
        self.fixture_problem_catalog.write_text(json.dumps(document))
        self.assertIn(entry["uri"], {item["uri"] for item in self.build()["entries"]})

        entry["uri"] = prefix + code.replace(".", "/")
        self.fixture_problem_catalog.write_text(json.dumps(document))
        with self.assertRaisesRegex(generate.CatalogError, "URI and code disagree"):
            self.build()

    def test_two_problem_sources_are_merged(self) -> None:
        self.write_evidence_problem_catalog()
        document = json.loads(self.config.read_text())
        document["problemSources"].append(
            {
                "owner": "evidence",
                "status": "active",
                "compatibilityLine": "v1",
                "uriPrefix": f"{generate.BASE_URL}/problems/registry-evidence/",
                "sourcePath": "src/evidence-problem.rs",
                "exporterPath": "examples/evidence-problem-catalog.rs",
                "cargoPackage": "evidence-example",
                "cargoExample": "problem-catalog",
            }
        )
        self.config.write_text(json.dumps(document))
        catalog = generate.build_catalog(
            self.root,
            self.config,
            {
                "src/fixture-problem.rs": self.fixture_problem_catalog,
                "src/evidence-problem.rs": self.evidence_problem_catalog,
            },
        )
        problems = [entry for entry in catalog["entries"] if entry["kind"] == "problem"]
        self.assertEqual([entry["owner"] for entry in problems], ["evidence", "fixture-product"])

    def test_problem_source_prefix_must_match_its_catalog(self) -> None:
        document = json.loads(self.fixture_problem_catalog.read_text())
        document["entries"][0]["uri"] = (
            f"{generate.BASE_URL}/problems/registry-evidence/example/failed"
        )
        self.fixture_problem_catalog.write_text(json.dumps(document))
        with self.assertRaisesRegex(generate.CatalogError, "URI and code disagree"):
            self.build()

    def test_exact_problem_source_prefix_is_an_allowed_reference(self) -> None:
        (self.root / "src" / "prefix.rs").write_text(
            f'const PREFIX: &str = "^{generate.BASE_URL}/problems/registry-fixture/$";\n'
        )
        self.track("src/prefix.rs")
        self.build()

    def test_duplicate_problem_identifier_is_rejected_across_sources(self) -> None:
        self.write_evidence_problem_catalog()
        document = json.loads(self.config.read_text())
        document["problemSources"].append(
            {
                "owner": "evidence",
                "status": "active",
                "compatibilityLine": "v1",
                "uriPrefix": f"{generate.BASE_URL}/problems/registry-fixture/",
                "sourcePath": "src/evidence-problem.rs",
                "exporterPath": "examples/evidence-problem-catalog.rs",
                "cargoPackage": "evidence-example",
                "cargoExample": "problem-catalog",
            }
        )
        self.config.write_text(json.dumps(document))
        duplicate = json.loads(self.evidence_problem_catalog.read_text())
        duplicate["entries"][0]["uri"] = (
            f"{generate.BASE_URL}/problems/registry-fixture/example/failed"
        )
        self.evidence_problem_catalog.write_text(json.dumps(duplicate))
        with self.assertRaisesRegex(generate.CatalogError, "duplicated"):
            generate.build_catalog(
                self.root,
                self.config,
                {
                    "src/fixture-problem.rs": self.fixture_problem_catalog,
                    "src/evidence-problem.rs": self.evidence_problem_catalog,
                },
            )

    def test_retired_source_group_is_rejected(self) -> None:
        document = json.loads(self.config.read_text())
        document["schemaSources"][0]["status"] = "retired"
        self.config.write_text(json.dumps(document))
        with self.assertRaisesRegex(generate.CatalogError, "invalid status"):
            self.build()

    def test_catalog_contract_rejects_blank_owner(self) -> None:
        document = json.loads(self.config.read_text())
        document["schemaSources"][0]["owner"] = ""
        self.config.write_text(json.dumps(document))
        with self.assertRaisesRegex(generate.CatalogError, "invalid owner"):
            self.build()

    def test_catalog_contract_rejects_invalid_problem_statuses(self) -> None:
        document = json.loads(self.fixture_problem_catalog.read_text())
        document["entries"][0]["httpStatuses"] = [99, 99]
        self.fixture_problem_catalog.write_text(json.dumps(document))
        with self.assertRaisesRegex(generate.CatalogError, "invalid HTTP statuses"):
            self.build()

    def test_unclassified_identifier_reference_is_rejected(self) -> None:
        (self.root / "src" / "unclassified.rs").write_text(
            f'const URI: &str = "{generate.BASE_URL}/unclassified/value";\n'
        )
        self.track("src/unclassified.rs")
        with self.assertRaisesRegex(generate.CatalogError, "outside the active catalog"):
            self.build()

    def test_reviewed_identifier_reference_exclusion_is_accepted(self) -> None:
        uri = f"{generate.BASE_URL}/legacy/value"
        (self.root / "src" / "legacy.rs").write_text(
            f'const URI: &str = "{uri}";\n'
        )
        self.track("src/legacy.rs")
        self.write_config(
            exclusions=[
                {
                    "path": "src/legacy.rs",
                    "uri": uri,
                    "classification": "legacy-source",
                    "reason": "Legacy fixture retained for compatibility tests.",
                }
            ]
        )
        catalog = self.build()
        self.assertNotIn(
            uri,
            {entry["uri"] for entry in catalog["entries"]},
        )

    def test_exact_reference_exclusion_does_not_hide_another_uri_in_the_file(self) -> None:
        excluded = f"{generate.BASE_URL}/legacy/value"
        unclassified = f"{generate.BASE_URL}/legacy/other"
        (self.root / "src" / "legacy.rs").write_text(
            f'const EXCLUDED: &str = "{excluded}";\n'
            f'const UNCLASSIFIED: &str = "{unclassified}";\n'
        )
        self.track("src/legacy.rs")
        self.write_config(
            exclusions=[
                {
                    "path": "src/legacy.rs",
                    "uri": excluded,
                    "classification": "fixture",
                    "reason": "One synthetic negative reference is retained.",
                }
            ]
        )
        with self.assertRaisesRegex(generate.CatalogError, "legacy/other"):
            self.build()

    def test_exact_reference_exclusion_must_match_the_uri_in_its_path(self) -> None:
        (self.root / "src" / "legacy.rs").write_text("no identifier here\n")
        self.track("src/legacy.rs")
        self.write_config(
            exclusions=[
                {
                    "path": "src/legacy.rs",
                    "uri": f"{generate.BASE_URL}/legacy/missing",
                    "classification": "fixture",
                    "reason": "A stale exact exclusion must not survive silently.",
                }
            ]
        )
        with self.assertRaisesRegex(generate.CatalogError, "matched no identifier reference"):
            self.build()

    def test_untracked_identifier_reference_is_ignored(self) -> None:
        (self.root / "src" / "scratch.rs").write_text(
            f'const URI: &str = "{generate.BASE_URL}/scratch/value";\n'
        )
        self.build()

    def test_reference_exclusion_must_match_a_tracked_file(self) -> None:
        self.write_config(
            exclusions=[
                {
                    "glob": "src/missing.rs",
                    "classification": "legacy-source",
                    "reason": "A stale exclusion must not survive silently.",
                }
            ]
        )
        with self.assertRaisesRegex(generate.CatalogError, "matched no tracked files"):
            self.build()


class WhoBringsVocabularyTest(unittest.TestCase):
    """The file and the catalog say the same about each value."""

    def test_each_value_is_an_active_term_with_the_same_words(self) -> None:
        records = generate.read_json(generate.SOURCE_CONFIG)["records"]
        base = "https://id.registrystack.org/vocab/who-brings/"
        found = {
            record["uri"]: record for record in records if record["uri"].startswith(base)
        }
        self.assertIn(base, found)
        source = generate.REPO_ROOT / found[base]["sourcePath"]
        scheme, *concepts = generate.read_json(source)["@graph"]
        self.assertEqual(scheme["@id"], base)
        self.assertEqual(
            {concept["@id"] for concept in concepts},
            {f"{base}person", f"{base}office", f"{base}either"},
        )
        self.assertEqual(set(found), {base, *(concept["@id"] for concept in concepts)})
        for concept in concepts:
            record = found[concept["@id"]]
            self.assertEqual(record["kind"], "vocabulary-term")
            self.assertEqual(record["title"], concept["prefLabel"]["en"])
            self.assertEqual(record["description"], concept["definition"]["en"])
            self.assertEqual(record["sourcePath"], found[base]["sourcePath"])
            self.assertEqual(concept["inScheme"], base)


class RepositoryCatalogSourceTest(unittest.TestCase):
    """The repository's own catalog source, read as it is committed."""

    def test_function_caller_and_identity_receipt_schemas_are_catalogued(self) -> None:
        repo_root = SCRIPT.parents[3]
        source = generate.load_source_config(
            repo_root / "products/identifiers/contracts/catalog-source.json"
        )
        entries = {
            entry["uri"]: entry
            for entry in generate.schema_entries(
                repo_root,
                source["schemaSources"],
                generate.repository_files(repo_root),
                source["referenceExclusions"],
            )
        }
        for path, version in (
            ("products/platform/generated/function-caller.v1alpha1.schema.json", "v1alpha1"),
            ("products/platform/schemas/identity-receipt.schema.json", "v1"),
        ):
            with self.subTest(path=path):
                identifier = generate.read_schema_header(repo_root / path)["$id"]
                self.assertIn(identifier, entries)
                self.assertEqual(entries[identifier]["artifact"]["path"], path)
                self.assertEqual(
                    entries[identifier]["source"]["path"],
                    "crates/registry-thunderid-tooling/src/schema.rs",
                )
                self.assertEqual(entries[identifier]["owner"], "platform")
                self.assertEqual(entries[identifier]["compatibilityLine"], version)

    def test_retired_product_has_no_active_public_identifiers(self) -> None:
        source = generate.load_source_config(generate.SOURCE_CONFIG)
        for group in ("problemSources", "schemaSources", "records"):
            with self.subTest(group=group):
                self.assertNotIn("coordinator", {entry["owner"] for entry in source[group]})
        entries = generate.read_json(generate.GENERATED_CATALOG)["entries"]
        for entry in entries:
            self.assertNotEqual(entry["owner"], "coordinator")
            self.assertNotRegex(entry["uri"], r"/(?:registry-)?coordinator/")

    def test_adapter_schemas_have_an_active_catalog_owner(self) -> None:
        repo_root = SCRIPT.parents[3]
        source = generate.load_source_config(
            repo_root / "products/identifiers/contracts/catalog-source.json"
        )
        entries = generate.schema_entries(
            repo_root,
            source["schemaSources"],
            generate.repository_files(repo_root),
            source["referenceExclusions"],
        )
        for name in (
            "effective-contract",
            "fixture",
            "job",
            "job-runtime",
            "pack",
            "profile",
            "project",
            "runtime",
        ):
            with self.subTest(schema=name):
                identifier = (
                    f"{generate.BASE_URL}/schemas/adapter/{name}/{name}.v1alpha1.schema.json"
                )
                matching = [entry for entry in entries if entry["uri"] == identifier]
                self.assertEqual(len(matching), 1)
                self.assertEqual(matching[0]["owner"], "adapter")
                self.assertEqual(matching[0]["compatibilityLine"], "v1alpha1")
                self.assertEqual(
                    matching[0]["source"]["path"],
                    "crates/registry-adapterctl/src/schemas.rs",
                )
                self.assertEqual(
                    matching[0]["artifact"]["path"],
                    f"products/adapter/schemas/{name}.v1alpha1.schema.json",
                )

    def test_adapter_profile_fixture_needs_no_reference_exclusion(self) -> None:
        source = generate.load_source_config(
            SCRIPT.parents[3] / "products/identifiers/contracts/catalog-source.json"
        )
        path = "crates/registry-mcp/tests/fixtures/adapter/optional-pagination/profile.yaml"
        self.assertEqual(
            [entry for entry in source["referenceExclusions"] if entry.get("path") == path],
            [],
        )

    def test_adapter_problem_namespace_has_a_payment_catalog_owner(self) -> None:
        source = generate.load_source_config(
            SCRIPT.parents[3] / "products/identifiers/contracts/catalog-source.json"
        )
        uri = generate.ADAPTER_PROBLEM_URI_PREFIX
        matches = [
            entry for entry in source["problemSources"] if entry["uriPrefix"] == uri
        ]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["owner"], "adapter")
        self.assertEqual(matches[0]["cargoPackage"], "registry-payment-protocol")
        self.assertFalse(any(entry.get("uri") == uri for entry in source["referenceExclusions"]))

    def test_configurable_mcp_schema_has_an_active_catalog_owner(self) -> None:
        repo_root = SCRIPT.parents[3]
        source = generate.load_source_config(
            repo_root / "products/identifiers/contracts/catalog-source.json"
        )
        entries = generate.schema_entries(
            repo_root,
            source["schemaSources"],
            generate.repository_files(repo_root),
            source["referenceExclusions"],
        )
        identifier = (
            f"{generate.BASE_URL}/schemas/platform/mcp-runtime/mcp-runtime.v1alpha1.schema.json"
        )
        matching = [entry for entry in entries if entry["uri"] == identifier]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["owner"], "platform")
        self.assertEqual(matching[0]["source"]["path"], "crates/registry-mcp/src/schema.rs")
        self.assertEqual(
            matching[0]["artifact"]["path"],
            "products/platform/generated/mcp-runtime/mcp-runtime.schema.json",
        )

    def test_breg_explain_groups_name_each_schemas_own_compatibility_line(self) -> None:
        self.assert_schema_lines("products/breg/contracts/explain")

    def test_flow_schemas_keep_their_own_compatibility_lines(self) -> None:
        self.assert_schema_lines("products/flow/generated/authoring")
        self.assert_schema_lines("products/flow/generated/installation")

    def assert_schema_lines(self, directory: str) -> None:
        repo_root = SCRIPT.parents[3]
        source = json.loads(
            (repo_root / "products/identifiers/contracts/catalog-source.json").read_text()
        )
        groups = [
            group
            for group in source["schemaSources"]
            if group["glob"].startswith(directory + "/")
        ]
        schemas = sorted(repo_root.glob(f"{directory}/*.schema.json"))
        self.assertTrue(schemas)
        for path in schemas:
            with self.subTest(schema=path.name):
                matching = [group for group in groups if path in repo_root.glob(group["glob"])]
                self.assertEqual(len(matching), 1, "each schema has exactly one catalog owner")
                group = matching[0]
                identifier = json.loads(path.read_text())["$id"]
                self.assertTrue(
                    identifier.endswith(f".{group['compatibilityLine']}.schema.json"),
                    f"{identifier} is not on line {group['compatibilityLine']}",
                )


if __name__ == "__main__":
    unittest.main()
