#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Deterministic checks for the candidate runner helpers."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import fixture_path
fixture_path.ensure_importable()
from journey import JourneyError
from recovery import PROJECTION, ScopeRecovery, operator_report
from run_candidate import (
    IDENTITIES, URL_FILES, database_urls, runtime_config, stage_project, verify_source_facts, write_json,
)
from synthetic_source import runtime_fragment

_OMIT = object()


def scope_report(action, *, active, applied=_OMIT, **scope_fields):
    scope = {
        "projection": PROJECTION,
        "active": active,
        "epoch": "11111111-1111-1111-1111-111111111111",
        "packageDigest": "sha256:" + "c" * 64,
        "activationId": "22222222-2222-2222-2222-222222222222",
        **scope_fields,
    }
    report = {"ok": True, "command": f"external-projection {action}", "scope": scope}
    if applied is not _OMIT:
        report["applied"] = applied
    return json.dumps(report).encode("utf-8") + b"\n", scope


class RecoveryTests(unittest.TestCase):
    def test_operator_report_reads_the_bregctl_scope(self):
        purge_output, purge_scope = scope_report("purge", active=False, applied=True)
        inspect_output, inspect_scope = scope_report("inspect", active=True)
        self.assertEqual(operator_report(purge_output, "purge"), purge_scope)
        self.assertEqual(operator_report(inspect_output, "inspect"), inspect_scope)

        invalid_cases = [
            ("command-mismatch-inspect", purge_output, "inspect"),
            ("command-mismatch-purge", inspect_output, "purge"),
            ("purge-ok-false", purge_output.replace(b'"ok": true', b'"ok": false'), "purge"),
            ("inspect-ok-false", inspect_output.replace(b'"ok": true', b'"ok": false'), "inspect"),
            ("missing-scope", b'{"ok":true,"command":"external-projection purge","applied":true}', "purge"),
            ("trailing-json", purge_output + purge_output, "purge"),
            ("non-json", b"COMMIT", "purge"),
            ("purge-preview-active", scope_report("purge", active=True, applied=False)[0], "purge"),
            ("purge-preview-inactive", scope_report("purge", active=False, applied=False)[0], "purge"),
            ("purge-absent-applied", scope_report("purge", active=False)[0], "purge"),
            ("unsupported-action", purge_output, "refresh"),
            *(
                (f"purge-applied-{type(value).__name__}-{value!r}",
                 scope_report("purge", active=False, applied=value)[0], "purge")
                for value in (None, 1, "true", 0, [True], {})
            ),
        ]
        for case, invalid, action in invalid_cases:
            with self.subTest(case=case, action=action):
                with self.assertRaisesRegex(JourneyError, "scope report"):
                    operator_report(invalid, action)

    def test_scope_recovery_operator_passes_apply_on_purge_only_and_keeps_output_private(self):
        inspect_output, inspect_scope = scope_report("inspect", active=True)
        purge_output, purge_scope = scope_report("purge", active=False, applied=True)

        with tempfile.TemporaryDirectory() as scratch:
            work = Path(scratch)
            ctl = [Path("/usr/local/bin/bregctl"), "--format", "json"]
            runtime = work / "runtime.json"
            recovery = ScopeRecovery(None, None, work, {"projections": [{"id": PROJECTION}]}, ctl, runtime, write_json)

            calls = []
            responses = []

            def fake_run(args, **kwargs):
                calls.append((args, kwargs))
                returncode, stdout = responses.pop(0)
                return subprocess.CompletedProcess(args, returncode, stdout=stdout)

            with patch("recovery.subprocess.run", side_effect=fake_run):
                responses.extend([(0, inspect_output), (0, purge_output)])
                inspected = recovery.operator("inspect", "before-purge")
                purged = recovery.operator("purge", "purge", inspected)
                self.assertEqual(inspected, inspect_scope)
                self.assertEqual(purged, purge_scope)

                error_cases = [
                    ("purge", "preview-rejected", inspected,
                     (0, scope_report("purge", active=False, applied=False)[0]), "scope report"),
                    ("purge", "changed-activation", inspected,
                     (0, scope_report("purge", active=False, applied=True,
                                      activationId="33333333-3333-3333-3333-333333333333")[0]),
                     "package activation identity"),
                    ("purge", "changed-digest", inspected,
                     (0, scope_report("purge", active=False, applied=True,
                                      packageDigest="sha256:" + "d" * 64)[0]),
                     "package activation identity"),
                    ("inspect", "unbound", None,
                     (0, scope_report("inspect", active=False, epoch=None)[0]), "activated fixture scope"),
                    ("purge", "failed", None, (1, b"private-canary-value"), "owner-only fixture log"),
                ]
                for action, step, current, response, pattern in error_cases:
                    responses.append(response)
                    with self.subTest(step=step):
                        with self.assertRaisesRegex(JourneyError, pattern) as caught:
                            recovery.operator(action, step, current)
                        self.assertNotIn("private-canary-value", str(caught.exception))

                count_before_unsupported = len(calls)
                with self.assertRaisesRegex(JourneyError, "unsupported external projection operator action"):
                    recovery.operator("refresh", "unsupported")
                self.assertEqual(len(calls), count_before_unsupported)

            self.assertEqual(responses, [])
            expected_args_by_action = {
                "inspect": [*ctl, "external-projection", "inspect", "--runtime-config", runtime,
                            "--projection", PROJECTION],
                "purge": [*ctl, "external-projection", "purge", "--runtime-config", runtime,
                          "--projection", PROJECTION, "--apply"],
            }
            expected_calls = [
                ("before-purge", "inspect", inspect_scope),
                ("purge", "purge", purge_scope),
                *((step, action, None) for action, step, *_ in error_cases),
            ]
            self.assertEqual(len(calls), len(expected_calls))
            for (args, kwargs), (step, action, expected_scope) in zip(calls, expected_calls, strict=True):
                with self.subTest(step=step):
                    self.assertEqual(args, expected_args_by_action[action])
                    self.assertEqual(kwargs["cwd"], work)
                    self.assertEqual(kwargs["stdout"], subprocess.PIPE)
                    self.assertEqual(kwargs["timeout"], 60)
                    self.assertIs(kwargs["check"], False)
                    stderr_path = work / f"scope-{step}.stderr"
                    self.assertEqual(Path(kwargs["stderr"].name), stderr_path)
                    self.assertEqual(stderr_path.stat().st_mode & 0o077, 0)
                    json_path = work / f"scope-{step}.json"
                    if expected_scope is None:
                        self.assertFalse(json_path.exists())
                    else:
                        self.assertEqual(json.loads(json_path.read_text(encoding="utf-8")), expected_scope)
                        self.assertEqual(json_path.stat().st_mode & 0o077, 0)

            self.assertFalse((work / "scope-unsupported.stderr").exists())
            self.assertFalse((work / "scope-unsupported.json").exists())


class CandidateFixtureTests(unittest.TestCase):
    def test_no_fixture_identity_is_a_refresh_worker(self):
        # BReg refreshes in process; no token or client exists for a worker.
        self.assertNotIn("licensing-refresh", IDENTITIES)

    def test_the_worker_client_is_an_allowed_client_without_an_identity(self):
        config = runtime_config(Path("/w"), {}, Path("/p"), "127.0.0.1:0")
        self.assertIn("licensing-refresh", config["authentication"]["oidc"]["issuers"]["primary"]["allowedClients"])

    def test_saved_native_project_is_staged_byte_for_byte_and_requires_all_inputs(self):
        with tempfile.TemporaryDirectory() as scratch:
            work = Path(scratch)
            source = work / "studio"
            (source / "tests").mkdir(parents=True)
            (source / "dev").mkdir()
            files = {"registry.yaml": b"registry", "service.yaml": b"roles", "dev.yaml": b"plan", "dev-journeys.yaml": b"scenarios",
                     "tests/journeys.yaml": b"journeys"}
            for name, data in files.items():
                (source / name).write_bytes(data)
            staged = stage_project(source, work)
            for name, data in files.items():
                self.assertEqual((staged / name).read_bytes(), data)
                self.assertEqual((source / name).read_bytes(), data)
            incomplete = work / "incomplete"
            incomplete.mkdir()
            (incomplete / "registry.yaml").write_bytes(b"registry")
            with self.assertRaises(JourneyError):
                stage_project(incomplete, work)

    def test_source_facts_require_all_projections_and_refuse_connection_details(self):
        bindings = runtime_fragment("http://127.0.0.1:8001", "synthetic", "2030-01-01T00:00:00Z")
        projections = []
        for projection, binding in bindings["externalSources"].items():
            person = projection.startswith("person")
            indexed = projection.endswith("-indexed")
            projections.append({
                "id": projection, "mode": "indexed" if indexed else "live",
                "recordType": "person" if person else "holding",
                "authority": "urn:example:population-register" if person else "urn:example:business-register",
                "operation": ("person-batch" if indexed else "person-exact") if person else "holdings-by-business",
                "operationVersion": "1",
                "selectorScheme": "urn:example:person-number" if person else "urn:example:business-number",
                "purpose": "licensing", "scope": "licensing-holders" if person else "licensed-business-holdings",
                "fields": binding["allowedFields"], "connection": "synthetic-licensing",
                "bindingDigest": "sha256:" + "1" * 64, "grantDigest": "sha256:" + "2" * 64,
                "grantValidUntil": "2030-01-01T00:00:00+00:00",
                "cacheTtlSeconds": 300 if indexed else None,
            })
        facts = {
            "apiVersion": "id.registrystack.org/formats/breg/external-source-facts/v1alpha1",
            "kind": "BRegExternalSourceFacts", "registryId": "synthetic-licensing",
            "revision": "fixture-revision", "projections": projections,
        }
        verify_source_facts(facts, bindings, 300)
        with self.assertRaises(JourneyError):
            verify_source_facts({**facts, "projections": projections[:-1]}, bindings, 300)
        with self.assertRaises(JourneyError):
            verify_source_facts({**facts, "projections": [{**projections[0], "baseUrl": "private"}, *projections[1:]]},
                                bindings, 300)
        with self.assertRaises(JourneyError):
            verify_source_facts({**facts, "projections": [{**projections[0], "fields": ["other"]}, *projections[1:]]},
                                bindings, 300)

    def test_url_files_must_describe_fresh_split_loopback_databases(self):
        valid = [
            "postgresql://migrator@localhost:6543/breg_ext_rehearsal?sslmode=require",
            "postgresql://server@localhost:6543/breg_ext_rehearsal?sslmode=require",
            "postgresql://migrator@localhost:6543/breg_ext_serving?sslmode=require",
            "postgresql://server@localhost:6543/breg_ext_serving?sslmode=require",
        ]
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            output = root / "output"
            output.mkdir()
            for invalid in (valid[2], valid[3] + "&host=example.test"):
                for name, url in zip(URL_FILES, [*valid[:3], invalid], strict=True):
                    (root / name).write_text(url, encoding="ascii")
                with self.assertRaises(JourneyError):
                    database_urls(root, output)
                self.assertEqual(list(output.iterdir()), [])
            for name, url in zip(URL_FILES, valid, strict=True):
                (root / name).write_text(url, encoding="ascii")
            self.assertEqual(database_urls(root, output), {"migration": "migrator", "runtime": "server"})
            self.assertEqual({path.name for path in output.iterdir()}, set(URL_FILES))


if __name__ == "__main__":
    unittest.main()
