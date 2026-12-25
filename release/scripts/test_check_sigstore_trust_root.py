#!/usr/bin/env python3
"""Tests for the comparison of the compiled Sigstore trust root."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from release.scripts import check_sigstore_trust_root as check


class SigstoreTrustRootTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = json.loads(check.COMPILED_ROOT.read_text(encoding="utf-8"))
        self.config = {
            "rekorTlogUrls": [{"url": "https://rekor.sigstore.dev"}],
            "caUrls": [{"url": "https://fulcio.sigstore.dev"}],
            "tsaUrls": [{"url": "https://timestamp.sigstore.dev/api/v1/timestamp"}],
        }

    def errors(self, published: dict) -> list[str]:
        return check.errors(self.root, published, self.config)

    def test_the_same_root_passes(self) -> None:
        self.assertEqual(self.errors(json.loads(json.dumps(self.root))), [])

    def test_a_changed_root_fails(self) -> None:
        published = json.loads(json.dumps(self.root))
        published["tlogs"].append({"baseUrl": "https://log.example"})

        errors = self.errors(published)

        self.assertEqual(len(errors), 1)
        self.assertIn("tlogs", errors[0])
        self.assertNotIn("ctlogs", errors[0])

    def test_a_service_that_only_the_signing_config_names_fails(self) -> None:
        for service, url in (
            ("rekorTlogUrls", "https://log2027-1.rekor.sigstore.dev"),
            ("caUrls", "https://ca.example"),
            ("tsaUrls", "https://time.example"),
        ):
            with self.subTest(service=service):
                self.setUp()
                self.config[service].append({"url": url})
                errors = self.errors(self.root)
                self.assertEqual(len(errors), 1)
                self.assertIn(url, errors[0])

    def test_a_signing_config_without_a_log_is_refused(self) -> None:
        del self.config["rekorTlogUrls"]
        self.assertIn("rekorTlogUrls", self.errors(self.root)[0])

    def test_the_command_reports_the_difference(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            published = Path(folder) / "trusted_root.json"
            config = Path(folder) / "signing_config.json"
            config.write_text(json.dumps(self.config), encoding="utf-8")
            arguments = [
                "--published-root",
                str(published),
                "--signing-config",
                str(config),
            ]

            published.write_text(json.dumps(self.root), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check.main(arguments), 0)

            published.write_text(json.dumps({"tlogs": []}), encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(check.main(arguments), 1)
            self.assertIn("crates/registry-rstack/sigstore/README.md", stderr.getvalue())

    def test_a_download_that_is_no_json_object_names_the_file_and_the_remedy(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            paths = {
                "--published-root": Path(folder) / "trusted_root.json",
                "--signing-config": Path(folder) / "signing_config.json",
            }
            good = {"--published-root": self.root, "--signing-config": self.config}
            for option, path in paths.items():
                for content in (b"", b"<html>Not Found</html>", b"\xff\xfe", b"[]"):
                    with self.subTest(option=option, content=content):
                        for other, value in good.items():
                            paths[other].write_text(json.dumps(value), encoding="utf-8")
                        path.write_bytes(content)
                        stderr = io.StringIO()
                        with contextlib.redirect_stderr(stderr):
                            result = check.main(
                                [str(part) for pair in paths.items() for part in pair]
                            )
                        self.assertEqual(result, 1)
                        self.assertIn(f"{path} is not a JSON object", stderr.getvalue())
                        self.assertIn(check.REMEDY, stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
