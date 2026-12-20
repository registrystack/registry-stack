# SPDX-License-Identifier: Apache-2.0

import unittest
from unittest.mock import Mock, patch

from production_breg import check_record, check_runtime_tls


class ProductionBreg(unittest.TestCase):
    def test_handoff_requires_same_record_revision_and_concealment(self):
        app = Mock(path="/v1/records/contacts", record_id="row", revision_id="v1")
        row = {
            "recordId": "row",
            "revisionId": "v1",
            "domainData": {"name": "Example contact"},
        }
        app.call.return_value = {"data": row}
        check_record(app)
        app.call.assert_called_with(
            "/v1/records/contacts/row", token=app.foreign, status=404
        )
        for alternate in [
            {"revisionId": "v2"},
            {"recordId": "other"},
            {"domainData": {"name": "private-canary"}},
        ]:
            app.call.return_value = {"data": row | alternate}
            with self.assertRaises(RuntimeError) as error:
                check_record(app)
            self.assertNotIn("private-canary", str(error.exception))

    def test_tls_requires_an_active_encrypted_runtime_session(self):
        for answer in ("", "f"):
            with patch("production_breg.sql", return_value=answer):
                with self.assertRaises(RuntimeError):
                    check_runtime_tls("unused", "unused")
        with patch("production_breg.sql", return_value="t") as query:
            check_runtime_tls("unused", "unused")
            self.assertIn("pg_stat_ssl", query.call_args.args[1])
            self.assertIn("breg_runtime", query.call_args.args[1])
