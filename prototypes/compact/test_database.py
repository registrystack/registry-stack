# SPDX-License-Identifier: Apache-2.0
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from database import cluster
from services import sql


class Cluster(unittest.TestCase):
    def test_breg_cluster_requires_the_disposable_ca_and_uses_tls(self):
        from production_probe import test_tls

        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            root = Path(tmp)
            with cluster(root, verified_tls=True) as (databases, _):
                other = root / "unrelated"
                other.mkdir()
                test_tls(other, "127.0.0.1")
                self.assertEqual(
                    set(databases), {"breg", "casework", "coordinator", "messaging"}
                )
                query = "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
                self.assertEqual(
                    sql(databases["breg"], query, ca=root / "db/ca.pem"), "t"
                )
                with self.assertRaises(subprocess.CalledProcessError):
                    sql(databases["breg"], query, ca=other / "ca.pem")
            self.assertFalse((root / "db/postmaster.pid").exists())

    def test_interrupted_start_stops_only_the_new_cluster(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            root = Path(tmp)
            data = root / "db"

            def interrupt(cmd, **kwargs):
                if cmd[0] == "initdb":
                    data.mkdir()
                if cmd[-1] == "start":
                    (data / "postmaster.pid").write_text("123")
                    raise KeyboardInterrupt()

            with patch("database.subprocess.run", side_effect=interrupt) as run:
                with self.assertRaises(KeyboardInterrupt), cluster(root):
                    self.fail("interrupted cluster was used")
                self.assertEqual(
                    run.call_args.args[0],
                    ("pg_ctl", "-D", data, "-w", "-m", "fast", "stop"),
                )

    def test_local_cluster_is_disposable(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as tmp:
            root = Path(tmp)
            with cluster(root) as (databases, postmaster):
                self.assertEqual(
                    set(databases), {"casework", "coordinator", "breg", "messaging"}
                )
                self.assertEqual(len(set(databases.values())), 4)
                self.assertTrue((root / "db/postmaster.pid").exists())
                self.assertGreater(postmaster, 1)
                self.assertEqual(sql(databases["breg"], "SHOW fsync;").strip(), "on")
                self.assertEqual(
                    sql(databases["breg"], "SHOW synchronous_commit;").strip(), "on"
                )
                if sys.platform.startswith("linux"):
                    from bench import postgres_memory, sample

                    self.assertGreater(
                        postgres_memory(postmaster), sample(postmaster)["memory"]
                    )
            self.assertFalse((root / "db/postmaster.pid").exists())
