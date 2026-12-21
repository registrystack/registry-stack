#!/usr/bin/env python3

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


sys.dont_write_bytecode = True
SCRIPT_PATH = Path(__file__).with_name("check_postgres_session_isolation.py")
SPEC = importlib.util.spec_from_file_location("breg_postgres_session_isolation", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = CHECKER
SPEC.loader.exec_module(CHECKER)


class PostgresSessionIsolationTests(unittest.TestCase):
    def _scan(self, files: dict[str, str]) -> list[str]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative, content in files.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return CHECKER.find_violations(root)

    def test_session_level_set_role_in_rust_string_is_rejected(self) -> None:
        cases = (
            ("plain", 'const SQL: &str = "SET ROLE app_role";\n'),
            ("lowercase", 'const SQL: &str = "set role some_role";\n'),
            ("multiline_whitespace", 'const SQL: &str = "SET\\n  ROLE\\tapp_role";\n'),
            ("raw_string", 'const SQL: &str = r#"BEGIN; SET   ROLE  "my_role";"#;\n'),
            ("raw_multiline", 'const SQL: &str = r#"\nSET\n  ROLE\n  my_role;\n"#;\n'),
            ("session_keyword", 'const SQL: &str = "SET SESSION ROLE app_role";\n'),
            ("set_role_none", 'const SQL: &str = "SET ROLE NONE";\n'),
        )
        for label, source in cases:
            with self.subTest(case=label):
                violations = self._scan({"crates/registry-breg/src/postgres/example.rs": source})
                self.assertEqual(len(violations), 1, violations)
                self.assertIn("SET ROLE", violations[0])

    def test_session_level_set_config_role_false_is_rejected(self) -> None:
        cases = (
            ("plain", "const SQL: &str = \"SELECT set_config('role', 'app_role', false)\";\n"),
            ("pg_catalog", "const SQL: &str = \"SELECT pg_catalog.set_config('role', $1, false)\";\n"),
            ("uppercase", "const SQL: &str = \"SELECT PG_CATALOG.SET_CONFIG( 'ROLE' , $1 , FALSE )\";\n"),
            ("cast", "const SQL: &str = \"SELECT set_config('role'::text, $1, false::bool)\";\n"),
            ("literal_reset", "const SQL: &str = \"SELECT set_config('role', 'none', false)\";\n"),
        )
        for label, source in cases:
            with self.subTest(case=label):
                violations = self._scan({"crates/registry-breg/src/postgres/example.rs": source})
                self.assertEqual(len(violations), 1, violations)
                self.assertIn("set_config", violations[0])

    def test_transaction_local_role_changes_and_reset_role_are_allowed(self) -> None:
        source = (
            'const A: &str = "SET LOCAL ROLE app_role";\n'
            'const B: &str = "set local role none";\n'
            'const C: &str = "RESET ROLE";\n'
            "const D: &str = \"SELECT set_config('role', 'app_role', true)\";\n"
            "const E: &str = \"SELECT pg_catalog.set_config('role', $1, true)\";\n"
            "const F: &str = \"SELECT set_config('search_path', 'pg_catalog', true)\";\n"
            "const G: &str = \"SELECT set_config('lock_timeout', $1, false)\";\n"
        )
        self.assertEqual([], self._scan({"crates/registry-breg/src/postgres/example.rs": source}))

    def test_parameterized_set_config_name_is_not_falsely_flagged(self) -> None:
        source = (
            'async fn set_session_timeout() {\n'
            '    let _ = "SELECT pg_catalog.set_config($1, $2, false)";\n'
            '}\n'
        )
        self.assertEqual([], self._scan({"crates/registry-breg/src/postgres/interlock.rs": source}))

    def test_sql_and_template_resources_are_scanned(self) -> None:
        violations = self._scan({
            "crates/registry-breg/migrations/001.sql": "SET ROLE app_role;\n",
            "crates/registry-breg/templates/setup.sql": "SELECT pg_catalog.set_config('role', 'x', false);\n",
            "crates/registry-breg/resources/ok.sql": "SET LOCAL ROLE app_role;\nRESET ROLE;\n",
        })
        self.assertEqual(len(violations), 2, violations)
        self.assertTrue(any("migrations/001.sql" in v for v in violations), violations)
        self.assertTrue(any("templates/setup.sql" in v for v in violations), violations)

    def test_cfg_test_items_comments_and_test_files_are_excluded(self) -> None:
        files = {
            "crates/registry-breg/src/postgres/example.rs": (
                "// SET ROLE comment_role\n"
                "/* set_config('role', 'x', false) */\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                '    const T1: &str = "SET ROLE test_role";\n'
                "    const T2: &str = \"SELECT set_config('role', 'test', false)\";\n"
                "}\n"
                'const OK: &str = "SET LOCAL ROLE prod_role";\n'
            ),
            "crates/registry-breg/src/postgres/example_tests.rs": 'const T: &str = "SET ROLE test_role";\n',
            "crates/registry-breg/tests/integration.rs": 'const T: &str = "SET ROLE test_role";\n',
            "crates/registry-breg/src/fixtures/seed.sql": "SET ROLE fixture_role;\n",
        }
        self.assertEqual([], self._scan(files))

    def test_sql_comments_inside_sql_files_do_not_trigger_violations(self) -> None:
        files = {
            "crates/registry-breg/migrations/001.sql": (
                "-- SET ROLE commented_out\n"
                "/* set_config('role', 'commented', false) */\n"
                "SET LOCAL ROLE actual_role;\n"
            ),
        }
        self.assertEqual([], self._scan(files))

    def test_repository_sources_contain_no_session_level_role_switches(self) -> None:
        repository_root = Path(__file__).resolve().parents[3]
        self.assertEqual([], CHECKER.find_violations(repository_root))


if __name__ == "__main__":
    unittest.main()
