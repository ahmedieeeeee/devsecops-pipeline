"""Tests for the secure sample app and its separation from vulnerable.py."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import secure  # noqa: E402


class TestParameterizedQueries(unittest.TestCase):
    def setUp(self):
        self.conn = secure.create_demo_db()

    def tearDown(self):
        self.conn.close()

    def test_find_existing_user(self):
        row = secure.find_user(self.conn, "alice")
        self.assertIsNotNone(row)
        self.assertEqual(row[1], "alice")
        self.assertEqual(row[2], "alice@example.com")

    def test_sql_injection_attempt_matches_nothing(self):
        self.assertIsNone(secure.find_user(self.conn, "' OR '1'='1"))
        self.assertIsNone(secure.find_user(self.conn, "alice' --"))
        # The table is untouched by the attempts.
        self.assertIsNotNone(secure.find_user(self.conn, "bob"))

    def test_unknown_user_returns_none(self):
        self.assertIsNone(secure.find_user(self.conn, "mallory"))

    def test_empty_username_rejected(self):
        with self.assertRaises(ValueError):
            secure.find_user(self.conn, "   ")


class TestSecretFromEnv(unittest.TestCase):
    def test_reads_secret_from_environment(self):
        value = secure.get_secret_from_env(
            "APP_SECRET", environ={"APP_SECRET": "test-only-value"}
        )
        self.assertEqual(value, "test-only-value")

    def test_missing_secret_fails_closed(self):
        with self.assertRaises(RuntimeError):
            secure.get_secret_from_env("APP_SECRET", environ={})

    def test_blank_secret_fails_closed(self):
        with self.assertRaises(RuntimeError):
            secure.get_secret_from_env("APP_SECRET", environ={"APP_SECRET": "  "})


class TestSafeParsing(unittest.TestCase):
    def test_parses_json_object(self):
        self.assertEqual(
            secure.parse_config_json('{"debug": false, "retries": 3}'),
            {"debug": False, "retries": 3},
        )

    def test_rejects_non_object_top_level(self):
        with self.assertRaises(ValueError):
            secure.parse_config_json('["not", "an", "object"]')

    def test_rejects_invalid_json(self):
        with self.assertRaises(json.JSONDecodeError):
            secure.parse_config_json("{not json")

    def test_rejects_oversized_config(self):
        with self.assertRaises(ValueError):
            secure.parse_config_json('{"x": "' + "a" * 20_000 + '"}')


class TestPasswordHashing(unittest.TestCase):
    def test_hash_and_verify(self):
        salt, digest = secure.hash_password("correct horse battery staple")
        self.assertTrue(
            secure.verify_password("correct horse battery staple", salt, digest)
        )
        self.assertFalse(secure.verify_password("wrong password", salt, digest))

    def test_random_salt_changes_digest(self):
        _, digest_a = secure.hash_password("same password")
        _, digest_b = secure.hash_password("same password")
        self.assertNotEqual(digest_a, digest_b)


class TestSafeJoin(unittest.TestCase):
    def test_joins_inside_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = secure.safe_join(Path(tmp), "reports/today.txt")
            self.assertTrue(str(result).startswith(str(Path(tmp).resolve())))

    def test_rejects_traversal_and_absolute_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                secure.safe_join(Path(tmp), "../outside.txt")
            with self.assertRaises(ValueError):
                secure.safe_join(Path(tmp), "/etc/passwd")


class TestVulnerableModuleIsolation(unittest.TestCase):
    def test_secure_app_does_not_import_vulnerable(self):
        self.assertNotIn("app.vulnerable", sys.modules)
        source = (ROOT / "app" / "secure.py").read_text(encoding="utf-8")
        self.assertNotIn("vulnerable", source.split('"""', 2)[-1])
        main_source = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
        self.assertNotIn("vulnerable", main_source)

    def test_vulnerable_module_is_clearly_labelled(self):
        source = (ROOT / "app" / "vulnerable.py").read_text(encoding="utf-8")
        self.assertIn("DO NOT USE", source)
        self.assertIn("PLACEHOLDER_DO_NOT_USE_NOT_A_REAL_SECRET", source)

    def test_dockerfile_ships_only_secure_code_as_non_root(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("python:3.13-alpine", dockerfile)
        self.assertIn("USER appuser", dockerfile)
        copy_lines = [
            line for line in dockerfile.splitlines() if line.startswith("COPY")
        ]
        self.assertTrue(copy_lines)
        for line in copy_lines:
            self.assertNotIn("vulnerable", line)


class TestScannerConfigsExist(unittest.TestCase):
    def test_semgrep_custom_rules_present(self):
        config = (ROOT / ".semgrep.yml").read_text(encoding="utf-8")
        for rule_id in (
            "hardcoded-secret-assignment",
            "sql-built-by-string-formatting",
            "unsafe-pickle-deserialization",
            "unsafe-yaml-load",
            "subprocess-shell-true",
        ):
            self.assertIn(rule_id, config)

    def test_gitleaks_allowlist_is_narrow(self):
        config = (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
        self.assertIn("useDefault = true", config)
        self.assertIn(r"^app/vulnerable\.py$", config)


if __name__ == "__main__":
    unittest.main()
