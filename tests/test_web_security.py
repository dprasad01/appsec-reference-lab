"""Unit tests for web-security reference modules."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(rel_path: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


sqli = _load("web-security/sql_injection_demo.py", "sql_injection_demo")
xss = _load("web-security/xss_and_headers_demo.py", "xss_and_headers_demo")
csrf = _load("web-security/csrf_token_demo.py", "csrf_token_demo")


class WebSecurityTests(unittest.TestCase):
    def test_sql_injection_prevented_by_parameterization(self) -> None:
        conn = sqli.create_mock_db()
        payload = "' OR '1'='1"
        self.assertEqual(len(sqli.vulnerable_find_account(conn, payload)), 3)
        self.assertEqual(sqli.secure_find_account(conn, payload), [])
        self.assertEqual(len(sqli.secure_find_account(conn, "alice")), 1)

    def test_xss_output_escaping(self) -> None:
        payload = '<script>alert("xss")</script>'
        rendered = xss.secure_render_greeting(payload)
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)

    def test_security_headers_baseline(self) -> None:
        headers = xss.build_security_headers()
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_csrf_tokens(self) -> None:
        token = csrf.generate_csrf_token()
        self.assertTrue(csrf.verify_csrf_token(token, token))
        self.assertFalse(csrf.verify_csrf_token(token, "wrong"))
        self.assertFalse(csrf.verify_csrf_token(token, None))
        with self.assertRaises(ValueError):
            csrf.generate_csrf_token(8)


if __name__ == "__main__":
    unittest.main()
