"""Unit tests for tools/ security utilities."""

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


header_auditor = _load("tools/security_header_auditor.py", "security_header_auditor")
secret_scanner = _load("tools/secret_pattern_scanner.py", "secret_pattern_scanner")


class ToolsTests(unittest.TestCase):
    def test_header_auditor_flags_missing_and_weak(self) -> None:
        findings = header_auditor.audit_headers(
            {
                "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
                "X-Content-Type-Options": "nosniff",
            }
        )
        self.assertTrue(any("MISSING strict-transport-security" in f for f in findings))
        self.assertTrue(any("WEAK content-security-policy" in f for f in findings))

    def test_header_auditor_passes_strong_headers(self) -> None:
        strong = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=()",
        }
        self.assertEqual(header_auditor.audit_headers(strong), [])

    def test_secret_scanner_detects_synthetic_patterns(self) -> None:
        # Constructed dynamically so no static secret-like token lives in source
        synthetic_pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
        synthetic_key = "api_key = '" + "A" * 20 + "'"
        hits = secret_scanner.scan_text(f"{synthetic_pem}\n{synthetic_key}\n", source="mock.txt")
        rules = {h.rule for h in hits}
        self.assertIn("PRIVATE_KEY_BLOCK", rules)
        self.assertIn("GENERIC_API_KEY_ASSIGNMENT", rules)

    def test_repository_itself_is_clean(self) -> None:
        self.assertEqual(secret_scanner.scan_path(ROOT), [])


if __name__ == "__main__":
    unittest.main()
