"""Unit tests for mobile-security static auditor and hardened XML template."""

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


auditor = _load("mobile-security/static_manifest_audit.py", "static_manifest_audit")


class MobileSecurityTests(unittest.TestCase):
    def test_hardened_manifest_has_no_findings(self) -> None:
        xml_text = (ROOT / "mobile-security/android/AndroidManifest.security.xml").read_text(encoding="utf-8")
        self.assertEqual(auditor.audit_manifest_xml(xml_text), [])

    def test_insecure_manifest_flags_issues(self) -> None:
        insecure_xml = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.bad">
          <application android:debuggable="true" android:usesCleartextTraffic="true">
            <activity android:name=".DebugActivity" android:exported="true" />
            <receiver android:name=".ImplicitReceiver">
              <intent-filter>
                <action android:name="com.example.ACTION" />
              </intent-filter>
            </receiver>
          </application>
        </manifest>
        """
        rules = {f.rule for f in auditor.audit_manifest_xml(insecure_xml)}
        self.assertIn("DEBUGGABLE_ENABLED", rules)
        self.assertIn("ALLOW_BACKUP_ENABLED", rules)
        self.assertIn("CLEARTEXT_TRAFFIC", rules)
        self.assertIn("MISSING_NSC", rules)
        self.assertIn("UNPROTECTED_EXPORT", rules)
        self.assertIn("IMPLICIT_EXPORT", rules)


if __name__ == "__main__":
    unittest.main()
