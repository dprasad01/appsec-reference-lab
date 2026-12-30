"""Static security auditor for AndroidManifest.xml files (standard library only)."""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    message: str


def audit_manifest_xml(xml_text: str) -> list[Finding]:
    """Audit AndroidManifest XML content for common security misconfigurations."""
    findings: list[Finding] = []
    root = ET.fromstring(xml_text)

    app = root.find("application")
    if app is None:
        return [Finding("HIGH", "MISSING_APPLICATION", "No <application> element found.")]

    if app.attrib.get(f"{ANDROID_NS}debuggable") == "true":
        findings.append(
            Finding("HIGH", "DEBUGGABLE_ENABLED", "android:debuggable must be false in release builds.")
        )

    if app.attrib.get(f"{ANDROID_NS}allowBackup", "true") == "true":
        findings.append(
            Finding("MEDIUM", "ALLOW_BACKUP_ENABLED", "android:allowBackup defaults to true; set to false unless required.")
        )

    if app.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") == "true":
        findings.append(
            Finding("HIGH", "CLEARTEXT_TRAFFIC", "android:usesCleartextTraffic is enabled; enforce TLS instead.")
        )

    if f"{ANDROID_NS}networkSecurityConfig" not in app.attrib:
        findings.append(
            Finding("LOW", "MISSING_NSC", "Consider configuring android:networkSecurityConfig.")
        )

    for tag in ("activity", "service", "receiver", "provider"):
        for component in app.findall(tag):
            name = component.attrib.get(f"{ANDROID_NS}name", "<unnamed>")
            exported = component.attrib.get(f"{ANDROID_NS}exported")
            has_intent_filter = component.find("intent-filter") is not None

            if exported is None and has_intent_filter:
                findings.append(
                    Finding(
                        "MEDIUM",
                        "IMPLICIT_EXPORT",
                        f"<{tag} {name}> has an intent-filter without explicit android:exported.",
                    )
                )
            elif exported == "true" and not has_intent_filter:
                permission = component.attrib.get(f"{ANDROID_NS}permission")
                if not permission:
                    findings.append(
                        Finding(
                            "HIGH",
                            "UNPROTECTED_EXPORT",
                            f"<{tag} {name}> is exported without an intent-filter or android:permission.",
                        )
                    )

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit an AndroidManifest.xml file for common issues.")
    parser.add_argument("manifest", type=Path, help="Path to AndroidManifest.xml")
    args = parser.parse_args(argv)

    xml_text = args.manifest.read_text(encoding="utf-8")
    findings = audit_manifest_xml(xml_text)

    if not findings:
        print(f"[PASS] No manifest issues found in {args.manifest}")
        return 0

    print(f"[FINDINGS] {len(findings)} issue(s) in {args.manifest}:")
    for item in findings:
        print(f"  - [{item.severity}] {item.rule}: {item.message}")

    return 1 if any(f.severity == "HIGH" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
