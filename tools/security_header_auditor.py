"""Offline HTTP security header auditor.

Accepts a JSON object mapping header names to values so teams can audit
exported responses in CI without making live network calls.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REQUIRED_HEADERS: dict[str, str] = {
    "strict-transport-security": "Enforces HTTPS and protects against downgrade attacks.",
    "content-security-policy": "Restricts allowed script/style/object sources to mitigate XSS.",
    "x-content-type-options": "Set to 'nosniff' to prevent MIME-type sniffing.",
    "referrer-policy": "Limits referrer leakage to third-party origins.",
    "permissions-policy": "Disables unused browser capabilities (camera, mic, geolocation).",
}


def audit_headers(headers: dict[str, str]) -> list[str]:
    """Return a list of missing or weak security header findings."""
    normalized = {k.lower(): str(v).strip() for k, v in headers.items()}
    findings: list[str] = []

    for header, rationale in REQUIRED_HEADERS.items():
        if header not in normalized or not normalized[header]:
            findings.append(f"MISSING {header}: {rationale}")

    if normalized.get("x-content-type-options", "").lower() not in ("", "nosniff"):
        findings.append("WEAK x-content-type-options: expected 'nosniff'.")

    csp = normalized.get("content-security-policy", "").lower()
    if csp and "'unsafe-inline'" in csp:
        findings.append("WEAK content-security-policy: contains 'unsafe-inline'.")

    if normalized.get("access-control-allow-origin") == "*":
        findings.append(
            "REVIEW access-control-allow-origin: wildcard '*' may expose data if combined with sensitive endpoints."
        )

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit HTTP headers from a JSON file.")
    parser.add_argument("headers_json", type=Path, help="Path to JSON file containing response headers")
    args = parser.parse_args(argv)

    data = json.loads(args.headers_json.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        print("[ERROR] Expected a JSON object of header names to values.", file=sys.stderr)
        return 2

    findings = audit_headers(data)
    if not findings:
        print(f"[PASS] All baseline security headers present in {args.headers_json}")
        return 0

    print(f"[FINDINGS] {len(findings)} header issue(s):")
    for item in findings:
        print(f"  - {item}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
