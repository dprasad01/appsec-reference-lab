# Contributing

Contributions that improve clarity, accuracy, or defensive coverage across web, mobile, and API security are welcome.

## Guidelines

1. **Defensive & Safe Only** — Never commit live secrets, exploit payloads targeting third-party systems, or malware.
2. **Pair Anti-Patterns with Fixes** — When adding a vulnerable example, clearly label it and provide a hardened counterpart alongside it.
3. **Zero Unnecessary Dependencies** — Prefer the Python standard library so all demos and tests stay easy to run anywhere.
4. **Include Tests** — Every code module under `web-security/`, `mobile-security/`, `api-security/`, or `tools/` must have unit tests under `tests/`.
5. **Run Verification Before Opening a PR**:
   ```bash
   python -m unittest discover -s tests -v
   python mobile-security/static_manifest_audit.py mobile-security/android/AndroidManifest.security.xml
   python tools/secret_pattern_scanner.py .
   ```
