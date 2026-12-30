# AppSec Reference Lab

A practical, defensive cybersecurity sample repository covering **Web Application Security**, **Mobile Application Security**, and **API Security**. Designed as a clean, runnable portfolio repository aligned with OWASP standards.

> **Educational & Defensive Use Only:** All vulnerable patterns in this repository run exclusively against local, in-memory mock data to contrast insecure anti-patterns against hardened implementations.

## What's Inside

| Domain | Highlights | Standards Referenced |
| :--- | :--- | :--- |
| [web-security/](web-security/) | Parameterized SQL queries, XSS output encoding & CSP headers, CSRF token generation/verification, checklist | OWASP Top 10 (Web) |
| [mobile-security/](mobile-security/) | Hardened Android manifest & network security config, iOS ATS config, XML static manifest auditor, checklist | OWASP MASVS |
| [api-security/](api-security/) | BOLA/IDOR authorization checks, strict HS256 JWT validation, sliding-window rate limiter, OpenAPI 3.1 sample | OWASP API Security Top 10 |
| [security-vapt-my-introduction/](security-vapt-my-introduction/) | Light-themed portfolio & VAPT reference page (OWASP Top 10, SAST/DAST/VAPT, findings register & introduction) | AppSec / VAPT |
| [tools/](tools/) | Offline HTTP security header auditor and lightweight secret pattern scanner | Defense-in-depth / DevSecOps |
| [tests/](tests/) | Automated `unittest` suite verifying both vulnerable behaviors (in isolation) and secure controls | CI/CD verification |

## Repository Structure

```text
appsec-reference-lab/
├── .github/
│   ├── ISSUE_TEMPLATE/security-finding.md
│   └── workflows/ci.yml
├── api-security/
│   ├── README.md
│   ├── bola_access_control_demo.py
│   ├── jwt_validation_demo.py
│   ├── openapi-secure-sample.yaml
│   ├── owasp-api-top10-checklist.md
│   └── rate_limiter_demo.py
├── mobile-security/
│   ├── README.md
│   ├── masvs-checklist.md
│   ├── static_manifest_audit.py
│   ├── android/
│   │   ├── AndroidManifest.security.xml
│   │   └── network_security_config.xml
│   └── ios/
│       └── Info.security.plist
├── web-security/
│   ├── README.md
│   ├── csrf_token_demo.py
│   ├── owasp-top10-checklist.md
│   ├── sql_injection_demo.py
│   └── xss_and_headers_demo.py
├── tools/
│   ├── secret_pattern_scanner.py
│   └── security_header_auditor.py
├── tests/
│   ├── test_api_security.py
│   ├── test_mobile_security.py
│   ├── test_tools.py
│   └── test_web_security.py
├── CONTRIBUTING.md
├── LICENSE
├── SECURITY.md
└── requirements.txt
```

## Quick Start

Requires **Python 3.10+** (standard library only — no third-party installs needed).

```bash
# Run the full test suite
python -m unittest discover -s tests -v

# Audit the sample hardened AndroidManifest.xml
python mobile-security/static_manifest_audit.py mobile-security/android/AndroidManifest.security.xml

# Scan the repository for accidental hardcoded secrets
python tools/secret_pattern_scanner.py .

# Run individual demos
python web-security/sql_injection_demo.py
python web-security/xss_and_headers_demo.py
python web-security/csrf_token_demo.py
python api-security/bola_access_control_demo.py
python api-security/jwt_validation_demo.py
python api-security/rate_limiter_demo.py
```

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on adding new modules or checklists.
- See [SECURITY.md](SECURITY.md) for reporting vulnerabilities or unsafe examples.

## License

Released under the [MIT License](LICENSE).
