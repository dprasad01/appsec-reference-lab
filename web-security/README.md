# Web Application Security

Reference examples and checklists aligned with the **OWASP Top 10** for web applications.

## Files

- [owasp-top10-checklist.md](owasp-top10-checklist.md) — Quick review checklist for developers and security reviewers.
- [sql_injection_demo.py](sql_injection_demo.py) — Side-by-side comparison of string-interpolated SQL (vulnerable) vs. parameterized queries (secure) using an in-memory SQLite database.
- [xss_and_headers_demo.py](xss_and_headers_demo.py) — Safe HTML output escaping to prevent reflected/stored XSS, plus a baseline HTTP security response header builder (CSP, HSTS, X-Content-Type-Options, etc.).
- [csrf_token_demo.py](csrf_token_demo.py) — Cryptographically strong synchronizer CSRF token generation and constant-time validation using `secrets` and `hmac.compare_digest`.

## Run Demos

```bash
python web-security/sql_injection_demo.py
python web-security/xss_and_headers_demo.py
python web-security/csrf_token_demo.py
```
