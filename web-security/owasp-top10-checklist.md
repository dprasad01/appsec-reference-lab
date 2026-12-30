# Web Application Security Checklist (OWASP Top 10)

Use this checklist during code review, design review, or pre-release security checks.

- [ ] **A01 Broken Access Control** — Deny by default; enforce authorization server-side on every request and object.
- [ ] **A02 Cryptographic Failures** — Enforce HTTPS/TLS everywhere, HSTS, strong password hashing (Argon2id/bcrypt/scrypt), and never hardcode secrets.
- [ ] **A03 Injection** — Use parameterized queries/prepared statements, avoid shell string concatenation, and validate untrusted inputs against strict schemas.
- [ ] **A04 Insecure Design** — Threat-model sensitive flows (password reset, checkout, file upload) and apply rate limiting and abuse controls.
- [ ] **A05 Security Misconfiguration** — Disable debug modes in production, strip unused endpoints/defaults, and send hardened HTTP security headers (`CSP`, `X-Content-Type-Options`, `Referrer-Policy`, `Frame-Ancestors`).
- [ ] **A06 Vulnerable and Outdated Components** — Maintain a lockfile/SBOM, enable automated dependency scanning, and patch critical CVEs promptly.
- [ ] **A07 Identification and Authentication Failures** — Support MFA, rotate session IDs on login, set `HttpOnly`, `Secure`, and `SameSite` flags on session cookies.
- [ ] **A08 Software and Data Integrity Failures** — Verify integrity of CI/CD artifacts and dependencies; avoid unsafe deserialization (`pickle`, `yaml.load`).
- [ ] **A09 Security Logging and Monitoring Failures** — Log authentication events, access control denials, and input validation anomalies without logging passwords, tokens, or PII.
- [ ] **A10 Server-Side Request Forgery (SSRF)** — Allowlist outbound destinations, block link-local/private metadata IP ranges, and disable unnecessary redirects.
