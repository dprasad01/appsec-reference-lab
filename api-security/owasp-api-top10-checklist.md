# API Security Checklist (OWASP API Top 10 — 2023)

- [ ] **API1 Broken Object Level Authorization (BOLA)** — Verify caller ownership/tenant scope on every object ID lookup (path, query, or body).
- [ ] **API2 Broken Authentication** — Enforce strict token validation (algorithm allowlist, signature, `exp`, `iss`, `aud`), short TTLs, and revocation.
- [ ] **API3 Broken Object Property Level Authorization** — Allowlist writable fields (prevent mass assignment) and filter response fields per role.
- [ ] **API4 Unrestricted Resource Consumption** — Enforce rate limits, pagination caps, request body size limits, and timeouts.
- [ ] **API5 Broken Function Level Authorization (BFLA)** — Protect administrative/privileged endpoints with explicit server-side role/scope policies.
- [ ] **API6 Unrestricted Access to Sensitive Business Flows** — Add anti-automation, velocity limits, and step-up checks on sensitive flows (signups, coupons, transfers).
- [ ] **API7 Server Side Request Forgery (SSRF)** — Validate/allowlist URLs fetched server-side; block internal/metadata subnets.
- [ ] **API8 Security Misconfiguration** — Restrict CORS origins, disable stack traces/debug endpoints, and require HTTPS everywhere.
- [ ] **API9 Improper Inventory Management** — Maintain an up-to-date OpenAPI spec, version APIs explicitly, and retire deprecated/shadow endpoints.
- [ ] **API10 Unsafe Consumption of APIs** — Treat third-party API responses as untrusted input; validate schemas and apply circuit breakers/timeouts.
