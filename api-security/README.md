# API Security

Defensive patterns, checklists, and OpenAPI design guidance aligned with the **OWASP API Security Top 10 (2023)**.

## Files

- [owasp-api-top10-checklist.md](owasp-api-top10-checklist.md) — API design & code review checklist.
- [bola_access_control_demo.py](bola_access_control_demo.py) — Demonstrates Broken Object Level Authorization (BOLA / IDOR) vs. strict ownership and role checks.
- [jwt_validation_demo.py](jwt_validation_demo.py) — Pure-stdlib HS256 JWT signing and strict verification rejecting `alg: none`, tampered signatures, expired tokens, and mismatched issuer/audience.
- [rate_limiter_demo.py](rate_limiter_demo.py) — Thread-safe sliding-window rate limiter returning remaining quota and retry-after seconds.
- [openapi-secure-sample.yaml](openapi-secure-sample.yaml) — Hardened OpenAPI 3.1 contract with bearer auth, scopes, strict schemas, error responses, and rate-limit headers.

## Run Demos

```bash
python api-security/bola_access_control_demo.py
python api-security/jwt_validation_demo.py
python api-security/rate_limiter_demo.py
```
