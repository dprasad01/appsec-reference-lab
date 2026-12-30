# Mobile Application Security Checklist (OWASP MASVS)

- [ ] **MASVS-STORAGE** — Store tokens and sensitive data exclusively in Android Keystore / EncryptedSharedPreferences or iOS Keychain; disable cloud/auto backup for secrets; avoid logging sensitive values.
- [ ] **MASVS-CRYPTO** — Use platform cryptographic APIs with strong algorithms (AES-GCM, SHA-256+), never hardcode encryption keys or reuse IVs/nonces.
- [ ] **MASVS-AUTH** — Perform authentication and authorization server-side; bind biometric prompts to cryptographic keys (`CryptoObject` / Keychain ACL) rather than simple boolean checks.
- [ ] **MASVS-NETWORK** — Enforce TLS 1.2+ everywhere, disable cleartext HTTP (`usesCleartextTraffic="false"` / strict ATS), verify certificates, and apply pinning thoughtfully with backup pins and rotation.
- [ ] **MASVS-PLATFORM** — Set `android:exported="false"` on internal components; validate all deep links/app links and intent extras; harden WebViews (disable file access and unused JS interfaces).
- [ ] **MASVS-CODE** — Keep SDKs updated, disable debug flags and verbose logging in release builds, enable code shrinking/obfuscation (R8/ProGuard) where appropriate.
- [ ] **MASVS-RESILIENCE** — For high-risk apps (banking/fintech), layer runtime integrity checks (Play Integrity / DeviceCheck / App Attest) alongside server-side enforcement.
- [ ] **MASVS-PRIVACY** — Request minimal permissions at runtime, explain purpose clearly, and avoid embedding third-party trackers without consent.
