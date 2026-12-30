# Mobile Application Security

Hardened configuration templates, checklists, and static audit scripts aligned with **OWASP MASVS** for Android and iOS applications.

## Files

- [masvs-checklist.md](masvs-checklist.md) — Review checklist mapped to OWASP MASVS v2 control groups.
- [android/AndroidManifest.security.xml](android/AndroidManifest.security.xml) — Sample hardened Android manifest (`allowBackup="false"`, `debuggable="false"`, `usesCleartextTraffic="false"`, explicit `android:exported`).
- [android/network_security_config.xml](android/network_security_config.xml) — Disables cleartext traffic and illustrates certificate pinning with backup pin placeholder.
- [ios/Info.security.plist](ios/Info.security.plist) — Hardened App Transport Security (ATS) configuration for iOS.
- [static_manifest_audit.py](static_manifest_audit.py) — Python CLI tool that inspects an `AndroidManifest.xml` file for common misconfigurations.

## Usage

```bash
python mobile-security/static_manifest_audit.py mobile-security/android/AndroidManifest.security.xml
```
