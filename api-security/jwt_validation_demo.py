"""Minimal pure-stdlib HS256 JWT creation and strict validation demo.

Production systems should use a well-maintained cryptographic library (e.g. PyJWT
or joserfc) with explicit algorithm allowlists and key rotation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any


class JWTValidationError(ValueError):
    """Raised when a JWT fails structural, signature, or claim verification."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def create_hs256_jwt(payload: dict[str, Any], secret: bytes) -> str:
    """Create a compact HS256-signed JWT."""
    if len(secret) < 32:
        raise ValueError("HS256 signing secret should be at least 32 bytes.")
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def verify_hs256_jwt(
    token: str,
    secret: bytes,
    *,
    expected_issuer: str,
    expected_audience: str,
    now: int | None = None,
    leeway_seconds: int = 30,
) -> dict[str, Any]:
    """Strictly validate an HS256 JWT: allowlist alg, verify HMAC, and check claims."""
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTValidationError("Token must have exactly three dot-separated segments.")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise JWTValidationError("Malformed base64url or JSON segment.") from exc

    # Explicitly enforce algorithm allowlist (prevents 'alg: none' and algorithm confusion)
    if header.get("alg") != "HS256" or header.get("typ") not in (None, "JWT"):
        raise JWTValidationError(f"Rejected JWT algorithm/type header: {header!r}")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise JWTValidationError("Invalid JWT signature.")

    current_time = int(time.time()) if now is None else now
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or current_time > exp + leeway_seconds:
        raise JWTValidationError("JWT is missing 'exp' or has expired.")

    nbf = payload.get("nbf")
    if nbf is not None and (not isinstance(nbf, (int, float)) or current_time < nbf - leeway_seconds):
        raise JWTValidationError("JWT is not yet valid ('nbf').")

    if payload.get("iss") != expected_issuer:
        raise JWTValidationError("JWT issuer mismatch.")

    if payload.get("aud") != expected_audience:
        raise JWTValidationError("JWT audience mismatch.")

    return payload


if __name__ == "__main__":
    demo_secret = secrets.token_bytes(32)
    now_ts = int(time.time())
    token = create_hs256_jwt(
        {
            "sub": "u-alice",
            "iss": "https://auth.example.com",
            "aud": "https://api.example.com",
            "iat": now_ts,
            "exp": now_ts + 300,
        },
        demo_secret,
    )
    claims = verify_hs256_jwt(
        token,
        demo_secret,
        expected_issuer="https://auth.example.com",
        expected_audience="https://api.example.com",
    )
    print("Valid token claims:", claims)
