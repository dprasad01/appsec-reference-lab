"""CSRF synchronizer token generation and constant-time validation demo."""

from __future__ import annotations

import hmac
import secrets


def generate_csrf_token(num_bytes: int = 32) -> str:
    """Generate a URL-safe cryptographically secure CSRF token.

    Requires at least 16 bytes (128 bits) of entropy.
    """
    if num_bytes < 16:
        raise ValueError("CSRF token entropy must be at least 16 bytes.")
    return secrets.token_urlsafe(num_bytes)


def verify_csrf_token(expected_token: str | None, submitted_token: str | None) -> bool:
    """Validate a submitted CSRF token using constant-time comparison."""
    if not expected_token or not submitted_token:
        return False
    return hmac.compare_digest(expected_token.encode("utf-8"), submitted_token.encode("utf-8"))


if __name__ == "__main__":
    session_token = generate_csrf_token()
    print("Generated token length (chars):", len(session_token))
    print("Valid token accepted:          ", verify_csrf_token(session_token, session_token))
    print("Invalid token rejected:        ", verify_csrf_token(session_token, "invalid-token"))
    print("Missing token rejected:        ", verify_csrf_token(session_token, None))
