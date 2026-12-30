"""Unit tests for api-security reference modules."""

from __future__ import annotations

import base64
import importlib.util
import json
import secrets
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(rel_path: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


bola = _load("api-security/bola_access_control_demo.py", "bola_access_control_demo")
jwt_demo = _load("api-security/jwt_validation_demo.py", "jwt_validation_demo")
rate_demo = _load("api-security/rate_limiter_demo.py", "rate_limiter_demo")


class ApiSecurityTests(unittest.TestCase):
    def test_bola_ownership_enforcement(self) -> None:
        alice = bola.User(user_id="u-alice", role="user")
        admin = bola.User(user_id="u-admin", role="admin")

        self.assertEqual(bola.secure_get_invoice(alice, "inv-100").owner_id, "u-alice")
        with self.assertRaises(PermissionError):
            bola.secure_get_invoice(alice, "inv-200")
        self.assertEqual(bola.secure_get_invoice(admin, "inv-200").owner_id, "u-bob")
        with self.assertRaises(LookupError):
            bola.secure_get_invoice(alice, "inv-999")

    def test_jwt_validation_checks(self) -> None:
        secret = secrets.token_bytes(32)
        base_claims = {
            "sub": "u-alice",
            "iss": "https://auth.example.com",
            "aud": "https://api.example.com",
            "exp": 1_000_300,
        }
        token = jwt_demo.create_hs256_jwt(base_claims, secret)
        verified = jwt_demo.verify_hs256_jwt(
            token,
            secret,
            expected_issuer="https://auth.example.com",
            expected_audience="https://api.example.com",
            now=1_000_100,
        )
        self.assertEqual(verified["sub"], "u-alice")

        # Expired token must fail
        with self.assertRaises(jwt_demo.JWTValidationError):
            jwt_demo.verify_hs256_jwt(
                token,
                secret,
                expected_issuer="https://auth.example.com",
                expected_audience="https://api.example.com",
                now=1_000_500,
            )

        # alg:none token must fail
        none_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        _, payload_b64, _ = token.split(".")
        with self.assertRaises(jwt_demo.JWTValidationError):
            jwt_demo.verify_hs256_jwt(
                f"{none_hdr}.{payload_b64}.",
                secret,
                expected_issuer="https://auth.example.com",
                expected_audience="https://api.example.com",
                now=1_000_100,
            )

        # Wrong audience must fail
        with self.assertRaises(jwt_demo.JWTValidationError):
            jwt_demo.verify_hs256_jwt(
                token,
                secret,
                expected_issuer="https://auth.example.com",
                expected_audience="https://other.example.com",
                now=1_000_100,
            )

    def test_sliding_window_rate_limiter(self) -> None:
        limiter = rate_demo.SlidingWindowRateLimiter(max_requests=2, window_seconds=10.0)
        self.assertTrue(limiter.check("k1", now=0.0).allowed)
        self.assertTrue(limiter.check("k1", now=1.0).allowed)
        blocked = limiter.check("k1", now=2.0)
        self.assertFalse(blocked.allowed)
        self.assertGreater(blocked.retry_after_seconds, 0.0)
        # Window advances past first request at t=0.0
        self.assertTrue(limiter.check("k1", now=10.1).allowed)


if __name__ == "__main__":
    unittest.main()
