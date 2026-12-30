"""Cross-Site Scripting (XSS) output escaping and HTTP security headers demo."""

from __future__ import annotations

import html


def vulnerable_render_greeting(display_name: str) -> str:
    """VULNERABLE anti-pattern — DO NOT USE in production code.

    Inserts untrusted text directly into HTML markup without escaping.
    """
    return f"<p>Welcome, {display_name}!</p>"


def secure_render_greeting(display_name: str) -> str:
    """SECURE implementation that context-escapes HTML special characters."""
    safe_name = html.escape(display_name, quote=True)
    return f"<p>Welcome, {safe_name}!</p>"


def build_security_headers(allow_framing: bool = False) -> dict[str, str]:
    """Return baseline defensive HTTP response headers for a web application."""
    frame_ancestors = "'self'" if allow_framing else "'none'"
    csp = "; ".join(
        [
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self'",
            "img-src 'self' data:",
            "object-src 'none'",
            "base-uri 'self'",
            f"frame-ancestors {frame_ancestors}",
        ]
    )
    return {
        "Content-Security-Policy": csp,
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN" if allow_framing else "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }


if __name__ == "__main__":
    sample_input = '<script>alert("xss")</script>'
    print("Vulnerable HTML:", vulnerable_render_greeting(sample_input))
    print("Escaped HTML:   ", secure_render_greeting(sample_input))
    print("Baseline headers:")
    for header, value in build_security_headers().items():
        print(f"  {header}: {value}")
