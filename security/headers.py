"""Central security response headers and Content Security Policy for CampusShield.

The CSP uses a per-request nonce for inline scripts. ``style-src`` allows
``unsafe-inline`` deliberately: the application uses Tailwind's browser build,
which compiles and injects style rules at runtime, and several templates use
inline style attributes for chart colours. This is the documented compatibility
requirement for the existing frontend.
"""

import secrets

from flask import g, request


def init_security_headers(app) -> None:
    """Register nonce generation, template access, and response header hooks."""

    @app.before_request
    def generate_csp_nonce():
        g.csp_nonce = secrets.token_urlsafe(16)

    @app.context_processor
    def inject_csp_nonce():
        return {"csp_nonce": getattr(g, "csp_nonce", "")}

    @app.after_request
    def apply_security_headers(response):
        nonce = getattr(g, "csp_nonce", "") or secrets.token_urlsafe(16)
        secure_request = request.is_secure

        csp_directives = [
            "default-src 'self'",
            f"script-src 'self' 'nonce-{nonce}'",
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
            "img-src 'self' data:",
            "font-src 'self' https://fonts.gstatic.com data:",
            "connect-src 'self' https://fonts.googleapis.com https://fonts.gstatic.com",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "frame-src 'none'",
            "manifest-src 'self'",
            "worker-src 'self'",
        ]

        response.headers["Content-Security-Policy"] = "; ".join(csp_directives)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), "
            "magnetometer=(), gyroscope=(), accelerometer=()"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

        # HSTS is only meaningful over HTTPS. Local HTTP development keeps working.
        if secure_request and app.config.get("HSTS_ENABLED", True):
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )

        return response
