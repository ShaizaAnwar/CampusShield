"""HTTPS/TLS request handling and trusted-proxy support for CampusShield.

The application itself stays HTTP-friendly for local development. Production
deployments terminate TLS at a trusted reverse proxy, set ``FORCE_HTTPS=True``
and ``TRUST_PROXY=True``, and rely on ``ProxyFix`` to honour the forwarded
scheme. HSTS is emitted only on secure requests (see ``security.headers``), so a
misconfigured plain-HTTP local run never caches an HSTS policy.
"""

import logging

from flask import redirect, request
from werkzeug.middleware.proxy_fix import ProxyFix

logger = logging.getLogger(__name__)

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def init_https(app) -> None:
    """Wrap the WSGI app for trusted proxies and optionally force HTTPS."""
    if app.config.get("TRUST_PROXY"):
        try:
            count = int(app.config.get("TRUSTED_PROXY_COUNT", 1) or 1)
        except (TypeError, ValueError):
            count = 1
        count = max(0, min(count, 10))
        if count:
            app.wsgi_app = ProxyFix(
                app.wsgi_app,
                x_for=count,
                x_proto=count,
                x_host=count,
                x_port=count,
                x_prefix=0,
            )
            logger.info("Trusted proxy support enabled for %s proxy hop(s).", count)

    @app.before_request
    def enforce_https():
        if not app.config.get("FORCE_HTTPS"):
            return None
        if request.is_secure:
            return None
        if request.endpoint == "static" and app.config.get("DEBUG"):
            return None
        destination = request.url.replace("http://", "https://", 1)
        # 308 preserves the method and body for non-idempotent requests.
        return redirect(destination, code=301 if request.method in _SAFE_METHODS else 308)

    return app


__all__ = ["init_https"]
