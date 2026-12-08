# HTTPS / TLS Deployment Preparation

CampusShield keeps local HTTP development working while providing the controls
needed for HTTPS production deployment.

## Application controls

| Control | Location | Behaviour |
|---|---|---|
| Secure cookies | `Config.SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE=Lax` | Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` outside debug (or when `FORCE_HTTPS=True`) |
| HSTS | `security/headers.py` | `Strict-Transport-Security: max-age=31536000; includeSubDomains` is emitted **only** when `request.is_secure` and `HSTS_ENABLED=True` |
| HTTPS redirect | `security/https.py` | When `FORCE_HTTPS=True`, plain HTTP is redirected to HTTPS (301 for safe methods, 308 otherwise) |
| Trusted proxy | `security/https.py` | When `TRUST_PROXY=True`, `ProxyFix` trusts `TRUSTED_PROXY_COUNT` forwarded hops for scheme/host/port |
| Local compatibility | defaults | `DEBUG=True` keeps cookies non-Secure when configured, and `FORCE_HTTPS=False` never forces TLS locally |

## Production checklist

1. Terminate TLS at a trusted reverse proxy (nginx, cloud load balancer) with
   TLS 1.2+ and modern ciphers.
2. Set `FORCE_HTTPS=True`, `TRUST_PROXY=True`, `TRUSTED_PROXY_COUNT=<hops>`, and
   `SESSION_COOKIE_SECURE=True`.
3. Ensure the proxy overwrites (not appends to) `X-Forwarded-Proto` from
   untrusted clients. Do not enable `TRUST_PROXY` without a trusted proxy,
   because clients could spoof the scheme header.
4. Add HSTS only after the site is fully HTTPS; HSTS is cached by browsers.
5. Redirect `http://` to `https://` at the edge as well as in the application.
6. Disable `FLASK_DEBUG` (`FLASK_DEBUG=False`) in production.
7. Keep `HSTS_ENABLED=True` once HTTPS is confirmed.

## Tests

`tests/test_section5_security.py` verifies:

- HSTS is absent on plain HTTP and present on secure requests;
- redirects occur only when `FORCE_HTTPS` is enabled;
- secure-cookie flags are set;
- `ProxyFix` honours a trusted `X-Forwarded-Proto: https` request;
- local HTTP requests still succeed with default settings.
