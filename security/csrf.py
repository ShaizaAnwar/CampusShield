"""Session-based CSRF protection for CampusShield.

Tokens are generated per session with a CSPRNG, compared in constant time, and
validated centrally for every state-changing request. AJAX clients may send the
token in the ``X-CSRFToken`` header; regular forms use the ``csrf_token`` field.
"""

import hmac
import secrets
from typing import Optional

from flask import current_app, jsonify, render_template, request, session
from markupsafe import Markup, escape

from security.events import security_logger

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
SESSION_KEY = "csrf_token"
FIELD_NAME = "csrf_token"
HEADER_NAMES = ("X-CSRFToken", "X-CSRF-Token", "X-CSRF-TOKEN")


class CSRFError(Exception):
    """Raised when a state-changing request fails CSRF validation."""


def get_csrf_token() -> str:
    """Return the current session CSRF token, creating one when needed."""
    token = session.get(SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[SESSION_KEY] = token
    return token


def csrf_input() -> Markup:
    """Render a hidden form field containing the session CSRF token."""
    token = escape(get_csrf_token())
    return Markup(
        f'<input type="hidden" name="{FIELD_NAME}" value="{token}">'
    )


def _submitted_token() -> Optional[str]:
    """Read a CSRF token from the form body or an accepted AJAX header."""
    token = request.form.get(FIELD_NAME)
    if token:
        return token
    for header in HEADER_NAMES:
        token = request.headers.get(header)
        if token:
            return token
    return None


def _csrf_protect() -> None:
    """Validate CSRF tokens on all unsafe HTTP methods."""
    if not current_app.config.get("CSRF_ENABLED", True):
        return
    if request.method in SAFE_METHODS:
        return
    if request.endpoint == "static":
        return

    expected = session.get(SESSION_KEY)
    provided = _submitted_token()

    if not expected or not provided:
        raise CSRFError("Your security token is missing. Please reload the page and try again.")
    if not hmac.compare_digest(str(expected), str(provided)):
        raise CSRFError("Your security token is invalid or has expired. Please reload the page and try again.")


def init_csrf(app) -> None:
    """Register CSRF globals, validation hook, and safe error handler."""
    app.jinja_env.globals["csrf_token"] = get_csrf_token
    app.jinja_env.globals["csrf_input"] = csrf_input
    app.before_request(_csrf_protect)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        message = str(error)
        security_logger.log(
            "CSRF_REJECTED",
            severity="WARNING",
            component="security.csrf",
            summary=f"CSRF validation failed on {request.method} {request.path}",
            actor_reference=session.get("user_id", "") or "",
            outcome="blocked",
        )
        wants_json = (
            request.is_json
            or request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or request.accept_mimetypes.best == "application/json"
        )
        if wants_json:
            return jsonify({"error": "csrf_validation_failed", "message": message}), 400
        return render_template("csrf_error.html", message=message), 400
