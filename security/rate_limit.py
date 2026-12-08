"""
Flask-Limiter configuration using MongoDB storage when reachable.
"""

import logging

from flask import request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import Config
from database.connection import db_manager

logger = logging.getLogger(__name__)


def _resolve_limiter_storage() -> str:
    """Use MongoDB for persistent rate limiting in production when reachable.

    Local debug mode deliberately stays on in-memory storage so importing the
    application never contacts a remote Atlas cluster just to start up.
    """
    uri = Config.MONGODB_URI
    if uri and not Config.DEBUG and db_manager.is_connected():
        return uri
    if uri and not Config.DEBUG:
        logger.warning(
            "MongoDB Atlas is unreachable during Limiter initialization; using in-memory rate-limit storage."
        )
    return "memory://"


def login_account_key() -> str:
    """Account-scoped rate-limit key for login and password reset requests."""
    email = (request.form.get("email") or "").strip().lower()
    if email:
        return f"acct:{email}"
    return f"ip:{get_remote_address()}"


def mfa_account_key() -> str:
    """Account-scoped rate-limit key for pending MFA verification requests."""
    from flask import session

    pending_id = session.get("pending_mfa_user_id") or session.get("user_id")
    if pending_id:
        return f"mfa:{pending_id}"
    return f"ip:{get_remote_address()}"


limiter = Limiter(
    key_func=get_remote_address,
    storage_uri="memory://",
    strategy="fixed-window",
    swallow_errors=True,
)


def init_rate_limiter(app) -> None:
    """Bind Flask-Limiter to the app with MongoDB storage when available."""
    storage_uri = app.config.get("RATELIMIT_STORAGE_URI") or _resolve_limiter_storage()
    app.config["RATELIMIT_STORAGE_URI"] = storage_uri
    app.config["RATELIMIT_STRATEGY"] = "fixed-window"
    app.config["RATELIMIT_SWALLOW_ERRORS"] = True
    limiter.init_app(app)
