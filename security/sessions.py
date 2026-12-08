"""Session lifecycle and cookie hardening helpers for CampusShield."""

import secrets
import time

from flask import current_app, session

DEFAULT_ABSOLUTE_TIMEOUT = 8 * 60 * 60
DEFAULT_IDLE_TIMEOUT = 30 * 60


class SessionManager:
    """Manages authenticated, pending-MFA, and invalidated Flask sessions."""

    @staticmethod
    def configure_app_cookies(app) -> None:
        """Apply secure cookie configuration flags from Config."""
        app.config["SESSION_COOKIE_HTTPONLY"] = True
        app.config["SESSION_COOKIE_SAMESITE"] = (
            app.config.get("SESSION_COOKIE_SAMESITE") or "Lax"
        )
        app.config["SESSION_COOKIE_SECURE"] = bool(
            app.config.get("SESSION_COOKIE_SECURE", False)
        )
        app.config.setdefault("SESSION_COOKIE_NAME", "campusshield_session")
        app.config.setdefault("SESSION_COOKIE_PATH", "/")
        app.config.setdefault("SESSION_REFRESH_EACH_REQUEST", True)

    @staticmethod
    def _timeout(name: str, default: int) -> int:
        try:
            return int(current_app.config.get(name, default))
        except (RuntimeError, TypeError, ValueError):
            return default

    @classmethod
    def validate_authenticated_session(cls, session_data) -> bool:
        """Validate absolute/idle expiry and the unpredictable session token."""
        if session_data.get("mfa_verified") is not True:
            return False

        auth_token = session_data.get("auth_token")
        if not isinstance(auth_token, str) or len(auth_token) < 32:
            return False

        try:
            issued_at = int(session_data.get("issued_at", 0) or 0)
            last_seen = int(session_data.get("last_seen", issued_at) or 0)
        except (TypeError, ValueError):
            return False

        now = int(time.time())
        if issued_at <= 0 or now < issued_at:
            return False
        if now - issued_at > cls._timeout(
            "SESSION_ABSOLUTE_TIMEOUT_SECONDS", DEFAULT_ABSOLUTE_TIMEOUT
        ):
            return False
        if now - last_seen > cls._timeout(
            "SESSION_IDLE_TIMEOUT_SECONDS", DEFAULT_IDLE_TIMEOUT
        ):
            return False
        return True

    @staticmethod
    def touch_session(session_data) -> None:
        """Record recent activity for idle-timeout accounting."""
        session_data["last_seen"] = int(time.time())

    @staticmethod
    def start_pending_mfa_session(user: dict, remember: bool = False) -> None:
        """Store minimal pending MFA state; user cannot access portals until verified."""
        session.clear()
        session["pending_mfa_user_id"] = user["id"]
        session["pending_mfa_remember"] = bool(remember)
        session["mfa_verified"] = False

    @staticmethod
    def start_authenticated_session(user: dict, remember: bool = False) -> None:
        """Promote session to fully authenticated for the user's role."""
        now = int(time.time())
        session.clear()
        session["user_id"] = user["id"]
        session["full_name"] = user["full_name"]
        session["email"] = user["email"]
        session["role"] = user["role"]
        session["student_id"] = user.get("student_id", "")
        session["session_version"] = int(user.get("session_version", 1))
        session["mfa_verified"] = True
        session["auth_token"] = secrets.token_urlsafe(32)
        session["issued_at"] = now
        session["last_seen"] = now
        session["remember_me"] = bool(remember)
        session.permanent = bool(remember)

    @classmethod
    def rotate_authenticated_session(cls, user: dict) -> None:
        """Regenerate the session identifier/token after auth or privilege changes."""
        remember = bool(session.get("remember_me", False))
        cls.start_authenticated_session(user, remember=remember)

    @staticmethod
    def clear_session() -> None:
        """Clear all session state on logout or invalidation."""
        session.clear()
