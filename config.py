"""Application configuration for CampusShield."""

import os
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


class Config:
    """Configuration loaded from environment variables."""

    APP_NAME = "CampusShield"
    APP_SUBTITLE = "Confidential University Complaint & Incident Reporting System"

    SECRET_KEY = os.environ.get("SECRET_KEY", "campusshield-local-dev-session-key")
    DEBUG = os.environ.get("FLASK_DEBUG", "True").lower() in ("true", "1", "yes")
    PORT = int(os.environ.get("FLASK_PORT", 5000))

    BASE_DIR = BASE_DIR
    TEMPLATE_FOLDER = os.path.join(BASE_DIR, "frontend", "templates")
    STATIC_FOLDER = os.path.join(BASE_DIR, "frontend", "static")

    # MongoDB Atlas settings
    MONGODB_URI = os.environ.get("MONGODB_URI", "").strip()
    DATABASE_NAME = os.environ.get("DATABASE_NAME", "campusshield").strip() or "campusshield"

    # Authentication & Session Security
    MFA_ENCRYPTION_KEY = os.environ.get("MFA_ENCRYPTION_KEY", "").strip()
    MFA_ISSUER_NAME = os.environ.get("MFA_ISSUER_NAME", "CampusShield").strip()
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    SESSION_ABSOLUTE_TIMEOUT_SECONDS = int(
        os.environ.get("SESSION_ABSOLUTE_TIMEOUT_SECONDS", 8 * 60 * 60)
    )
    SESSION_IDLE_TIMEOUT_SECONDS = int(
        os.environ.get("SESSION_IDLE_TIMEOUT_SECONDS", 30 * 60)
    )
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    # Secure cookies default to on outside local debug mode. Set the environment
    # variable explicitly to override (for example when testing over plain HTTP).
    SESSION_COOKIE_SECURE = os.environ.get(
        "SESSION_COOKIE_SECURE", "False" if DEBUG else "True"
    ).lower() in ("true", "1", "yes")

    # Reject oversized request bodies before they reach validation or persistence.
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 2 * 1024 * 1024))

    # Password Reset & Lockout Policy
    PASSWORD_RESET_EXPIRY_MINUTES = int(os.environ.get("PASSWORD_RESET_EXPIRY_MINUTES", 15))
    LOCKOUT_MAX_ATTEMPTS = int(os.environ.get("LOCKOUT_MAX_ATTEMPTS", 5))
    LOCKOUT_BASE_MINUTES = int(os.environ.get("LOCKOUT_BASE_MINUTES", 5))
    LOCKOUT_MAX_MINUTES = int(os.environ.get("LOCKOUT_MAX_MINUTES", 30))

    # Optional SMTP for Password Reset Emails
    SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
    SMTP_PORT = int(os.environ.get("SMTP_PORT", 587))
    SMTP_USER = os.environ.get("SMTP_USER", "").strip()
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "").strip()
    SMTP_FROM = os.environ.get("SMTP_FROM", "no-reply@campusshield.edu").strip()

    # Rate Limiter defaults
    RATELIMIT_HEADERS_ENABLED = True

    # Web application security (CSRF, CSP, HSTS)
    CSRF_ENABLED = os.environ.get("CSRF_ENABLED", "True").lower() in ("true", "1", "yes")
    HSTS_ENABLED = os.environ.get("HSTS_ENABLED", "True").lower() in ("true", "1", "yes")

    # ------------------------------------------------------------------
    # Section 4: encryption, integrity, and backup key management
    # ------------------------------------------------------------------
    # Dedicated keys. Never reuse one key for more than one purpose.
    # Values must be 32-byte keys encoded as 64 hex characters or base64.
    DATA_ENCRYPTION_KEY = os.environ.get("DATA_ENCRYPTION_KEY", "").strip()
    DATA_ENCRYPTION_KEY_ID = os.environ.get("DATA_ENCRYPTION_KEY_ID", "1").strip() or "1"
    INTEGRITY_KEY = os.environ.get("INTEGRITY_KEY", "").strip()
    INTEGRITY_KEY_ID = os.environ.get("INTEGRITY_KEY_ID", "1").strip() or "1"
    MFA_ENCRYPTION_KEY_ID = os.environ.get("MFA_ENCRYPTION_KEY_ID", "1").strip() or "1"

    # None means "derive from DEBUG/TESTING". Set True to fail closed in local
    # environments as well, or False to force development fallbacks.
    _enforce = os.environ.get("ENFORCE_CRYPTO_CONFIG", "").strip().lower()
    ENFORCE_CRYPTO_CONFIG = (
        None if not _enforce else _enforce in ("true", "1", "yes", "on")
    )

    # Local-only backup directory (never point this at MongoDB Atlas).
    BACKUP_DIR = os.environ.get(
        "BACKUP_DIR", os.path.join(BASE_DIR, "backups")
    ).strip() or os.path.join(BASE_DIR, "backups")

    # ------------------------------------------------------------------
    # Section 5: HTTPS/TLS deployment and structured security event logging
    # ------------------------------------------------------------------
    # HTTP remains usable locally by default. Production deployments set
    # FORCE_HTTPS=True behind a trusted TLS-terminating proxy.
    FORCE_HTTPS = os.environ.get("FORCE_HTTPS", "False").lower() in ("true", "1", "yes")
    TRUST_PROXY = os.environ.get("TRUST_PROXY", "False").lower() in ("true", "1", "yes")
    TRUSTED_PROXY_COUNT = int(os.environ.get("TRUSTED_PROXY_COUNT", 1))
    SESSION_COOKIE_SECURE = SESSION_COOKIE_SECURE or FORCE_HTTPS

    SECURITY_EVENT_LOG_PATH = os.environ.get(
        "SECURITY_EVENT_LOG_PATH", os.path.join(BASE_DIR, "logs", "security_events.log")
    ).strip() or os.path.join(BASE_DIR, "logs", "security_events.log")
