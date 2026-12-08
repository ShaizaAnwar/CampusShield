"""Cryptographically secure password reset token helpers."""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Tuple

from config import Config


class ResetTokenManager:
    """Generates and hashes single-use password reset tokens."""

    @staticmethod
    def generate_token() -> Tuple[str, str]:
        """Return (raw_urlsafe_token, sha256_hex_digest)."""
        raw_token = secrets.token_urlsafe(32)
        return raw_token, ResetTokenManager.hash_token(raw_token)

    @staticmethod
    def hash_token(raw_token: str) -> str:
        """Hash a raw reset token with SHA-256 for database storage."""
        return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()

    @staticmethod
    def get_expiry_utc(minutes: int = None) -> datetime:
        """Return UTC expiry datetime (default 15 minutes from now)."""
        ttl = minutes if minutes is not None else Config.PASSWORD_RESET_EXPIRY_MINUTES
        return datetime.now(timezone.utc) + timedelta(minutes=ttl)
