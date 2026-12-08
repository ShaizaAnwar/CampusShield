"""HMAC-SHA256 record integrity for CampusShield.

Integrity digests are computed with a key that is dedicated to HMAC operations
(``INTEGRITY_KEY``) and is never reused for encryption. Verification uses
``hmac.compare_digest`` and binds a caller-supplied record context (for example
``complaint:CS-2026-0001``) so that digests cannot be moved between records.
"""

import hashlib
import hmac
import json
import logging
from datetime import date, datetime, timezone
from typing import Optional

from security.key_management import config_value, resolve_integrity_key

logger = logging.getLogger(__name__)

ALGORITHM = "HMAC-SHA256"
INTEGRITY_FIELD = "_integrity"


def _json_default(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def canonicalize(payload: dict) -> bytes:
    """Serialize a record deterministically for signing/verification."""
    if not isinstance(payload, dict):
        raise ValueError("Integrity payload must be a dictionary.")
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=_json_default,
    ).encode("utf-8")


def _unsigned_payload(payload: dict) -> dict:
    """Copy a record without its integrity envelope (and Mongo's opaque id)."""
    if not isinstance(payload, dict):
        raise ValueError("Integrity payload must be a dictionary.")
    unsigned = {key: value for key, value in payload.items() if key not in ("_id", INTEGRITY_FIELD)}
    return unsigned


class IntegrityManager:
    """Computes and verifies keyed HMAC-SHA256 digests over records."""

    def __init__(self, config=None, key: Optional[bytes] = None, key_id: str = "1"):
        self.config = config
        self._key = key
        self._key_id = str(key_id or "1")

    def _get_key(self):
        if self._key is not None:
            return self._key, self._key_id
        key, kid, _source = resolve_integrity_key(self.config)
        return key, kid

    def compute_hmac(self, payload: dict, context: str = "") -> str:
        """Compute HMAC-SHA256 over canonical JSON plus a record context."""
        key, _kid = self._get_key()
        message = (context or "").encode("utf-8") + b"\n" + canonicalize(_unsigned_payload(payload))
        return hmac.new(key, message, hashlib.sha256).hexdigest()

    def verify_hmac(
        self, payload: dict, expected_digest: str, context: str = ""
    ) -> bool:
        """Constant-time verification of a hex HMAC-SHA256 digest."""
        if not isinstance(expected_digest, str) or len(expected_digest) != 64:
            return False
        try:
            actual = self.compute_hmac(payload, context=context)
        except (TypeError, ValueError, UnicodeEncodeError):
            return False
        return hmac.compare_digest(actual, expected_digest.lower())

    def sign_record(self, payload: dict, context: str = "") -> dict:
        """Return an integrity envelope for storage alongside a record."""
        key, kid = self._get_key()
        digest = self.compute_hmac(payload, context=context)
        return {"alg": ALGORITHM, "kid": kid, "digest": digest}

    def verify_record(
        self, payload: dict, metadata, context: str = ""
    ) -> bool:
        """Verify an envelope or a bare digest string."""
        if isinstance(metadata, dict):
            if metadata.get("alg") not in (None, ALGORITHM):
                return False
            expected = metadata.get("digest")
        elif isinstance(metadata, str):
            expected = metadata
        else:
            return False
        return self.verify_hmac(payload, expected, context=context)


def validate_integrity_key(config=None, strict: bool = False) -> bool:
    """Resolve the integrity key, raising in strict mode when unavailable."""
    resolve_integrity_key(config, strict=strict)
    return True


__all__ = [
    "ALGORITHM",
    "INTEGRITY_FIELD",
    "IntegrityManager",
    "canonicalize",
]
