"""Encryption and integrity key management for CampusShield.

Keys are resolved exclusively from environment-backed configuration (loaded by
``config.py`` from ``.env`` or the process environment / secret manager). Keys
are never generated randomly at process start: when a local development key is
missing, it is derived deterministically from ``SECRET_KEY`` with HKDF so that
data encrypted in one local run remains readable in the next.

Production behaviour is fail-closed: when ``DEBUG``/``TESTING`` are both off and
no explicit key is configured, :func:`validate_crypto_configuration` raises
``CryptoConfigurationError`` instead of silently falling back.
"""

import base64
import binascii
import logging
from typing import Dict, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config import Config
from security.exceptions import CryptoConfigurationError

logger = logging.getLogger(__name__)

DATA_KEY_ATTR = "DATA_ENCRYPTION_KEY"
DATA_KID_ATTR = "DATA_ENCRYPTION_KEY_ID"
MFA_KEY_ATTR = "MFA_ENCRYPTION_KEY"
MFA_KID_ATTR = "MFA_ENCRYPTION_KEY_ID"
INTEGRITY_KEY_ATTR = "INTEGRITY_KEY"
INTEGRITY_KID_ATTR = "INTEGRITY_KEY_ID"

_DATA_SALT = b"campusshield-data-encryption-salt-v1"
_DATA_INFO = b"campusshield-aes256gcm-complaint-data-v1"
_MFA_SALT = b"campusshield-mfa-secret-salt-v1"
_MFA_INFO = b"campusshield-aes256gcm-mfa-v1"
_INTEGRITY_SALT = b"campusshield-integrity-salt-v1"
_INTEGRITY_INFO = b"campusshield-hmac-sha256-integrity-v1"

_warned = set()


def config_value(config, name: str, default=None):
    """Read a value from a Flask config mapping, a config class, or ``Config``."""
    if config is None:
        return getattr(Config, name, default)
    if isinstance(config, dict):
        return config.get(name, default)
    return getattr(config, name, default)


def decode_key_material(raw: Optional[str]) -> Optional[bytes]:
    """Decode a 32-byte key encoded as 64 hex characters or base64.

    Returns ``None`` when the value is not a valid 32-byte encoding. Arbitrary
    passphrases are handled by the caller (development fallback only).
    """
    value = (raw or "").strip()
    if not value:
        return None
    if len(value) == 64:
        try:
            key = bytes.fromhex(value)
            if len(key) == 32:
                return key
        except ValueError:
            pass
    try:
        padded = value + "=" * (-len(value) % 4)
        if len(padded) % 4:
            return None
        key = base64.urlsafe_b64decode(padded.encode("ascii"))
        if len(key) == 32:
            return key
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None
    return None


def derive_key(secret: str, salt: bytes, info: bytes) -> bytes:
    """Deterministically derive a 32-byte key with HKDF-SHA256."""
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)
    return hkdf.derive((secret or "").encode("utf-8"))


def resolve_key(
    config,
    attr: str,
    kid_attr: str,
    purpose: str,
    salt: bytes,
    info: bytes,
    strict: bool = False,
) -> Tuple[bytes, str, str]:
    """Resolve a configured 32-byte key.

    Returns ``(key_bytes, key_id, source)`` where source is ``"explicit"``,
    ``"passphrase"`` (non-strict development only), or ``"secret-derived"``
    (non-strict development only).
    """
    raw = (config_value(config, attr, "") or "").strip()
    kid = str(config_value(config, kid_attr, "1") or "1").strip() or "1"

    if raw:
        key = decode_key_material(raw)
        if key is not None:
            return key, kid, "explicit"
        if strict:
            raise CryptoConfigurationError(
                f"{attr} must be a 32-byte key encoded as 64 hex characters or base64."
            )
        if attr not in _warned:
            logger.warning(
                "%s is not a strict 32-byte encoding; deriving a deterministic "
                "development key with HKDF (%s).",
                attr,
                purpose,
            )
            _warned.add(attr)
        return derive_key(raw, salt, info), kid, "passphrase"

    if strict:
        raise CryptoConfigurationError(
            f"{attr} is not configured. Set a dedicated 32-byte key from the "
            "environment or secret manager before running in production."
        )
    if attr not in _warned:
        logger.warning(
            "%s is not set; deriving a deterministic development key from "
            "SECRET_KEY (never used for production, no per-restart randomness).",
            attr,
        )
        _warned.add(attr)
    secret = config_value(config, "SECRET_KEY", "") or ""
    return derive_key(secret, salt, info), kid, "secret-derived"


def resolve_data_key(config=None, strict: bool = False):
    """Resolve the dedicated complaint-data AES-256-GCM key."""
    return resolve_key(
        config, DATA_KEY_ATTR, DATA_KID_ATTR, "complaint data", _DATA_SALT, _DATA_INFO, strict
    )


def resolve_mfa_key(config=None, strict: bool = False):
    """Resolve the dedicated TOTP-secret AES-256-GCM key."""
    return resolve_key(
        config, MFA_KEY_ATTR, MFA_KID_ATTR, "MFA secrets", _MFA_SALT, _MFA_INFO, strict
    )


def resolve_integrity_key(config=None, strict: bool = False):
    """Resolve the dedicated HMAC-SHA256 integrity key."""
    return resolve_key(
        config,
        INTEGRITY_KEY_ATTR,
        INTEGRITY_KID_ATTR,
        "record integrity",
        _INTEGRITY_SALT,
        _INTEGRITY_INFO,
        strict,
    )


def _parse_optional_bool(value) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def validate_crypto_configuration(config=None, strict: Optional[bool] = None) -> Dict:
    """Validate key availability, encoding, separation, and version metadata.

    ``strict`` defaults to ``ENFORCE_CRYPTO_CONFIG`` when set, otherwise it is
    true only outside development/test mode. In strict mode any problem raises
    ``CryptoConfigurationError`` (fail-closed). In development the function
    returns a status dictionary so the application can keep running locally.
    """
    if strict is None:
        override = _parse_optional_bool(config_value(config, "ENFORCE_CRYPTO_CONFIG"))
        if override is not None:
            strict = override
        else:
            debug = bool(config_value(config, "DEBUG", True))
            testing = bool(config_value(config, "TESTING", False))
            strict = (not debug) and (not testing)

    status = {
        "ok": True,
        "strict": bool(strict),
        "errors": [],
        "keys": {},
    }

    resolvers = {
        "data": (DATA_KEY_ATTR, resolve_data_key),
        "mfa": (MFA_KEY_ATTR, resolve_mfa_key),
        "integrity": (INTEGRITY_KEY_ATTR, resolve_integrity_key),
    }

    resolved = {}
    for name, (attr, resolver) in resolvers.items():
        try:
            key, kid, source = resolver(config, strict=strict)
        except CryptoConfigurationError as exc:
            status["ok"] = False
            status["errors"].append(str(exc))
            continue
        resolved[name] = key
        status["keys"][name] = {"key_id": kid, "source": source, "attr": attr}

    if len(resolved) == len(resolvers):
        if len({bytes(value) for value in resolved.values()}) != len(resolved):
            status["ok"] = False
            status["errors"].append(
                "Encryption and integrity keys must be distinct; key reuse is not allowed."
            )

    if status["errors"] and strict:
        _emit_validation_event(
            "KEY_VALIDATION_FAILURE",
            "CRITICAL",
            f"Cryptographic key validation failed with {len(status['errors'])} configuration error(s).",
        )
        raise CryptoConfigurationError("; ".join(status["errors"]))

    return status


def _emit_validation_event(event_type: str, severity: str, summary: str) -> None:
    """Emit a metadata-only key/configuration event without creating an import cycle."""
    try:
        from security.events import security_logger

        security_logger.log(
            event_type,
            severity=severity,
            component="security.key_management",
            summary=summary,
            outcome="error" if severity in ("ERROR", "CRITICAL") else "warning",
        )
    except Exception:
        pass
