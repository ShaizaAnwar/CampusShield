"""AES-256-GCM authenticated encryption for CampusShield data at rest.

Two logical managers share one audited implementation:

* :class:`EncryptionManager` protects TOTP MFA secrets (version 1 payloads).
* :class:`DataEncryptionManager` protects confidential complaint narratives and
  backup payloads (version 2 payloads with an explicit key id).

Every encryption call uses a fresh 96-bit random nonce, binds caller-supplied
associated data (AAD), and relies on AES-GCM tag verification. Tampered or
malformed payloads raise :class:`CryptoError` and never return partial plaintext.
"""

import base64
import binascii
import os
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from security.exceptions import CryptoError
from security.key_management import (
    config_value,
    resolve_data_key,
    resolve_mfa_key,
)

ALGORITHM = "AES-256-GCM"
PAYLOAD_VERSION = 2
NONCE_BYTES = 12


def _cfg_key(config, resolver):
    """Resolve a key using a Flask config mapping, config class, or ``Config``."""
    key, kid, _source = resolver(config)
    return key, kid


def _resolve_aes_key(config=None) -> bytes:
    """Resolve the dedicated MFA AES-256 key (kept for backwards compatibility)."""
    key, _kid = _cfg_key(config, resolve_mfa_key)
    return key


def _resolve_data_aes_key(config=None):
    return _cfg_key(config, resolve_data_key)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise CryptoError(f"Encrypted payload field '{field_name}' is missing or invalid.")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise CryptoError(
            f"Encrypted payload field '{field_name}' is not valid base64."
        ) from exc


def is_encrypted_payload(value) -> bool:
    """Return whether ``value`` is a recognizable AES-GCM envelope."""
    return (
        isinstance(value, dict)
        and value.get("alg") == ALGORITHM
        and isinstance(value.get("nonce"), str)
        and isinstance(value.get("ciphertext"), str)
    )


def _validate_envelope(payload: dict) -> None:
    if not isinstance(payload, dict):
        raise CryptoError("Encrypted payload is missing or invalid.")
    if payload.get("alg") != ALGORITHM:
        raise CryptoError("Encrypted payload uses an unsupported algorithm.")
    version = payload.get("v")
    if version not in (1, 2):
        raise CryptoError("Encrypted payload uses an unsupported version.")
    if version >= 2 and not isinstance(payload.get("kid"), str):
        raise CryptoError("Encrypted payload is missing a key version identifier.")


class EncryptionManager:
    """AES-256-GCM field encryption for MFA secrets (version 1 payloads)."""

    def __init__(self, config=None):
        self.config = config

    def encrypt_text(self, plaintext: str, associated_data: str = "") -> dict:
        """Encrypt plaintext with a unique 96-bit random nonce and optional AAD."""
        if plaintext is None:
            raise ValueError("Plaintext cannot be None.")
        if not isinstance(plaintext, str):
            raise ValueError("Plaintext must be a string.")
        key = _resolve_aes_key(self.config)
        nonce = os.urandom(NONCE_BYTES)
        aad = associated_data.encode("utf-8") if associated_data else None
        ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        return {
            "v": 1,
            "alg": ALGORITHM,
            "nonce": _b64(nonce),
            "ciphertext": _b64(ciphertext),
        }

    def decrypt_text(
        self, encrypted_payload: Optional[dict], associated_data: str = ""
    ) -> str:
        """Decrypt an AES-256-GCM payload and verify its authentication tag."""
        if not is_encrypted_payload(encrypted_payload):
            raise CryptoError("Encrypted payload is missing or invalid.")
        _validate_envelope(encrypted_payload)
        key = _resolve_aes_key(self.config)
        nonce = _unb64(encrypted_payload.get("nonce"), "nonce")
        ciphertext = _unb64(encrypted_payload.get("ciphertext"), "ciphertext")
        if len(nonce) != NONCE_BYTES:
            raise CryptoError("Encrypted payload nonce length is invalid.")
        if len(ciphertext) < 16:
            raise CryptoError("Encrypted payload ciphertext is too short.")
        aad = associated_data.encode("utf-8") if associated_data else None
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise CryptoError(
                "Unable to decrypt protected data (authentication tag verification failed)."
            ) from exc
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CryptoError("Decrypted payload is not valid UTF-8.") from exc


class DataEncryptionManager:
    """AES-256-GCM encryption for confidential application data.

    Version 2 envelopes include the key id (``kid``) so stored records remain
    decryptable during a controlled key-version migration. The current code
    never rotates keys automatically.
    """

    def __init__(self, config=None, key: Optional[bytes] = None, key_id: str = "1"):
        self.config = config
        self._key = key
        self._key_id = str(key_id or "1")

    def _get_key(self):
        if self._key is not None:
            return self._key, self._key_id
        key, kid = _resolve_data_aes_key(self.config)
        return key, kid

    def encrypt(self, plaintext: str, associated_data: str = "") -> dict:
        """Encrypt text with a unique nonce, AAD binding, and key version."""
        if not isinstance(plaintext, str):
            raise CryptoError("Plaintext must be a string.")
        key, kid = self._get_key()
        nonce = os.urandom(NONCE_BYTES)
        aad = associated_data.encode("utf-8") if associated_data else None
        ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        return {
            "v": PAYLOAD_VERSION,
            "alg": ALGORITHM,
            "kid": kid,
            "nonce": _b64(nonce),
            "ciphertext": _b64(ciphertext),
        }

    # Alias with a name that mirrors the MFA manager for readability at call sites.
    encrypt_text = encrypt

    def decrypt(self, payload: Optional[dict], associated_data: str = "") -> str:
        """Verify the GCM tag and decrypt; reject malformed or tampered payloads."""
        if not is_encrypted_payload(payload):
            raise CryptoError("Encrypted payload is missing or invalid.")
        _validate_envelope(payload)
        key, _kid = self._get_key()
        nonce = _unb64(payload.get("nonce"), "nonce")
        ciphertext = _unb64(payload.get("ciphertext"), "ciphertext")
        if len(nonce) != NONCE_BYTES:
            raise CryptoError("Encrypted payload nonce length is invalid.")
        if len(ciphertext) < 16:
            raise CryptoError("Encrypted payload ciphertext is too short.")
        aad = associated_data.encode("utf-8") if associated_data else None
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise CryptoError(
                "Unable to decrypt protected data (authentication tag verification failed)."
            ) from exc
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CryptoError("Decrypted payload is not valid UTF-8.") from exc

    decrypt_text = decrypt


__all__ = [
    "ALGORITHM",
    "DataEncryptionManager",
    "EncryptionManager",
    "config_value",
    "is_encrypted_payload",
]
