"""Shared security exception types for CampusShield.

These exceptions are intentionally safe to surface internally: messages never
contain key material, plaintext, or ciphertext bytes.
"""


class CryptoError(ValueError):
    """Raised when protected data cannot be encrypted, decrypted, or verified."""


class CryptoConfigurationError(CryptoError):
    """Raised when required encryption/integrity key configuration is missing."""


class IntegrityVerificationError(CryptoError):
    """Raised when an HMAC or authenticated-encryption tag does not verify."""
