"""
Password hashing and policy interface for CampusShield.

PHASE 1 STATUS:
    Not implemented. Placeholder only for Phase 2 security integration.
"""


class PasswordManager:
    """Placeholder contract for future password hashing (Argon2id / bcrypt)."""

    def hash_password(self, plain_password: str) -> str:
        """
        Hash a plaintext password with a strong memory-hard KDF.

        TODO (Phase 2):
            - Use Argon2id (argon2-cffi) with per-user cryptographic salt.
        """
        raise NotImplementedError("Password hashing is reserved for Phase 2.")

    def verify_password(self, plain_password: str, stored_hash: str) -> bool:
        """
        Verify a plaintext password against a stored password hash.

        TODO (Phase 2):
            - Verify using constant-time Argon2 verification.
            - Rehash transparently if cost parameters are upgraded.
        """
        raise NotImplementedError("Password verification is reserved for Phase 2.")
