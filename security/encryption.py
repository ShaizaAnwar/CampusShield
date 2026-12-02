"""
Field-level encryption interface for CampusShield.

PHASE 1 STATUS:
    Not implemented. Sensitive complaint fields are NOT encrypted in Phase 1.
"""


class EncryptionManager:
    """Placeholder contract for future AES-256-GCM field-level encryption."""

    def encrypt_text(self, plaintext: str, associated_data: str = "") -> dict:
        """
        Encrypt confidential complaint fields using AES-256-GCM.

        TODO (Phase 2):
            - Generate a unique 96-bit random nonce per encryption operation.
            - Encrypt plaintext with AESGCM(key) and bind reference_id as AAD.
            - Return ciphertext, nonce, and authentication tag metadata.
        """
        return {"ciphertext": plaintext, "encrypted": False}

    def decrypt_text(self, encrypted_payload: dict, associated_data: str = "") -> str:
        """
        Decrypt confidential complaint fields for authorized viewers.

        TODO (Phase 2):
            - Verify authorization before decrypting.
            - Decrypt AES-256-GCM payload and validate tag.
        """
        return encrypted_payload.get("ciphertext", "")
