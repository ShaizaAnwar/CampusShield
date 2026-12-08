"""Service-boundary encryption and integrity for confidential complaint data.

Only free-text confidential fields are encrypted. Searchable metadata such as
the reference number, category, subject, status, and timestamps remains in
plaintext so the existing dashboards, filters, and subject search keep working.

Stored documents use this shape::

    "description": {"v": 2, "alg": "AES-256-GCM", "kid": "1", ...}
    "_integrity": {"alg": "HMAC-SHA256", "kid": "1", "digest": "..."}

Reads pass through legacy plaintext records (created before this control was
introduced) and only verify integrity when a digest is present. Any failed
verification or decryption blanks the affected confidential fields and records
a structured security event instead of returning unauthenticated data.
"""

import copy
from typing import Dict, Tuple

from security.encryption import DataEncryptionManager, is_encrypted_payload
from security.events import security_logger
from security.integrity import INTEGRITY_FIELD, IntegrityManager

SENSITIVE_TEXT_FIELDS = ("description", "additional_info", "decision")
SENSITIVE_LIST_FIELDS = {
    "internal_notes": "note",
    "student_updates": "message",
}
SECURITY_STATUS_FIELD = "_security_status"


def _context(document: dict) -> str:
    reference = document.get("reference_number")
    if not reference:
        raw_id = document.get("_id")
        reference = str(raw_id) if raw_id is not None else "unknown"
    return f"complaint:{reference}"


def _field_context(document: dict, field: str) -> str:
    return f"{_context(document)}:{field}"


class ComplaintCrypto:
    """Encrypts, decrypts, signs, and verifies complaint documents."""

    def __init__(self, config=None, encryption=None, integrity=None):
        self.encryption = encryption or DataEncryptionManager(config=config)
        self.integrity = integrity or IntegrityManager(config=config)

    # ------------------------------------------------------------------
    # Write path
    # ------------------------------------------------------------------
    def encrypt_document(self, document: dict) -> dict:
        """Return a copy with confidential free-text fields encrypted."""
        if not isinstance(document, dict):
            raise ValueError("Complaint document must be a dictionary.")
        encrypted = dict(document)
        reference_doc = {"reference_number": document.get("reference_number")}

        for field in SENSITIVE_TEXT_FIELDS:
            value = encrypted.get(field)
            if isinstance(value, str) and value:
                encrypted[field] = self.encryption.encrypt(
                    value, associated_data=_field_context(reference_doc, field)
                )

        for list_field, text_key in SENSITIVE_LIST_FIELDS.items():
            entries = encrypted.get(list_field)
            if not isinstance(entries, list):
                continue
            secured_entries = []
            for entry in entries:
                if isinstance(entry, dict):
                    secured = dict(entry)
                    text = secured.get(text_key)
                    if isinstance(text, str) and text:
                        secured[text_key] = self.encryption.encrypt(
                            text,
                            associated_data=_field_context(
                                reference_doc, f"{list_field}:{text_key}"
                            ),
                        )
                    secured_entries.append(secured)
                else:
                    secured_entries.append(entry)
            encrypted[list_field] = secured_entries

        return encrypted

    def sign_document(self, document: dict) -> dict:
        """Attach an HMAC-SHA256 integrity envelope to a stored document."""
        signed = {key: value for key, value in document.items() if key != INTEGRITY_FIELD}
        signed[INTEGRITY_FIELD] = self.integrity.sign_record(
            signed, context=_context(document)
        )
        return signed

    def prepare_for_storage(self, document: dict) -> dict:
        """Encrypt confidential fields, then sign the stored representation."""
        try:
            encrypted = self.encrypt_document(document)
        except Exception:
            security_logger.log(
                "ENCRYPTION_FAILURE",
                severity="ERROR",
                component="security.field_crypto",
                summary="Complaint encryption failed; the write was aborted.",
                actor_reference=str(document.get("reference_number", "")) if isinstance(document, dict) else "",
                outcome="error",
            )
            raise
        return self.sign_document(encrypted)

    def encrypt_list_entry(
        self, reference_document: dict, list_field: str, entry: dict
    ) -> dict:
        """Encrypt the text value of a single note/update entry before ``$push``."""
        text_key = SENSITIVE_LIST_FIELDS.get(list_field)
        if not text_key or not isinstance(entry, dict):
            return entry
        secured = dict(entry)
        text = secured.get(text_key)
        if isinstance(text, str) and text:
            secured[text_key] = self.encryption.encrypt(
                text,
                associated_data=_field_context(
                    reference_document, f"{list_field}:{text_key}"
                ),
            )
        return secured

    def integrity_for_stored(self, stored_document: dict) -> dict:
        """Compute fresh integrity metadata for an already-encrypted document."""
        clean = {
            key: value
            for key, value in stored_document.items()
            if key not in ("_id", INTEGRITY_FIELD)
        }
        return self.integrity.sign_record(clean, context=_context(stored_document))

    # ------------------------------------------------------------------
    # Read path
    # ------------------------------------------------------------------
    def _blank_sensitive(self, document: dict) -> None:
        for field in SENSITIVE_TEXT_FIELDS:
            if field in document:
                document[field] = ""
        for list_field in SENSITIVE_LIST_FIELDS:
            if list_field in document:
                document[list_field] = []

    def decrypt_document(self, document: dict) -> Tuple[dict, bool]:
        """Return ``(plaintext_document, integrity_ok)``.

        Legacy plaintext records (no ``_integrity`` and no envelopes) are
        returned unchanged. Tampering or decryption failure blanks confidential
        fields and emits a metadata-only security event.
        """
        if not isinstance(document, dict):
            raise ValueError("Complaint document must be a dictionary.")
        working = copy.deepcopy(document)
        reference_doc = {"reference_number": working.get("reference_number")}
        integrity_ok = True

        metadata = working.get(INTEGRITY_FIELD)
        if metadata is not None:
            try:
                integrity_ok = self.integrity.verify_record(
                    working, metadata, context=_context(working)
                )
            except Exception:
                integrity_ok = False
            if not integrity_ok:
                security_logger.log(
                    "INTEGRITY_FAILURE",
                    severity="CRITICAL",
                    component="security.field_crypto",
                    summary="Complaint integrity verification failed; confidential fields withheld.",
                    actor_reference=str(working.get("reference_number", "")),
                    outcome="blocked",
                )
                self._blank_sensitive(working)
                working.pop(INTEGRITY_FIELD, None)
                working[SECURITY_STATUS_FIELD] = "integrity_failed"
                return working, False

        decryption_ok = True
        for field in SENSITIVE_TEXT_FIELDS:
            value = working.get(field)
            if is_encrypted_payload(value):
                try:
                    working[field] = self.encryption.decrypt(
                        value, associated_data=_field_context(reference_doc, field)
                    )
                except Exception:
                    decryption_ok = False
                    working[field] = ""
                    self._log_decryption_failure(working, field)

        for list_field, text_key in SENSITIVE_LIST_FIELDS.items():
            entries = working.get(list_field)
            if not isinstance(entries, list):
                continue
            decrypted_entries = []
            for entry in entries:
                if isinstance(entry, dict):
                    secured = dict(entry)
                    text = secured.get(text_key)
                    if is_encrypted_payload(text):
                        try:
                            secured[text_key] = self.encryption.decrypt(
                                text,
                                associated_data=_field_context(
                                    reference_doc, f"{list_field}:{text_key}"
                                ),
                            )
                        except Exception:
                            decryption_ok = False
                            secured[text_key] = ""
                            self._log_decryption_failure(
                                working, f"{list_field}.{text_key}"
                            )
                    decrypted_entries.append(secured)
                else:
                    decrypted_entries.append(entry)
            working[list_field] = decrypted_entries

        working.pop(INTEGRITY_FIELD, None)
        working[SECURITY_STATUS_FIELD] = "ok" if decryption_ok else "decryption_failed"
        return working, integrity_ok and decryption_ok

    def _log_decryption_failure(self, document: dict, field: str) -> None:
        security_logger.log(
            "DECRYPTION_FAILURE",
            severity="ERROR",
            component="security.field_crypto",
            summary=f"Protected field '{field}' could not be decrypted; value withheld.",
            actor_reference=str(document.get("reference_number", "")),
            outcome="blocked",
        )


complaint_crypto = ComplaintCrypto()


__all__ = [
    "ComplaintCrypto",
    "SECURITY_STATUS_FIELD",
    "SENSITIVE_LIST_FIELDS",
    "SENSITIVE_TEXT_FIELDS",
    "complaint_crypto",
]
