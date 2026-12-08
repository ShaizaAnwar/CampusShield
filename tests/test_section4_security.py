"""Section 4 verification: encryption, integrity, backup, and key management.

Uses isolated in-memory/dummy data only. No MongoDB Atlas connection is made and
no production backup or key material is touched.
"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from database.connection import db_manager
from database.models.complaint_model import build_complaint_document
from database.repositories.complaint_repository import ComplaintRepository
from security.backup import BackupError, BackupManager
from security.encryption import DataEncryptionManager, is_encrypted_payload
from security.events import SecurityEventLogger
from security.exceptions import CryptoConfigurationError, CryptoError
from security.field_crypto import ComplaintCrypto
from security.integrity import IntegrityManager
from security.key_management import (
    decode_key_material,
    resolve_data_key,
    resolve_integrity_key,
    validate_crypto_configuration,
)

sys.path.insert(0, os.path.dirname(__file__))
from test_security_auth import IsolatedConfig, MemoryStore  # noqa: E402

DATA_KEY_HEX = bytes(range(32)).hex()
INTEGRITY_KEY_HEX = bytes(range(32, 64)).hex()
MFA_KEY_HEX = bytes(range(64, 96)).hex()

SECURE_CONFIG = {
    "DATA_ENCRYPTION_KEY": DATA_KEY_HEX,
    "DATA_ENCRYPTION_KEY_ID": "data-v1",
    "INTEGRITY_KEY": INTEGRITY_KEY_HEX,
    "INTEGRITY_KEY_ID": "integrity-v1",
    "MFA_ENCRYPTION_KEY": MFA_KEY_HEX,
    "MFA_ENCRYPTION_KEY_ID": "mfa-v1",
    "SECRET_KEY": "section4-isolated-secret-key-material",
    "DEBUG": False,
    "TESTING": True,
}


def _temp_logger(directory):
    return SecurityEventLogger(
        path=os.path.join(directory, "security_events.log"), persist_db=False
    )


class EncryptionTests(unittest.TestCase):
    """Mechanism 16: AES-256-GCM data encryption at the service boundary."""

    def setUp(self):
        self.encryption = DataEncryptionManager(
            key=bytes.fromhex(DATA_KEY_HEX), key_id="data-v1"
        )

    def test_round_trip_and_unique_nonce(self):
        first = self.encryption.encrypt("Confidential narrative", associated_data="a")
        second = self.encryption.encrypt("Confidential narrative", associated_data="a")
        self.assertNotEqual(first["nonce"], second["nonce"])
        self.assertNotEqual(first["ciphertext"], second["ciphertext"])
        self.assertEqual(
            self.encryption.decrypt(first, associated_data="a"), "Confidential narrative"
        )

    def test_envelope_shape_and_no_plaintext_leak(self):
        envelope = self.encryption.encrypt("TOP-SECRET-VALUE", associated_data="x")
        self.assertEqual(envelope["v"], 2)
        self.assertEqual(envelope["alg"], "AES-256-GCM")
        self.assertEqual(envelope["kid"], "data-v1")
        self.assertTrue(is_encrypted_payload(envelope))
        self.assertNotIn("TOP-SECRET-VALUE", json.dumps(envelope))

    def test_aad_binding_rejects_mismatch(self):
        envelope = self.encryption.encrypt("bound", associated_data="record-a:field")
        with self.assertRaises(CryptoError):
            self.encryption.decrypt(envelope, associated_data="record-b:field")

    def test_tampered_ciphertext_is_rejected(self):
        envelope = self.encryption.encrypt("tamper-me", associated_data="ctx")
        import base64

        raw = bytearray(base64.b64decode(envelope["ciphertext"]))
        raw[0] ^= 0x01
        envelope["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaises(CryptoError):
            self.encryption.decrypt(envelope, associated_data="ctx")

    def test_malformed_payloads_are_rejected(self):
        valid = self.encryption.encrypt("value", associated_data="ctx")
        cases = [
            None,
            {},
            {"alg": "AES-256-GCM", "nonce": "!!", "ciphertext": "!!", "v": 2, "kid": "1"},
            {**valid, "alg": "AES-128-CBC"},
            {**valid, "v": 99},
            {**valid, "kid": None},
            {**valid, "nonce": "AAAA"},
            {**valid, "ciphertext": ""},
        ]
        for payload in cases:
            with self.assertRaises(CryptoError):
                self.encryption.decrypt(payload, associated_data="ctx")

    def test_wrong_key_is_rejected(self):
        envelope = self.encryption.encrypt("secret", associated_data="ctx")
        other = DataEncryptionManager(key=bytes(range(1, 33)), key_id="data-v1")
        with self.assertRaises(CryptoError):
            other.decrypt(envelope, associated_data="ctx")

    def test_complaint_document_round_trip_and_tamper_withholding(self):
        crypto = ComplaintCrypto(config=SECURE_CONFIG)
        document = build_complaint_document(
            reference_number="CS-2026-8101",
            student_id="student-1",
            student_name="Student",
            student_email="student@campusshield.edu",
            category="Other",
            subject="Visible summary",
            description="TOP-SECRET-NARRATIVE",
            additional_info="SECRET-ADDITIONAL",
        )
        document["decision"] = "SECRET-DECISION"
        document["internal_notes"] = [{"note": "SECRET-INTERNAL"}]
        document["student_updates"] = [{"message": "SECRET-UPDATE"}]

        stored = crypto.prepare_for_storage(document)
        self.assertIsInstance(stored["description"], dict)
        self.assertIsInstance(stored["decision"], dict)
        self.assertIn("_integrity", stored)
        self.assertEqual(stored["subject"], "Visible summary")
        serialized = json.dumps(stored)
        for marker in (
            "TOP-SECRET-NARRATIVE",
            "SECRET-ADDITIONAL",
            "SECRET-DECISION",
            "SECRET-INTERNAL",
            "SECRET-UPDATE",
        ):
            self.assertNotIn(marker, serialized)

        plaintext, ok = crypto.decrypt_document(stored)
        self.assertTrue(ok)
        self.assertEqual(plaintext["description"], "TOP-SECRET-NARRATIVE")
        self.assertEqual(plaintext["decision"], "SECRET-DECISION")
        self.assertEqual(plaintext["internal_notes"][0]["note"], "SECRET-INTERNAL")
        self.assertEqual(plaintext["student_updates"][0]["message"], "SECRET-UPDATE")

        tampered = dict(stored)
        tampered["subject"] = "Changed subject"
        plaintext, ok = crypto.decrypt_document(tampered)
        self.assertFalse(ok)
        self.assertEqual(plaintext["description"], "")
        self.assertEqual(plaintext["internal_notes"], [])

    def test_legacy_plaintext_documents_pass_through(self):
        crypto = ComplaintCrypto(config=SECURE_CONFIG)
        legacy = {
            "reference_number": "CS-2026-8102",
            "description": "legacy plaintext",
            "subject": "summary",
        }
        plaintext, ok = crypto.decrypt_document(legacy)
        self.assertTrue(ok)
        self.assertEqual(plaintext["description"], "legacy plaintext")


class RepositoryBoundaryTests(unittest.TestCase):
    """Mechanism 16: repository/service boundary encrypts and decrypts."""

    def setUp(self):
        self.store = MemoryStore()
        self._orig_get = db_manager.get_collection
        self._orig_connected = db_manager.is_connected
        db_manager.get_collection = self.store.get
        db_manager.is_connected = lambda: True
        self.crypto = ComplaintCrypto(config=SECURE_CONFIG)
        self._tmp = tempfile.TemporaryDirectory()
        self._logger = _temp_logger(self._tmp.name)
        self._patch = mock.patch(
            "security.field_crypto.security_logger", self._logger
        )
        self._patch.start()

    def tearDown(self):
        self._patch.stop()
        db_manager.get_collection = self._orig_get
        db_manager.is_connected = self._orig_connected
        self._tmp.cleanup()

    def _create(self, reference="CS-2026-8201"):
        document = build_complaint_document(
            reference_number=reference,
            student_id="student-1",
            student_name="Student",
            student_email="student@campusshield.edu",
            category="Other",
            subject="Visible summary",
            description="REPOSITORY-TOP-SECRET",
            additional_info="REPOSITORY-ADDITIONAL",
        )
        repository = ComplaintRepository()
        with mock.patch(
            "database.repositories.complaint_repository.complaint_crypto", self.crypto
        ):
            created = repository.create(document)
        return repository, created, reference

    def test_create_encrypts_at_rest_and_reads_plaintext(self):
        repository, created, reference = self._create()
        raw = self.store.get("complaints").find_one({"reference_number": reference})
        self.assertIsInstance(raw["description"], dict)
        self.assertIn("_integrity", raw)
        self.assertNotIn("REPOSITORY-TOP-SECRET", json.dumps(raw, default=str))
        self.assertEqual(raw["subject"], "Visible summary")
        self.assertEqual(created["description"], "REPOSITORY-TOP-SECRET")

        with mock.patch(
            "database.repositories.complaint_repository.complaint_crypto", self.crypto
        ):
            fetched = repository.find_by_reference_number(reference)
        self.assertEqual(fetched["description"], "REPOSITORY-TOP-SECRET")

    def test_subject_search_remains_functional(self):
        repository, _created, _reference = self._create()
        with mock.patch(
            "database.repositories.complaint_repository.complaint_crypto", self.crypto
        ):
            items, total = repository.find_by_student(
                "student-1", search="Visible summary"
            )
        self.assertEqual(total, 1)
        self.assertEqual(items[0]["description"], "REPOSITORY-TOP-SECRET")

    def test_tampered_stored_record_withholds_confidential_fields(self):
        repository, _created, reference = self._create()
        raw = self.store.get("complaints").find_one({"reference_number": reference})
        raw["subject"] = "Tampered subject"
        self.store.get("complaints").update_one(
            {"_id": raw["_id"]}, {"$set": {"subject": raw["subject"]}}
        )
        with mock.patch(
            "database.repositories.complaint_repository.complaint_crypto", self.crypto
        ):
            fetched = repository.find_by_reference_number(reference)
        self.assertEqual(fetched["description"], "")
        self.assertEqual(fetched["additional_info"], "")
        events = self._logger.read_events()
        self.assertTrue(any(e["event_type"] == "INTEGRITY_FAILURE" for e in events))


class IntegrityTests(unittest.TestCase):
    """Mechanism 18: HMAC-SHA256 with a dedicated key and constant-time verify."""

    def setUp(self):
        self.integrity = IntegrityManager(
            key=bytes.fromhex(INTEGRITY_KEY_HEX), key_id="integrity-v1"
        )

    def test_sign_and_verify_round_trip_with_context(self):
        record = {"reference_number": "CS-1", "status": "Submitted", "value": 1}
        digest = self.integrity.compute_hmac(record, context="complaint:CS-1")
        self.assertEqual(len(digest), 64)
        self.assertTrue(
            self.integrity.verify_hmac(record, digest, context="complaint:CS-1")
        )
        self.assertFalse(
            self.integrity.verify_hmac(record, digest, context="complaint:CS-2")
        )

    def test_tamper_and_malformed_digests_fail(self):
        record = {"reference_number": "CS-1", "status": "Submitted"}
        digest = self.integrity.compute_hmac(record, context="complaint:CS-1")
        for changed in (
            {**record, "status": "Closed"},
            {**record, "extra": "x"},
        ):
            self.assertFalse(
                self.integrity.verify_hmac(changed, digest, context="complaint:CS-1")
            )
        for bad in ("", None, "abc", "0" * 63, "z" * 64):
            self.assertFalse(
                self.integrity.verify_hmac(record, bad, context="complaint:CS-1")
            )

    def test_deterministic_canonicalization(self):
        first = {"b": 2, "a": 1}
        second = {"a": 1, "b": 2}
        self.assertEqual(
            self.integrity.compute_hmac(first, context="ctx"),
            self.integrity.compute_hmac(second, context="ctx"),
        )

    def test_key_separation_and_constant_time_comparison(self):
        record = {"value": "x"}
        wrong = IntegrityManager(key=bytes(range(7, 39)), key_id="other")
        digest = self.integrity.compute_hmac(record, context="ctx")
        self.assertFalse(wrong.verify_hmac(record, digest, context="ctx"))
        with open(
            os.path.join(
                os.path.dirname(os.path.dirname(__file__)), "security", "integrity.py"
            ),
            "r",
            encoding="utf-8",
        ) as handle:
            self.assertIn("hmac.compare_digest", handle.read())


class BackupTests(unittest.TestCase):
    """Mechanism 19: encrypted backup and guarded recovery on dummy data."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.manager = BackupManager(
            backup_dir=self._tmp.name,
            encryption=DataEncryptionManager(
                key=bytes.fromhex(DATA_KEY_HEX), key_id="backup-v1"
            ),
            integrity=IntegrityManager(
                key=bytes.fromhex(INTEGRITY_KEY_HEX), key_id="integrity-v1"
            ),
            event_logger=_temp_logger(self._tmp.name),
        )
        self.records = [
            {"reference_number": "CS-DUMMY-1", "description": "DUMMY-SECRET-ONE"},
            {"reference_number": "CS-DUMMY-2", "description": "DUMMY-SECRET-TWO"},
        ]

    def tearDown(self):
        self._tmp.cleanup()

    def test_backup_is_encrypted_signed_and_restorable(self):
        result = self.manager.create_backup(self.records, label="unit")
        path = result["path"]
        self.assertTrue(os.path.exists(path))
        with open(path, "r", encoding="utf-8") as handle:
            raw = handle.read()
        self.assertNotIn("DUMMY-SECRET-ONE", raw)
        self.assertIn('"payload"', raw)
        self.assertIn('"integrity"', raw)

        manifest = self.manager.verify_backup(path)
        self.assertEqual(manifest["record_count"], 2)

        with self.assertRaises(BackupError):
            self.manager.restore_backup(path, confirmation="wrong-id")

        restored = self.manager.restore_backup(
            path, confirmation=manifest["backup_id"]
        )
        self.assertEqual(restored["records"], self.records)

    def test_tampered_or_corrupt_backup_is_rejected(self):
        result = self.manager.create_backup(self.records, label="tamper")
        path = result["path"]
        with open(path, "r", encoding="utf-8") as handle:
            envelope = json.load(handle)
        envelope["payload"]["ciphertext"] = envelope["payload"]["ciphertext"][:-4] + "AAAA"
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(envelope, handle)
        with self.assertRaises(BackupError):
            self.manager.verify_backup(path)

        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        with self.assertRaises(BackupError):
            self.manager.verify_backup(path)

    def test_restore_outside_backup_directory_is_rejected(self):
        outside = os.path.join(tempfile.gettempdir(), "campusshield-outside.csbackup")
        with self.assertRaises(BackupError):
            self.manager.verify_backup(outside)


class KeyManagementTests(unittest.TestCase):
    """Mechanism 20: environment key management, separation, and versioning."""

    def test_strict_configuration_accepts_distinct_explicit_keys(self):
        status = validate_crypto_configuration(SECURE_CONFIG, strict=True)
        self.assertTrue(status["ok"])
        self.assertTrue(status["strict"])
        for name in ("data", "mfa", "integrity"):
            self.assertEqual(status["keys"][name]["source"], "explicit")

    def test_strict_configuration_fails_closed_without_keys(self):
        with self.assertRaises(CryptoConfigurationError):
            validate_crypto_configuration(
                {"DEBUG": False, "TESTING": False, "SECRET_KEY": "x"}, strict=True
            )

    def test_key_reuse_is_rejected(self):
        reused = dict(SECURE_CONFIG)
        reused["INTEGRITY_KEY"] = reused["DATA_ENCRYPTION_KEY"]
        with self.assertRaises(CryptoConfigurationError):
            validate_crypto_configuration(reused, strict=True)

    def test_development_keys_are_deterministic_not_per_restart(self):
        config = {"SECRET_KEY": "stable-local-secret", "DEBUG": True, "TESTING": False}
        first = resolve_data_key(config, strict=False)[0]
        second = resolve_data_key(config, strict=False)[0]
        self.assertEqual(first, second)
        integrity_first = resolve_integrity_key(config, strict=False)[0]
        self.assertNotEqual(first, integrity_first)

        first_manager = DataEncryptionManager(config=config)
        second_manager = DataEncryptionManager(config=config)
        envelope = first_manager.encrypt("persisted locally", associated_data="ctx")
        self.assertEqual(
            second_manager.decrypt(envelope, associated_data="ctx"),
            "persisted locally",
        )

    def test_key_encoding_and_key_version(self):
        self.assertEqual(len(decode_key_material(DATA_KEY_HEX)), 32)
        import base64

        encoded = base64.b64encode(bytes(range(32))).decode("ascii")
        self.assertEqual(len(decode_key_material(encoded)), 32)
        self.assertIsNone(decode_key_material("too-short"))
        manager = DataEncryptionManager(config=SECURE_CONFIG)
        envelope = manager.encrypt("versioned", associated_data="ctx")
        self.assertEqual(envelope["kid"], "data-v1")
        self.assertEqual(envelope["v"], 2)


class DocumentationTests(unittest.TestCase):
    """Mechanism 17: least-privilege database access documentation."""

    def test_least_privilege_documentation_is_present_and_specific(self):
        path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "docs",
            "security",
            "database_least_privilege.md",
        )
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        for marker in (
            "readWrite",
            "campusshield",
            "SCRAM-SHA-256",
            "No `dbAdmin`",
            "TLS",
            "Rotate",
        ):
            self.assertIn(marker, text)


if __name__ == "__main__":
    unittest.main()
