"""Encrypted, integrity-protected local backup and restore workflow.

This module operates only on caller-supplied in-memory records and writes to an
isolated local directory (``BACKUP_DIR`` by default). It never connects to
MongoDB Atlas. Backups are encrypted with AES-256-GCM, their manifest is bound
to the backup id as AAD, and an HMAC-SHA256 envelope detects file tampering.

Restore requires the exact ``backup_id`` as an explicit confirmation value, so
a corrupted or accidentally selected file cannot silently overwrite live data.
"""

import copy
import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

from security.encryption import DataEncryptionManager
from security.events import security_logger
from security.exceptions import CryptoError
from security.integrity import IntegrityManager
from security.key_management import config_value

BACKUP_FORMAT = "campusshield-backup"
BACKUP_VERSION = 1


class BackupError(CryptoError):
    """Raised when a backup cannot be created, verified, or restored safely."""


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


class BackupManager:
    """Creates and restores encrypted backups of dummy/exported records."""

    def __init__(
        self,
        config=None,
        backup_dir: Optional[str] = None,
        encryption: Optional[DataEncryptionManager] = None,
        integrity: Optional[IntegrityManager] = None,
        event_logger=None,
    ):
        self.config = config
        self.backup_dir = backup_dir or config_value(config, "BACKUP_DIR", None) or os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "backups"
        )
        self.encryption = encryption or DataEncryptionManager(config=config)
        self.integrity = integrity or IntegrityManager(config=config)
        self.events = event_logger or security_logger

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _ensure_dir(self) -> str:
        directory = os.path.abspath(self.backup_dir)
        os.makedirs(directory, exist_ok=True)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
        return directory

    def _resolve_inside_root(self, path: str) -> str:
        root = os.path.abspath(self.backup_dir)
        candidate = os.path.abspath(path)
        if os.path.commonpath([root, candidate]) != root:
            raise BackupError("Backup path must stay inside the configured backup directory.")
        return candidate

    def _safe_label(self, label: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(label or "backup")).strip("-.")
        return cleaned[:40] or "backup"

    def _log(self, event_type: str, severity: str, summary: str, **extra) -> None:
        try:
            self.events.log(
                event_type,
                severity=severity,
                component="security.backup",
                summary=summary,
                outcome="success" if severity == "INFO" else "blocked",
                **extra,
            )
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Create
    # ------------------------------------------------------------------
    def create_backup(self, records: Iterable[dict], label: str = "dummy") -> Dict:
        """Encrypt and write a signed backup file; returns path and manifest."""
        if isinstance(records, (str, bytes, dict)) or not isinstance(records, Iterable):
            raise BackupError("Backup records must be an iterable of dictionaries.")
        materialized: List[dict] = []
        for record in records:
            if not isinstance(record, dict):
                raise BackupError("Every backup record must be a dictionary.")
            materialized.append(copy.deepcopy(record))

        directory = self._ensure_dir()
        backup_id = uuid.uuid4().hex
        manifest = {
            "format": BACKUP_FORMAT,
            "version": BACKUP_VERSION,
            "backup_id": backup_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "record_count": len(materialized),
            "label": self._safe_label(label),
        }

        body = json.dumps(
            {"manifest": manifest, "records": materialized},
            sort_keys=True,
            default=str,
            ensure_ascii=False,
        )
        encrypted_payload = self.encryption.encrypt(
            body, associated_data=f"backup:{backup_id}"
        )
        envelope = {
            "manifest": manifest,
            "payload": encrypted_payload,
            "integrity": self.integrity.sign_record(
                {"manifest": manifest, "payload": encrypted_payload},
                context=f"backup:{backup_id}",
            ),
        }

        filename = (
            f"campusshield-{manifest['label']}-{_utc_stamp()}-{backup_id[:8]}.csbackup"
        )
        path = os.path.join(directory, filename)
        temporary = path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(envelope, handle, sort_keys=True, separators=(",", ":"))
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, path)

        self._log(
            "BACKUP_CREATED",
            "INFO",
            f"Encrypted backup created with {len(materialized)} records.",
            backup_id=backup_id,
            record_count=len(materialized),
        )
        return {"path": path, "manifest": manifest}

    # ------------------------------------------------------------------
    # Verify / restore
    # ------------------------------------------------------------------
    def _load_and_verify(self, path: str) -> Tuple[Dict, List[dict]]:
        resolved = self._resolve_inside_root(path)
        try:
            with open(resolved, "r", encoding="utf-8") as handle:
                envelope = json.load(handle)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._log("BACKUP_REJECTED", "ERROR", "Backup file is unreadable or corrupt.")
            raise BackupError("Backup file is unreadable or corrupt.") from exc

        if not isinstance(envelope, dict):
            raise BackupError("Backup envelope is invalid.")
        manifest = envelope.get("manifest")
        payload = envelope.get("payload")
        integrity = envelope.get("integrity")
        if not isinstance(manifest, dict) or not isinstance(payload, dict):
            self._log("BACKUP_REJECTED", "ERROR", "Backup envelope is missing required parts.")
            raise BackupError("Backup envelope is missing required parts.")
        if manifest.get("format") != BACKUP_FORMAT or manifest.get("version") != BACKUP_VERSION:
            raise BackupError("Backup format or version is not supported.")
        backup_id = manifest.get("backup_id")
        if not isinstance(backup_id, str) or not backup_id:
            raise BackupError("Backup manifest is missing its identifier.")

        if not self.integrity.verify_record(
            {"manifest": manifest, "payload": payload},
            integrity,
            context=f"backup:{backup_id}",
        ):
            self._log("TAMPER_DETECTED", "CRITICAL", "Backup integrity verification failed.")
            raise BackupError("Backup integrity verification failed.")

        try:
            plaintext = self.encryption.decrypt(
                payload, associated_data=f"backup:{backup_id}"
            )
            document = json.loads(plaintext)
        except (CryptoError, json.JSONDecodeError) as exc:
            self._log("BACKUP_REJECTED", "ERROR", "Backup payload could not be decrypted.")
            raise BackupError("Backup payload could not be decrypted.") from exc

        if not isinstance(document, dict) or document.get("manifest", {}).get("backup_id") != backup_id:
            raise BackupError("Backup contents do not match the signed manifest.")
        records = document.get("records")
        if not isinstance(records, list) or len(records) != manifest.get("record_count"):
            raise BackupError("Backup record count does not match the signed manifest.")
        return manifest, records

    def verify_backup(self, path: str) -> Dict:
        """Verify integrity and structure without returning record contents."""
        manifest, _records = self._load_and_verify(path)
        return manifest

    def restore_backup(self, path: str, confirmation: str) -> Dict:
        """Decrypt a backup after explicit confirmation; never writes to a database."""
        resolved = self._resolve_inside_root(path)
        manifest, records = self._load_and_verify(resolved)
        if not isinstance(confirmation, str) or not confirmation:
            self._log("BACKUP_REJECTED", "WARNING", "Restore confirmation was not supplied.")
            raise BackupError("Restore confirmation is required.")
        if confirmation != manifest.get("backup_id"):
            self._log("BACKUP_REJECTED", "WARNING", "Restore confirmation did not match backup id.")
            raise BackupError("Restore confirmation does not match this backup.")

        self._log(
            "BACKUP_RESTORED",
            "INFO",
            f"Backup verified and decrypted with {len(records)} records.",
            backup_id=manifest["backup_id"],
            record_count=len(records),
        )
        return {"manifest": manifest, "records": records}


__all__ = ["BACKUP_FORMAT", "BACKUP_VERSION", "BackupError", "BackupManager"]
