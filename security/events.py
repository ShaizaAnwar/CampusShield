"""Structured, tamper-evident security event logging for CampusShield.

Events are emitted as one JSON object per line to a restricted file and,
when a database is reachable, as metadata-only rows in the ``security_events``
collection. Free-text summaries never reach the database, which keeps the
Auditor-facing view metadata-only.

Safety properties:

* secrets and common PII are redacted before anything is written;
* control characters/newlines are removed to prevent log injection;
* every record carries an HMAC-SHA256 hash chained to the previous record, so
  deletion, reordering, or modification is detectable with :meth:`verify_chain`;
* logging failures are swallowed: security logging must never break a request.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

from security.key_management import config_value, resolve_integrity_key

logger = logging.getLogger("campusshield.security")

SEVERITIES = ("INFO", "WARNING", "ERROR", "CRITICAL")
_DEFAULT_MAX_SUMMARY = 500

EVENT_TYPES = frozenset(
    {
        "LOGIN_SUCCESS",
        "LOGIN_FAILED",
        "LOGOUT",
        "MFA_SUCCESS",
        "MFA_FAILED",
        "PASSWORD_RESET_REQUESTED",
        "PASSWORD_RESET_COMPLETED",
        "ACCOUNT_LOCKED",
        "RATE_LIMIT_TRIGGERED",
        "ACCESS_DENIED",
        "CSRF_REJECTED",
        "INPUT_REJECTED",
        "MALFORMED_REQUEST",
        "OVERSIZED_REQUEST",
        "METHOD_NOT_ALLOWED",
        "NOT_FOUND",
        "UNHANDLED_ERROR",
        "DATABASE_UNAVAILABLE",
        "INTEGRITY_FAILURE",
        "DECRYPTION_FAILURE",
        "ENCRYPTION_FAILURE",
        "CRYPTO_CONFIG_ERROR",
        "KEY_VALIDATION_FAILURE",
        "BACKUP_CREATED",
        "BACKUP_RESTORED",
        "BACKUP_REJECTED",
        "SECRET_SCAN_FAILED",
        "DEPENDENCY_SCAN_FAILED",
        "SECURITY_CONFIG_WARNING",
        "SUSPICIOUS_INPUT",
        "TAMPER_DETECTED",
    }
)

_REDACTIONS = (
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|"
            r"cookie|session|otp|mfa[_-]?code|recovery[_-]?code)\b\s*[:=]\s*"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
        ),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(r"(?i)([?&](?:token|key|secret|code|password)=)[^&\s]+"),
        r"\1[REDACTED]",
    ),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\+?\d[\d\s().-]{7,}\d\b"), "[REDACTED_PHONE]"),
)

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE = re.compile(r"\s+")


def sanitize_text(value, max_length: int = _DEFAULT_MAX_SUMMARY) -> str:
    """Redact secrets/PII and neutralize log-injection characters."""
    if value is None:
        return ""
    text = str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CONTROL_CHARS.sub(" ", text)
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    text = _WHITESPACE.sub(" ", text).strip()
    if len(text) > max_length:
        text = text[: max_length - 3] + "..."
    return text


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _normalize_event_type(event_type: str) -> str:
    normalized = re.sub(r"[^A-Za-z0-9]+", "_", str(event_type or "")).strip("_").upper()
    return normalized or "SECURITY_EVENT"


def _normalize_severity(severity: str) -> str:
    value = str(severity or "INFO").strip().upper()
    return value if value in SEVERITIES else "INFO"


def _chain_material(event: Dict) -> bytes:
    material = {key: value for key, value in event.items() if key not in ("event_hash",)}
    return json.dumps(
        material, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


class SecurityEventLogger:
    """Writes structured security events with redaction and a hash chain."""

    def __init__(self, config=None, path: Optional[str] = None, persist_db: bool = True):
        self.config = config
        self.path = path or config_value(
            config, "SECURITY_EVENT_LOG_PATH", None
        ) or os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs", "security_events.log")
        self.persist_db = bool(persist_db)
        self._last_hash: Optional[str] = None

    def configure(self, path: Optional[str] = None, config=None) -> None:
        """Re-point the logger (used by the app factory); resets hash caching."""
        if path and os.path.abspath(path) != os.path.abspath(self.path):
            self.path = path
            self._last_hash = None
        if config is not None:
            self.config = config

    # ------------------------------------------------------------------
    # Low-level helpers
    # ------------------------------------------------------------------
    def _key(self):
        key, kid, _source = resolve_integrity_key(self.config)
        return key, kid

    def _ensure_directory(self) -> None:
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass

    def _load_last_hash(self) -> str:
        if self._last_hash is not None:
            return self._last_hash
        last = ""
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(record, dict) and isinstance(record.get("event_hash"), str):
                        last = record["event_hash"]
        except (OSError, UnicodeDecodeError):
            last = ""
        self._last_hash = last
        return last

    def _append_line(self, payload: Dict) -> None:
        self._ensure_directory()
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        descriptor = os.open(
            self.path,
            os.O_APPEND | os.O_CREAT | os.O_WRONLY,
            0o600,
        )
        try:
            with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
                handle.write(line)
        finally:
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def _persist_metadata(self, event: Dict) -> None:
        if not self.persist_db:
            return
        try:
            from database.connection import db_manager

            # Never trigger a database connection just to mirror a log event.
            # ``is_connected()`` performs a network ping, so inspect the cached
            # handle instead and only mirror once the app has connected.
            if getattr(db_manager, "_db", None) is None:
                return
            # Metadata only: intentionally excludes ``summary`` and free-form extras.
            db_manager.get_collection("security_events").insert_one(
                {
                    "event_id": event["event_id"],
                    "event_type": event["event_type"],
                    "severity": event["severity"],
                    "source_component": event["source_component"],
                    "timestamp": event["timestamp"],
                    "outcome": event["outcome"],
                    "actor_reference": event["actor_reference"],
                    "event_hash": event["event_hash"],
                    "prev_hash": event["prev_hash"],
                }
            )
        except Exception:
            # Database is optional for event logging; the file remains authoritative.
            pass

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def log(
        self,
        event_type: str,
        severity: str = "INFO",
        component: str = "application",
        summary: str = "",
        actor_reference: str = "",
        outcome: str = "",
        **extra,
    ) -> str:
        """Record one security event and return its event id."""
        normalized_type = _normalize_event_type(event_type)
        normalized_severity = _normalize_severity(severity)
        key, kid = self._key()
        prev_hash = self._load_last_hash()

        event: Dict = {
            "event_id": uuid.uuid4().hex,
            "event_type": normalized_type,
            "severity": normalized_severity,
            "source_component": sanitize_text(component, 80) or "application",
            "summary": sanitize_text(summary),
            "timestamp": _now_iso(),
            "actor_reference": sanitize_text(actor_reference, 120),
            "outcome": sanitize_text(outcome, 40),
            "prev_hash": prev_hash,
            "key_id": kid,
            "host": "localhost",
        }
        for name, value in extra.items():
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,39}", str(name)):
                event[f"extra_{name}"] = sanitize_text(value, 200)

        digest = hmac.new(key, _chain_material(event), hashlib.sha256).hexdigest()
        event["event_hash"] = digest

        try:
            self._append_line(event)
            self._last_hash = digest
            self._persist_metadata(event)
        except OSError:
            # Never allow logging infrastructure to break application requests.
            logger.exception("Unable to append security event to %s", self.path)
            return event["event_id"]

        getattr(logger, normalized_severity.lower(), logger.info)(
            "security_event type=%s severity=%s component=%s outcome=%s",
            normalized_type,
            normalized_severity,
            event["source_component"],
            event["outcome"],
        )
        return event["event_id"]

    def log_security_event(
        self,
        event_type: str,
        severity: str,
        source_component: str,
        summary: str,
        actor_reference: Optional[str] = None,
    ) -> str:
        """Compatibility wrapper mirroring ``audit.logger.AuditLogger``."""
        return self.log(
            event_type,
            severity=severity,
            component=source_component,
            summary=summary,
            actor_reference=actor_reference or "",
        )

    def read_events(self, limit: Optional[int] = None) -> List[Dict]:
        """Read and parse the on-disk event log."""
        records: List[Dict] = []
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(record, dict):
                        records.append(record)
        except (OSError, UnicodeDecodeError):
            return []
        if limit is not None:
            return records[-int(limit):]
        return records

    def verify_chain(self, events: Optional[Iterable[Dict]] = None) -> Tuple[bool, Optional[int]]:
        """Verify the HMAC chain; returns ``(valid, first_bad_index)``."""
        records = list(events) if events is not None else self.read_events()
        key, _kid = self._key()
        previous = ""
        for index, record in enumerate(records):
            if not isinstance(record, dict):
                return False, index
            if record.get("prev_hash", "") != previous:
                return False, index
            stored = record.get("event_hash")
            if not isinstance(stored, str):
                return False, index
            expected = hmac.new(key, _chain_material(record), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, stored):
                return False, index
            previous = stored
        return True, None


security_logger = SecurityEventLogger()


__all__ = [
    "EVENT_TYPES",
    "SEVERITIES",
    "SecurityEventLogger",
    "sanitize_text",
    "security_logger",
]
