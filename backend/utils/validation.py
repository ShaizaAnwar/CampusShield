"""Shared server-side validation helpers for CampusShield.

All user-controlled values are treated as untrusted text. These helpers reject
unexpected types (for example dictionaries carrying MongoDB operators) and
enforce bounded lengths before values reach services or repositories.
"""

import re
from datetime import datetime
from typing import Optional, Tuple

MAX_EMAIL_LENGTH = 254
MAX_NAME_LENGTH = 120
MAX_DEPARTMENT_LENGTH = 120
MAX_PHONE_LENGTH = 30
MAX_STUDENT_ID_LENGTH = 40
MAX_SEARCH_LENGTH = 100
MAX_REFERENCE_LENGTH = 40
MAX_COMPLAINT_SUBJECT = 160
MAX_COMPLAINT_DESCRIPTION = 5000
MAX_COMPLAINT_LOCATION = 200
MAX_ADDITIONAL_INFO = 2000
MAX_CASE_NOTE = 5000
MAX_STUDENT_UPDATE = 3000
MAX_DECISION = 5000
MAX_MFA_CODE_LENGTH = 64
MAX_FILTER_LENGTH = 80

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_REFERENCE_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_STUDENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_PHONE_RE = re.compile(r"^[0-9+()\-\s]{6,30}$")
_OBJECT_ID_RE = re.compile(r"^[a-fA-F0-9]{24}$")


def _log_suspicious(field: str, reason: str) -> None:
    """Record a metadata-only suspicious-input event; never block validation."""
    try:
        from security.events import security_logger

        security_logger.log(
            "SUSPICIOUS_INPUT",
            severity="WARNING",
            component="security.validation",
            summary=f"{field} rejected: {reason}.",
            outcome="blocked",
        )
    except Exception:
        pass


def clean_string(
    value,
    field: str,
    max_length: int,
    *,
    allow_empty: bool = True,
    required_message: Optional[str] = None,
) -> Tuple[str, Optional[str]]:
    """Return a stripped string or a safe validation error for bad input."""
    if value is None:
        value = ""
    if not isinstance(value, str):
        _log_suspicious(field, "non-text value supplied")
        return "", f"{field} must be provided as text."
    cleaned = value.strip()
    if "\x00" in cleaned:
        _log_suspicious(field, "control character supplied")
        return "", f"{field} contains invalid characters."
    if not cleaned and not allow_empty:
        return "", required_message or f"{field} is required."
    if len(cleaned) > max_length:
        return "", f"{field} must be at most {max_length} characters."
    return cleaned, None


def clean_search(value, max_length: int = MAX_SEARCH_LENGTH) -> str:
    """Normalize an optional search/filter value without raising on bad types."""
    if not isinstance(value, str):
        return ""
    return value.strip()[:max_length]


def safe_query_text(value, max_length: int = MAX_FILTER_LENGTH) -> str:
    """Return a scalar string suitable for a database filter, else an empty string.

    This is the central defence against MongoDB operator injection: dictionaries,
    lists, booleans, and other non-text values are never forwarded into a query.
    """
    if not isinstance(value, str):
        if isinstance(value, (dict, list, tuple, set)):
            _log_suspicious("Database query filter", "structured/operator value supplied")
        return ""
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_length:
        return ""
    return cleaned


def safe_identifier(value, max_length: int = 64) -> str:
    """Normalize an opaque record identifier (user/officer ids) for queries."""
    return safe_query_text(value, max_length)


def validate_object_id(value) -> Optional[str]:
    """Return a normalized 24-hex ObjectId string, or ``None`` when malformed."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned.lower() if _OBJECT_ID_RE.match(cleaned) else None


def clean_email(value) -> Tuple[str, Optional[str]]:
    """Validate and normalize an email address."""
    cleaned, error = clean_string(value, "Email address", MAX_EMAIL_LENGTH)
    if error:
        return "", error
    if not cleaned:
        return "", "Enter a valid university email address."
    lowered = cleaned.lower()
    if not _EMAIL_RE.match(lowered):
        return "", "Enter a valid university email address."
    return lowered, None


def clean_name(value) -> Tuple[str, Optional[str]]:
    """Validate a person's display name."""
    cleaned, error = clean_string(value, "Full name", MAX_NAME_LENGTH)
    if error:
        return "", error
    if len(cleaned) < 3:
        return "", "Enter your full name (at least 3 characters)."
    return cleaned, None


def clean_student_id(value) -> Tuple[str, Optional[str]]:
    """Validate and normalize a university student identifier."""
    cleaned, error = clean_string(value, "Student ID", MAX_STUDENT_ID_LENGTH)
    if error:
        return "", error
    if not cleaned:
        return "", "Enter your student ID (at least 3 characters)."
    normalized = cleaned.upper()
    if not _STUDENT_ID_RE.match(normalized):
        return "", "Student ID may only contain letters, numbers, dots, dashes, and underscores."
    if len(normalized) < 3:
        return "", "Enter your student ID (at least 3 characters)."
    return normalized, None


def clean_department(value) -> Tuple[str, Optional[str]]:
    """Validate a department / faculty name."""
    cleaned, error = clean_string(value, "Department", MAX_DEPARTMENT_LENGTH)
    if error:
        return "", error
    if len(cleaned) < 2:
        return "", "Enter your department."
    return cleaned, None


def clean_reference(value) -> str:
    """Accept only a short alphanumeric complaint/case reference."""
    if not isinstance(value, str):
        return ""
    cleaned = value.strip().upper()
    return cleaned if _REFERENCE_RE.match(cleaned) else ""


def clean_date(value) -> Tuple[str, Optional[str]]:
    """Validate an ISO ``YYYY-MM-DD`` date and reject impossible dates."""
    if not isinstance(value, str):
        return "", "Date of incident must be provided as text."
    cleaned = value.strip()
    if not cleaned:
        return "", None
    if not _DATE_RE.match(cleaned):
        return "", "Enter the date of the incident as YYYY-MM-DD."
    try:
        datetime.strptime(cleaned, "%Y-%m-%d")
    except ValueError:
        return "", "Enter a valid calendar date for the incident."
    return cleaned, None


def clean_phone(value) -> Tuple[str, Optional[str]]:
    """Validate an optional phone number with a conservative character set."""
    cleaned, error = clean_string(value, "Phone number", MAX_PHONE_LENGTH)
    if error or not cleaned:
        return cleaned, error
    if not _PHONE_RE.match(cleaned):
        return "", "Enter a valid phone number."
    return cleaned, None


def clean_choice(
    value,
    field: str,
    allowed,
    *,
    required: bool = False,
    default: str = "",
) -> Tuple[str, Optional[str]]:
    """Validate a value against an explicit allow-list."""
    cleaned, error = clean_string(value, field, MAX_FILTER_LENGTH)
    if error:
        return "", error
    if not cleaned:
        if required:
            return "", f"Please select a valid {field.lower()}."
        return default, None
    if cleaned not in allowed:
        return "", f"Please select a valid {field.lower()}."
    return cleaned, None
