"""User document helper for CampusShield MongoDB persistence."""

from datetime import datetime, timezone
from typing import Optional


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted consistently for display and sorting."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def build_user_document(
    full_name: str,
    email: str,
    password: str,
    role: str = "Student",
    student_id: Optional[str] = None,
    department: str = "",
    account_status: str = "Active",
    phone: str = "",
) -> dict:
    """Build a normalized MongoDB document for the `users` collection."""
    now = utc_now_iso()
    doc = {
        "full_name": full_name.strip(),
        "email": email.strip().lower(),
        "password": password,
        "role": role,
        "department": department.strip(),
        "phone": phone.strip(),
        "notification_prefs": {
            "updates": True,
            "decisions": True,
            "digest": False,
        },
        "account_status": account_status,
        "created_at": now,
        "updated_at": now,
    }
    clean_student_id = (student_id or "").strip().upper()
    if clean_student_id:
        doc["student_id"] = clean_student_id
    return doc
