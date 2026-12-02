"""Audit log document helper for CampusShield MongoDB persistence."""

from database.models.user_model import utc_now_iso


def build_audit_log_document(
    user_id: str,
    user_name: str,
    user_role: str,
    action: str,
    related_record_id: str = "",
    details: str = "",
) -> dict:
    """Build an application activity document for the `audit_logs` collection."""
    return {
        "user_id": user_id,
        "user_name": user_name,
        "user_role": user_role,
        "action": action,
        "related_record_id": related_record_id,
        "timestamp": utc_now_iso(),
        "details": details,
    }
