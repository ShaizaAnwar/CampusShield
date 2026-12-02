"""Complaint document helper for CampusShield MongoDB persistence."""

from typing import Optional

from database.models.user_model import utc_now_iso


def build_complaint_document(
    reference_number: str,
    student_id: str,
    student_name: str,
    student_email: str,
    category: str,
    subject: str,
    description: str,
    incident_date: str = "",
    location: str = "",
    additional_info: str = "",
    priority: str = "Medium",
) -> dict:
    """Build a normalized MongoDB document for the `complaints` collection."""
    now = utc_now_iso()
    return {
        "reference_number": reference_number,
        "student_id": student_id,
        "student_name": student_name,
        "student_email": student_email,
        "category": category.strip(),
        "subject": subject.strip(),
        "description": description.strip(),
        "incident_date": incident_date.strip(),
        "location": location.strip(),
        "additional_info": additional_info.strip(),
        "assigned_officer_id": None,
        "assigned_officer_name": "",
        "assigned_at": None,
        "status": "Submitted",
        "priority": priority,
        "decision": "",
        "student_updates": [],
        "internal_notes": [],
        "status_history": [
            {
                "status": "Submitted",
                "changed_by": student_name,
                "timestamp": now,
                "note": "Complaint submitted by student.",
            }
        ],
        "created_at": now,
        "updated_at": now,
    }
