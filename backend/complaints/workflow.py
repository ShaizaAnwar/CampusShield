"""Complaint workflow constants and validation helpers."""

from typing import List, Tuple

COMPLAINT_CATEGORIES: List[str] = [
    "Academic Misconduct",
    "Harassment & Bullying",
    "Cybersecurity & Data Privacy",
    "Discrimination & Bias",
    "Safety & Facility Hazard",
    "Financial / Fee Irregularity",
    "Other Confidential Matter",
]

COMPLAINT_STATUSES: List[str] = [
    "Submitted",
    "Under Review",
    "Assigned",
    "Investigation in Progress",
    "Resolved",
    "Closed",
]


def validate_complaint_submission(form_data: dict) -> Tuple[bool, List[str]]:
    """Validate complaint submission fields."""
    errors: List[str] = []

    category = (form_data.get("category") or "").strip()
    subject = (form_data.get("subject") or "").strip()
    description = (form_data.get("description") or "").strip()
    location = (form_data.get("location") or "").strip()

    if not category or category not in COMPLAINT_CATEGORIES:
        errors.append("Please select a valid complaint category.")
    if len(subject) < 5 or len(subject) > 160:
        errors.append("Complaint subject must be between 5 and 160 characters.")
    if len(description) < 20:
        errors.append("Incident description must be at least 20 characters.")
    if len(location) < 2:
        errors.append("Please specify the relevant campus location or department.")

    return (len(errors) == 0, errors)
