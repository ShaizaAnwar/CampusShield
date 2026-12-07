"""Complaint workflow constants and validation helpers."""

from typing import List, Tuple

COMPLAINT_CATEGORIES: List[str] = [
    "Harassment",
    "Academic Misconduct",
    "Discrimination",
    "Safety & Security",
    "Facilities",
    "Financial",
    "Cybersecurity & Data Privacy",
    "Other",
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
    incident_date = (form_data.get("incident_date") or "").strip()

    if not category or category not in COMPLAINT_CATEGORIES:
        errors.append("Please choose a valid complaint category.")
    if len(subject) < 8 or len(subject) > 160:
        errors.append("Give the complaint a short subject (between 8 and 160 characters).")
    if len(description) < 30:
        errors.append("Describe what happened in at least 30 characters.")
    if len(location) < 2:
        errors.append("Say where the incident happened.")
    if not incident_date:
        errors.append("Choose the date of the incident.")

    return (len(errors) == 0, errors)
