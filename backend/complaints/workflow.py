"""Complaint workflow constants and validation helpers."""

from typing import List, Tuple

from backend.utils.validation import (
    MAX_ADDITIONAL_INFO,
    MAX_COMPLAINT_DESCRIPTION,
    MAX_COMPLAINT_LOCATION,
    MAX_COMPLAINT_SUBJECT,
    clean_date,
    clean_string,
)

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
    """Validate complaint submission fields, types, and bounded lengths."""
    errors: List[str] = []
    if not isinstance(form_data, dict):
        return False, ["Complaint data must be submitted as a form."]

    category, error = clean_string(form_data.get("category"), "Category", 80)
    if error:
        errors.append(error)
    subject, error = clean_string(
        form_data.get("subject"),
        "Subject",
        MAX_COMPLAINT_SUBJECT,
        required_message="Give the complaint a short subject.",
    )
    if error:
        errors.append(error)
    description, error = clean_string(
        form_data.get("description"),
        "Description",
        MAX_COMPLAINT_DESCRIPTION,
        required_message="Describe what happened.",
    )
    if error:
        errors.append(error)
    location, error = clean_string(
        form_data.get("location"),
        "Location",
        MAX_COMPLAINT_LOCATION,
        required_message="Say where the incident happened.",
    )
    if error:
        errors.append(error)
    additional_info, error = clean_string(
        form_data.get("additional_info"),
        "Additional information",
        MAX_ADDITIONAL_INFO,
    )
    if error:
        errors.append(error)
    incident_date, error = clean_date(form_data.get("incident_date"))
    if error:
        errors.append(error)

    if not category or category not in COMPLAINT_CATEGORIES:
        errors.append("Please choose a valid complaint category.")
    if len(subject) < 8:
        errors.append("Give the complaint a short subject (between 8 and 160 characters).")
    if len(description) < 30:
        errors.append("Describe what happened in at least 30 characters.")
    if len(location) < 2:
        errors.append("Say where the incident happened.")
    if not incident_date:
        errors.append("Choose the date of the incident.")

    return (len(errors) == 0, errors)
