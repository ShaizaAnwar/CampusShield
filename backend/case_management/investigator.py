"""Case Officer investigation statuses and validation helpers."""

from typing import List, Tuple

from backend.utils.validation import (
    MAX_CASE_NOTE,
    MAX_DECISION,
    MAX_STUDENT_UPDATE,
    clean_string,
)

CASE_STATUS_OPTIONS: List[str] = [
    "Under Review",
    "Assigned",
    "Investigation in Progress",
    "Resolved",
    "Closed",
]

CASE_PRIORITIES: List[str] = ["Low", "Medium", "High", "Critical"]


def validate_case_update(form_data: dict) -> Tuple[bool, List[str]]:
    """Validate Case Officer update inputs, types, and bounded lengths."""
    errors: List[str] = []
    if not isinstance(form_data, dict):
        return False, ["Case update data must be submitted as a form."]

    status, error = clean_string(form_data.get("status"), "Status", 80)
    if error:
        errors.append(error)
    priority, error = clean_string(form_data.get("priority"), "Priority", 40)
    if error:
        errors.append(error)
    internal_note, error = clean_string(
        form_data.get("internal_note"), "Internal note", MAX_CASE_NOTE
    )
    if error:
        errors.append(error)
    student_update, error = clean_string(
        form_data.get("student_update"), "Student update", MAX_STUDENT_UPDATE
    )
    if error:
        errors.append(error)
    decision, error = clean_string(form_data.get("decision"), "Decision", MAX_DECISION)
    if error:
        errors.append(error)

    if status not in CASE_STATUS_OPTIONS:
        errors.append("Please select a valid case status.")
    if priority not in CASE_PRIORITIES:
        errors.append("Please select a valid priority level.")
    if status in ("Resolved", "Closed") and len(decision) < 10:
        errors.append(
            "A decision of at least 10 characters is required when the status is Resolved or Closed."
        )
    if not internal_note and not student_update and not decision and status not in CASE_STATUS_OPTIONS:
        errors.append("Please provide an update or decision.")

    return (len(errors) == 0, errors)
