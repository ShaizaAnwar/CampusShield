"""Case Officer investigation statuses and validation helpers."""

from typing import List, Tuple

CASE_STATUS_OPTIONS: List[str] = [
    "Under Review",
    "Assigned",
    "Investigation in Progress",
    "Resolved",
    "Closed",
]

CASE_PRIORITIES: List[str] = ["Low", "Medium", "High", "Critical"]


def validate_case_update(form_data: dict) -> Tuple[bool, List[str]]:
    """Validate Case Officer update inputs."""
    errors: List[str] = []

    status = (form_data.get("status") or "").strip()
    priority = (form_data.get("priority") or "").strip()
    internal_note = (form_data.get("internal_note") or "").strip()
    student_update = (form_data.get("student_update") or "").strip()
    decision = (form_data.get("decision") or "").strip()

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
