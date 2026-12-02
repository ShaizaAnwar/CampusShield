"""Role definitions and planned Phase 2 permission matrix."""

from typing import Dict, List, Tuple

VALID_ROLES: List[str] = [
    "Student",
    "Case Officer",
    "Auditor",
    "System Administrator",
]

ROLE_DESCRIPTIONS: Dict[str, dict] = {
    "Student": {
        "summary": "Submit confidential complaints and track personal case progress.",
        "permissions": [
            "Submit new complaints",
            "View own submitted complaints",
            "Manage personal notification preferences",
        ],
        "restrictions": [
            "Cannot view other students' complaints",
            "Cannot modify investigation status or audit logs",
        ],
    },
    "Case Officer": {
        "summary": "Review assigned complaints, record investigation notes, and issue resolutions.",
        "permissions": [
            "View assigned complaints",
            "Record investigation notes",
            "Update case status and resolution decisions",
        ],
        "restrictions": [
            "Cannot access unassigned complaints (Phase 2)",
            "Cannot modify user roles or delete audit records",
        ],
    },
    "Auditor": {
        "summary": "Perform independent, read-only oversight of audit trails and security events.",
        "permissions": [
            "View system audit logs (read-only)",
            "View security events and alerts (read-only)",
            "Filter compliance activity by date and action",
        ],
        "restrictions": [
            "Strictly read-only access",
            "No access to confidential complaint descriptions",
        ],
    },
    "System Administrator": {
        "summary": "Administer university user accounts, activation state, and role assignments.",
        "permissions": [
            "View user directory",
            "Activate or deactivate user accounts",
            "Assign or change user roles",
        ],
        "restrictions": [
            "No automatic access to confidential complaint contents",
            "Cannot alter or delete audit trail entries",
        ],
    },
}


def validate_role_assignment(role_name: str) -> Tuple[bool, str]:
    """Validate that a requested role matches the four canonical CampusShield roles."""
    if role_name not in VALID_ROLES:
        return False, f"Invalid role '{role_name}'."
    return True, ""
