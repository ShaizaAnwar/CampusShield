"""Authorization & Role-Based Access Control (RBAC) for CampusShield.

The Flask routes enforce the role portal boundary with ``role_required``. This
module adds defence-in-depth permission checks plus ownership/assignment guards
used by services before sensitive records are returned or changed.
"""

import hmac
from typing import Dict, List

VALID_ROLES: List[str] = [
    "Student",
    "Case Officer",
    "Auditor",
    "System Administrator",
]

ROLE_PERMISSIONS: Dict[str, List[str]] = {
    "Student": [
        "complaints:submit",
        "complaints:view_own",
        "profile:update_own",
        "account:security",
    ],
    "Case Officer": [
        "cases:view_assigned",
        "cases:investigate",
        "cases:update_status",
        "account:security",
    ],
    "Auditor": [
        "audit:view_logs",
        "audit:view_security_events",
        "access:read_only",
        "account:security",
    ],
    "System Administrator": [
        "users:manage",
        "users:toggle_status",
        "roles:assign",
        "complaints:assign",
        "complaints:view_metadata",
        "account:security",
        # Explicitly NO automatic access to confidential complaint contents
    ],
}

CONFIDENTIAL_COMPLAINT_FIELDS = (
    "description",
    "additional_info",
    "internal_notes",
    "decision",
    "student_updates",
)

CONFIDENTIAL_VIEWER_ROLES = ("Auditor", "System Administrator")


def _same_id(left, right) -> bool:
    """Constant-time comparison for opaque record identifiers."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if not left or not right:
        return False
    return hmac.compare_digest(left, right)


class AuthorizationGuard:
    """Enforces role permissions, ownership, and assignment boundaries."""

    @staticmethod
    def check_permission(user_role: str, required_permission: str) -> bool:
        """Deny by default when the role or permission is missing."""
        if not isinstance(user_role, str) or not isinstance(required_permission, str):
            return False
        return required_permission in ROLE_PERMISSIONS.get(user_role, [])

    @staticmethod
    def has_role(user_role: str, *allowed_roles: str) -> bool:
        """Return whether the supplied role is one of the allowed canonical roles."""
        return isinstance(user_role, str) and user_role in allowed_roles

    @staticmethod
    def verify_student_ownership(student_id: str, complaint_record: dict) -> bool:
        """Ensure a Student can only access a complaint they submitted."""
        if not isinstance(complaint_record, dict):
            return False
        return _same_id(student_id, complaint_record.get("student_id"))

    @staticmethod
    def verify_officer_assignment(officer_id: str, case_record: dict) -> bool:
        """Ensure a Case Officer can only access a case assigned to them."""
        if not isinstance(case_record, dict):
            return False
        return _same_id(officer_id, case_record.get("assigned_officer_id"))

    @staticmethod
    def can_view_confidential(user_role: str) -> bool:
        """Only Students (own records) and assigned Case Officers see narratives."""
        return user_role not in CONFIDENTIAL_VIEWER_ROLES

    @staticmethod
    def sanitize_complaint(complaint_record: dict, viewer_role: str) -> dict:
        """Strip confidential fields for oversight/admin roles."""
        item = dict(complaint_record)
        if viewer_role in CONFIDENTIAL_VIEWER_ROLES:
            for field in CONFIDENTIAL_COMPLAINT_FIELDS:
                item.pop(field, None)
        return item
