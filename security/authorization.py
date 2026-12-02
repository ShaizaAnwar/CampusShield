"""
Authorization & Role-Based Access Control (RBAC) interface for CampusShield.

PHASE 1 STATUS:
    Not enforced. Defines the permission boundary for Phase 2 integration.
"""

from typing import Dict, List


# Planned permission map for Phase 2 enforcement (consistent role names)
ROLE_PERMISSIONS: Dict[str, List[str]] = {
    "Student": [
        "complaints:submit",
        "complaints:view_own",
    ],
    "Case Officer": [
        "cases:view_assigned",
        "cases:investigate",
        "cases:update_status",
    ],
    "Auditor": [
        "audit:view_logs",
        "audit:view_security_events",
        "access:read_only",
    ],
    "System Administrator": [
        "users:manage",
        "users:toggle_status",
        "roles:assign",
        # Explicitly NO automatic access to confidential complaint contents
    ],
}


class AuthorizationGuard:
    """Placeholder contract for future RBAC, ownership, and assignment checks."""

    def check_permission(self, user_role: str, required_permission: str) -> bool:
        """
        Verify whether a user role is authorized for an action.

        TODO (Phase 2):
            - Enforce role permissions via Flask decorators / service guards.
            - Deny by default if role or permission is missing.
            - Log denied access attempts as security events.
        """
        # Phase 1: Permissive passthrough for UI demonstration only.
        return True

    def verify_student_ownership(self, student_id: str, complaint_record: dict) -> bool:
        """
        Ensure a Student can only view their own submitted complaints.

        TODO (Phase 2):
            - Compare authenticated user_id against complaint_record["student_id"].
            - Raise PermissionError and emit security event on mismatch.
        """
        return True

    def verify_officer_assignment(self, officer_id: str, case_record: dict) -> bool:
        """
        Ensure a Case Officer can only access cases assigned to them.

        TODO (Phase 2):
            - Compare authenticated officer_id against case_record["assigned_officer_id"].
            - Raise PermissionError and emit security event on mismatch.
        """
        return True
