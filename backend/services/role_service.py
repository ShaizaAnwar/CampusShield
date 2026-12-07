"""Role assignment and complaint assignment service for System Administrator."""

from typing import Dict, List, Tuple

from backend.case_management.investigator import CASE_PRIORITIES
from backend.role_management.permissions import (
    ROLE_DESCRIPTIONS,
    VALID_ROLES,
    validate_role_assignment,
)
from backend.services.audit_service import AuditService
from database.repositories.complaint_repository import ComplaintRepository
from database.repositories.user_repository import UserRepository


class RoleService:
    """Handles user role changes, complaint routing, and admin charts in MongoDB."""

    def __init__(self):
        self.user_repository = UserRepository()
        self.complaint_repository = ComplaintRepository()
        self.audit_service = AuditService()

    def get_role_matrix(self) -> Dict[str, dict]:
        """Return canonical CampusShield roles and descriptions."""
        return ROLE_DESCRIPTIONS

    def get_valid_roles(self) -> List[str]:
        """Return list of canonical role names."""
        return list(VALID_ROLES)

    def assign_role(self, target_user_id: str, new_role: str, admin_user: dict) -> Dict:
        """Persist a role update in MongoDB `users` and log activity."""
        is_valid, error = validate_role_assignment(new_role)
        if not is_valid:
            return {"success": False, "error": error}

        target = self.user_repository.find_by_id(target_user_id)
        if not target:
            return {"success": False, "error": "User account not found."}

        self.user_repository.update_role(target_user_id, new_role)
        self.audit_service.record_activity(
            user_id=admin_user["id"],
            user_name=admin_user["full_name"],
            user_role=admin_user["role"],
            action="User Role Changed",
            related_record_id=target["email"],
            details=f"Role changed from {target['role']} to {new_role}",
        )
        return {"success": True, "target_email": target["email"], "new_role": new_role}

    def get_admin_complaints(
        self,
        status_filter: str = "",
        assignment_filter: str = "",
        search_query: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated complaints for Administrator assignment oversight (without description content)."""
        items, total = self.complaint_repository.find_all(
            status=status_filter,
            assignment_state=assignment_filter,
            search=search_query,
            page=page,
            per_page=per_page,
        )
        # Ensure System Administrator does not automatically receive confidential narrative descriptions
        sanitized: List[dict] = []
        for item in items:
            row = dict(item)
            row.pop("description", None)
            row.pop("internal_notes", None)
            row.pop("additional_info", None)
            if row.get("anonymous"):
                row["student_name"] = "Anonymous reporter"
                row["student_email"] = "Hidden"
                row["reporter_display"] = "Anonymous reporter"
            sanitized.append(row)
        return sanitized, total

    def get_admin_complaint_stats(self) -> Dict[str, int]:
        """Return global complaint counts from MongoDB."""
        return self.complaint_repository.get_admin_stats()

    def get_admin_chart_data(self) -> Dict[str, Dict[str, int]]:
        """Return complaint status breakdown for Admin Dashboard DonutChart."""
        return {
            "complaint_status": self.complaint_repository.get_status_chart_counts(),
        }

    def get_officer_workloads(self) -> List[Dict]:
        """Return active Case Officers with their current open case count."""
        officers = self.user_repository.find_active_officers()
        counts = self.complaint_repository.get_officer_open_counts()
        workloads = []
        for off in officers:
            workloads.append(
                {
                    "id": off["id"],
                    "name": off["full_name"],
                    "department": off.get("department", ""),
                    "open_cases": counts.get(off["id"], 0),
                }
            )
        return workloads

    def assign_complaint_to_officer(
        self,
        reference_number: str,
        officer_id: str,
        priority: str,
        admin_user: dict,
    ) -> Dict:
        """Assign or reassign a complaint to an active Case Officer."""
        officer = self.user_repository.find_by_id(officer_id)
        if not officer or officer.get("role") != "Case Officer":
            return {"success": False, "error": "Please select a valid Case Officer."}
        if officer.get("account_status") != "Active":
            return {"success": False, "error": "Selected Case Officer account is inactive."}

        clean_priority = priority if priority in CASE_PRIORITIES else "Medium"
        ok = self.complaint_repository.assign_officer(
            reference_number=reference_number,
            officer_id=officer["id"],
            officer_name=officer["full_name"],
            admin_name=admin_user["full_name"],
            priority=clean_priority,
        )
        if not ok:
            return {"success": False, "error": "Complaint record not found."}

        self.audit_service.record_activity(
            user_id=admin_user["id"],
            user_name=admin_user["full_name"],
            user_role=admin_user["role"],
            action="Complaint Assigned",
            related_record_id=reference_number,
            details=f"Assigned to Case Officer {officer['full_name']} (Priority: {clean_priority})",
        )
        return {
            "success": True,
            "reference_number": reference_number,
            "officer_name": officer["full_name"],
        }
