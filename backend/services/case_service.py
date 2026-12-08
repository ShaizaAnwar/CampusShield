"""Case Officer investigation service backed by MongoDB `complaints`."""

from typing import Dict, List, Optional, Tuple

from backend.case_management.investigator import validate_case_update
from backend.services.audit_service import AuditService
from database.repositories.complaint_repository import ComplaintRepository
from security.authorization import AuthorizationGuard
from security.events import security_logger


def _mask_anonymous_reporter(complaint: dict) -> dict:
    """Hide reporter identity fields from Case Officer when submitted anonymously."""
    item = dict(complaint)
    if item.get("anonymous"):
        item["student_name"] = "Anonymous reporter"
        item["student_email"] = "Hidden (anonymous submission)"
        item["reporter_display"] = "Anonymous reporter"
    return item


class CaseService:
    """Handles Case Officer assigned cases, charts, and investigation updates."""

    def __init__(self):
        self.repository = ComplaintRepository()
        self.audit_service = AuditService()

    def get_officer_dashboard_stats(self, officer_id: str) -> Dict[str, int]:
        """Return live workload metrics from MongoDB."""
        return self.repository.get_officer_stats(officer_id)

    def get_officer_chart_data(self, officer_id: str) -> Dict[str, Dict[str, int]]:
        """Return status and priority chart series for the Officer Dashboard."""
        query = {"assigned_officer_id": officer_id}
        return {
            "status": self.repository.get_status_chart_counts(query),
            "priority": self.repository.get_priority_chart_counts(query),
        }

    def get_assigned_cases(
        self,
        officer_id: str,
        status_filter: str = "",
        priority_filter: str = "",
        search_query: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated cases assigned to the given Case Officer."""
        items, total = self.repository.find_assigned_to_officer(
            officer_id=officer_id,
            status=status_filter,
            priority=priority_filter,
            search=search_query,
            page=page,
            per_page=per_page,
        )
        return [_mask_anonymous_reporter(c) for c in items], total

    def get_case_for_officer(
        self, reference_number: str, officer_id: str
    ) -> Optional[dict]:
        """Return a complaint only if it is assigned to the requesting Case Officer."""
        complaint = self.repository.find_by_reference_number(reference_number)
        if not complaint or not AuthorizationGuard.verify_officer_assignment(
            officer_id, complaint
        ):
            return None
        return _mask_anonymous_reporter(complaint)

    def update_case(
        self, reference_number: str, officer_user: dict, form_data: dict
    ) -> Dict:
        """Validate and persist Case Officer status, notes, and student-visible updates."""
        if not AuthorizationGuard.check_permission(
            officer_user.get("role", ""), "cases:investigate"
        ):
            return {
                "success": False,
                "errors": ["Your role is not permitted to update investigation records."],
            }

        case = self.get_case_for_officer(reference_number, officer_user["id"])
        if not case:
            return {
                "success": False,
                "errors": ["Case not found or not assigned to your account."],
            }

        is_valid, errors = validate_case_update(form_data)
        if not is_valid:
            security_logger.log(
                "INPUT_REJECTED",
                severity="WARNING",
                component="security.case_update",
                summary=f"Case update rejected with {len(errors)} validation error(s).",
                actor_reference=str(officer_user.get("id", "")),
                outcome="rejected",
            )
            return {"success": False, "errors": errors}

        updated = self.repository.update_case(
            reference_number=reference_number,
            officer_id=officer_user["id"],
            officer_name=officer_user["full_name"],
            new_status=form_data["status"].strip(),
            priority=form_data["priority"].strip(),
            internal_note=form_data.get("internal_note", ""),
            student_update=form_data.get("student_update", ""),
            decision=form_data.get("decision", ""),
        )
        if not updated:
            return {"success": False, "errors": ["Unable to update case record."]}

        self.audit_service.record_activity(
            user_id=officer_user["id"],
            user_name=officer_user["full_name"],
            user_role=officer_user["role"],
            action="Complaint Status Updated",
            related_record_id=reference_number,
            details=f"Status set to {form_data['status'].strip()} (Priority: {form_data['priority'].strip()})",
        )
        return {"success": True}
