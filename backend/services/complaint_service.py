"""Student complaint service backed by MongoDB `complaints`."""

from typing import Dict, List, Optional, Tuple

from backend.complaints.workflow import validate_complaint_submission
from backend.services.audit_service import AuditService
from database.models.complaint_model import build_complaint_document
from database.repositories.complaint_repository import ComplaintRepository
from security.authorization import AuthorizationGuard
from security.events import security_logger


class ComplaintService:
    """Handles student complaint creation, retrieval, charts, and statistics."""

    def __init__(self):
        self.repository = ComplaintRepository()
        self.audit_service = AuditService()

    def get_student_dashboard_stats(self, student_user_id: str) -> Dict[str, int]:
        """Compute live summary counts from MongoDB for the student."""
        return self.repository.get_student_stats(student_user_id)

    def get_student_status_chart(self, student_user_id: str) -> Dict[str, int]:
        """Return live status breakdown for the Student DonutChart."""
        return self.repository.get_status_chart_counts({"student_id": student_user_id})

    def get_student_complaints(
        self,
        student_user_id: str,
        status_filter: str = "",
        category_filter: str = "",
        search_query: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated complaints belonging to the logged-in student."""
        return self.repository.find_by_student(
            student_user_id=student_user_id,
            status=status_filter,
            category=category_filter,
            search=search_query,
            page=page,
            per_page=per_page,
        )

    def get_complaint_for_student(
        self, reference_number: str, student_user_id: str
    ) -> Optional[dict]:
        """Return a complaint only if it belongs to the requesting student."""
        complaint = self.repository.find_by_reference_number(reference_number)
        if not complaint or not AuthorizationGuard.verify_student_ownership(
            student_user_id, complaint
        ):
            return None
        sanitized = dict(complaint)
        sanitized.pop("internal_notes", None)
        return sanitized

    def submit_complaint(self, form_data: dict, student_user: dict) -> Dict:
        """Validate and persist a new complaint in MongoDB."""
        is_valid, errors = validate_complaint_submission(form_data)
        if not is_valid:
            security_logger.log(
                "INPUT_REJECTED",
                severity="WARNING",
                component="security.complaint",
                summary=f"Complaint submission rejected with {len(errors)} validation error(s).",
                actor_reference=str(student_user.get("id", "")),
                outcome="rejected",
            )
            return {"success": False, "errors": errors}

        ref_number = self.repository.generate_reference_number()
        anonymous = form_data.get("anonymous") == "on"
        doc = build_complaint_document(
            reference_number=ref_number,
            student_id=student_user["id"],
            student_name=student_user["full_name"],
            student_email=student_user["email"],
            category=form_data["category"],
            subject=form_data["subject"],
            description=form_data["description"],
            incident_date=form_data.get("incident_date", ""),
            location=form_data.get("location", ""),
            additional_info=form_data.get("additional_info", ""),
            priority="Medium",
            anonymous=anonymous,
        )
        created = self.repository.create(doc)

        self.audit_service.record_activity(
            user_id=student_user["id"],
            user_name="Anonymous Student" if anonymous else student_user["full_name"],
            user_role=student_user["role"],
            action="Complaint Submitted",
            related_record_id=created["reference_number"],
            details=f"Category: {created['category']}",
        )
        return {"success": True, "complaint": created}
