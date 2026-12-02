"""Administrator user account management service backed by MongoDB."""

import re
from typing import Dict, List, Tuple

from backend.services.audit_service import AuditService
from backend.user_management.manager import validate_status_change
from database.models.user_model import build_user_document
from database.repositories.user_repository import UserRepository

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class UserService:
    """Handles user listing, account status updates, profile edits, and admin user creation."""

    def __init__(self):
        self.repository = UserRepository()
        self.audit_service = AuditService()

    def get_users(
        self,
        role_filter: str = "",
        status_filter: str = "",
        search_query: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated users from MongoDB."""
        return self.repository.find_all(
            role=role_filter,
            status=status_filter,
            search=search_query,
            page=page,
            per_page=per_page,
        )

    def get_user_stats(self) -> Dict[str, int]:
        """Return live user counts from MongoDB."""
        return self.repository.count_stats()

    def get_active_officers(self) -> List[dict]:
        """Return active Case Officers for complaint assignment."""
        return self.repository.find_active_officers()

    def update_student_profile(
        self, user_id: str, full_name: str, department: str
    ) -> Dict:
        """Update permitted profile fields for a logged-in student."""
        if len((full_name or "").strip()) < 2:
            return {"success": False, "error": "Full name must be at least 2 characters."}

        updated = self.repository.update_profile(user_id, full_name, department)
        if not updated:
            return {"success": False, "error": "User record could not be updated."}

        user = self.repository.find_by_id(user_id)
        self.audit_service.record_activity(
            user_id=user_id,
            user_name=user["full_name"],
            user_role=user["role"],
            action="Profile Updated",
            related_record_id=user_id,
            details="Updated profile details",
        )
        return {"success": True, "user": user}

    def toggle_user_status(
        self, target_user_id: str, new_status: str, admin_user: dict
    ) -> Dict:
        """Activate or deactivate a user account in MongoDB."""
        is_valid, error = validate_status_change(new_status)
        if not is_valid:
            return {"success": False, "error": error}

        target = self.repository.find_by_id(target_user_id)
        if not target:
            return {"success": False, "error": "User account not found."}

        if target["id"] == admin_user["id"] and new_status == "Inactive":
            return {
                "success": False,
                "error": "You cannot deactivate your own active administrator session.",
            }

        self.repository.update_status(target_user_id, new_status)
        action = "Account Activated" if new_status == "Active" else "Account Deactivated"
        self.audit_service.record_activity(
            user_id=admin_user["id"],
            user_name=admin_user["full_name"],
            user_role=admin_user["role"],
            action=action,
            related_record_id=target["email"],
            details=f"Account status changed to {new_status}",
        )
        return {"success": True, "target_email": target["email"], "new_status": new_status}

    def create_user_by_admin(self, form_data: dict, admin_user: dict) -> Dict:
        """Allow System Administrator to create Student, Case Officer, Auditor, or Admin accounts."""
        full_name = (form_data.get("full_name") or "").strip()
        email = (form_data.get("email") or "").strip().lower()
        role = (form_data.get("role") or "").strip()
        student_id = (form_data.get("student_id") or "").strip().upper()
        department = (form_data.get("department") or "").strip()
        password = form_data.get("password") or ""

        if len(full_name) < 2:
            return {"success": False, "error": "Full name is required."}
        if not EMAIL_REGEX.match(email):
            return {"success": False, "error": "Valid university email is required."}
        if role not in ("Student", "Case Officer", "Auditor", "System Administrator"):
            return {"success": False, "error": "Invalid role selected."}
        if len(password) < 6:
            return {"success": False, "error": "Password must be at least 6 characters."}
        if role == "Student" and len(student_id) < 3:
            return {"success": False, "error": "Student ID is required for Student accounts."}
        if self.repository.find_by_email(email):
            return {"success": False, "error": "An account with that email already exists."}
        if student_id and self.repository.find_by_student_id(student_id):
            return {"success": False, "error": "An account with that Student ID already exists."}

        doc = build_user_document(
            full_name=full_name,
            email=email,
            password=password,
            role=role,
            student_id=student_id if student_id else None,
            department=department,
            account_status="Active",
        )
        created = self.repository.create(doc)

        self.audit_service.record_activity(
            user_id=admin_user["id"],
            user_name=admin_user["full_name"],
            user_role=admin_user["role"],
            action="User Created by Admin",
            related_record_id=created["email"],
            details=f"Created {role} account for {created['full_name']}",
        )
        return {"success": True, "user": created}
