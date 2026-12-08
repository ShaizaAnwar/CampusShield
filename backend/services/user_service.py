"""User account management service backed by MongoDB."""

from typing import Dict, List, Tuple

from backend.role_management.permissions import VALID_ROLES
from backend.services.audit_service import AuditService
from backend.user_management.manager import ACCOUNT_STATUSES, validate_status_change
from backend.utils.validation import (
    clean_choice,
    clean_department,
    clean_email,
    clean_name,
    clean_phone,
    clean_search,
    clean_student_id,
    validate_object_id,
)
from database.models.user_model import build_user_document
from database.repositories.user_repository import UserRepository
from security.authorization import AuthorizationGuard
from security.passwords import PasswordManager

MAX_PASSWORD_LENGTH = 1024


class UserService:
    """Handles user listing, profile updates, status updates, and admin user creation."""

    def __init__(self):
        self.repository = UserRepository()
        self.audit_service = AuditService()
        self.password_manager = PasswordManager()

    def get_users(
        self,
        role_filter: str = "",
        status_filter: str = "",
        search_query: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated users from MongoDB with validated filters."""
        clean_role, _ = clean_choice(role_filter, "role", VALID_ROLES, default="")
        clean_status, _ = clean_choice(
            status_filter, "status", ACCOUNT_STATUSES, default=""
        )
        return self.repository.find_all(
            role=clean_role,
            status=clean_status,
            search=clean_search(search_query),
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
        self, user_id: str, department: str, phone: str = ""
    ) -> Dict:
        """Update permitted profile fields for a logged-in student."""
        clean_department_value, dept_error = clean_department(department)
        if dept_error:
            return {"success": False, "error": dept_error}
        clean_phone_value, phone_error = clean_phone(phone)
        if phone_error:
            return {"success": False, "error": phone_error}

        updated = self.repository.update_profile(
            user_id=user_id,
            department=clean_department_value,
            phone=clean_phone_value,
        )
        if not updated:
            return {"success": False, "error": "User record could not be updated."}

        user = self.repository.find_by_id(user_id)
        self.audit_service.record_activity(
            user_id=user_id,
            user_name=user["full_name"],
            user_role=user["role"],
            action="Profile Updated",
            related_record_id=user_id,
            details="Updated department or contact details",
        )
        return {"success": True, "user": user}

    def update_notification_prefs(
        self, user_id: str, prefs: Dict[str, bool]
    ) -> Dict:
        """Persist student notification preferences in MongoDB."""
        if not isinstance(prefs, dict):
            return {"success": False, "error": "Invalid notification preferences."}
        allowed = ("updates", "decisions", "digest")
        clean_prefs = {key: bool(prefs.get(key, False)) for key in allowed}
        ok = self.repository.update_notification_prefs(user_id, clean_prefs)
        if not ok:
            return {"success": False, "error": "Unable to save notification preferences."}
        return {"success": True}

    def change_student_password(
        self, user_id: str, current_password: str, new_password: str
    ) -> Dict:
        """Verify current password, enforce strong password policy, and store an Argon2id hash."""
        if not isinstance(current_password, str) or not isinstance(new_password, str):
            return {"success": False, "error": "Password fields must be provided as text."}
        if len(current_password) > MAX_PASSWORD_LENGTH or len(new_password) > MAX_PASSWORD_LENGTH:
            return {"success": False, "error": "Password exceeds the maximum allowed length."}

        auth_doc = self.repository.find_auth_record_by_id(user_id)
        if not auth_doc:
            return {"success": False, "error": "Account not found."}

        is_valid, _ = self.password_manager.verify_and_upgrade(
            current_password or "", auth_doc
        )
        if not is_valid:
            return {"success": False, "error": "Current password is incorrect."}

        policy_ok, policy_errors = self.password_manager.validate_password_policy(
            new_password or "",
            email=auth_doc.get("email", ""),
            full_name=auth_doc.get("full_name", ""),
            student_id=auth_doc.get("student_id", ""),
        )
        if not policy_ok:
            return {"success": False, "error": " ".join(policy_errors)}

        new_hash = self.password_manager.hash_password(new_password)
        updated_user = self.repository.update_password_and_invalidate_sessions(
            user_id, new_hash
        )
        if not updated_user:
            return {"success": False, "error": "Unable to update password."}

        self.audit_service.record_activity(
            user_id=user_id,
            user_name=updated_user["full_name"],
            user_role=updated_user["role"],
            action="Password Updated",
            related_record_id=user_id,
            details="Updated account password with Argon2id hash and rotated session version",
        )
        return {"success": True, "user": updated_user}

    def toggle_user_status(
        self, target_user_id: str, new_status: str, admin_user: dict
    ) -> Dict:
        """Activate or deactivate a user account in MongoDB."""
        if not AuthorizationGuard.check_permission(
            admin_user.get("role", ""), "users:toggle_status"
        ):
            return {"success": False, "error": "Your role cannot change account status."}

        target_id = validate_object_id(target_user_id)
        if not target_id:
            return {"success": False, "error": "User account not found."}

        is_valid, error = validate_status_change(new_status)
        if not is_valid:
            return {"success": False, "error": error}

        target = self.repository.find_by_id(target_id)
        if not target:
            return {"success": False, "error": "User account not found."}

        if target["id"] == admin_user["id"] and new_status == "Inactive":
            return {
                "success": False,
                "error": "You cannot deactivate your own active administrator session.",
            }

        self.repository.update_status(target_id, new_status)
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
        if not AuthorizationGuard.check_permission(
            admin_user.get("role", ""), "users:manage"
        ):
            return {"success": False, "error": "Your role cannot create user accounts."}
        if not isinstance(form_data, dict):
            return {"success": False, "error": "Invalid account details submitted."}

        full_name, name_error = clean_name(form_data.get("full_name"))
        if name_error:
            return {"success": False, "error": name_error}
        email, email_error = clean_email(form_data.get("email"))
        if email_error:
            return {"success": False, "error": email_error}
        role, role_error = clean_choice(
            form_data.get("role"), "role", VALID_ROLES, required=True
        )
        if role_error:
            return {"success": False, "error": role_error}

        student_id = ""
        if role == "Student":
            student_id, student_error = clean_student_id(form_data.get("student_id"))
            if student_error:
                return {"success": False, "error": student_error}
        department = ""
        if (form_data.get("department") or "").strip():
            department, dept_error = clean_department(form_data.get("department"))
            if dept_error:
                return {"success": False, "error": dept_error}

        password = form_data.get("password") or ""
        if not isinstance(password, str):
            return {"success": False, "error": "Password must be provided as text."}
        if len(password) > MAX_PASSWORD_LENGTH:
            return {"success": False, "error": "Password exceeds the maximum allowed length."}

        policy_ok, policy_errors = self.password_manager.validate_password_policy(
            password,
            email=email,
            full_name=full_name,
            student_id=student_id,
        )
        if not policy_ok:
            return {"success": False, "error": " ".join(policy_errors)}
        if self.repository.find_by_email(email):
            return {"success": False, "error": "An account with that email already exists."}
        if student_id and self.repository.find_by_student_id(student_id):
            return {"success": False, "error": "An account with that Student ID already exists."}

        password_hash = self.password_manager.hash_password(password)
        doc = build_user_document(
            full_name=full_name,
            email=email,
            password_hash=password_hash,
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
