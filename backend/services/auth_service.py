"""Authentication and student registration service backed by MongoDB."""

import re
from typing import Dict, List, Tuple

from backend.services.audit_service import AuditService
from database.models.user_model import build_user_document
from database.repositories.user_repository import UserRepository

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class AuthService:
    """Handles student registration and demonstration login against MongoDB `users`."""

    def __init__(self):
        self.user_repo = UserRepository()
        self.audit_service = AuditService()

    def validate_registration(self, form_data: dict) -> Tuple[bool, List[str]]:
        """Validate student registration fields."""
        errors: List[str] = []

        full_name = (form_data.get("full_name") or "").strip()
        email = (form_data.get("email") or "").strip().lower()
        student_id = (form_data.get("student_id") or "").strip().upper()
        password = form_data.get("password") or ""
        confirm_password = form_data.get("confirm_password") or ""
        terms_accepted = form_data.get("terms") == "on"

        if len(full_name) < 2:
            errors.append("Full name is required (at least 2 characters).")
        if not email or not EMAIL_REGEX.match(email):
            errors.append("Please enter a valid university email address.")
        if len(student_id) < 3:
            errors.append("Student ID is required (at least 3 characters).")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters.")
        if password != confirm_password:
            errors.append("Password and confirmation password do not match.")
        if not terms_accepted:
            errors.append("You must acknowledge the terms and confidentiality policy.")

        return (len(errors) == 0, errors)

    def register_student(self, form_data: dict) -> Dict:
        """Create a new Student account in MongoDB (never accepts user-selected roles)."""
        is_valid, errors = self.validate_registration(form_data)
        if not is_valid:
            return {"success": False, "errors": errors}

        email = form_data["email"].strip().lower()
        student_id = form_data["student_id"].strip().upper()

        if self.user_repo.find_by_email(email):
            return {
                "success": False,
                "errors": ["An account with this university email already exists."],
            }
        if self.user_repo.find_by_student_id(student_id):
            return {
                "success": False,
                "errors": ["An account with this Student ID is already registered."],
            }

        user_doc = build_user_document(
            full_name=form_data["full_name"],
            email=email,
            password=form_data["password"],
            role="Student",  # Always Student for public registration
            student_id=student_id,
            department=form_data.get("department", ""),
            account_status="Active",
        )
        created = self.user_repo.create(user_doc)

        self.audit_service.record_activity(
            user_id=created["id"],
            user_name=created["full_name"],
            user_role=created["role"],
            action="Student Registered",
            related_record_id=created.get("student_id", created["id"]),
            details=f"Registered university email {created['email']}",
        )
        return {"success": True, "user": created}

    def authenticate(self, email: str, password: str) -> Dict:
        """
        Verify demonstration credentials against MongoDB `users`.

        NOTE: Uses plain demonstration credential matching for this phase.
        Password hashing is intentionally deferred to the security phase.
        """
        clean_email = (email or "").strip().lower()
        if not clean_email or not password:
            return {
                "success": False,
                "error": "Please enter both your university email and password.",
            }

        user = self.user_repo.find_by_email(clean_email)
        if not user:
            return {"success": False, "error": "Invalid university email or password."}

        if user.get("account_status") != "Active":
            return {
                "success": False,
                "error": "This account is currently deactivated. Please contact a System Administrator.",
            }

        if user.get("password") != password:
            return {"success": False, "error": "Invalid university email or password."}

        self.audit_service.record_activity(
            user_id=user["id"],
            user_name=user["full_name"],
            user_role=user["role"],
            action="User Logged In",
            related_record_id=user["id"],
            details=f"Logged into {user['role']} portal",
        )
        return {"success": True, "user": user}

    def get_user_by_id(self, user_id: str):
        """Fetch current user record from MongoDB."""
        return self.user_repo.find_by_id(user_id)
