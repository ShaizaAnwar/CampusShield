"""Secure password reset service backed by MongoDB `password_resets`."""

import re
import smtplib
from email.message import EmailMessage
from typing import Callable, Dict, Optional

from backend.services.audit_service import AuditService
from config import Config
from database.repositories.password_reset_repository import PasswordResetRepository
from database.repositories.user_repository import UserRepository
from security.passwords import PasswordManager
from security.tokens import ResetTokenManager

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
NEUTRAL_RESET_MESSAGE = (
    "If an active university account matches that email address, password reset "
    "instructions have been issued. Reset links expire after 15 minutes."
)
INVALID_TOKEN_MESSAGE = (
    "This password reset link is invalid, expired, or has already been used."
)


class PasswordResetService:
    """Issues single-use time-limited reset tokens and completes password resets safely."""

    def __init__(
        self,
        mail_handler: Optional[Callable[[str, str, str], None]] = None,
    ):
        self.user_repo = UserRepository()
        self.reset_repo = PasswordResetRepository()
        self.audit_service = AuditService()
        self.token_manager = ResetTokenManager()
        self.password_manager = PasswordManager()
        self.mail_handler = mail_handler

    def _deliver_reset_email(
        self, recipient_email: str, reset_link: str, raw_token: str
    ) -> None:
        """
        Deliver reset link via configured handler or SMTP.
        Never logs `raw_token` or exposes it in HTTP responses/templates.
        """
        if self.mail_handler is not None:
            self.mail_handler(recipient_email, reset_link, raw_token)
            return

        if not Config.SMTP_HOST:
            return

        msg = EmailMessage()
        msg["Subject"] = "CampusShield Password Reset Request"
        msg["From"] = Config.SMTP_FROM_EMAIL
        msg["To"] = recipient_email
        msg.set_content(
            "You requested a CampusShield password reset.\n\n"
            f"Reset link (valid for {Config.PASSWORD_RESET_EXPIRY_MINUTES} minutes, single use):\n"
            f"{reset_link}\n\n"
            "If you did not request this reset, you can safely ignore this message."
        )
        if Config.SMTP_USE_TLS:
            with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=10) as server:
                server.starttls()
                if Config.SMTP_USERNAME and Config.SMTP_PASSWORD:
                    server.login(Config.SMTP_USERNAME, Config.SMTP_PASSWORD)
                server.send_message(msg)
        else:
            with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=10) as server:
                if Config.SMTP_USERNAME and Config.SMTP_PASSWORD:
                    server.login(Config.SMTP_USERNAME, Config.SMTP_PASSWORD)
                server.send_message(msg)

    def request_reset(
        self,
        email: str,
        reset_url_builder: Optional[Callable[[str], str]] = None,
    ) -> Dict:
        """
        Issue a CSPRNG reset token for an active account while always returning
        a non-enumerating response.
        """
        clean_email = (email or "").strip().lower()
        if not clean_email or not EMAIL_REGEX.match(clean_email):
            return {"success": True, "message": NEUTRAL_RESET_MESSAGE}

        auth_doc = self.user_repo.find_auth_record_by_email(clean_email)
        if auth_doc and auth_doc.get("account_status") == "Active":
            user_id = auth_doc["id"]
            raw_token, token_hash = self.token_manager.generate_token()
            expires_at_dt = self.token_manager.get_expiry_utc()

            self.reset_repo.invalidate_user_tokens(user_id)
            self.reset_repo.create_token(
                user_id=user_id,
                token_hash=token_hash,
                expires_at=expires_at_dt,
            )
            reset_link = (
                reset_url_builder(raw_token)
                if reset_url_builder
                else f"/reset-password/{raw_token}"
            )
            try:
                self._deliver_reset_email(auth_doc["email"], reset_link, raw_token)
            except Exception:
                # Never reveal delivery or SMTP errors to unauthenticated callers
                pass

            self.audit_service.record_activity(
                user_id=user_id,
                user_name=auth_doc.get("full_name", "Account"),
                user_role=auth_doc.get("role", "Student"),
                action="Password Reset Requested",
                related_record_id=user_id,
                details="Issued single-use time-limited password reset token",
            )

        return {"success": True, "message": NEUTRAL_RESET_MESSAGE}

    def check_token_valid(self, raw_token: str) -> Dict:
        """Verify whether a reset token exists, is unused, unexpired, and belongs to an active user."""
        if not raw_token or len(raw_token) < 16:
            return {"valid": False, "error": INVALID_TOKEN_MESSAGE}

        token_hash = self.token_manager.hash_token(raw_token)
        record = self.reset_repo.find_valid_token(token_hash)
        if not record:
            return {"valid": False, "error": INVALID_TOKEN_MESSAGE}

        auth_doc = self.user_repo.find_auth_record_by_id(record["user_id"])
        if not auth_doc or auth_doc.get("account_status") != "Active":
            return {"valid": False, "error": INVALID_TOKEN_MESSAGE}

        return {"valid": True}

    def complete_reset(
        self, raw_token: str, new_password: str, confirm_password: str
    ) -> Dict:
        """Validate policy, atomically consume reset token, update Argon2id hash, and invalidate sessions."""
        if not raw_token or len(raw_token) < 16:
            return {"success": False, "errors": [INVALID_TOKEN_MESSAGE]}

        token_hash = self.token_manager.hash_token(raw_token)
        record = self.reset_repo.find_valid_token(token_hash)
        if not record:
            return {"success": False, "errors": [INVALID_TOKEN_MESSAGE]}

        auth_doc = self.user_repo.find_auth_record_by_id(record["user_id"])
        if not auth_doc or auth_doc.get("account_status") != "Active":
            return {"success": False, "errors": [INVALID_TOKEN_MESSAGE]}

        errors = []
        ok, policy_errors = self.password_manager.validate_password_policy(
            new_password or "",
            email=auth_doc.get("email", ""),
            full_name=auth_doc.get("full_name", ""),
            student_id=auth_doc.get("student_id", ""),
        )
        if not ok:
            errors.extend(policy_errors)
        if (new_password or "") != (confirm_password or ""):
            errors.append("The passwords do not match.")
        if errors:
            return {"success": False, "errors": errors}

        consumed = self.reset_repo.consume_token_atomic(token_hash)
        if not consumed:
            return {"success": False, "errors": [INVALID_TOKEN_MESSAGE]}

        user_id = auth_doc["id"]
        new_hash = self.password_manager.hash_password(new_password)
        updated_user = self.user_repo.update_password_and_invalidate_sessions(
            user_id, new_hash
        )
        self.reset_repo.invalidate_user_tokens(user_id)

        self.audit_service.record_activity(
            user_id=user_id,
            user_name=auth_doc.get("full_name", "Account"),
            user_role=auth_doc.get("role", "Student"),
            action="Password Reset Completed",
            related_record_id=user_id,
            details="Password updated via reset token and existing sessions invalidated",
        )
        return {"success": True, "user": updated_user}
