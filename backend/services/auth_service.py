"""Authentication, Argon2id migration, account lockout, and TOTP MFA service."""

import time
from typing import Dict, List, Optional, Tuple

from backend.services.audit_service import AuditService
from backend.utils.validation import (
    MAX_EMAIL_LENGTH,
    MAX_MFA_CODE_LENGTH,
    clean_department,
    clean_email,
    clean_name,
    clean_student_id,
)
from database.models.user_model import build_user_document
from database.repositories.user_repository import UserRepository
from security.events import security_logger
from security.lockout import LockoutManager
from security.mfa import MFAManager
from security.passwords import PasswordManager

GENERIC_LOGIN_ERROR = "Invalid university email or password."


def _log_security(
    event_type: str,
    severity: str,
    summary: str,
    actor_reference: str = "",
    outcome: str = "",
) -> None:
    """Emit a metadata-only security event; never break authentication on logging."""
    try:
        security_logger.log(
            event_type,
            severity=severity,
            component="security.auth",
            summary=summary,
            actor_reference=actor_reference,
            outcome=outcome,
        )
    except Exception:
        pass


class AuthService:
    """Handles student registration, Argon2id authentication, lockout, and MFA."""

    def __init__(self):
        self.user_repo = UserRepository()
        self.audit_service = AuditService()
        self.password_manager = PasswordManager()
        self.lockout_manager = LockoutManager()
        self.mfa_manager = MFAManager()
        # Precomputed Argon2id dummy hash used to equalize work when email is unknown or locked.
        self._dummy_hash = self.password_manager.hash_password(
            "Dummy!Timing#Guard9284"
        )

    def validate_registration(self, form_data: dict) -> Tuple[bool, List[str]]:
        """Validate student registration fields and strong password policy."""
        errors: List[str] = []
        if not isinstance(form_data, dict):
            return False, ["Registration data must be submitted as a form."]

        full_name, error = clean_name(form_data.get("full_name"))
        if error:
            errors.append(error)
        email, error = clean_email(form_data.get("email"))
        if error:
            errors.append(error)
        student_id, error = clean_student_id(form_data.get("student_id"))
        if error:
            errors.append(error)
        department, error = clean_department(form_data.get("department"))
        if error:
            errors.append(error)

        password = form_data.get("password") or ""
        confirm_password = form_data.get("confirm_password") or ""
        terms_accepted = form_data.get("terms") == "on"
        if not isinstance(password, str):
            errors.append("Password must be provided as text.")
            password = ""
        if not isinstance(confirm_password, str):
            errors.append("Password confirmation must be provided as text.")
            confirm_password = ""

        pw_ok, pw_errors = self.password_manager.validate_password_policy(
            password,
            email=email,
            full_name=full_name,
            student_id=student_id,
        )
        if not pw_ok:
            errors.extend(pw_errors)

        if password != confirm_password:
            errors.append("The passwords do not match.")
        if not terms_accepted:
            errors.append("Confirm that you accept the confidentiality policy.")

        return (len(errors) == 0, errors)

    def register_student(self, form_data: dict) -> Dict:
        """Create a new Student account with an Argon2id hash (never accepts role selection)."""
        is_valid, errors = self.validate_registration(form_data)
        if not is_valid:
            return {"success": False, "errors": errors}

        full_name, _ = clean_name(form_data.get("full_name"))
        email, _ = clean_email(form_data.get("email"))
        student_id, _ = clean_student_id(form_data.get("student_id"))
        department, _ = clean_department(form_data.get("department"))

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

        password_hash = self.password_manager.hash_password(form_data["password"])
        user_doc = build_user_document(
            full_name=full_name,
            email=email,
            password_hash=password_hash,
            role="Student",
            student_id=student_id,
            department=department,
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

    def authenticate(self, email: str, password: str, apply_delay: bool = True) -> Dict:
        """
        Verify credentials with Argon2id (and transparent legacy migration),
        progressive delays, atomic lockout tracking, and non-enumerating errors.
        """
        if not isinstance(email, str) or not isinstance(password, str):
            return {"success": False, "error": GENERIC_LOGIN_ERROR}
        clean_email = (email or "").strip().lower()
        if (
            not clean_email
            or not password
            or len(clean_email) > MAX_EMAIL_LENGTH
            or len(password) > 1024
        ):
            _log_security(
                "LOGIN_FAILED",
                "WARNING",
                "Login rejected: malformed or oversized credentials.",
                outcome="rejected",
            )
            return {
                "success": False,
                "error": "Enter your university email address and password.",
            }

        auth_doc = self.user_repo.find_auth_record_by_email(clean_email)
        if not auth_doc:
            # Perform dummy Argon2id check to keep timing uniform across unknown emails
            self.password_manager.verify_password(password, self._dummy_hash)
            _log_security(
                "LOGIN_FAILED",
                "WARNING",
                "Login failed: credentials did not match an active account.",
                outcome="failed",
            )
            return {"success": False, "error": GENERIC_LOGIN_ERROR}

        user_id = auth_doc["id"]

        is_locked, _ = self.lockout_manager.is_locked(auth_doc)
        if is_locked:
            self.password_manager.verify_password(password, self._dummy_hash)
            _log_security(
                "LOGIN_FAILED",
                "WARNING",
                "Login blocked while the account lockout window is active.",
                actor_reference=user_id,
                outcome="locked",
            )
            self.audit_service.record_activity(
                user_id=user_id,
                user_name=auth_doc.get("full_name", "Account"),
                user_role=auth_doc.get("role", "Student"),
                action="Login Failed",
                related_record_id=user_id,
                details="Login attempt blocked during active temporary lockout window",
            )
            return {"success": False, "error": GENERIC_LOGIN_ERROR}

        is_valid, upgraded_hash = self.password_manager.verify_and_upgrade(
            password, auth_doc
        )
        if not is_valid:
            lock_info = self.user_repo.record_failed_login_atomic(
                user_id, self.lockout_manager
            )
            if apply_delay:
                delay = self.lockout_manager.get_progressive_delay_seconds(
                    int(lock_info.get("attempts", 0))
                )
                if delay > 0:
                    time.sleep(delay)

            self.audit_service.record_activity(
                user_id=user_id,
                user_name=auth_doc.get("full_name", "Account"),
                user_role=auth_doc.get("role", "Student"),
                action="Login Failed",
                related_record_id=user_id,
                details=f"Invalid password attempt ({lock_info.get('attempts', 1)})",
            )
            _log_security(
                "LOGIN_FAILED",
                "WARNING",
                "Login failed: password verification did not succeed.",
                actor_reference=user_id,
                outcome="failed",
            )
            if lock_info.get("newly_locked"):
                self.audit_service.record_activity(
                    user_id=user_id,
                    user_name=auth_doc.get("full_name", "Account"),
                    user_role=auth_doc.get("role", "Student"),
                    action="Account Temporarily Locked",
                    related_record_id=user_id,
                    details=f"Temporary lockout applied until {lock_info.get('locked_until')}",
                )
                _log_security(
                    "ACCOUNT_LOCKED",
                    "WARNING",
                    "Account temporarily locked after repeated failed sign-in attempts.",
                    actor_reference=user_id,
                    outcome="locked",
                )
            return {"success": False, "error": GENERIC_LOGIN_ERROR}

        if auth_doc.get("account_status") != "Active":
            _log_security(
                "LOGIN_FAILED",
                "WARNING",
                "Login blocked: the account is not active.",
                actor_reference=user_id,
                outcome="blocked",
            )
            return {
                "success": False,
                "error": "This account is currently deactivated. Contact a System Administrator.",
            }

        if upgraded_hash:
            self.user_repo.upgrade_password_hash(user_id, upgraded_hash)

        self.user_repo.reset_lockout_atomic(user_id)
        user = self.user_repo.find_by_id(user_id)

        if auth_doc.get("mfa_enabled"):
            return {"success": True, "mfa_required": True, "user": user}

        self.audit_service.record_activity(
            user_id=user["id"],
            user_name=user["full_name"],
            user_role=user["role"],
            action="User Logged In",
            related_record_id=user["id"],
            details=f"Signed in to {user['role']} portal",
        )
        _log_security(
            "LOGIN_SUCCESS",
            "INFO",
            "Password authentication succeeded.",
            actor_reference=user["id"],
            outcome="success",
        )
        return {"success": True, "mfa_required": False, "user": user}

    def begin_mfa_enrollment(self, user_id: str) -> Dict:
        """Generate and store an encrypted pending TOTP secret + QR code for enrollment."""
        auth_doc = self.user_repo.find_auth_record_by_id(user_id)
        if not auth_doc:
            return {"success": False, "error": "Account not found."}

        plain_secret = self.mfa_manager.generate_totp_secret()
        encrypted = self.mfa_manager.encrypt_secret(plain_secret, user_id)
        if not self.user_repo.save_pending_mfa_secret(user_id, encrypted):
            return {"success": False, "error": "Unable to initialize MFA setup."}

        uri = self.mfa_manager.get_provisioning_uri(
            plain_secret, auth_doc.get("email", "")
        )
        qr_data_uri = self.mfa_manager.generate_qr_svg_data_uri(uri)
        return {
            "success": True,
            "manual_secret": plain_secret,
            "qr_data_uri": qr_data_uri,
            "email": auth_doc.get("email", ""),
        }

    def get_pending_mfa_setup(self, user_id: str) -> Dict:
        """Reload QR code and manual setup key for an existing pending MFA secret."""
        auth_doc = self.user_repo.find_auth_record_by_id(user_id)
        if not auth_doc or not auth_doc.get("mfa_pending_secret_enc"):
            return {"success": False}
        try:
            plain_secret = self.mfa_manager.decrypt_secret(
                auth_doc["mfa_pending_secret_enc"], user_id
            )
        except Exception:
            return {"success": False}
        uri = self.mfa_manager.get_provisioning_uri(
            plain_secret, auth_doc.get("email", "")
        )
        return {
            "success": True,
            "manual_secret": plain_secret,
            "qr_data_uri": self.mfa_manager.generate_qr_svg_data_uri(uri),
            "email": auth_doc.get("email", ""),
        }

    def confirm_mfa_enrollment(
        self, user_id: str, otp_code: str, now_timestamp: Optional[float] = None
    ) -> Dict:
        """Verify the initial TOTP code before activating MFA and issuing 8 recovery codes."""
        if not isinstance(otp_code, str) or len(otp_code.strip()) > MAX_MFA_CODE_LENGTH:
            return {"success": False, "error": "Enter a valid 6-digit verification code."}
        otp_code = otp_code.strip()
        auth_doc = self.user_repo.find_auth_record_by_id(user_id)
        if not auth_doc or not auth_doc.get("mfa_pending_secret_enc"):
            return {
                "success": False,
                "error": "No pending MFA setup was found. Start MFA setup again.",
            }

        pending_enc = auth_doc["mfa_pending_secret_enc"]
        try:
            plain_secret = self.mfa_manager.decrypt_secret(pending_enc, user_id)
        except Exception:
            return {
                "success": False,
                "error": "Unable to decrypt pending MFA secret. Start setup again.",
            }

        valid, matched_step = self.mfa_manager.verify_totp_code(
            plain_secret,
            otp_code,
            last_used_step=0,
            valid_window=1,
            now_timestamp=now_timestamp,
        )
        if not valid or matched_step is None:
            return {
                "success": False,
                "error": "Invalid 6-digit verification code. Verify your authenticator clock and try again.",
            }

        plain_codes, hashed_codes = self.mfa_manager.generate_recovery_codes(count=8)
        activated = self.user_repo.activate_mfa(
            user_id=user_id,
            encrypted_secret=pending_enc,
            last_used_step=matched_step,
            hashed_recovery_codes=hashed_codes,
        )
        if not activated:
            return {"success": False, "error": "Could not activate MFA."}

        user = self.user_repo.find_by_id(user_id)
        self.audit_service.record_activity(
            user_id=user["id"],
            user_name=user["full_name"],
            user_role=user["role"],
            action="MFA Enabled",
            related_record_id=user["id"],
            details="Enabled TOTP Multi-Factor Authentication and generated 8 recovery codes",
        )
        _log_security(
            "MFA_SUCCESS",
            "INFO",
            "MFA enrollment confirmed with a valid TOTP code.",
            actor_reference=user["id"],
            outcome="success",
        )
        return {"success": True, "recovery_codes": plain_codes, "user": user}

    def verify_mfa_challenge(
        self,
        user_id: str,
        code: str,
        mode: str = "totp",
        now_timestamp: Optional[float] = None,
    ) -> Dict:
        """Verify either a 6-digit TOTP code (with replay protection) or a single-use recovery code."""
        if not isinstance(code, str) or len(code.strip()) > MAX_MFA_CODE_LENGTH:
            _log_security(
                "MFA_FAILED",
                "WARNING",
                "MFA verification rejected: malformed code.",
                actor_reference=str(user_id or ""),
                outcome="rejected",
            )
            return {"success": False, "error": "Enter a valid verification code."}
        code = code.strip()
        if mode not in ("totp", "recovery"):
            mode = "totp"
        auth_doc = self.user_repo.find_auth_record_by_id(user_id)
        if not auth_doc or auth_doc.get("account_status") != "Active":
            _log_security(
                "MFA_FAILED",
                "WARNING",
                "MFA verification failed: authentication session is no longer valid.",
                actor_reference=str(user_id or ""),
                outcome="failed",
            )
            return {"success": False, "error": "Authentication session is no longer valid."}

        if not auth_doc.get("mfa_enabled") or not auth_doc.get("mfa_secret_enc"):
            _log_security(
                "MFA_FAILED",
                "WARNING",
                "MFA verification failed: MFA is not enabled on the account.",
                actor_reference=str(user_id or ""),
                outcome="failed",
            )
            return {"success": False, "error": "MFA is not enabled on this account."}

        role = auth_doc.get("role", "Student")
        full_name = auth_doc.get("full_name", "User")

        if mode == "recovery":
            matched_idx = self.mfa_manager.find_matching_recovery_code(
                code, auth_doc.get("mfa_recovery_codes", [])
            )
            if matched_idx is None or not self.user_repo.consume_recovery_code_atomic(
                user_id, matched_idx
            ):
                self.audit_service.record_activity(
                    user_id=user_id,
                    user_name=full_name,
                    user_role=role,
                    action="MFA Failed",
                    related_record_id=user_id,
                    details="Invalid or previously used recovery code submitted",
                )
                _log_security(
                    "MFA_FAILED",
                    "WARNING",
                    "MFA recovery code verification failed.",
                    actor_reference=user_id,
                    outcome="failed",
                )
                return {
                    "success": False,
                    "error": "Invalid or already used recovery code.",
                }

            self.audit_service.record_activity(
                user_id=user_id,
                user_name=full_name,
                user_role=role,
                action="MFA Recovery Code Used",
                related_record_id=user_id,
                details="Verified login with single-use MFA recovery code",
            )
            self.audit_service.record_activity(
                user_id=user_id,
                user_name=full_name,
                user_role=role,
                action="User Logged In",
                related_record_id=user_id,
                details=f"Signed in to {role} portal after MFA recovery verification",
            )
            _log_security(
                "MFA_SUCCESS",
                "INFO",
                "MFA recovery code verified.",
                actor_reference=user_id,
                outcome="success",
            )
            _log_security(
                "LOGIN_SUCCESS",
                "INFO",
                "Login completed after MFA recovery verification.",
                actor_reference=user_id,
                outcome="success",
            )
            return {
                "success": True,
                "used_recovery": True,
                "user": self.user_repo.find_by_id(user_id),
            }

        try:
            plain_secret = self.mfa_manager.decrypt_secret(
                auth_doc["mfa_secret_enc"], user_id
            )
        except Exception:
            _log_security(
                "MFA_FAILED",
                "ERROR",
                "MFA verification failed: secret could not be decrypted.",
                actor_reference=user_id,
                outcome="error",
            )
            return {"success": False, "error": "Unable to verify MFA configuration."}

        valid, matched_step = self.mfa_manager.verify_totp_code(
            plain_secret,
            code,
            last_used_step=int(auth_doc.get("mfa_last_used_step", 0)),
            valid_window=1,
            now_timestamp=now_timestamp,
        )
        if not valid or matched_step is None:
            self.audit_service.record_activity(
                user_id=user_id,
                user_name=full_name,
                user_role=role,
                action="MFA Failed",
                related_record_id=user_id,
                details="Invalid or replayed TOTP verification code submitted",
            )
            _log_security(
                "MFA_FAILED",
                "WARNING",
                "MFA TOTP verification failed.",
                actor_reference=user_id,
                outcome="failed",
            )
            return {
                "success": False,
                "error": "Invalid or expired verification code. Enter the latest 6-digit code.",
            }

        if not self.user_repo.consume_mfa_step_atomic(user_id, matched_step):
            self.audit_service.record_activity(
                user_id=user_id,
                user_name=full_name,
                user_role=role,
                action="MFA Failed",
                related_record_id=user_id,
                details="TOTP replay attempt blocked",
            )
            _log_security(
                "MFA_FAILED",
                "WARNING",
                "MFA TOTP replay attempt blocked.",
                actor_reference=user_id,
                outcome="blocked",
            )
            return {
                "success": False,
                "error": "This verification code has already been used. Wait for the next code.",
            }

        self.audit_service.record_activity(
            user_id=user_id,
            user_name=full_name,
            user_role=role,
            action="MFA Verified",
            related_record_id=user_id,
            details="Verified TOTP second factor",
        )
        self.audit_service.record_activity(
            user_id=user_id,
            user_name=full_name,
            user_role=role,
            action="User Logged In",
            related_record_id=user_id,
            details=f"Signed in to {role} portal after MFA verification",
        )
        _log_security(
            "MFA_SUCCESS",
            "INFO",
            "MFA TOTP verification succeeded.",
            actor_reference=user_id,
            outcome="success",
        )
        _log_security(
            "LOGIN_SUCCESS",
            "INFO",
            "Login completed after MFA verification.",
            actor_reference=user_id,
            outcome="success",
        )
        return {
            "success": True,
            "used_recovery": False,
            "user": self.user_repo.find_by_id(user_id),
        }

    def regenerate_recovery_codes(self, user_id: str, current_password: str) -> Dict:
        """Verify password and replace existing MFA recovery codes with 8 new codes."""
        if not isinstance(current_password, str) or len(current_password) > 1024:
            return {"success": False, "error": "Current password is incorrect."}
        auth_doc = self.user_repo.find_auth_record_by_id(user_id)
        if not auth_doc or not auth_doc.get("mfa_enabled"):
            return {"success": False, "error": "Enable MFA before managing recovery codes."}

        pw_ok, upgraded_hash = self.password_manager.verify_and_upgrade(
            current_password or "", auth_doc
        )
        if not pw_ok:
            return {"success": False, "error": "Current password is incorrect."}
        if upgraded_hash:
            self.user_repo.upgrade_password_hash(user_id, upgraded_hash)

        plain_codes, hashed_codes = self.mfa_manager.generate_recovery_codes(count=8)
        if not self.user_repo.replace_recovery_codes(user_id, hashed_codes):
            return {"success": False, "error": "Unable to regenerate recovery codes."}

        self.audit_service.record_activity(
            user_id=user_id,
            user_name=auth_doc.get("full_name", "User"),
            user_role=auth_doc.get("role", "Student"),
            action="Recovery Codes Regenerated",
            related_record_id=user_id,
            details="Generated a new set of 8 single-use MFA recovery codes",
        )
        return {"success": True, "recovery_codes": plain_codes}

    def disable_mfa(
        self,
        user_id: str,
        current_password: str,
        verification_code: str,
        now_timestamp: Optional[float] = None,
    ) -> Dict:
        """Disable MFA after verifying both current password and a valid TOTP or recovery code."""
        if not isinstance(current_password, str) or len(current_password) > 1024:
            return {"success": False, "error": "Current password is incorrect."}
        if not isinstance(verification_code, str) or len(verification_code.strip()) > MAX_MFA_CODE_LENGTH:
            return {"success": False, "error": "Enter a valid verification code."}
        auth_doc = self.user_repo.find_auth_record_by_id(user_id)
        if not auth_doc or not auth_doc.get("mfa_enabled"):
            return {"success": False, "error": "MFA is not enabled on this account."}

        pw_ok, upgraded_hash = self.password_manager.verify_and_upgrade(
            current_password or "", auth_doc
        )
        if not pw_ok:
            return {"success": False, "error": "Current password is incorrect."}
        if upgraded_hash:
            self.user_repo.upgrade_password_hash(user_id, upgraded_hash)

        factor_ok = False
        code = (verification_code or "").strip()
        if code and auth_doc.get("mfa_secret_enc"):
            try:
                plain_secret = self.mfa_manager.decrypt_secret(
                    auth_doc["mfa_secret_enc"], user_id
                )
                totp_ok, matched_step = self.mfa_manager.verify_totp_code(
                    plain_secret,
                    code,
                    last_used_step=int(auth_doc.get("mfa_last_used_step", 0)),
                    valid_window=1,
                    now_timestamp=now_timestamp,
                )
                if totp_ok and matched_step is not None:
                    factor_ok = self.user_repo.consume_mfa_step_atomic(
                        user_id, matched_step
                    )
            except Exception:
                factor_ok = False

        if not factor_ok and code:
            matched_idx = self.mfa_manager.find_matching_recovery_code(
                code, auth_doc.get("mfa_recovery_codes", [])
            )
            if matched_idx is not None:
                factor_ok = self.user_repo.consume_recovery_code_atomic(
                    user_id, matched_idx
                )

        if not factor_ok:
            return {
                "success": False,
                "error": "Enter a valid 6-digit authenticator code or unused recovery code to disable MFA.",
            }

        updated_user = self.user_repo.disable_mfa(user_id)
        if not updated_user:
            return {"success": False, "error": "Unable to disable MFA."}

        self.audit_service.record_activity(
            user_id=user_id,
            user_name=updated_user["full_name"],
            user_role=updated_user["role"],
            action="MFA Disabled",
            related_record_id=user_id,
            details="Disabled Multi-Factor Authentication and rotated active session version",
        )
        return {"success": True, "user": updated_user}
