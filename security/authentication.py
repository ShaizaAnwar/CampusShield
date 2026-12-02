"""
Authentication interface for CampusShield.

PHASE 1 STATUS:
    Not implemented. No login verification or credential validation is active.
    Do NOT create fake authentication in Phase 1.
"""

from typing import Optional


class AuthenticationService:
    """Placeholder contract for future user authentication (Phase 2)."""

    def authenticate_user(self, email: str, password: str) -> Optional[dict]:
        """
        Verify user credentials against the user repository.

        TODO (Phase 2):
            - Look up user by email via UserRepository.
            - Reject inactive/locked accounts.
            - Verify password via security.passwords.PasswordManager.
            - Trigger TOTP MFA verification if enabled.
            - Record login attempt in audit.logger.AuditLogger.
        """
        raise NotImplementedError("Authentication is reserved for Phase 2.")

    def logout_user(self, session_id: str) -> None:
        """
        Terminate an authenticated session.

        TODO (Phase 2):
            - Invalidate session via security.sessions.SessionManager.
            - Record logout event in audit logs.
        """
        raise NotImplementedError("Logout is reserved for Phase 2.")
