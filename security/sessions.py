"""
Session configuration and lifecycle interface for CampusShield.

PHASE 1 STATUS:
    Not implemented. Placeholder only for Phase 2 secure session & HTTPS setup.
"""


class SessionManager:
    """Placeholder contract for future secure HTTP session management."""

    @staticmethod
    def get_recommended_cookie_settings() -> dict:
        """
        Return recommended secure Flask session cookie flags for Phase 2.

        TODO (Phase 2):
            - Apply SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True,
              SESSION_COOKIE_SAMESITE="Lax", and idle timeout enforcement
              over HTTPS.
        """
        return {
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SECURE": True,  # Requires HTTPS in Phase 2
            "SESSION_COOKIE_SAMESITE": "Lax",
        }

    def create_session(self, user_id: str, role: str) -> str:
        """
        Create an authenticated session token.

        TODO (Phase 2):
            - Bind session to server-side expiration and CSRF protection.
        """
        raise NotImplementedError("Session creation is reserved for Phase 2.")

    def invalidate_session(self, session_id: str) -> None:
        """
        Revoke an active session.

        TODO (Phase 2):
            - Remove session record and clear client cookie.
        """
        raise NotImplementedError("Session invalidation is reserved for Phase 2.")
