"""
Multi-Factor Authentication (TOTP MFA) interface for CampusShield.

PHASE 1 STATUS:
    Not implemented. Placeholder only for Phase 2 security integration.
"""


class MFAManager:
    """Placeholder contract for future TOTP-based Multi-Factor Authentication."""

    def generate_totp_secret(self, user_id: str) -> str:
        """
        Generate a Base32 TOTP secret for authenticator app enrollment.

        TODO (Phase 2):
            - Use pyotp.random_base32() and encrypt secret before storing.
        """
        raise NotImplementedError("MFA enrollment is reserved for Phase 2.")

    def verify_totp_code(self, encrypted_secret: str, otp_code: str) -> bool:
        """
        Validate a 6-digit TOTP code submitted during login.

        TODO (Phase 2):
            - Decrypt TOTP secret and verify with pyotp.TOTP(...).verify().
            - Enforce replay protection and rate limiting.
        """
        raise NotImplementedError("MFA verification is reserved for Phase 2.")
