"""
TOTP Multi-Factor Authentication, QR code generation, OTP replay protection,
and single-use Argon2id-hashed recovery codes.
"""

import base64
import hmac
import io
import re
import secrets
import time
from typing import List, Optional, Tuple

import pyotp
import qrcode
import qrcode.image.svg

from config import Config
from security.encryption import EncryptionManager
from security.passwords import PasswordManager

RECOVERY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"


class MFAManager:
    """Manages TOTP enrollment, verification, replay protection, and recovery codes."""

    def __init__(self):
        self.encryption = EncryptionManager()
        self.passwords = PasswordManager()

    def generate_totp_secret(self) -> str:
        """Generate a unique Base32 TOTP secret."""
        return pyotp.random_base32()

    def encrypt_secret(self, plain_secret: str, user_id: str) -> dict:
        """Encrypt a TOTP secret with AES-256-GCM bound to user_id as AAD."""
        return self.encryption.encrypt_text(plain_secret, associated_data=user_id)

    def decrypt_secret(self, encrypted_payload: dict, user_id: str) -> str:
        """Decrypt an encrypted TOTP secret bound to user_id."""
        return self.encryption.decrypt_text(encrypted_payload, associated_data=user_id)

    def get_provisioning_uri(self, plain_secret: str, email: str) -> str:
        """Build an otpauth:// URI compatible with Google Authenticator / Authy / 1Password."""
        return pyotp.TOTP(plain_secret).provisioning_uri(
            name=email,
            issuer_name=Config.MFA_ISSUER_NAME,
        )

    def generate_qr_svg_data_uri(self, provisioning_uri: str) -> str:
        """Render a crisp inline SVG data URI QR code without external network calls."""
        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=8,
            border=2,
        )
        qr.add_data(provisioning_uri)
        qr.make(fit=True)
        img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
        buf = io.BytesIO()
        img.save(buf)
        encoded = base64.b64encode(buf.getvalue()).decode("ascii")
        return f"data:image/svg+xml;base64,{encoded}"

    def verify_totp_code(
        self,
        plain_secret: str,
        otp_code: str,
        last_used_step: int = 0,
        valid_window: int = 1,
        now_timestamp: Optional[float] = None,
    ) -> Tuple[bool, Optional[int]]:
        """
        Verify a 6-digit TOTP code within +/- `valid_window` 30s steps and enforce replay prevention.

        Returns (is_valid, matched_time_step).
        """
        clean_code = re.sub(r"[\s-]+", "", otp_code or "")
        if not clean_code.isdigit() or len(clean_code) != 6:
            return False, None

        ts = now_timestamp if now_timestamp is not None else time.time()
        totp = pyotp.TOTP(plain_secret)
        current_step = int(ts // totp.interval)

        for offset in range(-valid_window, valid_window + 1):
            candidate_step = current_step + offset
            expected = totp.at(candidate_step * totp.interval)
            if hmac.compare_digest(clean_code, expected):
                if candidate_step <= (last_used_step or 0):
                    # Replay attempt within the same or older time step
                    return False, None
                return True, candidate_step

        return False, None

    def generate_recovery_codes(self, count: int = 8) -> Tuple[List[str], List[dict]]:
        """
        Generate `count` single-use recovery codes (XXXX-XXXX) and return
        (plaintext_codes_for_one_time_display, hashed_entries_for_mongodb).
        """
        plaintext_codes: List[str] = []
        hashed_entries: List[dict] = []

        for _ in range(count):
            raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(8))
            formatted = f"{raw[:4]}-{raw[4:]}"
            plaintext_codes.append(formatted)
            hashed_entries.append(
                {
                    "code_hash": self.passwords.hash_password(raw),
                    "used": False,
                }
            )

        return plaintext_codes, hashed_entries

    def find_matching_recovery_code(
        self, submitted_code: str, stored_entries: List[dict]
    ) -> Optional[int]:
        """
        Verify a submitted recovery code against unused stored Argon2id hashes.
        Returns the matching entry index if valid, else None.
        """
        normalized = re.sub(r"[^A-Z0-9]", "", (submitted_code or "").upper())
        if len(normalized) != 8:
            return None

        for idx, entry in enumerate(stored_entries or []):
            if entry.get("used"):
                continue
            code_hash = entry.get("code_hash") or ""
            valid, _ = self.passwords.verify_password(normalized, code_hash)
            if valid:
                return idx
        return None
