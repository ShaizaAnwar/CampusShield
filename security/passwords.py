"""
Argon2id password hashing, legacy hash migration, and strong password policy.
"""

import hmac
import os
import re
from typing import FrozenSet, List, Optional, Tuple

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from werkzeug.security import check_password_hash

BLOCKLIST_PATH = os.path.join(os.path.dirname(__file__), "common_passwords.txt")


def _load_common_passwords() -> FrozenSet[str]:
    """Load lowercase common/compromised passwords from the local blocklist file."""
    entries = set()
    try:
        with open(BLOCKLIST_PATH, "r", encoding="utf-8") as fh:
            for line in fh:
                word = line.strip().lower()
                if word and not word.startswith("#"):
                    entries.add(word)
    except OSError:
        pass
    return frozenset(entries)


COMMON_PASSWORDS: FrozenSet[str] = _load_common_passwords()
SPECIAL_CHAR_RE = re.compile(r"[^A-Za-z0-9\s]")


class PasswordManager:
    """Handles OWASP-aligned Argon2id hashing, verification, migration, and policy checks."""

    MIN_LENGTH = 12
    MAX_LENGTH = 128

    def __init__(self):
        # OWASP Argon2id configuration (64 MiB memory, 3 iterations, 2 threads)
        self._hasher = PasswordHasher(
            time_cost=3,
            memory_cost=65536,
            parallelism=2,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )

    def hash_password(self, plain_password: str) -> str:
        """Hash a plaintext password using Argon2id with a unique cryptographic salt."""
        if not plain_password:
            raise ValueError("Password cannot be empty.")
        return self._hasher.hash(plain_password)

    def verify_password(self, plain_password: str, stored_hash: str) -> Tuple[bool, bool]:
        """
        Verify a plaintext password against an Argon2id hash.
        Returns (is_valid, needs_rehash).
        """
        if not plain_password or not stored_hash:
            return False, False
        try:
            self._hasher.verify(stored_hash, plain_password)
            return True, self._hasher.check_needs_rehash(stored_hash)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False, False

    def verify_and_upgrade(
        self, plain_password: str, user_doc: dict
    ) -> Tuple[bool, Optional[str]]:
        """
        Verify credentials against either `password_hash` (Argon2id) or legacy `password`.

        Returns (is_valid, new_argon2id_hash_if_upgrade_needed).
        Existing accounts with legacy password fields migrate seamlessly on valid login.
        """
        if not plain_password or not user_doc:
            return False, None

        stored_hash = user_doc.get("password_hash") or ""
        if stored_hash.startswith("$argon2"):
            valid, needs_rehash = self.verify_password(plain_password, stored_hash)
            if not valid:
                return False, None
            return True, (self.hash_password(plain_password) if needs_rehash else None)

        if stored_hash.startswith(("pbkdf2:", "scrypt:")):
            if not check_password_hash(stored_hash, plain_password):
                return False, None
            return True, self.hash_password(plain_password)

        legacy_pw = user_doc.get("password") or ""
        if not legacy_pw:
            return False, None

        # Support either Werkzeug hashes or pre-security legacy demo passwords
        if legacy_pw.startswith(("pbkdf2:", "scrypt:")):
            valid = check_password_hash(legacy_pw, plain_password)
        else:
            valid = hmac.compare_digest(legacy_pw, plain_password)

        if not valid:
            return False, None

        return True, self.hash_password(plain_password)

    def validate_password_policy(
        self,
        password: str,
        email: str = "",
        full_name: str = "",
        student_id: str = "",
    ) -> Tuple[bool, List[str]]:
        """
        Enforce strong password rules on registration, password change, and password reset.
        """
        errors: List[str] = []
        pw = password or ""

        if len(pw) < self.MIN_LENGTH:
            errors.append(f"Password must be at least {self.MIN_LENGTH} characters long.")
        if len(pw) > self.MAX_LENGTH:
            errors.append(f"Password must not exceed {self.MAX_LENGTH} characters.")
        if not re.search(r"[A-Z]", pw):
            errors.append("Password must include at least one uppercase letter.")
        if not re.search(r"[a-z]", pw):
            errors.append("Password must include at least one lowercase letter.")
        if not re.search(r"\d", pw):
            errors.append("Password must include at least one number.")
        if not SPECIAL_CHAR_RE.search(pw):
            errors.append("Password must include at least one special character.")

        lower_pw = pw.lower()

        # Check account identifiers
        identifiers = []
        clean_email = (email or "").strip().lower()
        if clean_email:
            identifiers.append(clean_email)
            local_part = clean_email.split("@")[0]
            if len(local_part) >= 3:
                identifiers.append(local_part)
        clean_sid = (student_id or "").strip().lower()
        if len(clean_sid) >= 3:
            identifiers.append(clean_sid)
        for token in re.split(r"[\s._-]+", (full_name or "").strip().lower()):
            if len(token) >= 3:
                identifiers.append(token)
        identifiers.append("campusshield")

        for ident in identifiers:
            if ident and ident in lower_pw:
                errors.append(
                    "Password must not contain your email, name, student ID, or CampusShield."
                )
                break

        # Check common/compromised password blocklist (exact or stripped trailing digits/symbols)
        stripped_base = re.sub(r"[^a-z]+$", "", lower_pw)
        if lower_pw in COMMON_PASSWORDS or (
            len(stripped_base) >= 6 and stripped_base in COMMON_PASSWORDS
        ):
            errors.append(
                "Password is too common or appears on compromised password lists. Choose a unique passphrase."
            )

        return (len(errors) == 0, errors)
