"""MongoDB repository for the `users` collection."""

import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from bson import ObjectId
from bson.errors import InvalidId
from pymongo import ASCENDING, ReturnDocument

from backend.utils.validation import clean_search, safe_query_text
from database.connection import db_manager
from database.models.user_model import utc_now_iso
from security.lockout import LockoutManager


def _serialize_user(doc: Optional[dict]) -> Optional[dict]:
    """
    Convert MongoDB user document into a safe dictionary for templates and UI.
    NEVER includes password hashes, legacy passwords, MFA secrets, or recovery hashes.
    """
    if not doc:
        return None
    user = dict(doc)
    user["id"] = str(user.pop("_id"))

    # Strip all sensitive credential / MFA material before leaving repository
    user.pop("password", None)
    user.pop("password_hash", None)
    user.pop("mfa_secret_enc", None)
    user.pop("mfa_pending_secret_enc", None)
    user.pop("mfa_last_used_step", None)
    recovery = user.pop("mfa_recovery_codes", None) or []

    user.setdefault("student_id", "")
    user.setdefault("department", "")
    user.setdefault("phone", "")
    user.setdefault(
        "notification_prefs",
        {"updates": True, "decisions": True, "digest": False},
    )
    user.setdefault("account_status", "Active")
    user["mfa_enabled"] = bool(user.get("mfa_enabled", False))
    user["recovery_codes_remaining"] = sum(
        1 for entry in recovery if not entry.get("used")
    )
    user["session_version"] = int(user.get("session_version", 1))
    locked, _ = LockoutManager().is_locked(user)
    user["is_locked"] = locked
    return user


def _serialize_auth_record(doc: Optional[dict]) -> Optional[dict]:
    """Internal-only serializer keeping auth fields for security services."""
    if not doc:
        return None
    rec = dict(doc)
    rec["id"] = str(rec.pop("_id"))
    rec.setdefault("student_id", "")
    rec.setdefault("department", "")
    rec.setdefault("account_status", "Active")
    rec.setdefault("mfa_enabled", False)
    rec.setdefault("mfa_last_used_step", 0)
    rec.setdefault("mfa_recovery_codes", [])
    rec.setdefault("failed_login_attempts", 0)
    rec.setdefault("lockout_count", 0)
    rec.setdefault("locked_until", None)
    rec.setdefault("session_version", 1)
    return rec


class UserRepository:
    """Handles all MongoDB persistence operations for `users`."""

    COLLECTION = "users"

    def _col(self):
        return db_manager.get_collection(self.COLLECTION)

    def create(self, user_doc: dict) -> dict:
        """Insert a new user document and return the safe serialized record."""
        result = self._col().insert_one(user_doc)
        created = self._col().find_one({"_id": result.inserted_id})
        return _serialize_user(created)

    def find_by_id(self, user_id: str) -> Optional[dict]:
        """Find a single safe user record by string ObjectId."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return None
        return _serialize_user(self._col().find_one({"_id": oid}))

    def find_by_email(self, email: str) -> Optional[dict]:
        """Find a single safe user record by lowercase email address."""
        email_key = safe_query_text(email, 254).lower()
        if not email_key:
            return None
        return _serialize_user(self._col().find_one({"email": email_key}))

    def find_by_student_id(self, student_id: str) -> Optional[dict]:
        """Find a single safe user record by normalized student ID."""
        student_key = safe_query_text(student_id, 40).upper()
        if not student_key:
            return None
        return _serialize_user(
            self._col().find_one({"student_id": student_key})
        )

    def find_auth_record_by_email(self, email: str) -> Optional[dict]:
        """Internal: retrieve user document including password hash and MFA fields."""
        email_key = safe_query_text(email, 254).lower()
        if not email_key:
            return None
        return _serialize_auth_record(
            self._col().find_one({"email": email_key})
        )

    def find_auth_record_by_id(self, user_id: str) -> Optional[dict]:
        """Internal: retrieve user document including password hash and MFA fields."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return None
        return _serialize_auth_record(self._col().find_one({"_id": oid}))

    def find_all(
        self,
        role: str = "",
        status: str = "",
        search: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated safe user records matching optional filters."""
        query: Dict = {}
        role_value = clean_search(role, 80)
        if role_value:
            query["role"] = role_value
        status_value = clean_search(status, 40)
        if status_value:
            query["account_status"] = status_value
        search_value = clean_search(search)
        if search_value:
            pattern = {"$regex": re.escape(search_value), "$options": "i"}
            query["$or"] = [
                {"full_name": pattern},
                {"email": pattern},
                {"student_id": pattern},
                {"department": pattern},
            ]

        col = self._col()
        try:
            page = max(1, int(page))
            per_page = min(max(1, int(per_page)), 100)
        except (TypeError, ValueError):
            page, per_page = 1, 10
        total = col.count_documents(query)
        skip = max(0, (page - 1) * per_page)
        cursor = (
            col.find(query)
            .sort([("created_at", -1), ("full_name", ASCENDING)])
            .skip(skip)
            .limit(per_page)
        )
        return [_serialize_user(doc) for doc in cursor], total

    def find_active_officers(self) -> List[dict]:
        """Return all active Case Officers for complaint assignment dropdowns."""
        cursor = self._col().find(
            {"role": "Case Officer", "account_status": "Active"}
        ).sort("full_name", ASCENDING)
        return [_serialize_user(doc) for doc in cursor]

    def count_stats(self) -> Dict[str, int]:
        """Compute live user counts from MongoDB."""
        col = self._col()
        return {
            "total_users": col.count_documents({}),
            "total_students": col.count_documents({"role": "Student"}),
            "total_officers": col.count_documents({"role": "Case Officer"}),
            "total_auditors": col.count_documents({"role": "Auditor"}),
            "total_admins": col.count_documents({"role": "System Administrator"}),
            "active_users": col.count_documents({"account_status": "Active"}),
            "inactive_users": col.count_documents({"account_status": "Inactive"}),
        }

    def update_profile(
        self,
        user_id: str,
        department: str,
        phone: str = "",
        full_name: Optional[str] = None,
    ) -> bool:
        """Update permitted profile fields for a user."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        updates = {
            "department": department.strip(),
            "phone": phone.strip(),
            "updated_at": utc_now_iso(),
        }
        if full_name is not None and full_name.strip():
            updates["full_name"] = full_name.strip()

        result = self._col().update_one({"_id": oid}, {"$set": updates})
        return result.matched_count > 0

    def update_notification_prefs(self, user_id: str, prefs: Dict[str, bool]) -> bool:
        """Persist student notification preferences."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        result = self._col().update_one(
            {"_id": oid},
            {"$set": {"notification_prefs": prefs, "updated_at": utc_now_iso()}},
        )
        return result.matched_count > 0

    def upgrade_password_hash(self, user_id: str, password_hash: str) -> bool:
        """Upgrade a legacy password field to an Argon2id `password_hash`."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        result = self._col().update_one(
            {"_id": oid},
            {
                "$set": {"password_hash": password_hash, "updated_at": utc_now_iso()},
                "$unset": {"password": ""},
            },
        )
        return result.matched_count > 0

    def update_password_and_invalidate_sessions(
        self, user_id: str, password_hash: str
    ) -> Optional[dict]:
        """Set new Argon2id hash, clear legacy field, reset lockouts, and bump session_version."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return None
        updated = self._col().find_one_and_update(
            {"_id": oid},
            {
                "$set": {
                    "password_hash": password_hash,
                    "failed_login_attempts": 0,
                    "lockout_count": 0,
                    "locked_until": None,
                    "updated_at": utc_now_iso(),
                },
                "$unset": {"password": ""},
                "$inc": {"session_version": 1},
            },
            return_document=ReturnDocument.AFTER,
        )
        return _serialize_user(updated)

    def record_failed_login_atomic(
        self, user_id: str, lockout_manager: LockoutManager
    ) -> Dict:
        """
        Atomically increment failed login attempts and apply temporary lockout
        once `max_attempts` is reached. Safe against concurrent requests.
        """
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return {"attempts": 0, "newly_locked": False, "locked_until": None}

        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        col = self._col()

        # If a previous temporary lockout has already expired, reset failure counter atomically
        col.update_one(
            {"_id": oid, "locked_until": {"$ne": None, "$lte": now_iso}},
            {"$set": {"failed_login_attempts": 0, "locked_until": None}},
        )

        updated = col.find_one_and_update(
            {"_id": oid},
            {
                "$inc": {"failed_login_attempts": 1},
                "$set": {"last_failed_login_at": utc_now_iso()},
            },
            return_document=ReturnDocument.AFTER,
        )
        if not updated:
            return {"attempts": 0, "newly_locked": False, "locked_until": None}

        attempts = int(updated.get("failed_login_attempts", 0))
        if attempts >= lockout_manager.max_attempts:
            next_lock_count = int(updated.get("lockout_count", 0)) + 1
            lock_until_dt = lockout_manager.compute_lockout_until(
                next_lock_count, now=now
            )
            lock_until_iso = lock_until_dt.isoformat()
            locked_doc = col.find_one_and_update(
                {
                    "_id": oid,
                    "$or": [
                        {"locked_until": None},
                        {"locked_until": {"$lte": now_iso}},
                    ],
                },
                {
                    "$set": {
                        "locked_until": lock_until_iso,
                        "failed_login_attempts": 0,
                        "updated_at": utc_now_iso(),
                    },
                    "$inc": {"lockout_count": 1},
                },
                return_document=ReturnDocument.AFTER,
            )
            if locked_doc:
                return {
                    "attempts": attempts,
                    "newly_locked": True,
                    "locked_until": locked_doc.get("locked_until"),
                    "lockout_count": locked_doc.get("lockout_count", next_lock_count),
                }

        return {
            "attempts": attempts,
            "newly_locked": False,
            "locked_until": updated.get("locked_until"),
        }

    def reset_lockout_atomic(self, user_id: str) -> None:
        """Reset failed login counter and lockout state after successful authentication."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return
        self._col().update_one(
            {"_id": oid},
            {
                "$set": {
                    "failed_login_attempts": 0,
                    "lockout_count": 0,
                    "locked_until": None,
                }
            },
        )

    def save_pending_mfa_secret(self, user_id: str, encrypted_secret: dict) -> bool:
        """Store an encrypted pending TOTP secret until verified by the user."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        result = self._col().update_one(
            {"_id": oid},
            {
                "$set": {
                    "mfa_pending_secret_enc": encrypted_secret,
                    "updated_at": utc_now_iso(),
                }
            },
        )
        return result.matched_count > 0

    def activate_mfa(
        self,
        user_id: str,
        encrypted_secret: dict,
        last_used_step: int,
        hashed_recovery_codes: List[dict],
    ) -> bool:
        """Activate TOTP MFA and store encrypted secret + hashed recovery codes."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        result = self._col().update_one(
            {"_id": oid},
            {
                "$set": {
                    "mfa_enabled": True,
                    "mfa_secret_enc": encrypted_secret,
                    "mfa_pending_secret_enc": None,
                    "mfa_last_used_step": int(last_used_step),
                    "mfa_recovery_codes": hashed_recovery_codes,
                    "updated_at": utc_now_iso(),
                }
            },
        )
        return result.matched_count > 0

    def consume_mfa_step_atomic(self, user_id: str, step: int) -> bool:
        """Atomically record TOTP time step to prevent OTP replay within the window."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        updated = self._col().find_one_and_update(
            {
                "_id": oid,
                "mfa_enabled": True,
                "$or": [
                    {"mfa_last_used_step": {"$lt": int(step)}},
                    {"mfa_last_used_step": {"$exists": False}},
                    {"mfa_last_used_step": None},
                ],
            },
            {"$set": {"mfa_last_used_step": int(step), "updated_at": utc_now_iso()}},
            return_document=ReturnDocument.AFTER,
        )
        return updated is not None

    def consume_recovery_code_atomic(self, user_id: str, code_index: int) -> bool:
        """Atomically mark a single-use recovery code as used."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        field_used = f"mfa_recovery_codes.{code_index}.used"
        updated = self._col().find_one_and_update(
            {"_id": oid, field_used: False},
            {"$set": {field_used: True, "updated_at": utc_now_iso()}},
            return_document=ReturnDocument.AFTER,
        )
        return updated is not None

    def replace_recovery_codes(
        self, user_id: str, hashed_recovery_codes: List[dict]
    ) -> bool:
        """Replace recovery codes with newly generated hashed single-use codes."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        result = self._col().update_one(
            {"_id": oid, "mfa_enabled": True},
            {
                "$set": {
                    "mfa_recovery_codes": hashed_recovery_codes,
                    "updated_at": utc_now_iso(),
                }
            },
        )
        return result.matched_count > 0

    def disable_mfa(self, user_id: str) -> Optional[dict]:
        """Disable MFA, wipe encrypted secret/recovery codes, and rotate session_version."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return None
        updated = self._col().find_one_and_update(
            {"_id": oid},
            {
                "$set": {
                    "mfa_enabled": False,
                    "mfa_secret_enc": None,
                    "mfa_pending_secret_enc": None,
                    "mfa_last_used_step": 0,
                    "mfa_recovery_codes": [],
                    "updated_at": utc_now_iso(),
                },
                "$inc": {"session_version": 1},
            },
            return_document=ReturnDocument.AFTER,
        )
        return _serialize_user(updated)

    def update_status(self, user_id: str, new_status: str) -> bool:
        """Activate or deactivate a user account (and invalidate sessions if deactivated)."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        update_op: Dict = {
            "$set": {"account_status": new_status, "updated_at": utc_now_iso()}
        }
        if new_status != "Active":
            update_op["$inc"] = {"session_version": 1}
        result = self._col().update_one({"_id": oid}, update_op)
        return result.matched_count > 0

    def update_role(self, user_id: str, new_role: str) -> bool:
        """Change a user's assigned role and invalidate existing sessions."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        result = self._col().update_one(
            {"_id": oid},
            {
                "$set": {"role": new_role, "updated_at": utc_now_iso()},
                "$inc": {"session_version": 1},
            },
        )
        return result.matched_count > 0
