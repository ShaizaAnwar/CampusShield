"""MongoDB repository for the `users` collection."""

import re
from typing import Dict, List, Optional, Tuple

from bson import ObjectId
from bson.errors import InvalidId
from pymongo import ASCENDING

from database.connection import db_manager
from database.models.user_model import utc_now_iso


def _serialize_user(doc: Optional[dict]) -> Optional[dict]:
    """Convert MongoDB user document into a template-friendly dictionary."""
    if not doc:
        return None
    user = dict(doc)
    user["id"] = str(user.pop("_id"))
    user.setdefault("student_id", "")
    user.setdefault("department", "")
    user.setdefault("phone", "")
    user.setdefault(
        "notification_prefs",
        {"updates": True, "decisions": True, "digest": False},
    )
    user.setdefault("account_status", "Active")
    return user


class UserRepository:
    """Handles all MongoDB persistence operations for `users`."""

    COLLECTION = "users"

    def _col(self):
        return db_manager.get_collection(self.COLLECTION)

    def create(self, user_doc: dict) -> dict:
        """Insert a new user document and return the serialized record."""
        result = self._col().insert_one(user_doc)
        created = self._col().find_one({"_id": result.inserted_id})
        return _serialize_user(created)

    def find_by_id(self, user_id: str) -> Optional[dict]:
        """Find a single user by string ObjectId."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return None
        return _serialize_user(self._col().find_one({"_id": oid}))

    def find_by_email(self, email: str) -> Optional[dict]:
        """Find a single user by lowercase email address."""
        if not email:
            return None
        return _serialize_user(self._col().find_one({"email": email.strip().lower()}))

    def find_by_student_id(self, student_id: str) -> Optional[dict]:
        """Find a single user by normalized student ID."""
        if not student_id:
            return None
        return _serialize_user(
            self._col().find_one({"student_id": student_id.strip().upper()})
        )

    def find_all(
        self,
        role: str = "",
        status: str = "",
        search: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated users matching optional role, status, and search filters."""
        query: Dict = {}
        if role:
            query["role"] = role
        if status:
            query["account_status"] = status
        if search:
            pattern = re.compile(re.escape(search.strip()), re.IGNORECASE)
            query["$or"] = [
                {"full_name": pattern},
                {"email": pattern},
                {"student_id": pattern},
                {"department": pattern},
            ]

        col = self._col()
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

    def update_password(self, user_id: str, new_password: str) -> bool:
        """Update account password in MongoDB."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        result = self._col().update_one(
            {"_id": oid},
            {"$set": {"password": new_password, "updated_at": utc_now_iso()}},
        )
        return result.matched_count > 0

    def update_status(self, user_id: str, new_status: str) -> bool:
        """Activate or deactivate a user account."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        result = self._col().update_one(
            {"_id": oid},
            {"$set": {"account_status": new_status, "updated_at": utc_now_iso()}},
        )
        return result.matched_count > 0

    def update_role(self, user_id: str, new_role: str) -> bool:
        """Change a user's assigned role."""
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return False
        result = self._col().update_one(
            {"_id": oid},
            {"$set": {"role": new_role, "updated_at": utc_now_iso()}},
        )
        return result.matched_count > 0
