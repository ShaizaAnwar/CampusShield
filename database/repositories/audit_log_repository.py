"""MongoDB repository for the `audit_logs` collection (basic activity logs)."""

import re
from typing import Dict, List, Tuple

from pymongo import DESCENDING

from database.connection import db_manager


def _serialize_log(doc: dict) -> dict:
    item = dict(doc)
    item["id"] = str(item.pop("_id"))
    return item


class AuditLogRepository:
    """Handles application activity persistence in `audit_logs`."""

    COLLECTION = "audit_logs"

    def _col(self):
        return db_manager.get_collection(self.COLLECTION)

    def append_log(self, log_doc: dict) -> str:
        """Insert a new activity record into `audit_logs`."""
        result = self._col().insert_one(log_doc)
        return str(result.inserted_id)

    def query_logs(
        self,
        action: str = "",
        user_role: str = "",
        search: str = "",
        date_prefix: str = "",
        page: int = 1,
        per_page: int = 12,
    ) -> Tuple[List[dict], int]:
        """Return paginated application activity records."""
        query: Dict = {}
        if action:
            query["action"] = action
        if user_role:
            query["user_role"] = user_role
        if date_prefix:
            query["timestamp"] = {"$regex": f"^{re.escape(date_prefix.strip())}"}
        if search:
            pattern = re.compile(re.escape(search.strip()), re.IGNORECASE)
            query["$or"] = [
                {"user_name": pattern},
                {"action": pattern},
                {"related_record_id": pattern},
                {"details": pattern},
            ]

        col = self._col()
        total = col.count_documents(query)
        skip = max(0, (page - 1) * per_page)
        cursor = col.find(query).sort("timestamp", DESCENDING).skip(skip).limit(per_page)
        return [_serialize_log(doc) for doc in cursor], total

    def get_summary_stats(self) -> Dict[str, int]:
        """Compute live summary counts by activity category."""
        col = self._col()
        account_actions = [
            "Student Registered",
            "User Logged In",
            "User Logged Out",
            "Profile Updated",
        ]
        complaint_actions = [
            "Complaint Submitted",
            "Complaint Assigned",
            "Complaint Status Updated",
        ]
        admin_actions = [
            "Account Activated",
            "Account Deactivated",
            "User Role Changed",
            "User Created by Admin",
            "Complaint Assigned",
        ]
        return {
            "total_activities": col.count_documents({}),
            "account_activities": col.count_documents({"action": {"$in": account_actions}}),
            "complaint_activities": col.count_documents(
                {"action": {"$in": complaint_actions}}
            ),
            "admin_activities": col.count_documents({"action": {"$in": admin_actions}}),
        }

    def get_distinct_actions(self) -> List[str]:
        """Return sorted list of recorded action names."""
        actions = self._col().distinct("action")
        return sorted([a for a in actions if a])
