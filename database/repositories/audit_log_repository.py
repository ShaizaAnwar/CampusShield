"""MongoDB repository for the `audit_logs` collection (metadata only)."""

import re
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Tuple

from pymongo import DESCENDING

from backend.utils.validation import clean_search, safe_query_text
from database.connection import db_manager

LOGIN_ACTIONS = [
    "User Logged In",
    "User Logged Out",
    "Login Failed",
    "Account Temporarily Locked",
    "MFA Verified",
    "MFA Failed",
    "MFA Recovery Code Used",
    "Rate Limit Triggered",
]
USER_MGMT_ACTIONS = [
    "Student Registered",
    "Profile Updated",
    "Password Updated",
    "Password Reset Requested",
    "Password Reset Completed",
    "MFA Enabled",
    "MFA Disabled",
    "Recovery Codes Regenerated",
    "Account Activated",
    "Account Deactivated",
    "User Role Changed",
    "User Created by Admin",
]
COMPLAINT_ACTIONS = [
    "Complaint Submitted",
    "Complaint Assigned",
    "Complaint Status Updated",
]

CATEGORY_MAP = {
    "Login": LOGIN_ACTIONS,
    "User Management": USER_MGMT_ACTIONS,
    "Complaint Workflow": COMPLAINT_ACTIONS,
}


def get_action_category(action: str) -> str:
    """Map a recorded action label into one of the three audit categories."""
    if action in LOGIN_ACTIONS:
        return "Login"
    if action in USER_MGMT_ACTIONS:
        return "User Management"
    if action in COMPLAINT_ACTIONS:
        return "Complaint Workflow"
    return "System"


def _serialize_log(doc: dict) -> dict:
    item = dict(doc)
    item["id"] = str(item.pop("_id"))
    item["category"] = get_action_category(item.get("action", ""))
    item.setdefault("outcome", "Success")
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
        category: str = "",
        user_role: str = "",
        search: str = "",
        date_prefix: str = "",
        page: int = 1,
        per_page: int = 12,
    ) -> Tuple[List[dict], int]:
        """Return paginated application activity records."""
        query: Dict = {}
        action_value = clean_search(action, 80)
        category_value = clean_search(category, 40)
        role_value = clean_search(user_role, 80)
        search_value = clean_search(search)
        date_value = safe_query_text(date_prefix, 10)

        if action_value:
            query["action"] = action_value
        elif category_value and category_value in CATEGORY_MAP:
            query["action"] = {"$in": CATEGORY_MAP[category_value]}
        if role_value:
            query["user_role"] = role_value
        if date_value:
            query["timestamp"] = {"$regex": f"^{re.escape(date_value)}"}
        if search_value:
            pattern = {"$regex": re.escape(search_value), "$options": "i"}
            query["$or"] = [
                {"user_name": pattern},
                {"action": pattern},
                {"related_record_id": pattern},
                {"details": pattern},
            ]

        col = self._col()
        try:
            page = max(1, int(page))
            per_page = min(max(1, int(per_page)), 100)
        except (TypeError, ValueError):
            page, per_page = 1, 12
        total = col.count_documents(query)
        skip = max(0, (page - 1) * per_page)
        cursor = col.find(query).sort("timestamp", DESCENDING).skip(skip).limit(per_page)
        return [_serialize_log(doc) for doc in cursor], total

    def get_summary_stats(self) -> Dict[str, int]:
        """Compute live summary counts by activity category."""
        col = self._col()
        return {
            "total_activities": col.count_documents({}),
            "login_activities": col.count_documents({"action": {"$in": LOGIN_ACTIONS}}),
            "user_activities": col.count_documents({"action": {"$in": USER_MGMT_ACTIONS}}),
            "complaint_activities": col.count_documents(
                {"action": {"$in": COMPLAINT_ACTIONS}}
            ),
        }

    def get_daily_activity_series(self, days: int = 14) -> List[Dict]:
        """Aggregate real daily counts for Login, Complaint Workflow, and User Management."""
        today = datetime.now(timezone.utc).date()
        day_buckets: Dict[str, Dict[str, int]] = {}
        ordered_keys: List[str] = []
        for offset in range(days - 1, -1, -1):
            d = today - timedelta(days=offset)
            key = d.strftime("%Y-%m-%d")
            ordered_keys.append(key)
            day_buckets[key] = {
                "day": d.strftime("%b %d"),
                "logins": 0,
                "complaints": 0,
                "users": 0,
            }

        start_key = ordered_keys[0]
        cursor = self._col().find(
            {"timestamp": {"$gte": start_key}},
            {"timestamp": 1, "action": 1, "_id": 0},
        )
        for doc in cursor:
            ts = (doc.get("timestamp") or "")[:10]
            if ts not in day_buckets:
                continue
            cat = get_action_category(doc.get("action", ""))
            if cat == "Login":
                day_buckets[ts]["logins"] += 1
            elif cat == "Complaint Workflow":
                day_buckets[ts]["complaints"] += 1
            elif cat == "User Management":
                day_buckets[ts]["users"] += 1

        return [day_buckets[k] for k in ordered_keys]

    def get_distinct_actions(self) -> List[str]:
        """Return sorted list of recorded action names."""
        actions = self._col().distinct("action")
        return sorted([a for a in actions if a])
