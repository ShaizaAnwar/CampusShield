"""MongoDB repository for the `complaints` collection."""

import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from pymongo import DESCENDING

from database.connection import db_manager
from database.models.user_model import utc_now_iso


def _serialize_complaint(doc: Optional[dict]) -> Optional[dict]:
    """Convert MongoDB complaint document into a template-friendly dictionary."""
    if not doc:
        return None
    item = dict(doc)
    item["id"] = str(item.pop("_id"))
    item.setdefault("student_updates", [])
    item.setdefault("internal_notes", [])
    item.setdefault("status_history", [])
    item.setdefault("assigned_officer_name", "")
    item.setdefault("decision", "")
    item.setdefault("location", "")
    item.setdefault("additional_info", "")
    item.setdefault("incident_date", "")
    item.setdefault("anonymous", False)
    item["reporter_display"] = (
        "Anonymous reporter" if item.get("anonymous") else item.get("student_name", "Student")
    )
    return item


class ComplaintRepository:
    """Handles all MongoDB persistence operations for `complaints`."""

    COLLECTION = "complaints"

    def _col(self):
        return db_manager.get_collection(self.COLLECTION)

    def generate_reference_number(self) -> str:
        """Generate a unique sequential complaint reference like CS-2026-0001."""
        year = datetime.now(timezone.utc).year
        prefix = f"CS-{year}-"
        latest = self._col().find_one(
            {"reference_number": {"$regex": f"^{re.escape(prefix)}"}},
            sort=[("reference_number", DESCENDING)],
        )
        next_num = 1
        if latest and latest.get("reference_number"):
            try:
                next_num = int(latest["reference_number"].split("-")[-1]) + 1
            except ValueError:
                next_num = self._col().count_documents({}) + 1
        return f"{prefix}{next_num:04d}"

    def create(self, complaint_doc: dict) -> dict:
        """Insert a new complaint into MongoDB and return the serialized record."""
        result = self._col().insert_one(complaint_doc)
        created = self._col().find_one({"_id": result.inserted_id})
        return _serialize_complaint(created)

    def find_by_reference_number(self, reference_number: str) -> Optional[dict]:
        """Find a complaint by its unique reference number."""
        if not reference_number:
            return None
        doc = self._col().find_one({"reference_number": reference_number.strip().upper()})
        return _serialize_complaint(doc)

    def _query_paginated(
        self, query: Dict, page: int = 1, per_page: int = 10
    ) -> Tuple[List[dict], int]:
        col = self._col()
        total = col.count_documents(query)
        skip = max(0, (page - 1) * per_page)
        cursor = col.find(query).sort("created_at", DESCENDING).skip(skip).limit(per_page)
        return [_serialize_complaint(doc) for doc in cursor], total

    def find_by_student(
        self,
        student_user_id: str,
        status: str = "",
        category: str = "",
        search: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated complaints belonging to a single student."""
        query: Dict = {"student_id": student_user_id}
        if status:
            query["status"] = status
        if category:
            query["category"] = category
        if search:
            pattern = re.compile(re.escape(search.strip()), re.IGNORECASE)
            query["$or"] = [
                {"reference_number": pattern},
                {"subject": pattern},
                {"category": pattern},
            ]
        return self._query_paginated(query, page=page, per_page=per_page)

    def find_assigned_to_officer(
        self,
        officer_id: str,
        status: str = "",
        priority: str = "",
        search: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated complaints assigned to a specific Case Officer."""
        query: Dict = {"assigned_officer_id": officer_id}
        if status:
            query["status"] = status
        if priority:
            query["priority"] = priority
        if search:
            pattern = re.compile(re.escape(search.strip()), re.IGNORECASE)
            query["$or"] = [
                {"reference_number": pattern},
                {"subject": pattern},
                {"category": pattern},
            ]
        return self._query_paginated(query, page=page, per_page=per_page)

    def find_all(
        self,
        status: str = "",
        assignment_state: str = "",
        search: str = "",
        page: int = 1,
        per_page: int = 10,
    ) -> Tuple[List[dict], int]:
        """Return paginated complaints for Administrator assignment management."""
        query: Dict = {}
        if status:
            query["status"] = status
        if assignment_state == "unassigned":
            query["assigned_officer_id"] = None
        elif assignment_state == "assigned":
            query["assigned_officer_id"] = {"$ne": None}
        if search:
            pattern = re.compile(re.escape(search.strip()), re.IGNORECASE)
            query["$or"] = [
                {"reference_number": pattern},
                {"subject": pattern},
                {"category": pattern},
                {"student_name": pattern},
            ]
        return self._query_paginated(query, page=page, per_page=per_page)

    def get_status_chart_counts(self, base_query: Optional[Dict] = None) -> Dict[str, int]:
        """Aggregate complaint counts into Pending, In Progress, Resolved, and Closed."""
        col = self._col()
        q = dict(base_query or {})
        pending_statuses = ["Submitted", "Under Review", "Assigned", "Pending"]
        progress_statuses = ["Investigation in Progress", "In Progress"]
        return {
            "Pending": col.count_documents({**q, "status": {"$in": pending_statuses}}),
            "In Progress": col.count_documents({**q, "status": {"$in": progress_statuses}}),
            "Resolved": col.count_documents({**q, "status": "Resolved"}),
            "Closed": col.count_documents({**q, "status": "Closed"}),
        }

    def get_priority_chart_counts(self, base_query: Optional[Dict] = None) -> Dict[str, int]:
        """Aggregate complaint counts by priority level."""
        col = self._col()
        q = dict(base_query or {})
        return {
            "Low": col.count_documents({**q, "priority": "Low"}),
            "Medium": col.count_documents({**q, "priority": "Medium"}),
            "High": col.count_documents({**q, "priority": "High"}),
            "Critical": col.count_documents({**q, "priority": "Critical"}),
        }

    def get_student_stats(self, student_user_id: str) -> Dict[str, int]:
        """Compute live complaint counts for a student."""
        col = self._col()
        return {
            "total_complaints": col.count_documents({"student_id": student_user_id}),
            "pending_complaints": col.count_documents(
                {
                    "student_id": student_user_id,
                    "status": {"$in": ["Submitted", "Under Review", "Assigned", "Pending"]},
                }
            ),
            "in_progress_complaints": col.count_documents(
                {
                    "student_id": student_user_id,
                    "status": {"$in": ["Investigation in Progress", "In Progress"]},
                }
            ),
            "resolved_complaints": col.count_documents(
                {
                    "student_id": student_user_id,
                    "status": {"$in": ["Resolved", "Closed"]},
                }
            ),
        }

    def get_officer_stats(self, officer_id: str) -> Dict[str, int]:
        """Compute live case counts for a Case Officer."""
        col = self._col()
        return {
            "assigned_cases": col.count_documents({"assigned_officer_id": officer_id}),
            "pending_cases": col.count_documents(
                {
                    "assigned_officer_id": officer_id,
                    "status": {"$in": ["Assigned", "Under Review", "Pending"]},
                }
            ),
            "in_progress_cases": col.count_documents(
                {
                    "assigned_officer_id": officer_id,
                    "status": {"$in": ["Investigation in Progress", "In Progress"]},
                }
            ),
            "resolved_cases": col.count_documents(
                {
                    "assigned_officer_id": officer_id,
                    "status": {"$in": ["Resolved", "Closed"]},
                }
            ),
        }

    def get_officer_open_counts(self) -> Dict[str, int]:
        """Return count of open cases per officer_id for Administrator workload bars."""
        col = self._col()
        open_statuses = [
            "Submitted",
            "Under Review",
            "Assigned",
            "Investigation in Progress",
            "Pending",
            "In Progress",
        ]
        pipeline = [
            {
                "$match": {
                    "assigned_officer_id": {"$ne": None},
                    "status": {"$in": open_statuses},
                }
            },
            {"$group": {"_id": "$assigned_officer_id", "count": {"$sum": 1}}},
        ]
        return {row["_id"]: row["count"] for row in col.aggregate(pipeline)}

    def get_admin_stats(self) -> Dict[str, int]:
        """Compute global complaint statistics for the Admin Dashboard."""
        col = self._col()
        return {
            "total_complaints": col.count_documents({}),
            "pending_complaints": col.count_documents(
                {
                    "status": {
                        "$in": [
                            "Submitted",
                            "Under Review",
                            "Assigned",
                            "Investigation in Progress",
                            "Pending",
                            "In Progress",
                        ]
                    }
                }
            ),
            "resolved_complaints": col.count_documents(
                {"status": {"$in": ["Resolved", "Closed"]}}
            ),
            "unassigned_complaints": col.count_documents({"assigned_officer_id": None}),
        }

    def assign_officer(
        self,
        reference_number: str,
        officer_id: str,
        officer_name: str,
        admin_name: str,
        priority: Optional[str] = None,
    ) -> bool:
        """Assign or reassign a complaint to a Case Officer."""
        now = utc_now_iso()
        existing = self.find_by_reference_number(reference_number)
        if not existing:
            return False

        new_status = (
            "Assigned"
            if existing["status"] in ("Submitted", "Under Review", "Assigned", "Pending")
            else existing["status"]
        )
        set_fields = {
            "assigned_officer_id": officer_id,
            "assigned_officer_name": officer_name,
            "assigned_at": now,
            "status": new_status,
            "updated_at": now,
        }
        if priority:
            set_fields["priority"] = priority

        history_entry = {
            "status": new_status,
            "changed_by": admin_name,
            "timestamp": now,
            "note": f"Assigned to Case Officer {officer_name}.",
        }
        student_update = {
            "timestamp": now,
            "author_name": "Case Administration",
            "status": new_status,
            "message": f"Your complaint has been assigned to Case Officer {officer_name}.",
        }

        result = self._col().update_one(
            {"reference_number": reference_number.strip().upper()},
            {
                "$set": set_fields,
                "$push": {
                    "status_history": history_entry,
                    "student_updates": student_update,
                },
            },
        )
        return result.matched_count > 0

    def update_case(
        self,
        reference_number: str,
        officer_id: str,
        officer_name: str,
        new_status: str,
        priority: str,
        internal_note: str = "",
        student_update: str = "",
        decision: str = "",
    ) -> bool:
        """Persist investigation notes, student updates, status, priority, and decision."""
        now = utc_now_iso()
        set_fields = {
            "status": new_status,
            "priority": priority,
            "updated_at": now,
        }
        if decision.strip():
            set_fields["decision"] = decision.strip()

        push_fields: Dict = {
            "status_history": {
                "status": new_status,
                "changed_by": officer_name,
                "timestamp": now,
                "note": f"Status updated to {new_status} by {officer_name}.",
            }
        }

        if internal_note.strip():
            push_fields["internal_notes"] = {
                "timestamp": now,
                "author_id": officer_id,
                "author_name": officer_name,
                "note": internal_note.strip(),
            }

        if student_update.strip():
            push_fields["student_updates"] = {
                "timestamp": now,
                "author_name": officer_name,
                "status": new_status,
                "message": student_update.strip(),
            }

        result = self._col().update_one(
            {
                "reference_number": reference_number.strip().upper(),
                "assigned_officer_id": officer_id,
            },
            {"$set": set_fields, "$push": push_fields},
        )
        return result.matched_count > 0
