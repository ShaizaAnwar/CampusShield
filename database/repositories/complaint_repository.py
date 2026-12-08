"""MongoDB repository for the `complaints` collection."""

import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from pymongo import DESCENDING

from backend.utils.validation import clean_reference, clean_search, safe_query_text
from database.connection import db_manager
from database.models.user_model import utc_now_iso
from security.field_crypto import SECURITY_STATUS_FIELD, complaint_crypto


def _serialize_complaint(doc: Optional[dict]) -> Optional[dict]:
    """Decrypt a MongoDB complaint document into a template-friendly dictionary.

    Confidential free-text fields are decrypted and integrity-checked at this
    persistence boundary. Legacy plaintext records pass through unchanged.
    """
    if not doc:
        return None
    plaintext, _integrity_ok = complaint_crypto.decrypt_document(doc)
    item = dict(plaintext)
    item.pop(SECURITY_STATUS_FIELD, None)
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
        """Encrypt/sign a new complaint, insert it, and return decrypted record."""
        secured_doc = complaint_crypto.prepare_for_storage(complaint_doc)
        result = self._col().insert_one(secured_doc)
        created = self._col().find_one({"_id": result.inserted_id})
        return _serialize_complaint(created)

    def _refresh_integrity(self, reference_number: str) -> None:
        """Re-sign the stored document after a write so integrity stays valid."""
        stored = self._col().find_one({"reference_number": reference_number})
        if not stored:
            return
        self._col().update_one(
            {"_id": stored["_id"]},
            {"$set": {"_integrity": complaint_crypto.integrity_for_stored(stored)}},
        )

    def find_by_reference_number(self, reference_number: str) -> Optional[dict]:
        """Find a complaint by its unique reference number."""
        reference = clean_reference(reference_number)
        if not reference:
            return None
        doc = self._col().find_one({"reference_number": reference})
        return _serialize_complaint(doc)

    def _query_paginated(
        self, query: Dict, page: int = 1, per_page: int = 10
    ) -> Tuple[List[dict], int]:
        col = self._col()
        try:
            page = max(1, int(page))
            per_page = min(max(1, int(per_page)), 100)
        except (TypeError, ValueError):
            page, per_page = 1, 10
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
        student_key = safe_query_text(student_user_id, 64)
        if not student_key:
            return [], 0
        query: Dict = {"student_id": student_key}
        status_value = clean_search(status, 80)
        if status_value:
            query["status"] = status_value
        category_value = clean_search(category, 80)
        if category_value:
            query["category"] = category_value
        search_value = clean_search(search)
        if search_value:
            pattern = {"$regex": re.escape(search_value), "$options": "i"}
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
        officer_key = safe_query_text(officer_id, 64)
        if not officer_key:
            return [], 0
        query: Dict = {"assigned_officer_id": officer_key}
        status_value = clean_search(status, 80)
        if status_value:
            query["status"] = status_value
        priority_value = clean_search(priority, 40)
        if priority_value:
            query["priority"] = priority_value
        search_value = clean_search(search)
        if search_value:
            pattern = {"$regex": re.escape(search_value), "$options": "i"}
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
        status_value = clean_search(status, 80)
        if status_value:
            query["status"] = status_value
        if assignment_state == "unassigned":
            query["assigned_officer_id"] = None
        elif assignment_state == "assigned":
            query["assigned_officer_id"] = {"$ne": None}
        search_value = clean_search(search)
        if search_value:
            pattern = {"$regex": re.escape(search_value), "$options": "i"}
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
        reference = clean_reference(reference_number)
        officer_key = safe_query_text(officer_id, 64)
        if not reference or not officer_key:
            return False
        existing = self.find_by_reference_number(reference)
        if not existing:
            return False

        new_status = (
            "Assigned"
            if existing["status"] in ("Submitted", "Under Review", "Assigned", "Pending")
            else existing["status"]
        )
        set_fields = {
            "assigned_officer_id": officer_key,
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
        student_update = complaint_crypto.encrypt_list_entry(
            {"reference_number": reference}, "student_updates", student_update
        )

        result = self._col().update_one(
            {"reference_number": reference},
            {
                "$set": set_fields,
                "$push": {
                    "status_history": history_entry,
                    "student_updates": student_update,
                },
            },
        )
        if result.matched_count > 0:
            self._refresh_integrity(reference)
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
        reference = clean_reference(reference_number)
        officer_key = safe_query_text(officer_id, 64)
        if not reference or not officer_key:
            return False
        set_fields = {
            "status": new_status,
            "priority": priority,
            "updated_at": now,
        }
        if decision.strip():
            set_fields["decision"] = complaint_crypto.encryption.encrypt(
                decision.strip(),
                associated_data=f"complaint:{reference}:decision",
            )

        push_fields: Dict = {
            "status_history": {
                "status": new_status,
                "changed_by": officer_name,
                "timestamp": now,
                "note": f"Status updated to {new_status} by {officer_name}.",
            }
        }

        if internal_note.strip():
            push_fields["internal_notes"] = complaint_crypto.encrypt_list_entry(
                {"reference_number": reference},
                "internal_notes",
                {
                    "timestamp": now,
                    "author_id": officer_id,
                    "author_name": officer_name,
                    "note": internal_note.strip(),
                },
            )

        if student_update.strip():
            push_fields["student_updates"] = complaint_crypto.encrypt_list_entry(
                {"reference_number": reference},
                "student_updates",
                {
                    "timestamp": now,
                    "author_name": officer_name,
                    "status": new_status,
                    "message": student_update.strip(),
                },
            )

        result = self._col().update_one(
            {
                "reference_number": reference,
                "assigned_officer_id": officer_key,
            },
            {"$set": set_fields, "$push": push_fields},
        )
        if result.matched_count > 0:
            self._refresh_integrity(reference)
        return result.matched_count > 0
