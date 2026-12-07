"""Application activity logging service backed by MongoDB `audit_logs`."""

from typing import Dict, List, Tuple

from database.models.audit_log_model import build_audit_log_document
from database.repositories.audit_log_repository import AuditLogRepository


class AuditService:
    """Records and queries basic application activity logs (metadata only)."""

    def __init__(self):
        self.repository = AuditLogRepository()

    def record_activity(
        self,
        user_id: str,
        user_name: str,
        user_role: str,
        action: str,
        related_record_id: str = "",
        details: str = "",
    ) -> str:
        """Persist an activity record in MongoDB `audit_logs`."""
        doc = build_audit_log_document(
            user_id=user_id,
            user_name=user_name,
            user_role=user_role,
            action=action,
            related_record_id=related_record_id,
            details=details,
        )
        return self.repository.append_log(doc)

    def get_dashboard_stats(self) -> Dict[str, int]:
        """Return live counts for the Auditor Dashboard."""
        return self.repository.get_summary_stats()

    def get_daily_activity_chart(self, days: int = 14) -> List[Dict]:
        """Return 14-day daily activity breakdown from MongoDB."""
        return self.repository.get_daily_activity_series(days=days)

    def get_audit_logs(
        self,
        action_filter: str = "",
        category_filter: str = "",
        role_filter: str = "",
        search_query: str = "",
        date_filter: str = "",
        page: int = 1,
        per_page: int = 12,
    ) -> Tuple[List[dict], int]:
        """Return paginated application activity records."""
        return self.repository.query_logs(
            action=action_filter,
            category=category_filter,
            user_role=role_filter,
            search=search_query,
            date_prefix=date_filter,
            page=page,
            per_page=per_page,
        )

    def get_available_actions(self) -> List[str]:
        """Return distinct recorded action labels."""
        return self.repository.get_distinct_actions()
