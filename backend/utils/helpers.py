"""Session, role-routing, and pagination helpers for CampusShield."""

from functools import wraps
from math import ceil
from typing import Dict, List, Optional

from flask import flash, redirect, render_template, session, url_for

from database.connection import DatabaseUnavailableError
from database.repositories.audit_log_repository import AuditLogRepository
from database.repositories.complaint_repository import ComplaintRepository
from database.repositories.user_repository import UserRepository

ROLE_DASHBOARD_ENDPOINTS: Dict[str, str] = {
    "Student": "student.dashboard",
    "Case Officer": "officer.dashboard",
    "Auditor": "auditor.dashboard",
    "System Administrator": "admin.dashboard",
}


def get_dashboard_url_for_role(role: str) -> str:
    """Return the dashboard URL corresponding to a CampusShield role."""
    endpoint = ROLE_DASHBOARD_ENDPOINTS.get(role)
    if endpoint:
        return url_for(endpoint)
    return url_for("main.login")


def get_current_user() -> Optional[dict]:
    """Fetch the currently logged-in user from MongoDB."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    repo = UserRepository()
    user = repo.find_by_id(user_id)
    if not user or user.get("account_status") != "Active":
        session.clear()
        return None
    return user


def role_required(expected_role: str):
    """Ensure a user is logged in and authorized for the requested role portal."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped_view(*args, **kwargs):
            user = get_current_user()
            if not user:
                flash("Please sign in to access your CampusShield portal.", "info")
                return redirect(url_for("main.login"))

            if user.get("role") != expected_role:
                return (
                    render_template(
                        "access_denied.html",
                        current_user=user,
                        active_role=user.get("role"),
                        active_page="",
                        expected_role=expected_role,
                        dashboard_url=get_dashboard_url_for_role(user.get("role")),
                    ),
                    403,
                )
            return view_func(*args, **kwargs)

        return wrapped_view

    return decorator


def build_pagination(page: int, per_page: int, total_items: int) -> Dict[str, int | bool]:
    """Calculate pagination metadata for tables."""
    total_pages = max(1, ceil(total_items / per_page)) if total_items else 1
    current_page = min(max(1, page), total_pages)
    return {
        "page": current_page,
        "per_page": per_page,
        "total_items": total_items,
        "total_pages": total_pages,
        "has_prev": current_page > 1,
        "has_next": current_page < total_pages,
    }


def get_portal_notifications(session_user: Optional[dict]) -> List[dict]:
    """Fetch up to 4 real, role-relevant activity notices from MongoDB."""
    if not session_user:
        return []
    role = session_user.get("role")
    user_id = session_user.get("id")
    notices: List[dict] = []

    try:
        if role == "Student":
            comp_repo = ComplaintRepository()
            items, _ = comp_repo.find_by_student(user_id, page=1, per_page=4)
            for c in items:
                notices.append(
                    {
                        "title": f"{c['reference_number']} · {c['status']}",
                        "detail": c["subject"],
                        "time": c["updated_at"],
                        "href": url_for(
                            "student.complaint_details",
                            reference_number=c["reference_number"],
                        ),
                    }
                )
        elif role == "Case Officer":
            comp_repo = ComplaintRepository()
            items, _ = comp_repo.find_assigned_to_officer(user_id, page=1, per_page=4)
            for c in items:
                notices.append(
                    {
                        "title": f"{c['reference_number']} ({c['priority']})",
                        "detail": c["subject"],
                        "time": c["updated_at"],
                        "href": url_for(
                            "officer.case_details",
                            reference_number=c["reference_number"],
                        ),
                    }
                )
        elif role == "Auditor":
            audit_repo = AuditLogRepository()
            logs, _ = audit_repo.query_logs(page=1, per_page=4)
            for log in logs:
                notices.append(
                    {
                        "title": log["action"],
                        "detail": f"{log['user_name']} · {log.get('related_record_id') or 'System'}",
                        "time": log["timestamp"],
                        "href": url_for("auditor.audit_logs"),
                    }
                )
        elif role == "System Administrator":
            comp_repo = ComplaintRepository()
            unassigned, _ = comp_repo.find_all(assignment_state="unassigned", page=1, per_page=4)
            for c in unassigned:
                notices.append(
                    {
                        "title": f"Unassigned: {c['reference_number']}",
                        "detail": c["subject"],
                        "time": c["created_at"],
                        "href": url_for("admin.complaint_assignment"),
                    }
                )
    except DatabaseUnavailableError:
        return []

    return notices
