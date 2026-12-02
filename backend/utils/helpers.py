"""Session, role-routing, and pagination helpers for CampusShield."""

from functools import wraps
from math import ceil
from typing import Dict, Optional

from flask import flash, redirect, render_template, session, url_for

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
    """Fetch the currently logged-in demonstration user from MongoDB."""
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
    """Ensure a demonstration user is logged in and routed to their matching role portal."""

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
                    ),
                    403,
                )
            return view_func(*args, **kwargs)

        return wrapped_view

    return decorator


def build_pagination(page: int, per_page: int, total_items: int) -> Dict[str, int | bool]:
    """Calculate clean pagination metadata for enterprise tables."""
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
