"""Session, role-routing, and pagination helpers for CampusShield."""

from functools import wraps
from math import ceil
from typing import Dict, List, Optional

from flask import flash, redirect, render_template, session, url_for

from backend.services.audit_service import AuditService
from database.connection import DatabaseUnavailableError
from database.repositories.audit_log_repository import AuditLogRepository
from database.repositories.complaint_repository import ComplaintRepository
from database.repositories.user_repository import UserRepository
from security.authorization import AuthorizationGuard
from security.events import security_logger
from security.sessions import SessionManager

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


def _record_security_event(user: Optional[dict], action: str, details: str) -> None:
    """Persist a security event without ever blocking or exposing internals."""
    if not user:
        return
    try:
        AuditService().record_activity(
            user_id=user.get("id", ""),
            user_name=user.get("full_name", "User"),
            user_role=user.get("role", "Unknown"),
            action=action,
            related_record_id=str(user.get("id", "")),
            details=details,
        )
    except Exception:
        # Authorization decisions must not fail because audit storage is down.
        pass
    try:
        security_logger.log(
            "ACCESS_DENIED",
            severity="WARNING",
            component="security.authorization",
            summary=details,
            actor_reference=str(user.get("id", "")),
            outcome="denied",
        )
    except Exception:
        pass


def _access_denied_response(user: dict, expected_role: str, reason: str):
    """Render the safe 403 page without revealing record or policy internals."""
    _record_security_event(user, "Access Denied", reason)
    role = user.get("role", "")
    return (
        render_template(
            "access_denied.html",
            current_user=user,
            active_role=role,
            active_page="",
            expected_role=expected_role or role,
            dashboard_url=get_dashboard_url_for_role(role),
        ),
        403,
    )


def get_current_user() -> Optional[dict]:
    """Fetch the authenticated user, verifying MFA, expiry, and session_version."""
    user_id = session.get("user_id")
    if not user_id or session.get("pending_mfa_user_id"):
        return None
    if not SessionManager.validate_authenticated_session(session):
        session.clear()
        return None

    repo = UserRepository()
    user = repo.find_by_id(user_id)
    if not user or user.get("account_status") != "Active":
        session.clear()
        return None

    try:
        session_version_matches = int(session.get("session_version", -1)) == int(
            user.get("session_version", 1)
        )
    except (TypeError, ValueError):
        session_version_matches = False
    if not session_version_matches:
        session.clear()
        return None

    SessionManager.touch_session(session)
    return user


def login_required(view_func):
    """Ensure any authenticated CampusShield user has completed password + MFA checks."""

    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if session.get("pending_mfa_user_id"):
            flash("Complete multi-factor verification to continue.", "info")
            return redirect(url_for("main.mfa_verify"))

        user = get_current_user()
        if not user:
            flash("Please sign in to access your CampusShield portal.", "info")
            return redirect(url_for("main.login"))

        return view_func(*args, **kwargs)

    return wrapped_view


def permission_required(required_permission: str):
    """Deny a request unless the signed-in user's role holds a permission."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped_view(*args, **kwargs):
            if session.get("pending_mfa_user_id"):
                flash("Complete multi-factor verification to continue.", "info")
                return redirect(url_for("main.mfa_verify"))

            user = get_current_user()
            if not user:
                flash("Please sign in to access your CampusShield portal.", "info")
                return redirect(url_for("main.login"))

            if not AuthorizationGuard.check_permission(
                user.get("role", ""), required_permission
            ):
                return _access_denied_response(
                    user,
                    user.get("role", ""),
                    f"Denied permission '{required_permission}' on {view_func.__module__}",
                )
            return view_func(*args, **kwargs)

        return wrapped_view

    return decorator


def role_required(expected_role: str, required_permission: str = ""):
    """Ensure a user is logged in and authorized for the requested role portal.

    ``required_permission`` adds a defence-in-depth RBAC permission check from the
    central permission matrix in ``security.authorization``.
    """

    def decorator(view_func):
        @wraps(view_func)
        def wrapped_view(*args, **kwargs):
            if session.get("pending_mfa_user_id"):
                flash("Complete multi-factor verification to continue.", "info")
                return redirect(url_for("main.mfa_verify"))

            user = get_current_user()
            if not user:
                flash("Please sign in to access your CampusShield portal.", "info")
                return redirect(url_for("main.login"))

            if user.get("role") != expected_role:
                return _access_denied_response(
                    user,
                    expected_role,
                    f"Role '{user.get('role', '')}' denied access to the {expected_role} portal",
                )

            if required_permission and not AuthorizationGuard.check_permission(
                user.get("role", ""), required_permission
            ):
                return _access_denied_response(
                    user,
                    expected_role,
                    f"Denied permission '{required_permission}' on {view_func.__module__}",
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
