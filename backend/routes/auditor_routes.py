"""Auditor portal routes backed by MongoDB `audit_logs` (read-only, no complaint content)."""

from flask import Blueprint, render_template, request

from backend.role_management.permissions import VALID_ROLES
from backend.services.audit_service import AuditService
from backend.utils.helpers import build_pagination, get_current_user, role_required

auditor_bp = Blueprint("auditor", __name__, url_prefix="/auditor")
audit_service = AuditService()


@auditor_bp.route("/dashboard")
@role_required("Auditor")
def dashboard():
    """Render read-only Auditor Dashboard with live MongoDB activity counts."""
    user = get_current_user()
    stats = audit_service.get_dashboard_stats()
    recent_logs, _ = audit_service.get_audit_logs(page=1, per_page=8)

    return render_template(
        "auditor/dashboard.html",
        current_user=user,
        active_role="Auditor",
        active_page="auditor_dashboard",
        stats=stats,
        recent_logs=recent_logs,
    )


@auditor_bp.route("/audit-logs")
@role_required("Auditor")
def audit_logs():
    """Render full searchable, filterable, paginated Audit Logs view."""
    user = get_current_user()
    action_filter = request.args.get("action", "").strip()
    role_filter = request.args.get("role", "").strip()
    date_filter = request.args.get("date", "").strip()
    search_query = request.args.get("q", "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 12

    logs, total_count = audit_service.get_audit_logs(
        action_filter=action_filter,
        role_filter=role_filter,
        search_query=search_query,
        date_filter=date_filter,
        page=page,
        per_page=per_page,
    )
    pagination = build_pagination(page, per_page, total_count)
    available_actions = audit_service.get_available_actions()

    return render_template(
        "auditor/audit_logs.html",
        current_user=user,
        active_role="Auditor",
        active_page="auditor_logs",
        audit_logs=logs,
        pagination=pagination,
        available_actions=available_actions,
        role_options=VALID_ROLES,
        filters={
            "action": action_filter,
            "role": role_filter,
            "date": date_filter,
            "q": search_query,
        },
    )
