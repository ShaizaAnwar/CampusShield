"""System Administrator portal routes backed by MongoDB."""

from flask import Blueprint, flash, redirect, render_template, request, url_for

from backend.case_management.investigator import CASE_PRIORITIES
from backend.complaints.workflow import COMPLAINT_STATUSES
from backend.services.audit_service import AuditService
from backend.services.role_service import RoleService
from backend.services.user_service import UserService
from backend.utils.helpers import build_pagination, get_current_user, role_required

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")
user_service = UserService()
role_service = RoleService()
audit_service = AuditService()


@admin_bp.route("")
@admin_bp.route("/")
@admin_bp.route("/dashboard")
@role_required("System Administrator", "complaints:view_metadata")
def dashboard():
    """Render Admin Dashboard with live MongoDB user stats, charts, and recent activity."""
    user = get_current_user()
    user_stats = user_service.get_user_stats()
    complaint_stats = role_service.get_admin_complaint_stats()
    charts = role_service.get_admin_chart_data()
    recent_logs, _ = audit_service.get_audit_logs(page=1, per_page=6)

    return render_template(
        "admin/dashboard.html",
        current_user=user,
        active_role="System Administrator",
        active_page="admin_dashboard",
        user_stats=user_stats,
        complaint_stats=complaint_stats,
        charts=charts,
        recent_logs=recent_logs,
    )


@admin_bp.route("/users")
@role_required("System Administrator", "users:manage")
def user_management():
    """Render paginated, searchable User Management page."""
    user = get_current_user()
    role_filter = request.args.get("role", "").strip()
    status_filter = request.args.get("status", "").strip()
    search_query = request.args.get("q", "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 10

    users, total_count = user_service.get_users(
        role_filter=role_filter,
        status_filter=status_filter,
        search_query=search_query,
        page=page,
        per_page=per_page,
    )
    stats = user_service.get_user_stats()
    pagination = build_pagination(page, per_page, total_count)
    valid_roles = role_service.get_valid_roles()

    return render_template(
        "admin/user_management.html",
        current_user=user,
        active_role="System Administrator",
        active_page="admin_users",
        users=users,
        total_accounts=stats["total_users"],
        pagination=pagination,
        valid_roles=valid_roles,
        filters={
            "role": role_filter,
            "status": status_filter,
            "q": search_query,
        },
    )


@admin_bp.route("/users/create", methods=["POST"])
@role_required("System Administrator", "users:manage")
def create_user():
    """Allow System Administrator to create a new staff or student user."""
    admin_user = get_current_user()
    result = user_service.create_user_by_admin(request.form, admin_user)
    if result["success"]:
        created = result["user"]
        flash(
            f"Created {created['role']} account for {created['full_name']} ({created['email']}).",
            "success",
        )
    else:
        flash(result["error"], "danger")
    return redirect(url_for("admin.user_management"))


@admin_bp.route("/users/<user_id>/toggle-status", methods=["POST"])
@role_required("System Administrator", "users:toggle_status")
def toggle_user_status(user_id: str):
    """Activate or deactivate a user account in MongoDB."""
    admin_user = get_current_user()
    new_status = request.form.get("new_status", "").strip()
    result = user_service.toggle_user_status(user_id, new_status, admin_user)
    if result["success"]:
        flash(
            f"Account {result['target_email']} updated to {result['new_status']}.",
            "success",
        )
    else:
        flash(result["error"], "danger")
    return redirect(url_for("admin.user_management"))


@admin_bp.route("/users/assign-role", methods=["POST"])
@role_required("System Administrator", "roles:assign")
def assign_role():
    """Update a user's role in MongoDB."""
    admin_user = get_current_user()
    target_user_id = request.form.get("user_id", "").strip()
    new_role = request.form.get("new_role", "").strip()
    result = role_service.assign_role(target_user_id, new_role, admin_user)
    if result["success"]:
        flash(
            f"Updated role for {result['target_email']} to {result['new_role']}.",
            "success",
        )
    else:
        flash(result["error"], "danger")
    return redirect(url_for("admin.user_management"))


@admin_bp.route("/complaints")
@role_required("System Administrator", "complaints:view_metadata")
def complaint_management():
    """Render Complaint Management view with all complaints and assignment actions."""
    user = get_current_user()
    status_filter = request.args.get("status", "").strip()
    search_query = request.args.get("q", "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 10

    complaints, total_count = role_service.get_admin_complaints(
        status_filter=status_filter,
        search_query=search_query,
        page=page,
        per_page=per_page,
    )
    stats = role_service.get_admin_complaint_stats()
    pagination = build_pagination(page, per_page, total_count)
    officers = user_service.get_active_officers()

    return render_template(
        "admin/complaint_management.html",
        current_user=user,
        active_role="System Administrator",
        active_page="admin_complaints",
        complaints=complaints,
        total_complaints=stats["total_complaints"],
        pagination=pagination,
        officers=officers,
        statuses=COMPLAINT_STATUSES,
        priorities=CASE_PRIORITIES,
        filters={"status": status_filter, "q": search_query},
    )


@admin_bp.route("/assignments")
@role_required("System Administrator", "complaints:assign")
def complaint_assignment():
    """Render Complaint Assignment page: unassigned queue + officer workload bars."""
    user = get_current_user()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 10

    unassigned, total_unassigned = role_service.get_admin_complaints(
        assignment_filter="unassigned",
        page=page,
        per_page=per_page,
    )
    pagination = build_pagination(page, per_page, total_unassigned)
    officers = user_service.get_active_officers()
    workloads = role_service.get_officer_workloads()
    max_open = max([w["open_cases"] for w in workloads], default=1) or 1

    return render_template(
        "admin/complaint_assignment.html",
        current_user=user,
        active_role="System Administrator",
        active_page="admin_assignments",
        complaints=unassigned,
        total_unassigned=total_unassigned,
        pagination=pagination,
        officers=officers,
        workloads=workloads,
        max_open=max_open,
        priorities=CASE_PRIORITIES,
    )


@admin_bp.route("/complaints/<reference_number>/assign", methods=["POST"])
@role_required("System Administrator", "complaints:assign")
def assign_complaint(reference_number: str):
    """Assign or reassign a complaint to an active Case Officer in MongoDB."""
    admin_user = get_current_user()
    officer_id = request.form.get("officer_id", "").strip()
    priority = request.form.get("priority", "Medium").strip()
    return_to = request.form.get("return_to", "assignments").strip()

    result = role_service.assign_complaint_to_officer(
        reference_number=reference_number,
        officer_id=officer_id,
        priority=priority,
        admin_user=admin_user,
    )
    if result["success"]:
        flash(
            f"Complaint {result['reference_number']} assigned to {result['officer_name']}.",
            "success",
        )
    else:
        flash(result["error"], "danger")

    if return_to == "complaints":
        return redirect(url_for("admin.complaint_management"))
    if return_to == "dashboard":
        return redirect(url_for("admin.dashboard"))
    return redirect(url_for("admin.complaint_assignment"))
