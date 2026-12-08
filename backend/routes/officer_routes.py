"""Case Officer portal routes backed by MongoDB."""

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

from backend.case_management.investigator import CASE_PRIORITIES, CASE_STATUS_OPTIONS
from backend.services.case_service import CaseService
from backend.utils.helpers import build_pagination, get_current_user, role_required

officer_bp = Blueprint("officer", __name__, url_prefix="/officer")
case_service = CaseService()


@officer_bp.route("")
@officer_bp.route("/")
@officer_bp.route("/dashboard")
@role_required("Case Officer", "cases:view_assigned")
def dashboard():
    """Render Case Officer Dashboard with live assigned case stats and charts."""
    user = get_current_user()
    stats = case_service.get_officer_dashboard_stats(user["id"])
    charts = case_service.get_officer_chart_data(user["id"])
    recent_cases, _ = case_service.get_assigned_cases(user["id"], page=1, per_page=5)
    return render_template(
        "officer/dashboard.html",
        current_user=user,
        active_role="Case Officer",
        active_page="officer_dashboard",
        stats=stats,
        charts=charts,
        assigned_cases=recent_cases,
    )


@officer_bp.route("/cases")
@role_required("Case Officer", "cases:view_assigned")
def assigned_complaints():
    """Render paginated list of complaints assigned strictly to this Case Officer."""
    user = get_current_user()
    status_filter = request.args.get("status", "").strip()
    priority_filter = request.args.get("priority", "").strip()
    search_query = request.args.get("q", "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 8

    cases, total_count = case_service.get_assigned_cases(
        user["id"],
        status_filter=status_filter,
        priority_filter=priority_filter,
        search_query=search_query,
        page=page,
        per_page=per_page,
    )
    stats = case_service.get_officer_dashboard_stats(user["id"])
    pagination = build_pagination(page, per_page, total_count)

    return render_template(
        "officer/assigned_complaints.html",
        current_user=user,
        active_role="Case Officer",
        active_page="officer_cases",
        cases=cases,
        total_assigned=stats["assigned_cases"],
        pagination=pagination,
        status_options=CASE_STATUS_OPTIONS,
        priority_options=CASE_PRIORITIES,
        filters={
            "status": status_filter,
            "priority": priority_filter,
            "q": search_query,
        },
    )


@officer_bp.route("/cases/<reference_number>", methods=["GET", "POST"])
@role_required("Case Officer", "cases:view_assigned")
def case_details(reference_number: str):
    """Review assigned case details and save investigation updates to MongoDB."""
    user = get_current_user()
    case = case_service.get_case_for_officer(reference_number, user["id"])
    if not case:
        abort(404)

    form_values = {
        "status": case["status"],
        "priority": case["priority"],
        "internal_note": "",
        "student_update": "",
        "decision": case.get("decision", ""),
    }

    if request.method == "POST":
        form_values = {
            "status": request.form.get("status", "").strip(),
            "priority": request.form.get("priority", "").strip(),
            "internal_note": request.form.get("internal_note", "").strip(),
            "student_update": request.form.get("student_update", "").strip(),
            "decision": request.form.get("decision", "").strip(),
        }
        result = case_service.update_case(reference_number, user, form_values)
        if result["success"]:
            flash(
                f"Case {reference_number} updated and saved.",
                "success",
            )
            return redirect(
                url_for("officer.case_details", reference_number=reference_number)
            )
        for err in result["errors"]:
            flash(err, "danger")

    return render_template(
        "officer/case_details.html",
        current_user=user,
        active_role="Case Officer",
        active_page="officer_cases",
        case=case,
        status_options=CASE_STATUS_OPTIONS,
        priority_options=CASE_PRIORITIES,
        form_values=form_values,
    )
