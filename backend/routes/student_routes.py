"""Student portal routes backed by MongoDB."""

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

from backend.complaints.workflow import COMPLAINT_CATEGORIES, COMPLAINT_STATUSES
from backend.services.complaint_service import ComplaintService
from backend.services.user_service import UserService
from backend.utils.helpers import build_pagination, get_current_user, role_required
from security.sessions import SessionManager

student_bp = Blueprint("student", __name__, url_prefix="/student")
complaint_service = ComplaintService()
user_service = UserService()


@student_bp.route("")
@student_bp.route("/")
@student_bp.route("/dashboard")
@role_required("Student", "complaints:view_own")
def dashboard():
    """Render Student Dashboard with live MongoDB stats, chart, and recent complaints."""
    user = get_current_user()
    stats = complaint_service.get_student_dashboard_stats(user["id"])
    status_chart = complaint_service.get_student_status_chart(user["id"])
    recent_complaints, _ = complaint_service.get_student_complaints(
        user["id"], page=1, per_page=5
    )
    tracked_complaint = next(
        (
            c
            for c in recent_complaints
            if c["status"] in ("Investigation in Progress", "In Progress", "Assigned")
        ),
        recent_complaints[0] if recent_complaints else None,
    )
    return render_template(
        "student/dashboard.html",
        current_user=user,
        active_role="Student",
        active_page="student_dashboard",
        stats=stats,
        status_chart=status_chart,
        tracked_complaint=tracked_complaint,
        recent_complaints=recent_complaints,
    )


@student_bp.route("/complaints/new", methods=["GET", "POST"])
@student_bp.route("/submit", methods=["GET", "POST"])
@role_required("Student", "complaints:submit")
def submit_complaint():
    """Render and process confidential complaint submission into MongoDB."""
    user = get_current_user()
    form_values = {
        "category": "",
        "subject": "",
        "description": "",
        "incident_date": "",
        "location": "",
        "additional_info": "",
        "anonymous": False,
    }

    if request.method == "POST":
        form_values = {
            "category": request.form.get("category", "").strip(),
            "subject": request.form.get("subject", "").strip(),
            "description": request.form.get("description", "").strip(),
            "incident_date": request.form.get("incident_date", "").strip(),
            "location": request.form.get("location", "").strip(),
            "additional_info": request.form.get("additional_info", "").strip(),
            "anonymous": request.form.get("anonymous") == "on",
        }
        result = complaint_service.submit_complaint(request.form, user)
        if result["success"]:
            created = result["complaint"]
            flash(
                f"Complaint {created['reference_number']} submitted and saved.",
                "success",
            )
            return redirect(
                url_for(
                    "student.complaint_details",
                    reference_number=created["reference_number"],
                )
            )
        for err in result["errors"]:
            flash(err, "danger")

    return render_template(
        "student/submit_complaint.html",
        current_user=user,
        active_role="Student",
        active_page="student_submit",
        categories=COMPLAINT_CATEGORIES,
        form_values=form_values,
    )


@student_bp.route("/complaints")
@role_required("Student", "complaints:view_own")
def my_complaints():
    """Render paginated, searchable, filterable list of the student's complaints."""
    user = get_current_user()
    status_filter = request.args.get("status", "").strip()
    category_filter = request.args.get("category", "").strip()
    search_query = request.args.get("q", "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 8

    complaints, total_count = complaint_service.get_student_complaints(
        user["id"],
        status_filter=status_filter,
        category_filter=category_filter,
        search_query=search_query,
        page=page,
        per_page=per_page,
    )
    stats = complaint_service.get_student_dashboard_stats(user["id"])
    pagination = build_pagination(page, per_page, total_count)

    return render_template(
        "student/my_complaints.html",
        current_user=user,
        active_role="Student",
        active_page="student_complaints",
        complaints=complaints,
        total_submitted=stats["total_complaints"],
        pagination=pagination,
        statuses=COMPLAINT_STATUSES,
        categories=COMPLAINT_CATEGORIES,
        filters={
            "status": status_filter,
            "category": category_filter,
            "q": search_query,
        },
    )


@student_bp.route("/complaints/<reference_number>")
@role_required("Student", "complaints:view_own")
def complaint_details(reference_number: str):
    """Display student-permitted details and status history for their own complaint."""
    user = get_current_user()
    complaint = complaint_service.get_complaint_for_student(reference_number, user["id"])
    if not complaint:
        abort(404)
    return render_template(
        "student/complaint_details.html",
        current_user=user,
        active_role="Student",
        active_page="student_complaints",
        complaint=complaint,
    )


@student_bp.route("/profile", methods=["GET", "POST"])
@role_required("Student", "profile:update_own")
def profile():
    """Display and persist permitted student profile, notification, and password updates."""
    user = get_current_user()
    stats = complaint_service.get_student_dashboard_stats(user["id"])

    if request.method == "POST":
        action = request.form.get("form_action", "details")
        if action == "details":
            department = request.form.get("department", "").strip()
            phone = request.form.get("phone", "").strip()
            result = user_service.update_student_profile(user["id"], department, phone)
            if result["success"]:
                flash("Profile details updated.", "success")
                return redirect(url_for("student.profile"))
            flash(result["error"], "danger")
        elif action == "notifications":
            prefs = {
                "updates": request.form.get("pref_updates") == "on",
                "decisions": request.form.get("pref_decisions") == "on",
                "digest": request.form.get("pref_digest") == "on",
            }
            result = user_service.update_notification_prefs(user["id"], prefs)
            if result["success"]:
                flash("Notification preferences saved.", "success")
                return redirect(url_for("student.profile"))
            flash(result["error"], "danger")
        elif action == "password":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_new_password")
            if confirm_pw is not None and new_pw != confirm_pw:
                flash("New password and confirmation do not match.", "danger")
                return redirect(url_for("student.profile"))
            result = user_service.change_student_password(user["id"], current_pw, new_pw)
            if result["success"]:
                SessionManager.rotate_authenticated_session(result["user"])
                flash("Password updated successfully.", "success")
                return redirect(url_for("student.profile"))
            flash(result["error"], "danger")

    return render_template(
        "student/profile.html",
        current_user=user,
        active_role="Student",
        active_page="student_profile",
        total_submitted=stats["total_complaints"],
    )
