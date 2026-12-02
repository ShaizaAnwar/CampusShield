"""Student portal routes backed by MongoDB."""

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for

from backend.complaints.workflow import COMPLAINT_CATEGORIES, COMPLAINT_STATUSES
from backend.services.complaint_service import ComplaintService
from backend.services.user_service import UserService
from backend.utils.helpers import build_pagination, get_current_user, role_required

student_bp = Blueprint("student", __name__, url_prefix="/student")
complaint_service = ComplaintService()
user_service = UserService()


@student_bp.route("/dashboard")
@role_required("Student")
def dashboard():
    """Render Student Dashboard with live MongoDB statistics and recent complaints."""
    user = get_current_user()
    stats = complaint_service.get_student_dashboard_stats(user["id"])
    recent_complaints, _ = complaint_service.get_student_complaints(
        user["id"], page=1, per_page=5
    )
    return render_template(
        "student/dashboard.html",
        current_user=user,
        active_role="Student",
        active_page="student_dashboard",
        stats=stats,
        recent_complaints=recent_complaints,
    )


@student_bp.route("/submit", methods=["GET", "POST"])
@role_required("Student")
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
    }

    if request.method == "POST":
        form_values = {
            "category": request.form.get("category", "").strip(),
            "subject": request.form.get("subject", "").strip(),
            "description": request.form.get("description", "").strip(),
            "incident_date": request.form.get("incident_date", "").strip(),
            "location": request.form.get("location", "").strip(),
            "additional_info": request.form.get("additional_info", "").strip(),
        }
        result = complaint_service.submit_complaint(form_values, user)
        if result["success"]:
            created = result["complaint"]
            flash(
                f"Complaint submitted successfully! Reference Number: {created['reference_number']}",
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
@role_required("Student")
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
    pagination = build_pagination(page, per_page, total_count)

    return render_template(
        "student/my_complaints.html",
        current_user=user,
        active_role="Student",
        active_page="student_complaints",
        complaints=complaints,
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
@role_required("Student")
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
@role_required("Student")
def profile():
    """Display and allow editing of permitted student profile fields."""
    user = get_current_user()
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        department = request.form.get("department", "").strip()
        result = user_service.update_student_profile(user["id"], full_name, department)
        if result["success"]:
            session["full_name"] = result["user"]["full_name"]
            flash("Your profile information has been updated.", "success")
            return redirect(url_for("student.profile"))
        flash(result["error"], "danger")

    return render_template(
        "student/profile.html",
        current_user=user,
        active_role="Student",
        active_page="student_profile",
    )
