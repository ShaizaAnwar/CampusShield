"""Authentication, landing page, and public entry routes for CampusShield."""

from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for

from backend.services.audit_service import AuditService
from backend.services.auth_service import AuthService
from backend.utils.helpers import get_dashboard_url_for_role
from database.connection import DatabaseUnavailableError, db_manager

main_bp = Blueprint("main", __name__)
auth_service = AuthService()
audit_service = AuditService()


@main_bp.route("/")
def index():
    """Render the CampusShield landing page."""
    dashboard_url = None
    if session.get("user_id") and session.get("role"):
        dashboard_url = get_dashboard_url_for_role(session["role"])
    return render_template("landing.html", dashboard_url=dashboard_url)


@main_bp.route("/login", methods=["GET", "POST"])
def login():
    """Render Login page and authenticate user against MongoDB."""
    if session.get("user_id") and session.get("role"):
        return redirect(get_dashboard_url_for_role(session["role"]))

    email_value = ""
    if request.method == "POST":
        email_value = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "on"

        result = auth_service.authenticate(email_value, password)
        if result["success"]:
            user = result["user"]
            session.clear()
            session["user_id"] = user["id"]
            session["full_name"] = user["full_name"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            session["student_id"] = user.get("student_id", "")
            session.permanent = remember

            flash(f"Welcome back, {user['full_name']}.", "success")
            return redirect(get_dashboard_url_for_role(user["role"]))

        flash(result["error"], "danger")

    return render_template("auth/login.html", email_value=email_value)


@main_bp.route("/register", methods=["GET", "POST"])
def register():
    """Render Student Registration page and save new Student account in MongoDB."""
    if session.get("user_id") and session.get("role"):
        return redirect(get_dashboard_url_for_role(session["role"]))

    form_values = {
        "full_name": "",
        "email": "",
        "student_id": "",
        "department": "",
    }

    if request.method == "POST":
        form_values = {
            "full_name": request.form.get("full_name", "").strip(),
            "email": request.form.get("email", "").strip(),
            "student_id": request.form.get("student_id", "").strip(),
            "department": request.form.get("department", "").strip(),
        }
        result = auth_service.register_student(request.form)
        if result["success"]:
            flash(
                "Registration complete. Your Student account has been created — sign in below.",
                "success",
            )
            return redirect(url_for("main.login"))

        for err in result["errors"]:
            flash(err, "danger")

    return render_template("auth/register.html", form_values=form_values)


@main_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """Render password recovery notice (email recovery unavailable in local setup)."""
    email_value = ""
    submitted = False
    if request.method == "POST":
        email_value = request.form.get("email", "").strip()
        if not email_value or "@" not in email_value:
            flash("Enter a valid university email address.", "danger")
        else:
            submitted = True
    return render_template(
        "auth/forgot_password.html",
        email_value=email_value,
        submitted=submitted,
    )


@main_bp.route("/logout", methods=["GET", "POST"])
def logout():
    """Log out the current user, record activity if DB is reachable, and clear session."""
    user_id = session.get("user_id")
    if user_id:
        try:
            audit_service.record_activity(
                user_id=user_id,
                user_name=session.get("full_name", "User"),
                user_role=session.get("role", "Unknown"),
                action="User Logged Out",
                related_record_id=user_id,
                details="User signed out of portal",
            )
        except DatabaseUnavailableError:
            pass

    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("main.login"))


@main_bp.route("/health")
def health():
    """Return application and MongoDB connection health status."""
    connected = db_manager.is_connected()
    return (
        jsonify(
            {
                "application": "CampusShield",
                "status": "ok" if connected else "degraded",
                "database": "connected" if connected else "unavailable",
            }
        ),
        200 if connected else 503,
    )
