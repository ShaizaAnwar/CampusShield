"""Authentication, MFA verification, password reset, and public entry routes for CampusShield."""

from flask import (
    Blueprint,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from backend.services.audit_service import AuditService
from backend.services.auth_service import AuthService
from backend.services.password_reset_service import PasswordResetService
from backend.utils.helpers import (
    get_current_user,
    get_dashboard_url_for_role,
    permission_required,
)
from database.connection import DatabaseUnavailableError, db_manager
from security.events import security_logger
from security.rate_limit import limiter, login_account_key, mfa_account_key
from security.sessions import SessionManager

main_bp = Blueprint("main", __name__)
auth_service = AuthService()
audit_service = AuditService()
reset_service = PasswordResetService()


@main_bp.route("/")
def index():
    """Render the CampusShield landing page."""
    dashboard_url = None
    user = get_current_user()
    if user:
        dashboard_url = get_dashboard_url_for_role(user["role"])
    return render_template("landing.html", dashboard_url=dashboard_url)


@main_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("20 per minute", methods=["POST"])
@limiter.limit("6 per minute", key_func=login_account_key, methods=["POST"])
def login():
    """Render Login page and authenticate user with Argon2id + lockout + MFA handoff."""
    if session.get("pending_mfa_user_id"):
        return redirect(url_for("main.mfa_verify"))

    current_user = get_current_user()
    if current_user:
        return redirect(get_dashboard_url_for_role(current_user["role"]))

    email_value = ""
    if request.method == "POST":
        email_value = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "on"

        result = auth_service.authenticate(email_value, password)
        if result["success"]:
            user = result["user"]
            if result.get("mfa_required"):
                SessionManager.start_pending_mfa_session(user, remember=remember)
                flash(
                    "Enter the 6-digit verification code from your authenticator app to complete sign in.",
                    "info",
                )
                return redirect(url_for("main.mfa_verify"))

            SessionManager.start_authenticated_session(user, remember=remember)
            flash(f"Welcome back, {user['full_name']}.", "success")
            return redirect(get_dashboard_url_for_role(user["role"]))

        flash(result["error"], "danger")

    return render_template("auth/login.html", email_value=email_value)


@main_bp.route("/mfa/verify", methods=["GET", "POST"])
@limiter.limit("20 per 10 minutes", methods=["POST"])
@limiter.limit("6 per 10 minutes", key_func=mfa_account_key, methods=["POST"])
def mfa_verify():
    """Verify TOTP 6-digit code or single-use recovery code for pending login."""
    current_user = get_current_user()
    if current_user:
        return redirect(get_dashboard_url_for_role(current_user["role"]))

    pending_user_id = session.get("pending_mfa_user_id")
    if not pending_user_id:
        flash("Sign in with your university email and password first.", "info")
        return redirect(url_for("main.login"))

    active_mode = "totp"
    if request.method == "POST":
        action = request.form.get("form_action", "verify")
        if action == "cancel":
            SessionManager.clear_session()
            flash("Verification cancelled.", "info")
            return redirect(url_for("main.login"))

        active_mode = request.form.get("mode", "totp")
        code = request.form.get("code", "").strip()
        result = auth_service.verify_mfa_challenge(
            pending_user_id, code, mode=active_mode
        )
        if result["success"]:
            remember = bool(session.get("pending_mfa_remember", False))
            user = result["user"]
            SessionManager.start_authenticated_session(user, remember=remember)
            if result.get("used_recovery"):
                remaining = user.get("recovery_codes_remaining", 0)
                flash(
                    f"Signed in using a recovery code ({remaining} unused recovery codes remaining).",
                    "warning",
                )
            else:
                flash(f"Welcome back, {user['full_name']}.", "success")
            return redirect(get_dashboard_url_for_role(user["role"]))

        flash(result["error"], "danger")

    return render_template("auth/mfa_verify.html", active_mode=active_mode)


@main_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("20 per 15 minutes", methods=["POST"])
def register():
    """Render Student Registration page and save new Student account with Argon2id hash."""
    if session.get("pending_mfa_user_id"):
        return redirect(url_for("main.mfa_verify"))

    current_user = get_current_user()
    if current_user:
        return redirect(get_dashboard_url_for_role(current_user["role"]))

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

        security_logger.log(
            "INPUT_REJECTED",
            severity="WARNING",
            component="security.registration",
            summary=f"Student registration rejected with {len(result['errors'])} validation error(s).",
            outcome="rejected",
        )
        for err in result["errors"]:
            flash(err, "danger")

    return render_template("auth/register.html", form_values=form_values)


@main_bp.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("12 per 15 minutes", methods=["POST"])
@limiter.limit("3 per 15 minutes", key_func=login_account_key, methods=["POST"])
def forgot_password():
    """Handle password reset requests with non-enumerating responses."""
    current_user = get_current_user()
    if current_user:
        return redirect(get_dashboard_url_for_role(current_user["role"]))

    email_value = ""
    submitted = False
    status_message = ""
    if request.method == "POST":
        email_value = request.form.get("email", "").strip()
        if not email_value or "@" not in email_value:
            flash("Enter a valid university email address.", "danger")
        else:
            result = reset_service.request_reset(
                email_value,
                reset_url_builder=lambda token: url_for(
                    "main.reset_password", token=token, _external=True
                ),
            )
            submitted = True
            status_message = result["message"]
            security_logger.log(
                "PASSWORD_RESET_REQUESTED",
                severity="INFO",
                component="security.password_reset",
                summary="A password reset request was submitted.",
                outcome="requested",
            )

    return render_template(
        "auth/forgot_password.html",
        email_value=email_value,
        submitted=submitted,
        status_message=status_message,
    )


@main_bp.route("/reset-password/<token>", methods=["GET", "POST"])
@limiter.limit("8 per 15 minutes", methods=["POST"])
def reset_password(token: str):
    """Validate single-use reset token and update password with Argon2id."""
    status = reset_service.check_token_valid(token)
    token_valid = status["valid"]
    token_error = status.get("error", "")

    if request.method == "POST":
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_password", "")
        result = reset_service.complete_reset(token, new_pw, confirm_pw)
        if result["success"]:
            SessionManager.clear_session()
            security_logger.log(
                "PASSWORD_RESET_COMPLETED",
                severity="INFO",
                component="security.password_reset",
                summary="A password reset was completed with a single-use token.",
                outcome="success",
            )
            flash(
                "Password reset completed. Sign in with your new password.",
                "success",
            )
            return redirect(url_for("main.login"))

        for err in result["errors"]:
            flash(err, "danger")
        recheck = reset_service.check_token_valid(token)
        token_valid = recheck["valid"]
        token_error = recheck.get("error", "")

    return render_template(
        "auth/reset_password.html",
        token_valid=token_valid,
        token_error=token_error,
    )


@main_bp.route("/account/security", methods=["GET", "POST"])
@permission_required("account:security")
def account_security():
    """MFA enrollment, verification, recovery codes, and MFA disablement for all 4 roles."""
    user = get_current_user()
    mfa_setup = None
    new_recovery_codes = None

    if request.method == "POST":
        action = request.form.get("form_action", "")
        if action == "start_mfa":
            res = auth_service.begin_mfa_enrollment(user["id"])
            if res["success"]:
                mfa_setup = res
            else:
                flash(res["error"], "danger")
        elif action == "confirm_mfa":
            otp_code = request.form.get("otp_code", "").strip()
            res = auth_service.confirm_mfa_enrollment(user["id"], otp_code)
            if res["success"]:
                user = res["user"]
                new_recovery_codes = res["recovery_codes"]
                SessionManager.rotate_authenticated_session(user)
                flash(
                    "Multi-Factor Authentication is now active. Save your recovery codes securely.",
                    "success",
                )
            else:
                flash(res["error"], "danger")
                pending = auth_service.get_pending_mfa_setup(user["id"])
                if pending.get("success"):
                    mfa_setup = pending
        elif action == "regenerate_recovery":
            current_pw = request.form.get("current_password", "")
            res = auth_service.regenerate_recovery_codes(user["id"], current_pw)
            if res["success"]:
                user = auth_service.user_repo.find_by_id(user["id"])
                new_recovery_codes = res["recovery_codes"]
                SessionManager.rotate_authenticated_session(user)
                flash(
                    "Generated new single-use recovery codes. Previous codes are now invalid.",
                    "success",
                )
            else:
                flash(res["error"], "danger")
        elif action == "disable_mfa":
            current_pw = request.form.get("current_password", "")
            verification_code = request.form.get("verification_code", "").strip()
            res = auth_service.disable_mfa(user["id"], current_pw, verification_code)
            if res["success"]:
                user = res["user"]
                SessionManager.rotate_authenticated_session(user)
                flash("Multi-Factor Authentication has been disabled.", "warning")
                return redirect(url_for("main.account_security"))
            flash(res["error"], "danger")

    return render_template(
        "account/security.html",
        current_user=user,
        active_role=user["role"],
        active_page="account_security",
        mfa_setup=mfa_setup,
        new_recovery_codes=new_recovery_codes,
    )


@main_bp.route("/logout", methods=["POST"])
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

    SessionManager.clear_session()
    security_logger.log(
        "LOGOUT",
        severity="INFO",
        component="security.auth",
        summary="User signed out and the session was cleared.",
        actor_reference=str(user_id or ""),
        outcome="success",
    )
    flash("You have been signed out.", "info")
    return redirect(url_for("main.login"))


@main_bp.route("/health")
def health():
    """Return application and MongoDB connection health status."""
    connected = db_manager.is_connected()
    return (
        jsonify(
            {
                "status": "ok" if connected else "degraded",
                "database_connected": connected,
            }
        ),
        200 if connected else 503,
    )
