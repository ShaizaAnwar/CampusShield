"""CampusShield Flask application entry point."""

#BOOM

from flask import Flask, render_template, request, session
from werkzeug.exceptions import (
    BadRequest,
    Forbidden,
    InternalServerError,
    MethodNotAllowed,
    RequestEntityTooLarge,
)

from backend.routes import admin_bp, auditor_bp, main_bp, officer_bp, student_bp
from backend.services.audit_service import AuditService
from backend.utils.helpers import get_portal_notifications
from config import Config
from database.connection import DatabaseUnavailableError, db_manager
from security.csrf import init_csrf
from security.events import security_logger
from security.exceptions import CryptoConfigurationError
from security.headers import init_security_headers
from security.https import init_https
from security.key_management import validate_crypto_configuration
from security.rate_limit import init_rate_limiter
from security.sessions import SessionManager


def create_app(config_class=Config) -> Flask:
    """Create and configure the CampusShield Flask application."""
    app = Flask(
        __name__,
        template_folder=config_class.TEMPLATE_FOLDER,
        static_folder=config_class.STATIC_FOLDER,
    )
    app.config.from_object(config_class)

    security_logger.configure(
        path=app.config.get("SECURITY_EVENT_LOG_PATH"), config=app.config
    )

    # Validate encryption/integrity key configuration. Development falls back
    # deterministically; production fails closed before serving any request.
    try:
        crypto_status = validate_crypto_configuration(app.config)
    except CryptoConfigurationError:
        security_logger.log(
            "CRYPTO_CONFIG_ERROR",
            severity="CRITICAL",
            component="security.key_management",
            summary="Application startup aborted because cryptographic configuration is invalid.",
            outcome="blocked",
        )
        raise
    app.extensions["crypto_status"] = crypto_status
    if not crypto_status.get("strict") and any(
        meta.get("source") != "explicit" for meta in crypto_status.get("keys", {}).values()
    ):
        security_logger.log(
            "SECURITY_CONFIG_WARNING",
            severity="WARNING",
            component="security.key_management",
            summary="Development fallback keys are in use; production requires explicit keys.",
            outcome="warning",
        )

    SessionManager.configure_app_cookies(app)

    # Security middleware: nonce/CSP/headers first, HTTPS enforcement, then CSRF.
    init_security_headers(app)
    init_https(app)
    init_csrf(app)

    app.register_blueprint(main_bp)
    app.register_blueprint(student_bp)
    app.register_blueprint(officer_bp)
    app.register_blueprint(auditor_bp)
    app.register_blueprint(admin_bp)

    init_rate_limiter(app)

    @app.context_processor
    def inject_portal_context():
        """Inject shared application metadata, session user, and live notices."""
        session_user = None
        if session.get("user_id") and session.get("mfa_verified") is True:
            session_user = {
                "id": session.get("user_id"),
                "full_name": session.get("full_name", "User"),
                "email": session.get("email", ""),
                "role": session.get("role", ""),
                "student_id": session.get("student_id", ""),
            }
        return {
            "app_name": app.config["APP_NAME"],
            "app_subtitle": app.config["APP_SUBTITLE"],
            "session_user": session_user,
            "portal_notices": get_portal_notifications(session_user),
        }

    @app.errorhandler(DatabaseUnavailableError)
    def handle_database_error(error):
        """Render a clean, user-friendly database connection error page."""
        app.logger.error(
            "Database unavailable while handling %s %s",
            request.method,
            request.path,
        )
        security_logger.log(
            "DATABASE_UNAVAILABLE",
            severity="ERROR",
            component="database",
            summary=f"Database unavailable during {request.method} {request.path}",
            actor_reference=session.get("user_id", "") or "",
            outcome="error",
        )
        return (
            render_template(
                "db_error.html",
                error_message=(
                    "The database is temporarily unavailable. Please try again in a moment."
                ),
            ),
            503,
        )

    @app.errorhandler(429)
    def handle_rate_limit(error):
        """Return a safe 429 rate-limit page without leaking internal configuration."""
        try:
            if db_manager.is_connected():
                AuditService().record_activity(
                    user_id=session.get("user_id") or session.get("pending_mfa_user_id") or "anonymous",
                    user_name=session.get("full_name", "Anonymous Request"),
                    user_role=session.get("role", "Guest"),
                    action="Rate Limit Triggered",
                    related_record_id=request.path,
                    details=f"HTTP 429 threshold exceeded on {request.method} {request.path}",
                )
        except Exception:
            pass

        security_logger.log(
            "RATE_LIMIT_TRIGGERED",
            severity="WARNING",
            component="security.rate_limit",
            summary=f"HTTP 429 threshold exceeded on {request.method} {request.path}",
            actor_reference=session.get("user_id", "") or "",
            outcome="blocked",
        )

        return (
            render_template(
                "rate_limit.html",
                active_role=session.get("role", ""),
                active_page="",
            ),
            429,
        )

    @app.errorhandler(404)
    def page_not_found(error):
        """Render a clean 404 page matching the CampusShield design."""
        security_logger.log(
            "NOT_FOUND",
            severity="INFO",
            component="http",
            summary=f"Unmatched route requested: {request.method} {request.path}",
            actor_reference=session.get("user_id", "") or "",
            outcome="not_found",
        )
        return (
            render_template(
                "404.html",
                active_role=session.get("role", ""),
                active_page="",
            ),
            404,
        )

    def _render_safe_error(status_code: int, heading: str, message: str):
        """Render a generic error page without exception details or stack traces."""
        return (
            render_template(
                "error.html",
                status_code=status_code,
                heading=heading,
                message=message,
                active_role=session.get("role", ""),
                active_page="",
            ),
            status_code,
        )

    @app.errorhandler(BadRequest)
    def handle_bad_request(error):
        """Return a safe 400 page for malformed requests."""
        app.logger.info(
            "Bad request rejected on %s %s (%s)",
            request.method,
            request.path,
            type(error).__name__,
        )
        security_logger.log(
            "MALFORMED_REQUEST",
            severity="WARNING",
            component="http",
            summary=f"Malformed request rejected on {request.method} {request.path}",
            actor_reference=session.get("user_id", "") or "",
            outcome="blocked",
        )
        return _render_safe_error(
            400,
            "Request could not be processed",
            "The request was malformed or contained invalid data. Please review your input and try again.",
        )

    @app.errorhandler(Forbidden)
    def handle_forbidden(error):
        """Return a safe 403 page for authorization failures."""
        app.logger.warning(
            "Forbidden request blocked on %s %s",
            request.method,
            request.path,
        )
        security_logger.log(
            "ACCESS_DENIED",
            severity="WARNING",
            component="http",
            summary=f"Forbidden request blocked on {request.method} {request.path}",
            actor_reference=session.get("user_id", "") or "",
            outcome="denied",
        )
        return _render_safe_error(
            403,
            "Access restricted",
            "Your account does not have permission to perform that action.",
        )

    @app.errorhandler(MethodNotAllowed)
    def handle_method_not_allowed(error):
        """Return a safe 405 page without revealing route details."""
        security_logger.log(
            "METHOD_NOT_ALLOWED",
            severity="WARNING",
            component="http",
            summary=f"Method not allowed: {request.method} {request.path}",
            actor_reference=session.get("user_id", "") or "",
            outcome="blocked",
        )
        return _render_safe_error(
            405,
            "Method not allowed",
            "This action cannot be performed with the requested HTTP method.",
        )

    @app.errorhandler(RequestEntityTooLarge)
    def handle_request_too_large(error):
        """Reject oversized uploads/forms before they reach application logic."""
        app.logger.warning(
            "Oversized request rejected on %s %s",
            request.method,
            request.path,
        )
        security_logger.log(
            "OVERSIZED_REQUEST",
            severity="WARNING",
            component="http",
            summary=f"Oversized request rejected on {request.method} {request.path}",
            actor_reference=session.get("user_id", "") or "",
            outcome="blocked",
        )
        return _render_safe_error(
            413,
            "Submission too large",
            "The submitted data is too large. Reduce the size and try again.",
        )

    @app.errorhandler(InternalServerError)
    def handle_internal_error(error):
        """Log technical details server-side and return a safe 500 page."""
        app.logger.error(
            "Unhandled server error on %s %s: %s",
            request.method,
            request.path,
            type(error).__name__,
        )
        security_logger.log(
            "UNHANDLED_ERROR",
            severity="ERROR",
            component="http",
            summary=f"Unhandled server error on {request.method} {request.path}",
            actor_reference=session.get("user_id", "") or "",
            outcome="error",
        )
        return _render_safe_error(
            500,
            "Something went wrong",
            "An unexpected error occurred while processing your request. Please try again.",
        )

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=app.config["PORT"], debug=app.config["DEBUG"])
