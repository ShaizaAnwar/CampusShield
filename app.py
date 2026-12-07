"""CampusShield Flask application entry point."""

from flask import Flask, render_template, session

from backend.routes import admin_bp, auditor_bp, main_bp, officer_bp, student_bp
from backend.utils.helpers import get_portal_notifications
from config import Config
from database.connection import DatabaseUnavailableError


def create_app(config_class=Config) -> Flask:
    """Create and configure the CampusShield Flask application."""
    app = Flask(
        __name__,
        template_folder=config_class.TEMPLATE_FOLDER,
        static_folder=config_class.STATIC_FOLDER,
    )
    app.config.from_object(config_class)

    app.register_blueprint(main_bp)
    app.register_blueprint(student_bp)
    app.register_blueprint(officer_bp)
    app.register_blueprint(auditor_bp)
    app.register_blueprint(admin_bp)

    @app.context_processor
    def inject_portal_context():
        """Inject shared application metadata, session user, and live notices."""
        session_user = None
        if session.get("user_id"):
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
        return (
            render_template(
                "db_error.html",
                error_message=str(error),
            ),
            503,
        )

    @app.errorhandler(404)
    def page_not_found(error):
        """Render a clean 404 page matching the CampusShield design."""
        return (
            render_template(
                "404.html",
                active_role=session.get("role", ""),
                active_page="",
            ),
            404,
        )

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=app.config["PORT"], debug=app.config["DEBUG"])
