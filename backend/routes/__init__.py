"""Flask route blueprints for CampusShield."""

from backend.routes.main_routes import main_bp
from backend.routes.student_routes import student_bp
from backend.routes.officer_routes import officer_bp
from backend.routes.auditor_routes import auditor_bp
from backend.routes.admin_routes import admin_bp

__all__ = [
    "main_bp",
    "student_bp",
    "officer_bp",
    "auditor_bp",
    "admin_bp",
]
