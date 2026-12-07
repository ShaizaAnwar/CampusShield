"""Application configuration for CampusShield."""

import os
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


class Config:
    """Configuration loaded from environment variables."""

    APP_NAME = "CampusShield"
    APP_SUBTITLE = "Confidential University Complaint & Incident Reporting System"

    SECRET_KEY = os.environ.get("SECRET_KEY", "campusshield-local-dev-session-key")
    DEBUG = os.environ.get("FLASK_DEBUG", "True").lower() in ("true", "1", "yes")
    PORT = int(os.environ.get("FLASK_PORT", 5000))

    BASE_DIR = BASE_DIR
    TEMPLATE_FOLDER = os.path.join(BASE_DIR, "frontend", "templates")
    STATIC_FOLDER = os.path.join(BASE_DIR, "frontend", "static")

    # MongoDB Atlas settings
    MONGODB_URI = os.environ.get("MONGODB_URI", "").strip()
    DATABASE_NAME = os.environ.get("DATABASE_NAME", "campusshield").strip() or "campusshield"
