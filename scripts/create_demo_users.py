"""
Seed local demonstration accounts into MongoDB Atlas `campusshield.users`.

Usage (from CampusShield directory):
    python scripts/create_demo_users.py

Note:
    Reads MONGODB_URI from .env. Passwords may be overridden via environment
    variables or use the local demonstration defaults printed on completion.
"""

import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from database.connection import DatabaseUnavailableError, db_manager  # noqa: E402
from database.models.user_model import build_user_document  # noqa: E402
from database.repositories.user_repository import UserRepository  # noqa: E402
from security.passwords import PasswordManager  # noqa: E402


DEMO_ACCOUNTS = [
    {
        "full_name": "Amna Tariq",
        "email": "student@campusshield.edu",
        "student_id": "STU-2024-0814",
        "department": "Computer Science",
        "role": "Student",
        "password": os.environ.get("DEMO_STUDENT_PASSWORD", "Student@123"),
    },
    {
        "full_name": "Dr. Tariq Mahmood",
        "email": "officer@campusshield.edu",
        "student_id": None,
        "department": "Student Affairs & Conduct",
        "role": "Case Officer",
        "password": os.environ.get("DEMO_OFFICER_PASSWORD", "Officer@123"),
    },
    {
        "full_name": "Sanaullah Khan",
        "email": "officer2@campusshield.edu",
        "student_id": None,
        "department": "Campus Safety Office",
        "role": "Case Officer",
        "password": os.environ.get("DEMO_OFFICER2_PASSWORD", "Officer@123"),
    },
    {
        "full_name": "Nadia Farooq",
        "email": "auditor@campusshield.edu",
        "student_id": None,
        "department": "Internal Audit & Compliance",
        "role": "Auditor",
        "password": os.environ.get("DEMO_AUDITOR_PASSWORD", "Auditor@123"),
    },
    {
        "full_name": "Kamran Siddiqui",
        "email": "admin@campusshield.edu",
        "student_id": None,
        "department": "University IT Services",
        "role": "System Administrator",
        "password": os.environ.get("DEMO_ADMIN_PASSWORD", "Admin@123"),
    },
]


def seed_demo_users():
    """Insert demonstration users into MongoDB if they do not already exist."""
    try:
        db_manager.connect()
    except DatabaseUnavailableError as exc:
        print(f"ERROR: {exc}")
        sys.exit(1)

    repo = UserRepository()
    password_manager = PasswordManager()
    created_count = 0
    skipped_count = 0

    for account in DEMO_ACCOUNTS:
        existing = repo.find_by_email(account["email"])
        if existing:
            skipped_count += 1
            print(f"[SKIP] {account['role']:20s} | {account['email']} (already exists)")
            continue

        doc = build_user_document(
            full_name=account["full_name"],
            email=account["email"],
            password_hash=password_manager.hash_password(account["password"]),
            role=account["role"],
            student_id=account["student_id"],
            department=account["department"],
            account_status="Active",
        )
        repo.create(doc)
        created_count += 1
        print(f"[OK]   {account['role']:20s} | {account['email']}")

    print(f"\nDone. Created: {created_count}, Already present: {skipped_count}")


if __name__ == "__main__":
    seed_demo_users()
