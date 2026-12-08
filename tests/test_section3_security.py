"""Section 3 verification: RBAC, IDOR, NoSQL injection, sessions, validation.

The suite uses the isolated in-memory MongoDB double from
``test_security_auth`` and never contacts MongoDB Atlas.
"""

import copy
import os
import sys
import time
import unittest

from flask import Flask
from flask.testing import FlaskClient

from app import create_app
from backend.case_management.investigator import validate_case_update
from backend.complaints.workflow import validate_complaint_submission
from backend.services.auth_service import AuthService
from backend.services.role_service import RoleService
from backend.services.user_service import UserService
from database.connection import db_manager
from database.models.complaint_model import build_complaint_document
from database.models.user_model import build_user_document
from database.repositories.complaint_repository import ComplaintRepository
from database.repositories.user_repository import UserRepository
from security.authorization import AuthorizationGuard
from security.passwords import PasswordManager
from security.rate_limit import limiter
from security.sessions import SessionManager

sys.path.insert(0, os.path.dirname(__file__))
from test_security_auth import (  # noqa: E402
    CSRFTestClient,
    IsolatedConfig,
    MemoryCollection,
    MemoryStore,
    _Cursor,
    _matches,
)

# The shared test double predates projection/sort-list support. Extend it in a
# backwards-compatible way so Auditor dashboards and Admin user lists run under
# test without changing production behaviour.
_ORIGINAL_FIND = MemoryCollection.find


def _find_with_projection(self, query=None, projection=None):
    return _ORIGINAL_FIND(self, query)


MemoryCollection.find = _find_with_projection

_ORIGINAL_SORT = _Cursor.sort


def _sort_with_field_list(self, field, direction=1):
    if isinstance(field, (list, tuple)):
        for sort_field, sort_direction in reversed(field):
            _ORIGINAL_SORT(self, sort_field, sort_direction)
        return self
    return _ORIGINAL_SORT(self, field, direction)


_Cursor.sort = _sort_with_field_list


def _aggregate(self, pipeline):
    """Minimal `$match`/`$group` support for the workload aggregation query."""
    docs = [copy.deepcopy(doc) for doc in self._docs]
    for stage in pipeline:
        if "$match" in stage:
            docs = [doc for doc in docs if _matches(doc, stage["$match"])]
        elif "$group" in stage:
            spec = stage["$group"]
            id_field = spec.get("_id")
            counted = {}
            for doc in docs:
                key = doc.get(id_field[1:]) if isinstance(id_field, str) and id_field.startswith("$") else id_field
                counted[key] = counted.get(key, 0) + 1
            docs = [{"_id": key, "count": value} for key, value in counted.items()]
    return iter(docs)


MemoryCollection.aggregate = _aggregate

PASSWORD = "Quantum!Cedar#4821"  # scan:allow reviewed test fixture
NEW_PASSWORD = "Harbor!Quartz#7731"  # scan:allow reviewed test fixture


class Section3SecurityTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.pm = PasswordManager()
        self.password_hash = self.pm.hash_password(PASSWORD)

        self._orig_get_collection = db_manager.get_collection
        self._orig_is_connected = db_manager.is_connected
        db_manager.get_collection = self.store.get
        db_manager.is_connected = lambda: True

        self.app = create_app(IsolatedConfig)
        self.app.test_client_class = CSRFTestClient
        limiter._storage.reset()
        self.client = self.app.test_client()

    def tearDown(self):
        db_manager.get_collection = self._orig_get_collection
        db_manager.is_connected = self._orig_is_connected

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _create_user(
        self,
        email,
        role="Student",
        student_id=None,
        full_name=None,
    ):
        doc = build_user_document(
            full_name=full_name or f"Test {role}",
            email=email,
            password_hash=self.password_hash,
            role=role,
            student_id=student_id,
            department="Information Security",
        )
        result = self.store.get("users").insert_one(doc)
        return str(result.inserted_id)

    def _login_client(self, email, password=PASSWORD):
        client = self.app.test_client()
        response = client.post(
            "/login",
            data={"email": email, "password": password},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True))
        return client

    def _insert_complaint(
        self,
        reference,
        student_id,
        student_email="student@campusshield.edu",
        subject="Visible summary",
        description="Detailed confidential narrative.",
        assigned_officer_id=None,
        anonymous=False,
        internal_note="INTERNAL-ONLY-NOTE",
    ):
        doc = build_complaint_document(
            reference_number=reference,
            student_id=student_id,
            student_name="Complaint Owner",
            student_email=student_email,
            category="Other",
            subject=subject,
            description=description,
            incident_date="2026-01-01",
            location="Library",
            additional_info="ADDITIONAL-SECRET",
            anonymous=anonymous,
        )
        doc["internal_notes"] = [
            {"timestamp": "2026-01-02 00:00:00 UTC", "author_name": "Officer", "note": internal_note}
        ]
        doc["decision"] = "DECISION-SECRET"
        doc["student_updates"] = [{"message": "UPDATE-SECRET"}]
        if assigned_officer_id:
            doc["assigned_officer_id"] = assigned_officer_id
            doc["assigned_officer_name"] = "Assigned Officer"
            doc["status"] = "Assigned"
        self.store.get("complaints").insert_one(doc)
        return doc

    def _session_data(self, client):
        with client.session_transaction() as sess:
            return dict(sess)

    # ------------------------------------------------------------------
    # 11. RBAC
    # ------------------------------------------------------------------
    def test_rbac_role_portals_are_enforced_backend_side(self):
        route_by_role = {
            "Student": "/student/dashboard",
            "Case Officer": "/officer/dashboard",
            "Auditor": "/auditor/dashboard",
            "System Administrator": "/admin/dashboard",
        }
        clients = {}
        for index, role in enumerate(route_by_role):
            email = f"rbac.{index}@campusshield.edu"
            self._create_user(email, role=role, student_id=f"RBAC-{index}")
            clients[role] = self._login_client(email)

        for role, own_route in route_by_role.items():
            for other_role, other_route in route_by_role.items():
                response = clients[role].get(other_route)
                if role == other_role:
                    self.assertEqual(
                        response.status_code,
                        200,
                        f"{role} should access {other_route}",
                    )
                else:
                    self.assertEqual(
                        response.status_code,
                        403,
                        f"{role} must not access {other_route}",
                    )
                    body = response.get_data(as_text=True)
                    self.assertIn("Access restricted", body)
                    self.assertNotIn("Traceback", body)
                    self.assertNotIn("C:\\Users", body)

        # Unauthenticated direct access must redirect to sign in, not render data.
        anonymous = self.app.test_client()
        redirect_response = anonymous.get("/admin/users")
        self.assertEqual(redirect_response.status_code, 302)
        self.assertIn("/login", redirect_response.headers["Location"])

        # Denials are recorded as security events for later audit.
        denied = self.store.get("audit_logs").find_one({"action": "Access Denied"})
        self.assertIsNotNone(denied)

    def test_registration_always_creates_student_role(self):
        email = "registration.role@campusshield.edu"
        response = self.client.post(
            "/register",
            data={
                "full_name": "New Student",
                "email": email,
                "student_id": "STU-REG-1",
                "department": "Computer Science",
                "password": PASSWORD,
                "confirm_password": PASSWORD,
                "terms": "on",
                "role": "System Administrator",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True))
        created = self.store.get("users").find_one({"email": email})
        self.assertIsNotNone(created)
        self.assertEqual(created["role"], "Student")

    def test_admin_can_manage_but_never_sees_confidential_complaint_fields(self):
        admin_email = "admin.confidential@campusshield.edu"
        admin_id = self._create_user(
            admin_email, role="System Administrator", full_name="Admin User"
        )
        student_id = self._create_user(
            "owner.confidential@campusshield.edu",
            role="Student",
            student_id="STU-CONF-1",
        )
        reference = "CS-2026-7001"
        self._insert_complaint(
            reference,
            student_id,
            description="TOP-SECRET-NARRATIVE",
            subject="Visible summary",
        )

        admin_client = self._login_client(admin_email)
        for path in ("/admin/complaints", "/admin/assignments", "/admin/users"):
            response = admin_client.get(path)
            self.assertEqual(response.status_code, 200, path)
            body = response.get_data(as_text=True)
            for marker in (
                "TOP-SECRET-NARRATIVE",
                "INTERNAL-ONLY-NOTE",
                "ADDITIONAL-SECRET",
                "DECISION-SECRET",
                "UPDATE-SECRET",
            ):
                self.assertNotIn(marker, body, f"{marker} leaked on {path}")

        # Admin can still perform the permitted management actions.
        role_response = admin_client.post(
            "/admin/users/assign-role",
            data={"user_id": student_id, "new_role": "Auditor"},
            follow_redirects=False,
        )
        self.assertEqual(role_response.status_code, 302)

        # The service-level guard also strips confidential fields for oversight.
        row = AuthorizationGuard.sanitize_complaint(
            {
                "description": "secret",
                "internal_notes": ["secret"],
                "additional_info": "secret",
                "decision": "secret",
                "student_updates": ["secret"],
                "subject": "allowed",
            },
            "Auditor",
        )
        self.assertEqual(row, {"subject": "allowed"})

    def test_student_cannot_read_another_students_complaint(self):
        owner_email = "idor.owner@campusshield.edu"
        other_email = "idor.other@campusshield.edu"
        owner_id = self._create_user(owner_email, student_id="STU-IDOR-1")
        other_id = self._create_user(other_email, student_id="STU-IDOR-2")
        other_reference = "CS-2026-7101"
        own_reference = "CS-2026-7102"
        self._insert_complaint(
            other_reference, other_id, description="OTHER-STUDENT-SECRET"
        )
        self._insert_complaint(
            own_reference, owner_id, description="OWN-STUDENT-SECRET"
        )

        client = self._login_client(owner_email)
        forbidden = client.get(f"/student/complaints/{other_reference}")
        self.assertEqual(forbidden.status_code, 404)
        body = forbidden.get_data(as_text=True)
        self.assertNotIn("OTHER-STUDENT-SECRET", body)
        self.assertNotIn("Visible summary", body)

        allowed = client.get(f"/student/complaints/{own_reference}")
        self.assertEqual(allowed.status_code, 200)
        self.assertIn("OWN-STUDENT-SECRET", allowed.get_data(as_text=True))

    def test_officer_cannot_read_or_update_unassigned_cases(self):
        officer_a_email = "officer.a@campusshield.edu"
        officer_b_email = "officer.b@campusshield.edu"
        officer_a = self._create_user(officer_a_email, role="Case Officer")
        officer_b = self._create_user(officer_b_email, role="Case Officer")
        student_id = self._create_user(
            "case.student@campusshield.edu", student_id="STU-CASE-1"
        )
        reference = "CS-2026-7201"
        self._insert_complaint(
            reference,
            student_id,
            description="ASSIGNED-TO-B-CASE",
            assigned_officer_id=officer_b,
            anonymous=True,
        )

        client_a = self._login_client(officer_a_email)
        denied = client_a.get(f"/officer/cases/{reference}")
        self.assertEqual(denied.status_code, 404)
        self.assertNotIn("ASSIGNED-TO-B-CASE", denied.get_data(as_text=True))

        update = client_a.post(
            f"/officer/cases/{reference}",
            data={
                "status": "Resolved",
                "priority": "Critical",
                "internal_note": "unauthorized change",
                "student_update": "unauthorized update",
                "decision": "Unauthorized decision text",
            },
            follow_redirects=False,
        )
        self.assertEqual(update.status_code, 404)
        unchanged = self.store.get("complaints").find_one(
            {"reference_number": reference}
        )
        self.assertEqual(unchanged["status"], "Assigned")
        self.assertEqual(unchanged["priority"], "Medium")

        # The assigned officer can read the case, but anonymous identity is masked.
        client_b = self._login_client(officer_b_email)
        allowed = client_b.get(f"/officer/cases/{reference}")
        self.assertEqual(allowed.status_code, 200)
        body = allowed.get_data(as_text=True)
        self.assertIn("ASSIGNED-TO-B-CASE", body)
        self.assertIn("Anonymous reporter", body)
        self.assertNotIn("Complaint Owner", body)

        # Officer A's list must not include Officer B's case.
        listing = client_a.get("/officer/cases")
        self.assertEqual(listing.status_code, 200)
        self.assertNotIn("ASSIGNED-TO-B-CASE", listing.get_data(as_text=True))
        self.assertFalse(bool(officer_a == officer_b))

    def test_privilege_change_invalidates_existing_session(self):
        admin_email = "admin.rotate@campusshield.edu"
        student_email = "student.rotate@campusshield.edu"
        admin_id = self._create_user(
            admin_email, role="System Administrator", full_name="Admin Rotate"
        )
        student_id = self._create_user(
            student_email, role="Student", student_id="STU-ROTATE-1"
        )

        admin_client = self._login_client(admin_email)
        student_client = self._login_client(student_email)
        self.assertEqual(student_client.get("/student/dashboard").status_code, 200)

        changed = admin_client.post(
            "/admin/users/assign-role",
            data={"user_id": student_id, "new_role": "Auditor"},
            follow_redirects=False,
        )
        self.assertEqual(changed.status_code, 302)

        stale = student_client.get("/student/dashboard")
        self.assertEqual(stale.status_code, 302)
        self.assertIn("/login", stale.headers["Location"])

        # Admin cannot deactivate their own active account.
        self_deactivate = admin_client.post(
            f"/admin/users/{admin_id}/toggle-status",
            data={"new_status": "Inactive"},
            follow_redirects=False,
        )
        self.assertEqual(self_deactivate.status_code, 302)
        admin_doc = self.store.get("users").find_one({"_id": __import__("bson").ObjectId(admin_id)})
        self.assertEqual(admin_doc["account_status"], "Active")

    # ------------------------------------------------------------------
    # 13. NoSQL injection prevention
    # ------------------------------------------------------------------
    def test_nosql_operators_are_rejected_before_queries(self):
        complaint_repo = ComplaintRepository()
        user_repo = UserRepository()

        self.assertIsNone(complaint_repo.find_by_reference_number({"$ne": None}))
        self.assertEqual(complaint_repo.find_by_student({"$ne": None}), ([], 0))
        self.assertEqual(
            complaint_repo.find_assigned_to_officer([{"$gt": ""}]), ([], 0)
        )
        self.assertIsNone(user_repo.find_by_email({"$ne": None}))
        self.assertIsNone(user_repo.find_auth_record_by_email({"$ne": None}))
        self.assertIsNone(user_repo.find_by_student_id({"$where": "1"}))

        # Login must fail safely, never authenticate or raise on operator payloads.
        auth_result = AuthService().authenticate({"$ne": None}, "anything")
        self.assertFalse(auth_result["success"])
        self.assertNotIn("Traceback", str(auth_result))

        # A string containing Mongo-like text is treated literally by search.
        owner = self._create_user(
            "nosql.search@campusshield.edu", student_id="STU-NOSQL-1"
        )
        self._insert_complaint("CS-2026-7301", owner, subject="Budget $ne review")
        self._insert_complaint("CS-2026-7302", owner, subject="Ordinary subject")
        items, total = complaint_repo.find_by_student(owner, search="$ne")
        self.assertEqual(total, 1)
        self.assertEqual(items[0]["reference_number"], "CS-2026-7301")

    def test_repository_queries_never_receive_operator_keys(self):
        class _SpyCollection:
            def __init__(self):
                self.queries = []

            def count_documents(self, query):
                self.queries.append(copy.deepcopy(query))
                return 0

            def find(self, query):
                self.queries.append(copy.deepcopy(query))
                return self

            def sort(self, *args, **kwargs):
                return self

            def skip(self, *args, **kwargs):
                return self

            def limit(self, *args, **kwargs):
                return self

            def __iter__(self):
                return iter([])

        spy = _SpyCollection()
        repo = ComplaintRepository()
        repo._col = lambda: spy
        repo.find_all(search={"$where": "sleep(1000)"})
        repo.find_by_student({"$ne": None})

        combined = repr(spy.queries)
        self.assertNotIn("$where", combined)
        self.assertNotIn("$ne", combined)

    # ------------------------------------------------------------------
    # 14. Secure session management
    # ------------------------------------------------------------------
    def test_session_cookie_flags_and_password_rotation(self):
        email = "session.rotate@campusshield.edu"
        self._create_user(email, student_id="STU-SESS-1")

        login_client = self.app.test_client()
        login_response = login_client.post(
            "/login",
            data={"email": email, "password": PASSWORD},
            follow_redirects=False,
        )
        self.assertEqual(login_response.status_code, 302)
        cookie_header = "; ".join(login_response.headers.getlist("Set-Cookie"))
        self.assertIn("HttpOnly", cookie_header)
        self.assertIn("SameSite=Lax", cookie_header)

        session_before = self._session_data(login_client)
        self.assertGreaterEqual(len(session_before["auth_token"]), 32)
        self.assertIn("issued_at", session_before)

        changed = login_client.post(
            "/student/profile",
            data={
                "form_action": "password",
                "current_password": PASSWORD,
                "new_password": NEW_PASSWORD,
                "confirm_new_password": NEW_PASSWORD,
            },
            follow_redirects=False,
        )
        self.assertEqual(changed.status_code, 302, changed.get_data(as_text=True))
        session_after = self._session_data(login_client)
        self.assertNotEqual(session_before["auth_token"], session_after["auth_token"])
        self.assertEqual(session_after["session_version"], 2)
        self.assertEqual(login_client.get("/student/dashboard").status_code, 200)

        old_client = self.app.test_client()
        old_login = old_client.post(
            "/login", data={"email": email, "password": PASSWORD}, follow_redirects=False
        )
        self.assertEqual(old_login.status_code, 200)
        new_client = self._login_client(email, password=NEW_PASSWORD)
        self.assertEqual(new_client.get("/student/dashboard").status_code, 200)

    def test_session_secure_flag_is_configurable(self):
        app = Flask(__name__)
        app.config["SESSION_COOKIE_SECURE"] = True
        SessionManager.configure_app_cookies(app)
        self.assertTrue(app.config["SESSION_COOKIE_SECURE"])
        self.assertTrue(app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(app.config["SESSION_COOKIE_SAMESITE"], "Lax")

    def test_session_expiry_forgery_and_logout_invalidate(self):
        email = "session.expiry@campusshield.edu"
        self._create_user(email, student_id="STU-SESS-2")
        client = self._login_client(email)
        self.assertEqual(client.get("/student/dashboard").status_code, 200)

        now = int(time.time())
        with client.session_transaction() as sess:
            sess["issued_at"] = now - (9 * 60 * 60)
            sess["last_seen"] = now - (9 * 60 * 60)
        expired = client.get("/student/dashboard")
        self.assertEqual(expired.status_code, 302)
        self.assertIn("/login", expired.headers["Location"])

        client = self._login_client(email)
        with client.session_transaction() as sess:
            sess["last_seen"] = now - (31 * 60)
        idle = client.get("/student/dashboard")
        self.assertEqual(idle.status_code, 302)
        self.assertIn("/login", idle.headers["Location"])

        client = self._login_client(email)
        with client.session_transaction() as sess:
            sess["auth_token"] = ""
        forged = client.get("/student/dashboard")
        self.assertEqual(forged.status_code, 302)
        self.assertIn("/login", forged.headers["Location"])

        client = self._login_client(email)
        logoff = client.post("/logout", follow_redirects=False)
        self.assertEqual(logoff.status_code, 302)
        remaining = self._session_data(client)
        self.assertNotIn("user_id", remaining)
        self.assertNotIn("auth_token", remaining)

    def test_session_fixation_token_is_regenerated_on_login(self):
        email = "session.fixation@campusshield.edu"
        self._create_user(email, student_id="STU-SESS-3")
        attacker_client = self.app.test_client()
        attacker_client.get("/login")
        fixed = "attacker-fixed-session-identifier-value"
        with attacker_client.session_transaction() as sess:
            sess["auth_token"] = fixed

        response = attacker_client.post(
            "/login",
            data={"email": email, "password": PASSWORD},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        session = self._session_data(attacker_client)
        self.assertNotEqual(session["auth_token"], fixed)
        self.assertGreaterEqual(len(session["auth_token"]), 32)

    # ------------------------------------------------------------------
    # 15. Validation and safe error responses
    # ------------------------------------------------------------------
    def test_validation_rejects_bad_types_lengths_and_invalid_choices(self):
        ok, errors = validate_complaint_submission(
            {
                "category": {"$ne": None},
                "subject": ["not", "text"],
                "description": "x" * 6000,
                "location": None,
                "incident_date": "2026-02-31",
            }
        )
        self.assertFalse(ok)
        joined = " ".join(errors)
        self.assertIn("must be provided as text", joined)
        self.assertIn("valid calendar date", joined)

        ok, errors = validate_case_update(
            {
                "status": "Hacked",
                "priority": {"$gt": ""},
                "internal_note": {"$where": "1"},
                "student_update": ["x"],
                "decision": "",
            }
        )
        self.assertFalse(ok)
        joined = " ".join(errors)
        self.assertIn("valid case status", joined)
        self.assertIn("must be provided as text", joined)

        admin = {"id": "a" * 24, "full_name": "Admin", "role": "System Administrator"}
        user_service = UserService()
        bad_name = user_service.create_user_by_admin(
            {"full_name": {"$ne": None}, "email": "new@campusshield.edu"},
            admin,
        )
        self.assertFalse(bad_name["success"])
        self.assertIn("must be provided as text", bad_name["error"])

        bad_role = user_service.create_user_by_admin(
            {
                "full_name": "Valid Name",
                "email": "new@campusshield.edu",
                "role": "Superuser",
                "password": PASSWORD,
            },
            admin,
        )
        self.assertFalse(bad_role["success"])
        self.assertIn("valid role", bad_role["error"])

        # Malformed filters are discarded rather than reaching a query.
        users, total = user_service.get_users(role_filter={"$ne": None}, status_filter=[])
        self.assertEqual(users, [])
        self.assertEqual(total, 0)

    def test_error_pages_are_safe_and_hide_internals(self):
        missing = self.client.get("/this-page-does-not-exist")
        self.assertEqual(missing.status_code, 404)
        self._assert_no_internals(missing.get_data(as_text=True))

        wrong_method = self.client.get("/logout")
        self.assertEqual(wrong_method.status_code, 405)
        self._assert_no_internals(wrong_method.get_data(as_text=True))

        # Missing CSRF token uses a plain client so the shared client does not add one.
        original_class = self.app.test_client_class
        self.app.test_client_class = FlaskClient
        plain_client = self.app.test_client()
        self.app.test_client_class = original_class
        csrf_rejected = plain_client.post(
            "/login", data={"email": "nobody@campusshield.edu", "password": "x"}
        )
        self.assertEqual(csrf_rejected.status_code, 400)
        self._assert_no_internals(csrf_rejected.get_data(as_text=True))

        # Oversized submissions are rejected before business logic runs.
        self.app.config["MAX_CONTENT_LENGTH"] = 512
        try:
            too_large = self.client.post(
                "/login",
                data={"email": "nobody@campusshield.edu", "password": "A" * 4096},
            )
        finally:
            self.app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
        self.assertEqual(too_large.status_code, 413)
        self._assert_no_internals(too_large.get_data(as_text=True))

        # Unexpected server errors return a generic page, not a traceback/message.
        boom_app = create_app(IsolatedConfig)
        boom_app.config["PROPAGATE_EXCEPTIONS"] = False

        @boom_app.route("/__boom")
        def _boom():
            raise RuntimeError("SECRET-INTERNAL-DETAIL")

        boom = boom_app.test_client().get("/__boom")
        self.assertEqual(boom.status_code, 500)
        body = boom.get_data(as_text=True)
        self.assertNotIn("SECRET-INTERNAL-DETAIL", body)
        self._assert_no_internals(body)

    def _assert_no_internals(self, body):
        for marker in ("Traceback", "SECRET-INTERNAL-DETAIL", "C:\\Users", "/site-packages/"):
            self.assertNotIn(marker, body)


if __name__ == "__main__":
    unittest.main()
