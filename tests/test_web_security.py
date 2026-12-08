"""Section 2 web security tests: CSRF, XSS, CSP, headers, and clickjacking.

These tests use the isolated in-memory MongoDB double from
``test_security_auth`` and never touch MongoDB Atlas.
"""

import os
import pathlib
import re
import sys
import unittest

from flask.testing import FlaskClient

from app import create_app
from database.connection import db_manager
from database.models.complaint_model import build_complaint_document
from database.models.user_model import build_user_document
from security.passwords import PasswordManager
from security.rate_limit import limiter

sys.path.insert(0, os.path.dirname(__file__))
from test_security_auth import IsolatedConfig, MemoryStore  # noqa: E402

TEMPLATE_ROOT = pathlib.Path(__file__).resolve().parent.parent / "frontend" / "templates"
STATIC_ROOT = pathlib.Path(__file__).resolve().parent.parent / "frontend" / "static"


class WebSecurityConfig(IsolatedConfig):
    """Isolated test config with HSTS enabled to exercise HTTPS behaviour."""

    TESTING = True
    HSTS_ENABLED = True


class WebSecurityTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.pm = PasswordManager()

        self._orig_get_collection = db_manager.get_collection
        self._orig_is_connected = db_manager.is_connected
        db_manager.get_collection = self.store.get
        db_manager.is_connected = lambda: True

        self.app = create_app(WebSecurityConfig)
        self.app.test_client_class = FlaskClient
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
        email: str,
        password: str = "Quantum!Cedar#4821",
        role: str = "Student",
        student_id: str = None,
    ) -> str:
        doc = build_user_document(
            full_name=f"Test {role}",
            email=email,
            password_hash=self.pm.hash_password(password),
            role=role,
            student_id=student_id,
            department="Information Security",
        )
        result = self.store.get("users").insert_one(doc)
        return str(result.inserted_id)

    @staticmethod
    def _extract_token(html: str):
        match = re.search(r'name="csrf_token" value="([^"]+)"', html)
        if not match:
            match = re.search(r'name="csrf-token" content="([^"]+)"', html)
        return match.group(1) if match else None

    def _client_with_token(self, path: str = "/login"):
        client = self.app.test_client()
        response = client.get(path)
        token = self._extract_token(response.get_data(as_text=True))
        self.assertIsNotNone(token, f"No CSRF token rendered on {path}")
        return client, token

    def _login(self, email: str, password: str = "Quantum!Cedar#4821"):
        client, token = self._client_with_token()
        response = client.post(
            "/login",
            data={"email": email, "password": password, "csrf_token": token},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True))
        return client

    # ------------------------------------------------------------------
    # CSRF
    # ------------------------------------------------------------------
    def test_csrf_valid_missing_invalid_and_ajax(self):
        email = "csrf.student@campusshield.edu"
        self._create_user(email)

        # Valid token allows the request.
        valid_client, valid_token = self._client_with_token()
        valid = valid_client.post(
            "/login",
            data={"email": email, "password": "Quantum!Cedar#4821", "csrf_token": valid_token},
            follow_redirects=False,
        )
        self.assertEqual(valid.status_code, 302)

        # Missing token is rejected.
        missing_client = self.app.test_client()
        missing = missing_client.post(
            "/login", data={"email": email, "password": "Quantum!Cedar#4821"}
        )
        self.assertEqual(missing.status_code, 400)
        self.assertIn("security token", missing.get_data(as_text=True).lower())

        # Invalid token is rejected even with a valid session token.
        invalid_client, _ = self._client_with_token()
        invalid = invalid_client.post(
            "/login",
            data={
                "email": email,
                "password": "Quantum!Cedar#4821",
                "csrf_token": "not-the-session-token",
            },
        )
        self.assertEqual(invalid.status_code, 400)

        # Protected AJAX request is accepted with the header token.
        ajax_client, ajax_token = self._client_with_token()
        ajax = ajax_client.post(
            "/login",
            data={"email": email, "password": "Quantum!Cedar#4821"},
            headers={"X-CSRFToken": ajax_token, "X-Requested-With": "XMLHttpRequest"},
            follow_redirects=False,
        )
        self.assertEqual(ajax.status_code, 302)

        # AJAX rejection is safe JSON, not a traceback or HTML dump.
        json_client = self.app.test_client()
        json_reject = json_client.post(
            "/login",
            data={"email": email, "password": "Quantum!Cedar#4821"},
            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
        )
        self.assertEqual(json_reject.status_code, 400)
        self.assertTrue(json_reject.is_json)
        self.assertEqual(json_reject.get_json()["error"], "csrf_validation_failed")

    def test_all_post_forms_include_csrf_field(self):
        missing = []
        for template in TEMPLATE_ROOT.rglob("*.html"):
            text = template.read_text(encoding="utf-8")
            for match in re.finditer(r"<form\b[^>]*>", text, re.I | re.S):
                tag = match.group(0)
                if not re.search(r'method\s*=\s*["\']post["\']', tag, re.I):
                    continue
                nearby = text[match.end() : match.end() + 200]
                if "csrf_input()" not in nearby:
                    missing.append(f"{template.name}: {tag[:70]}")
        self.assertEqual(missing, [], "POST forms without CSRF field: " + ", ".join(missing))

    def test_logout_is_post_only_and_csrf_protected(self):
        email = "csrf.logout@campusshield.edu"
        self._create_user(email, student_id="STU-CSRF-2")
        client = self._login(email)
        self.assertEqual(client.get("/student/dashboard").status_code, 200)

        # A state-changing GET must not sign the user out.
        get_logout = client.get("/logout")
        self.assertEqual(get_logout.status_code, 405)
        self.assertEqual(client.get("/student/dashboard").status_code, 200)

        # POST without a token is rejected and keeps the session.
        missing = client.post("/logout")
        self.assertEqual(missing.status_code, 400)
        self.assertEqual(client.get("/student/dashboard").status_code, 200)

        # POST with a valid token signs the user out.
        dashboard = client.get("/student/dashboard")
        token = self._extract_token(dashboard.get_data(as_text=True))
        self.assertIsNotNone(token)
        logout = client.post("/logout", data={"csrf_token": token})
        self.assertEqual(logout.status_code, 302)
        self.assertEqual(client.get("/student/dashboard").status_code, 302)

    def test_csrf_protects_complaint_submission(self):
        email = "csrf.complaint@campusshield.edu"
        self._create_user(email, student_id="STU-CSRF-1")
        client = self._login(email)

        response = client.post(
            "/student/complaints/new",
            data={
                "category": "Other",
                "subject": "CSRF protection test",
                "description": "This request should be rejected before validation.",
                "incident_date": "2026-01-01",
                "location": "Library",
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("security token", response.get_data(as_text=True).lower())

    # ------------------------------------------------------------------
    # XSS
    # ------------------------------------------------------------------
    def test_reflected_xss_is_escaped(self):
        payload = "<script>alert('reflected-xss')</script>"
        client, token = self._client_with_token("/register")
        response = client.post(
            "/register",
            data={
                "full_name": payload,
                "student_id": "STU-XSS-1",
                "email": "xss.reflect@campusshield.edu",
                "department": "Security",
                "password": "short",
                "confirm_password": "short",
                "terms": "on",
                "csrf_token": token,
            },
        )
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(payload, html)
        self.assertIn("&lt;script&gt;alert", html)

    def test_reflected_search_input_is_escaped(self):
        email = "xss.search@campusshield.edu"
        self._create_user(email, student_id="STU-XSS-2")
        client = self._login(email)

        payload = '"><script>alert("search-xss")</script>'
        response = client.get("/student/complaints", query_string={"q": payload})
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(payload, html)
        self.assertIn("&lt;script&gt;alert", html)

    def test_stored_xss_in_complaint_is_escaped(self):
        email = "xss.stored@campusshield.edu"
        uid = self._create_user(email, student_id="STU-XSS-3")
        payload = "<script>alert('stored-xss')</script>"
        reference = "CS-2026-9001"

        doc = build_complaint_document(
            reference_number=reference,
            student_id=uid,
            student_name="Test Student",
            student_email=email,
            category="Other",
            subject=payload,
            description=payload + " This description is long enough to pass validation.",
            incident_date="2026-01-01",
            location="Library",
            additional_info=payload,
        )
        self.store.get("complaints").insert_one(doc)

        client = self._login(email)
        response = client.get(f"/student/complaints/{reference}")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(payload, html)
        self.assertIn("&lt;script&gt;alert", html)

    def test_frontend_charts_avoid_unsafe_innerhtml(self):
        charts_js = (STATIC_ROOT / "js" / "charts.js").read_text(encoding="utf-8")
        main_js = (STATIC_ROOT / "js" / "main.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", charts_js)
        self.assertIn("textContent", charts_js)
        self.assertNotIn("innerHTML", main_js)

    # ------------------------------------------------------------------
    # CSP and secure headers
    # ------------------------------------------------------------------
    def test_csp_header_and_nonce(self):
        response = self.client.get("/")
        csp = response.headers.get("Content-Security-Policy", "")
        html = response.get_data(as_text=True)

        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self' 'nonce-", csp)
        self.assertIn("style-src 'self' 'unsafe-inline' https://fonts.googleapis.com", csp)
        self.assertIn("font-src 'self' https://fonts.gstatic.com data:", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("base-uri 'self'", csp)
        self.assertIn("form-action 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("'unsafe-eval'", csp)
        self.assertNotIn("script-src *", csp)

        nonce = re.search(r"'nonce-([^']+)'", csp)
        self.assertIsNotNone(nonce)
        self.assertIn(f'nonce="{nonce.group(1)}"', html)

    def test_secure_headers_on_success_and_error_responses(self):
        for response in (
            self.client.get("/"),
            self.client.get("/definitely-not-a-real-page"),
            self.client.post("/login", data={"email": "nobody@campusshield.edu"}),
        ):
            headers = response.headers
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
            self.assertIn("camera=()", headers.get("Permissions-Policy", ""))
            self.assertIn("Content-Security-Policy", headers)

    def test_hsts_only_over_https(self):
        http_response = self.client.get("/")
        self.assertIsNone(http_response.headers.get("Strict-Transport-Security"))

        https_response = self.client.get("/", base_url="https://campusshield.test")
        hsts = https_response.headers.get("Strict-Transport-Security", "")
        self.assertIn("max-age=31536000", hsts)
        self.assertIn("includeSubDomains", hsts)

    # ------------------------------------------------------------------
    # Clickjacking
    # ------------------------------------------------------------------
    def test_clickjacking_headers_on_pages_and_errors(self):
        for response in (
            self.client.get("/"),
            self.client.get("/login"),
            self.client.get("/missing-page"),
        ):
            self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
            self.assertIn(
                "frame-ancestors 'none'",
                response.headers.get("Content-Security-Policy", ""),
            )


if __name__ == "__main__":
    unittest.main()
