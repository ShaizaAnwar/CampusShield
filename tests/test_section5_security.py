"""Section 5 verification: HTTPS/TLS, security logging, dependencies, secrets.

All tests are offline and isolated. No MongoDB Atlas data, real credentials, or
production log/backup files are used.
"""

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from app import create_app
from backend.utils.validation import clean_string, safe_query_text
from database.connection import db_manager
from database.models.user_model import build_user_document
from security.events import (
    EVENT_TYPES,
    SecurityEventLogger,
    sanitize_text,
    security_logger,
)
from security.exceptions import CryptoConfigurationError
from security.https import init_https
from security.key_management import validate_crypto_configuration
from security.passwords import PasswordManager
from security.rate_limit import limiter

sys.path.insert(0, os.path.dirname(__file__))
from test_security_auth import CSRFTestClient, IsolatedConfig, MemoryStore  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _config_class(name, **overrides):
    return type(name, (IsolatedConfig,), overrides)


class HttpsTests(unittest.TestCase):
    """Mechanism 21: HTTPS/TLS preparation and trusted proxy handling."""

    def test_hsts_only_on_secure_requests(self):
        config = _config_class("HstsOnly", HSTS_ENABLED=True, FORCE_HTTPS=False)
        app = create_app(config)
        client = app.test_client()

        plain = client.get("/")
        self.assertEqual(plain.status_code, 200)
        self.assertIsNone(plain.headers.get("Strict-Transport-Security"))

        secure = client.get("/", base_url="https://localhost")
        self.assertEqual(secure.status_code, 200)
        self.assertIn("max-age=31536000", secure.headers.get("Strict-Transport-Security", ""))

    def test_force_https_redirects_plain_http(self):
        config = _config_class(
            "ForceHttps", HSTS_ENABLED=True, FORCE_HTTPS=True, DEBUG=False
        )
        app = create_app(config)
        client = app.test_client()

        redirect = client.get("/")
        self.assertEqual(redirect.status_code, 301)
        self.assertTrue(redirect.headers["Location"].startswith("https://"))

        safe = client.get("/", base_url="https://localhost")
        self.assertEqual(safe.status_code, 200)

        # Unsafe methods use 308 so the body/method survive the redirect.
        unsafe = client.post("/login", data={"email": "x@example.edu"})
        self.assertEqual(unsafe.status_code, 308)
        self.assertTrue(unsafe.headers["Location"].startswith("https://"))

    def test_trusted_proxy_scheme_is_honoured(self):
        config = _config_class(
            "Proxy",
            HSTS_ENABLED=True,
            FORCE_HTTPS=True,
            TRUST_PROXY=True,
            TRUSTED_PROXY_COUNT=1,
            DEBUG=False,
        )
        app = create_app(config)
        client = app.test_client()

        forwarded = client.get(
            "/", base_url="http://localhost", headers={"X-Forwarded-Proto": "https"}
        )
        self.assertEqual(forwarded.status_code, 200)
        self.assertIn("Strict-Transport-Security", forwarded.headers)

        direct = client.get("/", base_url="http://localhost")
        self.assertEqual(direct.status_code, 301)

    def test_local_http_remains_available_by_default(self):
        app = create_app(IsolatedConfig)
        response = app.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.headers.get("Strict-Transport-Security"))

    def test_secure_cookie_flags(self):
        config = _config_class(
            "SecureCookies",
            FORCE_HTTPS=True,
            SESSION_COOKIE_SECURE=True,
            DEBUG=False,
            SECURITY_EVENT_LOG_PATH=os.path.join(
                tempfile.gettempdir(), "campusshield-cookie-events.log"
            ),
        )
        app = create_app(config)
        self.assertTrue(app.config["SESSION_COOKIE_SECURE"])
        self.assertTrue(app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(app.config["SESSION_COOKIE_SAMESITE"], "Lax")

        response = app.test_client().get("/login", base_url="https://localhost")
        cookie = response.headers.get("Set-Cookie", "")
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_https_deployment_documentation_exists(self):
        path = os.path.join(REPO_ROOT, "docs", "security", "https_tls_deployment.md")
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        for marker in ("Trusted proxy", "HSTS", "FORCE_HTTPS", "TRUST_PROXY", "TLS"):
            self.assertIn(marker, text)


class SecurityEventLoggingTests(unittest.TestCase):
    """Mechanism 22: structured, redacted, tamper-resistant security events."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.logger = SecurityEventLogger(
            path=os.path.join(self._tmp.name, "events.log"), persist_db=False
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_event_is_structured_with_consistent_fields(self):
        event_id = self.logger.log(
            "ACCESS_DENIED",
            severity="warning",
            component="unit.test",
            summary="Denied route access",
            actor_reference="user-1",
            outcome="denied",
        )
        self.assertTrue(event_id)
        events = self.logger.read_events()
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["event_type"], "ACCESS_DENIED")
        self.assertEqual(event["severity"], "WARNING")
        self.assertEqual(event["source_component"], "unit.test")
        self.assertEqual(event["outcome"], "denied")
        self.assertEqual(event["actor_reference"], "user-1")
        self.assertIn("timestamp", event)
        self.assertIn("event_hash", event)
        self.assertIn("prev_hash", event)

    def test_required_event_types_are_registered(self):
        for name in (
            "LOGIN_SUCCESS",
            "LOGIN_FAILED",
            "MFA_SUCCESS",
            "MFA_FAILED",
            "ACCESS_DENIED",
            "CSRF_REJECTED",
            "RATE_LIMIT_TRIGGERED",
            "INTEGRITY_FAILURE",
            "DECRYPTION_FAILURE",
            "CRYPTO_CONFIG_ERROR",
            "BACKUP_CREATED",
            "BACKUP_RESTORED",
            "TAMPER_DETECTED",
        ):
            self.assertIn(name, EVENT_TYPES)

    def test_secrets_and_pii_are_redacted(self):
        text = sanitize_text(
            "password=SuperSecret123 email alice@example.com token=abc123 "
            "Bearer eyJhbGciOi.eyJzdWIiOi.sig"
        )
        for raw in ("SuperSecret123", "alice@example.com", "abc123", "eyJhbGciOi"):
            self.assertNotIn(raw, text)
        self.assertIn("[REDACTED]", text)

    def test_log_injection_is_neutralized(self):
        self.logger.log(
            "SUSPICIOUS_INPUT",
            summary="line-one\nline-two\r\nINJECTED\x00 line-three\tend",
        )
        with open(self.logger.path, "r", encoding="utf-8") as handle:
            lines = [line for line in handle if line.strip()]
        self.assertEqual(len(lines), 1)
        events = self.logger.read_events()
        self.assertEqual(len(events), 1)
        self.assertNotIn("\n", events[0]["summary"])
        self.assertNotIn("\t", events[0]["summary"])
        self.assertNotIn("\x00", events[0]["summary"])
        self.assertIn("line-two INJECTED line-three end", events[0]["summary"])

    def test_hash_chain_detects_tampering_and_reordering(self):
        for index in range(3):
            self.logger.log("LOGIN_FAILED", summary=f"attempt {index}")
        events = self.logger.read_events()
        valid, bad = self.logger.verify_chain(events)
        self.assertTrue(valid, bad)

        modified = [dict(event) for event in events]
        modified[1]["summary"] = "altered"
        valid, bad = self.logger.verify_chain(modified)
        self.assertFalse(valid)
        self.assertEqual(bad, 1)

        reordered = [events[1], events[0], events[2]]
        valid, _bad = self.logger.verify_chain(reordered)
        self.assertFalse(valid)

    def test_file_permissions_are_restricted(self):
        self.logger.log("LOGIN_SUCCESS", summary="ok")
        self.assertTrue(os.path.exists(self.logger.path))
        if os.name != "nt":
            mode = stat.S_IMODE(os.stat(self.logger.path).st_mode)
            self.assertEqual(mode & 0o077, 0)

    def test_database_mirror_is_metadata_only(self):
        captured = []

        class FakeCollection:
            def insert_one(self, document):
                captured.append(document)

        with mock.patch.object(
            db_manager, "get_collection", lambda name: FakeCollection()
        ), mock.patch.object(db_manager, "_db", object()):
            logger = SecurityEventLogger(
                path=os.path.join(self._tmp.name, "mirror.log"), persist_db=True
            )
            logger.log(
                "ACCESS_DENIED",
                summary="SECRET-DETAIL alice@example.com password=abc12345",
                actor_reference="user-1",
            )

        self.assertEqual(len(captured), 1)
        mirror = captured[0]
        self.assertEqual(mirror["event_type"], "ACCESS_DENIED")
        self.assertNotIn("summary", mirror)
        serialized = json.dumps(mirror)
        for raw in ("SECRET-DETAIL", "alice@example.com", "abc12345"):
            self.assertNotIn(raw, serialized)

    def test_app_error_handlers_emit_security_events(self):
        log_path = os.path.join(self._tmp.name, "app-events.log")
        config = _config_class(
            "EventApp", FORCE_HTTPS=False, SECURITY_EVENT_LOG_PATH=log_path
        )
        app = create_app(config)
        response = app.test_client().get("/this-route-does-not-exist")
        self.assertEqual(response.status_code, 404)

        events = SecurityEventLogger(path=log_path, persist_db=False).read_events()
        self.assertTrue(any(event["event_type"] == "NOT_FOUND" for event in events))

    def test_key_validation_failure_is_logged(self):
        bad_config = {
            "DEBUG": False,
            "TESTING": False,
            "SECRET_KEY": "isolated-section5-secret",
            "DATA_ENCRYPTION_KEY": "",
            "MFA_ENCRYPTION_KEY": "",
            "INTEGRITY_KEY": "",
            "ENFORCE_CRYPTO_CONFIG": True,
        }
        with mock.patch("security.events.security_logger", self.logger):
            with self.assertRaises(CryptoConfigurationError):
                validate_crypto_configuration(bad_config, strict=True)
        events = self.logger.read_events()
        self.assertTrue(
            any(event["event_type"] == "KEY_VALIDATION_FAILURE" for event in events)
        )
        self.assertFalse(
            any("DATA_ENCRYPTION_KEY=" in json.dumps(event) for event in events),
            "key material must never be written to the event log",
        )

    def test_app_startup_failure_is_logged_before_failing_closed(self):
        log_path = os.path.join(self._tmp.name, "startup-failure.log")
        config = _config_class(
            "BadCrypto",
            ENFORCE_CRYPTO_CONFIG=True,
            DATA_ENCRYPTION_KEY="",
            MFA_ENCRYPTION_KEY="",
            INTEGRITY_KEY="",
            SECURITY_EVENT_LOG_PATH=log_path,
        )
        with self.assertRaises(CryptoConfigurationError):
            create_app(config)
        events = SecurityEventLogger(path=log_path, persist_db=False).read_events()
        types = [event["event_type"] for event in events]
        self.assertIn("KEY_VALIDATION_FAILURE", types)
        self.assertIn("CRYPTO_CONFIG_ERROR", types)

    def test_development_fallback_emits_configuration_warning(self):
        log_path = os.path.join(self._tmp.name, "fallback-warning.log")
        app = create_app(
            _config_class("FallbackKeys", SECURITY_EVENT_LOG_PATH=log_path)
        )
        self.assertFalse(app.extensions["crypto_status"]["strict"])
        events = SecurityEventLogger(path=log_path, persist_db=False).read_events()
        self.assertTrue(
            any(
                event["event_type"] == "SECURITY_CONFIG_WARNING"
                for event in events
            )
        )

    def test_suspicious_input_is_logged_without_echoing_values(self):
        with mock.patch("security.events.security_logger", self.logger):
            self.assertEqual(safe_query_text({"$ne": "SECRET-OPERATOR"}), "")
            cleaned, error = clean_string(
                {"$gt": "SECRET-OPERATOR"}, "Field", 10
            )
        self.assertEqual(cleaned, "")
        self.assertTrue(error)
        events = [
            event
            for event in self.logger.read_events()
            if event["event_type"] == "SUSPICIOUS_INPUT"
        ]
        self.assertGreaterEqual(len(events), 2)
        serialized = json.dumps(events)
        self.assertNotIn("SECRET-OPERATOR", serialized)

    def test_secret_scan_failure_event_is_metadata_only(self):
        sys.path.insert(0, os.path.join(REPO_ROOT, "scripts", "security"))
        try:
            import scan_secrets
        finally:
            sys.path.pop(0)
        with mock.patch("security.events.security_logger", self.logger):
            scan_secrets._emit_scan_failed(
                {
                    "findings": [{"file": "example.py", "rule": "test"}],
                    "tracked_env_files": [".env"],
                }
            )
        events = self.logger.read_events()
        failed = [e for e in events if e["event_type"] == "SECRET_SCAN_FAILED"]
        self.assertEqual(len(failed), 1)
        self.assertNotIn("example.py", json.dumps(failed[0]))
        self.assertNotIn(".env", json.dumps(failed[0]))


class AuthSecurityEventTests(unittest.TestCase):
    """Mechanism 22: authentication flows emit real structured events."""

    PASSWORD = "Strong!Campus#9842"  # scan:allow reviewed test fixture

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.log_path = os.path.join(self._tmp.name, "auth-events.log")
        self.store = MemoryStore()
        self.store.collections["login_attempts"] = type(
            self.store.get("users")
        )()
        self._orig_get = db_manager.get_collection
        self._orig_connected = db_manager.is_connected
        db_manager.get_collection = self.store.get
        db_manager.is_connected = lambda: True

        user = build_user_document(
            full_name="Event Student",
            email="events@test.local",
            password_hash=PasswordManager().hash_password(self.PASSWORD),
            role="Student",
            student_id="EVT-1",
            department="Information Security",
        )
        self.user_id = str(self.store.get("users").insert_one(user).inserted_id)

        self.config = _config_class(
            "AuthEvents",
            SECURITY_EVENT_LOG_PATH=self.log_path,
            MONGODB_URI="",
            FORCE_HTTPS=False,
        )
        self.app = create_app(self.config)
        self.app.test_client_class = CSRFTestClient
        limiter._storage.reset()
        self.client = self.app.test_client()

    def tearDown(self):
        db_manager.get_collection = self._orig_get
        db_manager.is_connected = self._orig_connected
        self._tmp.cleanup()

    def _events(self):
        return SecurityEventLogger(
            path=self.log_path, persist_db=False
        ).read_events()

    def test_login_success_failure_and_logout_events(self):
        failed = self.client.post(
            "/login",
            data={"email": "events@test.local", "password": "Wrong!Pass#1"},
        )
        self.assertEqual(failed.status_code, 200)

        success = self.client.post(
            "/login",
            data={"email": "events@test.local", "password": self.PASSWORD},
        )
        self.assertEqual(success.status_code, 302)

        logout = self.client.post("/logout")
        self.assertEqual(logout.status_code, 302)

        types = [event["event_type"] for event in self._events()]
        for expected in ("LOGIN_FAILED", "LOGIN_SUCCESS", "LOGOUT"):
            self.assertIn(expected, types)

        with open(self.log_path, "r", encoding="utf-8") as handle:
            raw = handle.read()
        self.assertNotIn("Wrong!Pass#1", raw)
        self.assertNotIn(self.PASSWORD, raw)
        self.assertNotIn("events@test.local", raw)

    def test_account_lockout_event_is_emitted_once(self):
        with mock.patch(
            "security.lockout.LockoutManager.get_progressive_delay_seconds",
            return_value=0,
        ):
            for _attempt in range(5):
                self.client.post(
                    "/login",
                    data={"email": "events@test.local", "password": "Wrong!Pass#1"},
                )
        events = self._events()
        locked = [e for e in events if e["event_type"] == "ACCOUNT_LOCKED"]
        self.assertEqual(len(locked), 1)
        self.assertEqual(locked[0]["outcome"], "locked")
        self.assertEqual(locked[0]["actor_reference"], self.user_id)
        self.assertEqual(
            len([e for e in events if e["event_type"] == "LOGIN_FAILED"]), 5
        )


class DependencyScanningTests(unittest.TestCase):
    """Mechanism 23: dependency vulnerability scanning readiness."""

    def test_requirements_and_scan_script_exist(self):
        requirements_path = os.path.join(REPO_ROOT, "requirements.txt")
        script_path = os.path.join(
            REPO_ROOT, "scripts", "security", "run_dependency_scan.ps1"
        )
        self.assertTrue(os.path.exists(requirements_path))
        self.assertTrue(os.path.exists(script_path))
        with open(requirements_path, "r", encoding="utf-8") as handle:
            lines = [
                line.strip()
                for line in handle
                if line.strip() and not line.strip().startswith("#")
            ]
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, r">=", f"dependency lacks a lower bound: {line}")

    def test_scan_report_when_present_is_valid_json(self):
        report = os.path.join(REPO_ROOT, "docs", "security", "pip_audit_report.json")
        if not os.path.exists(report):
            self.skipTest("pip-audit report has not been generated in this environment")
        with open(report, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertIsInstance(data, dict)


class SecretsManagementTests(unittest.TestCase):
    """Mechanism 24: environment-only secrets, ignore rules, and scanning."""

    def test_gitignore_excludes_secret_and_runtime_artifacts(self):
        with open(os.path.join(REPO_ROOT, ".gitignore"), "r", encoding="utf-8") as handle:
            lines = {line.strip() for line in handle}
        for marker in (".env", ".env.*", "!.env.example", "logs/", "backups/", "*.csbackup"):
            self.assertIn(marker, lines)

    def test_env_example_contains_placeholders_not_secrets(self):
        path = os.path.join(REPO_ROOT, ".env.example")
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        values = {}
        for line in lines:
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        for key in (
            "SECRET_KEY",
            "MFA_ENCRYPTION_KEY",
            "DATA_ENCRYPTION_KEY",
            "INTEGRITY_KEY",
            "MONGODB_URI",
        ):
            self.assertIn(key, values)
        for key in ("MFA_ENCRYPTION_KEY", "DATA_ENCRYPTION_KEY", "INTEGRITY_KEY", "MONGODB_URI"):
            self.assertEqual(values[key], "", f"{key} must not ship a value")
        for key, value in values.items():
            if key in ("FLASK_ENV", "FLASK_DEBUG", "FLASK_PORT", "DATABASE_NAME"):
                continue
            if any(token in value.lower() for token in ("replace", "change", "example", "placeholder", "<")):
                continue
            self.assertNotRegex(
                value,
                r"^[A-Za-z0-9+/=_-]{40,}$",
                f"{key} looks like a committed secret",
            )

    def test_secret_scanner_detects_credentials_but_ignores_placeholders(self):
        sys.path.insert(0, os.path.join(REPO_ROOT, "scripts", "security"))
        try:
            import scan_secrets
        finally:
            sys.path.pop(0)

        findings = scan_secrets.scan_text(
            'MONGODB_URI = "mongodb+srv://user:realpassword@cluster.example.net/db"'  # scan:allow reviewed test fixture
        )
        self.assertIn("mongo_uri_with_credentials", findings)
        self.assertIn(
            "private_key_block",
            scan_secrets.scan_text("-----BEGIN RSA PRIVATE KEY-----"),  # scan:allow reviewed test fixture
        )
        self.assertEqual(
            scan_secrets.scan_text(
                'MONGODB_URI="mongodb+srv://<db_username>:<db_password>@cluster"'
            ),
            [],
        )

    def test_env_file_is_not_tracked_by_git(self):
        try:
            result = subprocess.run(
                ["git", "-C", REPO_ROOT, "ls-files", ".env"],
                capture_output=True,
                check=True,
                text=True,
            )
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("git is not available in this environment")
        self.assertEqual(result.stdout.strip(), "")


class SecuritySuiteMapTests(unittest.TestCase):
    """Mechanism 25: consolidated documentation of all 25 mechanisms."""

    def test_control_map_lists_every_mechanism(self):
        path = os.path.join(REPO_ROOT, "docs", "security", "security_controls.md")
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        for number in range(1, 26):
            self.assertRegex(text, rf"(?m)^\| {number} \|", f"mechanism {number} missing")
        self.assertIn("tests/test_section4_security.py", text)
        self.assertIn("tests/test_section5_security.py", text)


if __name__ == "__main__":
    unittest.main()
