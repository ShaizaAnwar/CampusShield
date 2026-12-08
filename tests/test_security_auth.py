"""
Comprehensive verification suite for CampusShield Section 1:
1. Argon2id password hashing, legacy migration, and strong password policy
2. TOTP MFA enrollment, QR generation, AES-256-GCM encryption at rest, replay protection,
   single-use recovery codes, and 4-role portal enforcement
3. Secure CSPRNG password reset (SHA-256 at rest, 15m TTL, single-use, session invalidation,
   non-enumerating responses, zero token exposure)
4. Flask-Limiter rate limiting (IP + account-scoped 429 handling)
5. Atomic account lockout & progressive throttling (bounded temporary lock, non-enumerating errors)
"""

import copy
import io
import logging
import re
import secrets
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import pyotp
from bson import ObjectId
from flask.testing import FlaskClient
from pymongo import ReturnDocument
from werkzeug.security import generate_password_hash

from app import create_app
from config import Config
from database.models.user_model import build_user_document
from security.lockout import LockoutManager
from security.passwords import PasswordManager


# ---------------------------------------------------------------------------
# Minimal PyMongo-compatible thread-safe collection test double
# ---------------------------------------------------------------------------


def _get_nested(doc: dict, dotted_key: str):
    cur = doc
    for part in dotted_key.split("."):
        if isinstance(cur, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return _MISSING
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


def _set_nested(doc: dict, dotted_key: str, value):
    parts = dotted_key.split(".")
    cur = doc
    for part in parts[:-1]:
        if isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)]
        else:
            if part not in cur or cur[part] is None:
                cur[part] = {}
            cur = cur[part]
    last = parts[-1]
    if isinstance(cur, list) and last.isdigit():
        cur[int(last)] = value
    else:
        cur[last] = value


def _unset_nested(doc: dict, dotted_key: str):
    parts = dotted_key.split(".")
    cur = doc
    for part in parts[:-1]:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return
    cur.pop(parts[-1], None)


_MISSING = object()


def _matches(doc: dict, query: dict) -> bool:
    for key, cond in (query or {}).items():
        if key == "$or":
            if not any(_matches(doc, sub) for sub in cond):
                return False
            continue
        if key == "$and":
            if not all(_matches(doc, sub) for sub in cond):
                return False
            continue

        val = _get_nested(doc, key)
        if isinstance(cond, dict):
            for op, target in cond.items():
                if op == "$ne":
                    if (val is not _MISSING) and val == target:
                        return False
                elif op == "$lt":
                    if val is _MISSING or val is None or not (val < target):
                        return False
                elif op == "$lte":
                    if val is _MISSING or val is None or not (val <= target):
                        return False
                elif op == "$gt":
                    if val is _MISSING or val is None or not (val > target):
                        return False
                elif op == "$exists":
                    exists = val is not _MISSING
                    if exists != bool(target):
                        return False
                elif op == "$regex":
                    if val is _MISSING or val is None:
                        return False
                    flags = re.IGNORECASE if "i" in cond.get("$options", "") else 0
                    if not re.search(target, str(val), flags):
                        return False
                elif op == "$options":
                    continue
        else:
            if cond is None:
                if val is not _MISSING and val is not None:
                    return False
            elif val is _MISSING or val != cond:
                return False
    return True


def _apply_update(doc: dict, update: dict):
    for key, val in (update.get("$set") or {}).items():
        _set_nested(doc, key, copy.deepcopy(val))
    for key in update.get("$unset") or {}:
        _unset_nested(doc, key)
    for key, delta in (update.get("$inc") or {}).items():
        cur = _get_nested(doc, key)
        base = 0 if (cur is _MISSING or cur is None) else cur
        _set_nested(doc, key, base + delta)


class _InsertResult:
    def __init__(self, inserted_id):
        self.inserted_id = inserted_id


class _UpdateResult:
    def __init__(self, matched_count, modified_count):
        self.matched_count = matched_count
        self.modified_count = modified_count


class _Cursor:
    def __init__(self, docs):
        self._docs = docs

    def sort(self, field, direction=1):
        self._docs.sort(
            key=lambda d: str(_get_nested(d, field) or ""),
            reverse=(direction == -1),
        )
        return self

    def skip(self, n):
        self._docs = self._docs[n:]
        return self

    def limit(self, n):
        self._docs = self._docs[:n]
        return self

    def __iter__(self):
        return iter(self._docs)


class MemoryCollection:
    """Thread-safe subset of PyMongo Collection API for isolated security verification."""

    def __init__(self):
        self._docs = []
        self._lock = threading.Lock()

    def insert_one(self, doc: dict):
        with self._lock:
            stored = copy.deepcopy(doc)
            if "_id" not in stored:
                stored["_id"] = ObjectId()
            self._docs.append(stored)
            return _InsertResult(stored["_id"])

    def find_one(self, query: dict):
        with self._lock:
            for d in self._docs:
                if _matches(d, query):
                    return copy.deepcopy(d)
            return None

    def find(self, query: dict = None):
        with self._lock:
            matched = [copy.deepcopy(d) for d in self._docs if _matches(d, query or {})]
            return _Cursor(matched)

    def count_documents(self, query: dict = None):
        with self._lock:
            return sum(1 for d in self._docs if _matches(d, query or {}))

    def distinct(self, field: str):
        with self._lock:
            seen = []
            for d in self._docs:
                val = _get_nested(d, field)
                if val is not _MISSING and val not in seen:
                    seen.append(val)
            return seen

    def update_one(self, query: dict, update: dict):
        with self._lock:
            for d in self._docs:
                if _matches(d, query):
                    _apply_update(d, update)
                    return _UpdateResult(1, 1)
            return _UpdateResult(0, 0)

    def update_many(self, query: dict, update: dict):
        with self._lock:
            count = 0
            for d in self._docs:
                if _matches(d, query):
                    _apply_update(d, update)
                    count += 1
            return _UpdateResult(count, count)

    def find_one_and_update(
        self, query: dict, update: dict, return_document=ReturnDocument.BEFORE
    ):
        with self._lock:
            for d in self._docs:
                if _matches(d, query):
                    before = copy.deepcopy(d)
                    _apply_update(d, update)
                    after = copy.deepcopy(d)
                    return copy.deepcopy(
                        after if return_document == ReturnDocument.AFTER else before
                    )
            return None


class MemoryStore:
    def __init__(self):
        self.collections = {
            "users": MemoryCollection(),
            "complaints": MemoryCollection(),
            "audit_logs": MemoryCollection(),
            "password_resets": MemoryCollection(),
        }

    def get(self, name: str):
        return self.collections[name]


class IsolatedConfig(Config):
    TESTING = True
    RATELIMIT_STORAGE_URI = "memory://"
    SECRET_KEY = "isolated-test-secret-key-at-least-32-bytes"
    MFA_ENCRYPTION_KEY = "unit-test-mfa-encryption-key-material"
    SMTP_HOST = ""
    HSTS_ENABLED = False


class CSRFTestClient(FlaskClient):
    """Test client that supplies a valid CSRF header for existing flow tests."""

    def open(self, *args, **kwargs):
        with self.session_transaction() as sess:
            token = sess.get("csrf_token")
            if not token:
                token = secrets.token_urlsafe(32)
                sess["csrf_token"] = token
        headers = dict(kwargs.get("headers") or {})
        if not any(key.lower() == "x-csrftoken" for key in headers):
            headers["X-CSRFToken"] = token
        kwargs["headers"] = headers
        return super().open(*args, **kwargs)


class CampusShieldSecurityTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.pm = PasswordManager()

        # Bind db_manager to our isolated thread-safe store
        import backend.routes.main_routes as main_routes_mod
        from database.connection import db_manager

        self._orig_fns = {
            "get_collection": db_manager.get_collection,
            "is_connected": db_manager.is_connected,
        }

        db_manager.get_collection = self.store.get
        db_manager.is_connected = lambda: True

        # Capture password reset emails in memory without exposing tokens in logs/HTTP
        self.sent_resets = []
        main_routes_mod.reset_service.mail_handler = (
            lambda to_email, link, raw_token: self.sent_resets.append(
                {"email": to_email, "link": link, "token": raw_token}
            )
        )

        # Reset rate limiter storage cleanly per test
        from security.rate_limit import limiter

        self.app = create_app(IsolatedConfig)
        self.app.test_client_class = CSRFTestClient
        limiter._storage.reset()

        # Capture logs to verify secrets/tokens/hashes never leak
        self.log_buffer = io.StringIO()
        self.log_handler = logging.StreamHandler(self.log_buffer)
        logging.getLogger().addHandler(self.log_handler)

        self.client = self.app.test_client()

    def tearDown(self):
        logging.getLogger().removeHandler(self.log_handler)
        import backend.routes.main_routes as main_routes_mod
        from database.connection import db_manager

        db_manager.get_collection = self._orig_fns["get_collection"]
        db_manager.is_connected = self._orig_fns["is_connected"]
        main_routes_mod.reset_service.mail_handler = None

    def _create_user(
        self,
        email: str,
        password: str = "Strong!Campus#9842",
        role: str = "Student",
        student_id: str = None,
        legacy_plaintext: bool = False,
        werkzeug_hash: bool = False,
    ) -> str:
        if legacy_plaintext or werkzeug_hash:
            doc = build_user_document(
                full_name=f"Test {role}",
                email=email,
                password_hash="" if legacy_plaintext else generate_password_hash(password),
                role=role,
                student_id=student_id,
                department="Information Security",
            )
            if legacy_plaintext:
                doc.pop("password_hash", None)
                doc["password"] = password
        else:
            doc = build_user_document(
                full_name=f"Test {role}",
                email=email,
                password_hash=self.pm.hash_password(password),
                role=role,
                student_id=student_id,
                department="Information Security",
            )
        res = self.store.get("users").insert_one(doc)
        return str(res.inserted_id)

    def _enable_mfa_for_user(self, client, email: str, password: str):
        """Log in, enroll TOTP MFA via /account/security, and return (secret, recovery_codes)."""
        resp = client.post(
            "/login",
            data={"email": email, "password": password},
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)

        start_resp = client.post(
            "/account/security",
            data={"form_action": "start_mfa"},
        )
        self.assertEqual(start_resp.status_code, 200)
        html = start_resp.get_data(as_text=True)
        self.assertIn("data:image/svg+xml;base64,", html)

        # Extract Base32 manual key from rendered security page
        m = re.search(r"tracking-wider[^>]*>\s*([A-Z2-7]{16,})\s*<", html)
        self.assertIsNotNone(m, "Manual Base32 setup key not found on MFA setup page")
        secret = m.group(1)

        code = pyotp.TOTP(secret).now()
        confirm_resp = client.post(
            "/account/security",
            data={"form_action": "confirm_mfa", "otp_code": code},
        )
        self.assertEqual(confirm_resp.status_code, 200)
        confirm_html = confirm_resp.get_data(as_text=True)
        codes = re.findall(r">([A-Z2-9]{4}-[A-Z2-9]{4})<", confirm_html)
        self.assertEqual(len(codes), 8)
        return secret, codes

    # ------------------------------------------------------------------
    # 1. Argon2id + Strong Password Policy + Legacy Migration
    # ------------------------------------------------------------------
    def test_01_argon2id_and_password_policy_and_legacy_migration(self):
        # Policy rejections on registration
        bad_passwords = [
            ("Short1!", "at least 12 characters"),
            ("alllowercase123!", "uppercase"),
            ("ALLUPPERCASE123!", "lowercase"),
            ("NoDigitsHere!!AA", "number"),
            ("NoSpecialChar1234", "special character"),
            ("zara.khan!Pass123", "email"),
            ("STU202499!Pass12", "Student ID"),
            ("CampusShield!2026", "CampusShield"),
            ("Password123!", "common"),
        ]
        for idx, (pw, expected_hint) in enumerate(bad_passwords):
            r = self.client.post(
                "/register",
                environ_base={"REMOTE_ADDR": f"10.20.0.{idx + 1}"},
                data={
                    "full_name": "Zara Khan",
                    "student_id": "STU202499",
                    "email": "zara.khan@campusshield.edu",
                    "department": "Cybersecurity",
                    "password": pw,
                    "confirm_password": pw,
                    "terms": "on",
                },
            )
            body = r.get_data(as_text=True)
            self.assertEqual(r.status_code, 200)
            self.assertIn(expected_hint.lower(), body.lower(), f"Failed for {pw}")

        # Valid strong registration
        strong_pw = "Quantum!Cedar#4821"
        r = self.client.post(
            "/register",
            environ_base={"REMOTE_ADDR": "10.20.0.50"},
            data={
                "full_name": "Zara Khan",
                "student_id": "STU-2024-099",
                "email": "zara.khan@campusshield.edu",
                "department": "Cybersecurity",
                "password": strong_pw,
                "confirm_password": strong_pw,
                "terms": "on",
            },
            follow_redirects=False,
        )
        self.assertEqual(r.status_code, 302)
        stored = self.store.get("users").find_one({"email": "zara.khan@campusshield.edu"})
        self.assertTrue(stored["password_hash"].startswith("$argon2id$"))
        self.assertNotIn("password", stored)

        # Legacy existing accounts (plaintext & Werkzeug PBKDF2) even with <12 char password
        self._create_user(
            "legacy.plain@campusshield.edu",
            password="Legacy@1",
            role="Student",
            student_id="STU-OLD-1",
            legacy_plaintext=True,
        )
        self._create_user(
            "legacy.werkzeug@campusshield.edu",
            password="Legacy@2",
            role="Case Officer",
            werkzeug_hash=True,
        )

        # Wrong password rejected
        bad_login = self.client.post(
            "/login",
            data={"email": "legacy.plain@campusshield.edu", "password": "WrongPassword!"},
        )
        self.assertIn("Invalid university email or password.", bad_login.get_data(as_text=True))

        # Successful legacy plaintext login migrates to Argon2id and removes plaintext
        ok1 = self.client.post(
            "/login",
            data={"email": "legacy.plain@campusshield.edu", "password": "Legacy@1"},
            follow_redirects=False,
        )
        self.assertEqual(ok1.status_code, 302)
        migrated1 = self.store.get("users").find_one({"email": "legacy.plain@campusshield.edu"})
        self.assertTrue(migrated1["password_hash"].startswith("$argon2id$"))
        self.assertNotIn("password", migrated1)
        self.client.post("/logout")

        # Successful Werkzeug migration
        ok2 = self.client.post(
            "/login",
            data={"email": "legacy.werkzeug@campusshield.edu", "password": "Legacy@2"},
            follow_redirects=False,
        )
        self.assertEqual(ok2.status_code, 302)
        migrated2 = self.store.get("users").find_one({"email": "legacy.werkzeug@campusshield.edu"})
        self.assertTrue(migrated2["password_hash"].startswith("$argon2id$"))

        # Ensure password hashes never expose in serialized user or HTML
        from database.repositories.user_repository import UserRepository
        from backend.services.user_service import UserService

        ser = UserRepository().find_by_email("zara.khan@campusshield.edu")
        self.assertNotIn("password_hash", ser)
        self.assertNotIn("password", ser)

        # Admin user creation enforces policy & stores Argon2id hash
        user_svc = UserService()
        weak_admin_create = user_svc.create_user_by_admin(
            {
                "full_name": "Weak Officer",
                "email": "weak.off@campusshield.edu",
                "role": "Case Officer",
                "password": "Weak1!",
            },
            admin_user={"id": ser["id"], "full_name": "Admin", "role": "System Administrator"},
        )
        self.assertFalse(weak_admin_create["success"])

        strong_admin_create = user_svc.create_user_by_admin(
            {
                "full_name": "Strong Officer",
                "email": "strong.off@campusshield.edu",
                "role": "Case Officer",
                "password": "Glacier!River#8134",
            },
            admin_user={"id": ser["id"], "full_name": "Admin", "role": "System Administrator"},
        )
        self.assertTrue(strong_admin_create["success"])
        off_doc = self.store.get("users").find_one({"email": "strong.off@campusshield.edu"})
        self.assertTrue(off_doc["password_hash"].startswith("$argon2id$"))
        self.assertNotIn("password", off_doc)

        # Student profile password change enforces strong policy and rotates session_version
        bad_chg = user_svc.change_student_password(ser["id"], strong_pw, "Short1!")
        self.assertFalse(bad_chg["success"])
        good_chg = user_svc.change_student_password(ser["id"], strong_pw, "Cedar!Mountain#9911")
        self.assertTrue(good_chg["success"])
        self.assertEqual(good_chg["user"]["session_version"], 2)

    # ------------------------------------------------------------------
    # 2. TOTP MFA Enrollment, Encryption at Rest, Replay, Recovery, All 4 Roles
    # ------------------------------------------------------------------
    def test_02_totp_mfa_all_roles_replay_and_recovery(self):
        role_endpoints = [
            ("Student", "mfa.student@campusshield.edu", "STU-MFA-1", "/student/dashboard"),
            ("Case Officer", "mfa.officer@campusshield.edu", None, "/officer/dashboard"),
            ("Auditor", "mfa.auditor@campusshield.edu", None, "/auditor/dashboard"),
            ("System Administrator", "mfa.admin@campusshield.edu", None, "/admin/dashboard"),
        ]
        pw = "Falcon!Harbor#7742"

        for role_idx, (role, email, sid, dash_url) in enumerate(role_endpoints):
            client = self.app.test_client()
            client.environ_base["REMOTE_ADDR"] = f"10.30.0.{role_idx + 1}"
            uid = self._create_user(email, password=pw, role=role, student_id=sid)

            # Enroll & verify before activating
            secret, recovery_codes = self._enable_mfa_for_user(client, email, pw)

            # Secret in DB must be AES-256-GCM encrypted, NOT plaintext Base32
            db_doc = self.store.get("users").find_one({"_id": ObjectId(uid)})
            self.assertTrue(db_doc["mfa_enabled"])
            self.assertIn("ciphertext", db_doc["mfa_secret_enc"])
            self.assertNotIn(secret, str(db_doc["mfa_secret_enc"]))
            # Recovery codes must be Argon2id hashed
            for entry in db_doc["mfa_recovery_codes"]:
                self.assertTrue(entry["code_hash"].startswith("$argon2id$"))
                self.assertFalse(entry["used"])

            client.post("/logout")

            # Log in again -> must land on /mfa/verify and block direct portal bypass
            login_r = client.post("/login", data={"email": email, "password": pw}, follow_redirects=False)
            self.assertEqual(login_r.status_code, 302)
            self.assertIn("/mfa/verify", login_r.headers["Location"])

            bypass = client.get(dash_url, follow_redirects=False)
            self.assertEqual(bypass.status_code, 302)
            self.assertIn("/mfa/verify", bypass.headers["Location"])

            sec_bypass = client.get("/account/security", follow_redirects=False)
            self.assertEqual(sec_bypass.status_code, 302)
            self.assertIn("/mfa/verify", sec_bypass.headers["Location"])

            # Verify valid TOTP at fixed future window so replay check is clean
            future_ts = time.time() + 60
            totp_code = pyotp.TOTP(secret).at(future_ts)

            from backend.services.auth_service import AuthService

            svc = AuthService()
            ok_res = svc.verify_mfa_challenge(uid, totp_code, mode="totp", now_timestamp=future_ts)
            self.assertTrue(ok_res["success"])

            # Replay exact same TOTP code at same step -> MUST be blocked
            replay_res = svc.verify_mfa_challenge(uid, totp_code, mode="totp", now_timestamp=future_ts)
            self.assertFalse(replay_res["success"])

            # Recovery code login via HTTP /mfa/verify
            rec_resp = client.post(
                "/mfa/verify",
                data={"mode": "recovery", "code": recovery_codes[0]},
                follow_redirects=False,
            )
            self.assertEqual(rec_resp.status_code, 302)
            self.assertEqual(urlparse(rec_resp.headers["Location"]).path, dash_url)

            # Reusing same recovery code must fail
            client.post("/logout")
            client.post("/login", data={"email": email, "password": pw})
            reuse_resp = client.post(
                "/mfa/verify",
                data={"mode": "recovery", "code": recovery_codes[0]},
            )
            self.assertIn("Invalid or already used", reuse_resp.get_data(as_text=True))

        # Test regenerate recovery codes invalidates old unused codes, and disable MFA clears secret
        c_disable = self.app.test_client()
        c_disable.environ_base["REMOTE_ADDR"] = "10.30.0.99"
        d_email = "mfa.disable@campusshield.edu"
        d_uid = self._create_user(d_email, password=pw, role="Student", student_id="STU-DIS-1")
        _, d_codes = self._enable_mfa_for_user(c_disable, d_email, pw)

        regen_resp = c_disable.post(
            "/account/security",
            data={"form_action": "regenerate_recovery", "current_password": pw},
        )
        self.assertEqual(regen_resp.status_code, 200)
        new_codes = re.findall(r">([A-Z2-9]{4}-[A-Z2-9]{4})<", regen_resp.get_data(as_text=True))
        self.assertEqual(len(new_codes), 8)
        self.assertNotEqual(set(new_codes), set(d_codes))

        dis_res = c_disable.post(
            "/account/security",
            data={
                "form_action": "disable_mfa",
                "current_password": pw,
                "verification_code": new_codes[0],
            },
            follow_redirects=False,
        )
        self.assertEqual(dis_res.status_code, 302)
        d_doc = self.store.get("users").find_one({"_id": ObjectId(d_uid)})
        self.assertFalse(d_doc["mfa_enabled"])
        self.assertIsNone(d_doc["mfa_secret_enc"])
        self.assertEqual(d_doc["mfa_recovery_codes"], [])

    # ------------------------------------------------------------------
    # 3. Secure Password Reset (CSPRNG, SHA-256, Expiry, Single-Use, Concurrency, Session Invalidation)
    # ------------------------------------------------------------------
    def test_03_secure_password_reset_and_session_invalidation(self):
        old_pw = "Orchard!Beacon#1101"
        new_pw = "Summit!Cipher#9902"
        email = "reset.student@campusshield.edu"
        uid = self._create_user(email, password=old_pw, role="Student", student_id="STU-RST-1")

        # Existing authenticated browser session BEFORE password reset
        existing_session_client = self.app.test_client()
        existing_session_client.post("/login", data={"email": email, "password": old_pw})
        self.assertEqual(existing_session_client.get("/student/dashboard").status_code, 200)

        # Non-enumerating forgot-password response for both known & unknown emails
        r_unknown = self.client.post("/forgot-password", data={"email": "nobody@campusshield.edu"})
        r_known = self.client.post("/forgot-password", data={"email": email})
        self.assertEqual(r_unknown.status_code, 200)
        self.assertEqual(r_known.status_code, 200)
        self.assertIn("If an active university account matches", r_unknown.get_data(as_text=True))
        self.assertIn("If an active university account matches", r_known.get_data(as_text=True))
        self.assertEqual(len(self.sent_resets), 1)

        raw_token = self.sent_resets[0]["token"]
        # Token must NOT be logged or leaked in HTTP response
        self.assertNotIn(raw_token, r_known.get_data(as_text=True))
        self.assertNotIn(raw_token, self.log_buffer.getvalue())

        # Stored DB record holds SHA-256 hash, NEVER raw_token
        pr_doc = self.store.get("password_resets").find_one({"user_id": uid})
        self.assertIsNotNone(pr_doc)
        self.assertNotEqual(pr_doc["token_hash"], raw_token)
        self.assertEqual(len(pr_doc["token_hash"]), 64)

        # Concurrent reset completion: only ONE thread may succeed!
        results = []

        def worker():
            c = self.app.test_client()
            resp = c.post(
                f"/reset-password/{raw_token}",
                data={"new_password": new_pw, "confirm_password": new_pw},
                follow_redirects=False,
            )
            results.append(resp.status_code)

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        # Winner redirects (302) to login; loser renders invalid token (200)
        self.assertEqual(sorted(results), [200, 302])

        # Previously logged-in session MUST be invalidated via session_version bump
        stale_access = existing_session_client.get("/student/dashboard", follow_redirects=False)
        self.assertEqual(stale_access.status_code, 302)
        self.assertIn("/login", stale_access.headers["Location"])

        # Old password rejected, new password works
        bad_old = self.client.post("/login", data={"email": email, "password": old_pw})
        self.assertIn("Invalid university email or password.", bad_old.get_data(as_text=True))
        good_new = self.client.post("/login", data={"email": email, "password": new_pw}, follow_redirects=False)
        self.assertEqual(good_new.status_code, 302)

        # Expired token test
        self.client.post("/logout")
        self.client.post("/forgot-password", data={"email": email})
        exp_token = self.sent_resets[-1]["token"]
        expired_dt = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.store.get("password_resets").update_many(
            {"user_id": uid},
            {"$set": {"expires_at": expired_dt.isoformat(), "expires_at_dt": expired_dt}},
        )
        exp_resp = self.client.get(f"/reset-password/{exp_token}")
        self.assertIn("invalid, expired, or has already been used", exp_resp.get_data(as_text=True).lower())

    # ------------------------------------------------------------------
    # 4. Login Rate Limiting (429 responses without leaking internals)
    # ------------------------------------------------------------------
    def test_04_rate_limiting_triggers_429_safely(self):
        self._create_user("ratelimit@campusshield.edu", password="Timber!Meadow#5544")  # scan:allow reviewed test fixture

        # GET /login should not burn POST quota
        for _ in range(12):
            self.assertEqual(self.client.get("/login").status_code, 200)

        statuses = []
        for _ in range(8):
            r = self.client.post(
                "/login",
                data={"email": "ratelimit@campusshield.edu", "password": "WrongPassword!99"},
            )
            statuses.append(r.status_code)

        self.assertIn(429, statuses)
        # Ensure 429 page does not leak secrets or tracebacks
        last_429 = self.client.post(
            "/login",
            data={"email": "ratelimit@campusshield.edu", "password": "WrongPassword!99"},
        )
        self.assertEqual(last_429.status_code, 429)
        html = last_429.get_data(as_text=True)
        self.assertIn("Too many requests", html)
        self.assertNotIn("Traceback", html)
        self.assertNotIn("mongodb", html.lower())

    # ------------------------------------------------------------------
    # 5. Account Lockout & Progressive Throttling (Atomic + Non-Enumerating + Bounded)
    # ------------------------------------------------------------------
    def test_05_account_lockout_atomic_non_enumerating_and_expiry(self):
        from backend.services.auth_service import AuthService

        svc = AuthService()
        email = "lockout.user@campusshield.edu"
        pw = "Harbor!Summit#4422"
        uid = self._create_user(email, password=pw, student_id="STU-LCK-1")

        # Failures 1..4 do not lock yet; error identical to unknown email
        unknown_res = svc.authenticate("noone@campusshield.edu", pw, apply_delay=False)
        for _ in range(4):
            fail_res = svc.authenticate(email, "Wrong!Pass#123", apply_delay=False)
            self.assertFalse(fail_res["success"])
            self.assertEqual(fail_res["error"], unknown_res["error"])

        # Concurrent 5th+ failure burst triggers temporary lockout without raising errors
        def bad_attempt():
            svc.authenticate(email, "Wrong!Pass#123", apply_delay=False)

        threads = [threading.Thread(target=bad_attempt) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        locked_doc = self.store.get("users").find_one({"_id": ObjectId(uid)})
        self.assertIsNotNone(locked_doc["locked_until"])
        is_locked, lock_until = LockoutManager().is_locked(locked_doc)
        self.assertTrue(is_locked)
        # Bounded temporary lock <= 30 minutes (first lockout ~5 min)
        delta_mins = (lock_until - datetime.now(timezone.utc)).total_seconds() / 60.0
        self.assertGreater(delta_mins, 3.0)
        self.assertLessEqual(delta_mins, 30.1)

        # Even CORRECT password must fail with IDENTICAL non-enumerating error during lockout
        during_lock = svc.authenticate(email, pw, apply_delay=False)
        self.assertFalse(during_lock["success"])
        self.assertEqual(during_lock["error"], unknown_res["error"])

        # After temporary lock expires, valid login succeeds and resets counters
        self.store.get("users").update_one(
            {"_id": ObjectId(uid)},
            {"$set": {"locked_until": (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()}},
        )
        after_unlock = svc.authenticate(email, pw, apply_delay=False)
        self.assertTrue(after_unlock["success"])
        clean_doc = self.store.get("users").find_one({"_id": ObjectId(uid)})
        self.assertEqual(clean_doc["failed_login_attempts"], 0)
        self.assertEqual(clean_doc["lockout_count"], 0)
        self.assertIsNone(clean_doc["locked_until"])


if __name__ == "__main__":
    unittest.main()
