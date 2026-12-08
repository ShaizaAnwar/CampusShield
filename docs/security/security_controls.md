# CampusShield Security Control Map (25 mechanisms)

This map ties each security mechanism to its implementation and automated
verification. Sections 1–3 were delivered earlier; Sections 4–5 are documented
here.

| # | Mechanism | Implementation | Verification |
|---|---|---|---|
| 1 | Argon2id password hashing | `security/passwords.py` | `tests/test_security_auth.py` |
| 2 | Password policy | `security/passwords.py` | `tests/test_security_auth.py` |
| 3 | TOTP MFA | `security/mfa.py` | `tests/test_security_auth.py` |
| 4 | MFA secret encryption | `security/encryption.py` | `tests/test_security_auth.py` |
| 5 | Single-use recovery codes | `security/mfa.py` | `tests/test_security_auth.py` |
| 6 | Secure password reset | `backend/services/password_reset_service.py` | `tests/test_security_auth.py` |
| 7 | Rate limiting | `security/rate_limit.py` | `tests/test_security_auth.py` |
| 8 | Account lockout | `security/lockout.py`, `backend/services/auth_service.py` | `tests/test_security_auth.py` |
| 9 | CSRF protection | `security/csrf.py` | `tests/test_web_security.py` |
| 10 | XSS/CSP/headers | `security/headers.py` | `tests/test_web_security.py` |
| 11 | RBAC | `security/authorization.py` | `tests/test_section3_security.py` |
| 12 | Ownership/assignment guards | `security/authorization.py` | `tests/test_section3_security.py` |
| 13 | Confidential-field masking | `security/authorization.py` | `tests/test_section3_security.py` |
| 14 | Session hardening | `security/sessions.py` | `tests/test_security_auth.py` |
| 15 | Input validation / query safety | `backend/utils/validation.py` | `tests/test_section3_security.py` |
| 16 | AES-256-GCM data encryption | `security/encryption.py`, `security/field_crypto.py` | `tests/test_section4_security.py` |
| 17 | Least-privilege DB access | `docs/security/database_least_privilege.md` | `tests/test_section4_security.py` |
| 18 | HMAC-SHA256 integrity | `security/integrity.py` | `tests/test_section4_security.py` |
| 19 | Encrypted backup/recovery | `security/backup.py` | `tests/test_section4_security.py` |
| 20 | Key management/versioning | `security/key_management.py` | `tests/test_section4_security.py` |
| 21 | HTTPS/TLS preparation | `security/https.py`, `security/headers.py` | `tests/test_section5_security.py` |
| 22 | Structured security logging | `security/events.py` | `tests/test_section5_security.py` |
| 23 | Dependency vulnerability scanning | `scripts/security/run_dependency_scan.ps1` | `docs/security/dependency_scan_report.md` |
| 24 | Secrets management/scanning | `.gitignore`, `.env.example`, `scripts/security/scan_secrets.py` | `tests/test_section5_security.py` |
| 25 | Dedicated consolidated security suite | `tests/test_section4_security.py`, `tests/test_section5_security.py` | full `unittest` discovery |
