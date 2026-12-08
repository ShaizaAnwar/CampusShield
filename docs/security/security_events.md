# Structured Security Event Logging

Security events are emitted by `security/events.py`.

## Event format

Each event is a single JSON line written to `SECURITY_EVENT_LOG_PATH`
(default `logs/security_events.log`, `0600` permissions where supported):

```json
{"event_id":"...","event_type":"ACCESS_DENIED","severity":"WARNING",
 "source_component":"security.authorization","summary":"...",
 "timestamp":"2026-01-01T00:00:00.000000Z","actor_reference":"...",
 "outcome":"denied","prev_hash":"...","key_id":"1","event_hash":"..."}
```

Event types include: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGOUT`, `MFA_SUCCESS`,
`MFA_FAILED`, `PASSWORD_RESET_REQUESTED`, `PASSWORD_RESET_COMPLETED`,
`ACCOUNT_LOCKED`, `RATE_LIMIT_TRIGGERED`, `ACCESS_DENIED`, `CSRF_REJECTED`,
`INPUT_REJECTED`, `MALFORMED_REQUEST`, `OVERSIZED_REQUEST`,
`METHOD_NOT_ALLOWED`, `NOT_FOUND`, `UNHANDLED_ERROR`, `DATABASE_UNAVAILABLE`,
`INTEGRITY_FAILURE`, `DECRYPTION_FAILURE`, `ENCRYPTION_FAILURE`,
`CRYPTO_CONFIG_ERROR`, `KEY_VALIDATION_FAILURE`, `BACKUP_CREATED`,
`BACKUP_RESTORED`, `BACKUP_REJECTED`, `SECRET_SCAN_FAILED`,
`DEPENDENCY_SCAN_FAILED`, `SECURITY_CONFIG_WARNING`, `SUSPICIOUS_INPUT`,
`TAMPER_DETECTED`.

Severities are restricted to `INFO`, `WARNING`, `ERROR`, and `CRITICAL`.

## Data handling

- **No secrets:** password/token/cookie/OTP/authorization patterns, JWTs, email
  addresses, and phone numbers are redacted before writing.
- **No log injection:** CR/LF, tabs, and other control characters are replaced
  with spaces, and events are JSON-encoded one per line.
- **Metadata-only database mirror:** the optional `security_events` collection
  stores event id/type/severity/component/timestamp/outcome/actor reference and
  hash chain values. Free-text summaries never reach the database, so the
  Auditor view remains metadata-only.
- **Restricted access:** the file is created under a restricted directory and
  should be readable only by the service account and log shipping agent.

## Tamper resistance

Every event includes `prev_hash` (the previous event's HMAC) and `event_hash`
(HMAC-SHA256 over the canonical event with the integrity key). Use
`SecurityEventLogger.verify_chain()` to detect deletion, reordering, or
modification. The hash chain is not a replacement for immutable/WORM storage;
ship logs to an append-only system for strong non-repudiation.

The chain assumes a single writer per file (one application role/process owner).
If several processes must append concurrently, write each process to its own
file (or use a log shipper) rather than sharing one chain. Key changes also
start a new verification segment; retain the old key until the old segment is
archived.

`scripts/security/scan_secrets.py` emits `SECRET_SCAN_FAILED` and
`scripts/security/run_dependency_scan.ps1` emits `DEPENDENCY_SCAN_FAILED` via
`scripts/security/log_scan_result.py` when a scan fails. These events contain
counts only, never matched values or package paths.

## Operational use

- Alert on `CRITICAL` severity (`INTEGRITY_FAILURE`, `TAMPER_DETECTED`).
- Alert on spikes in `LOGIN_FAILED`, `ACCESS_DENIED`, `CSRF_REJECTED`, and
  `RATE_LIMIT_TRIGGERED`.
- Retain logs according to institutional policy and rotate them with the
  platform log rotation mechanism.
