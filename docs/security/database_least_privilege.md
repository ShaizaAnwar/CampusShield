# Database Least-Privilege Access

CampusShield connects to MongoDB Atlas through a single application connection
string (`MONGODB_URI`). The following controls keep the application account at
the minimum privilege needed and are documented here for deployment review.
No Atlas cluster was modified as part of this work.

## Application account

Use a dedicated database user, never an Atlas organization/owner account:

| Property | Required value |
|---|---|
| Authentication | SCRAM-SHA-256, unique strong password stored in a secret manager |
| Atlas role | `readWrite` on the `campusshield` database only |
| Other databases | No roles |
| Admin APIs | No `dbAdmin`, `clusterMonitor`, `atlasAdmin`, or `root` |
| Network access | TLS-only (`mongodb+srv`), IP access list limited to application egress ranges |

The application performs only document-level reads/writes and needs indexes
created by `DatabaseConnection.ensure_indexes()`. It does not create users,
databases, or cluster-level resources.

## Collections and required operations

| Collection | Operations |
|---|---|
| `users` | `find`, `insert`, `update` |
| `complaints` | `find`, `insert`, `update`, `aggregate` (`$match`/`$group` for workload counts) |
| `audit_logs` | `find`, `insert`, `aggregate` (Auditor dashboards) |
| `security_events` | `insert`, `find` (metadata-only security event mirror) |
| `password_resets` | `find`, `insert`, `update`, `delete` |
| `login_attempts` / limiter storage | `find`, `insert`, `update` |

No operation requires `dropDatabase`, `dropCollection`, `createUser`, or
`grantRole`.

## Audit/read-only segregation (recommended)

For regulated deployments, create a second Atlas user used only by reporting
jobs:

- `campusshield_auditor`: `read` on `campusshield.audit_logs` and
  `campusshield.security_events`, no write access.

The web application itself must not use this account; the Auditor role is a
UI-level read-only role backed by the application account.

## Verification checklist

1. Confirm the connection user's Atlas role is exactly `readWrite@campusshield`.
2. Confirm TLS is enforced and the connection string never appears in logs or
   source control (see `scripts/security/scan_secrets.py`).
3. Rotate the password through the secret manager, not in `.env` committed to
   Git.
4. Review Atlas audit logs for unexpected `createUser`/`drop` operations.
