# Encryption and Integrity Key Management

CampusShield uses three independent 32-byte keys. Reusing a key for two purposes
is rejected at startup in production.

| Purpose | Environment variable | Key id variable | Protects |
|---|---|---|---|
| Complaint data | `DATA_ENCRYPTION_KEY` | `DATA_ENCRYPTION_KEY_ID` | AES-256-GCM envelopes for confidential complaint text and backups |
| MFA secrets | `MFA_ENCRYPTION_KEY` | `MFA_ENCRYPTION_KEY_ID` | AES-256-GCM envelopes for TOTP secrets |
| Record integrity | `INTEGRITY_KEY` | `INTEGRITY_KEY_ID` | HMAC-SHA256 digests for complaint records, audit/security event chains, backups |

## Provisioning

Keys are read only from environment variables (`.env` locally, or a secret
manager / platform secret store in deployment). Generate each key separately:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Store keys as 64 hex characters or base64 of exactly 32 bytes. Never commit
`.env`, print keys in logs, or place them in templates.

## Startup validation

`security.key_management.validate_crypto_configuration()` runs inside
`create_app()` and checks that:

1. every key resolves to exactly 32 bytes;
2. the three keys are distinct;
3. a key id is present for versioned payloads.

Behaviour:

- **Production** (`DEBUG=False`, `TESTING=False`, or `ENFORCE_CRYPTO_CONFIG=True`):
  missing or invalid keys raise `CryptoConfigurationError` and the process
  fails closed before serving requests.
- **Local development/test**: a deterministic HKDF derivation from `SECRET_KEY`
  is used with a warning. There is no random per-restart key generation, so
  locally encrypted data remains readable across restarts.

Set `ENFORCE_CRYPTO_CONFIG=False` only for a deliberate local exception.

## Key versioning and rotation

Stored payloads include `v` (format version) and `kid` (key id). The current
code does **not** rotate keys automatically. A future controlled rotation can:

1. add a new key under a new `*_KEY_ID` with the new material;
2. keep the old key available for decrypting existing records;
3. re-encrypt records in a maintenance job;
4. remove the old key only after verification.

Never rotate keys by overwriting the only copy; that permanently destroys
access to existing ciphertext.
