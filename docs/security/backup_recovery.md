# Encrypted Backup and Recovery

The backup workflow lives in `security/backup.py` and is intended for exported
compliance data or dummy validation data. It never connects to MongoDB Atlas.

## Backup contents

A backup file (`.csbackup`) is a JSON envelope containing:

- a signed manifest (`format`, `version`, `backup_id`, `created_at`,
  `record_count`, `label`);
- an AES-256-GCM payload whose AAD is `backup:<backup_id>`;
- an HMAC-SHA256 envelope over the manifest and payload, bound to the same
  backup id.

Free-text record values are inside the encrypted payload; the envelope stores
only metadata and ciphertext.

## Create

```python
from security.backup import BackupManager

result = BackupManager().create_backup(dummy_records, label="validation")
print(result["path"], result["manifest"]["record_count"])
```

Files are written with restricted permissions (`0600` where supported) to
`BACKUP_DIR`. The directory is created/limited to `0700` when possible.

## Verify and restore

```python
from security.backup import BackupManager

manager = BackupManager()
manifest = manager.verify_backup(path)          # integrity only
restored = manager.restore_backup(path, confirmation=manifest["backup_id"])
```

Safety rules:

- paths outside `BACKUP_DIR` are rejected;
- tampered files fail HMAC/GCM verification and raise `BackupError`;
- corrupt JSON, unsupported versions, or record-count mismatches are rejected;
- restore requires the exact `backup_id` as explicit confirmation;
- restore returns records in memory only and never writes to a database.

## Tested scope

Automated tests create, verify, corrupt, and restore backups using isolated
dummy records in a temporary directory. No production data or Atlas backup was
read, exported, restored, or modified.
