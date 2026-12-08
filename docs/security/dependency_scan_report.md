# Dependency Vulnerability Scan

Date: 2026-12-08

## Tool

- `pip-audit 2.10.1` (installed in the project virtual environment only; not an
  application runtime dependency)
- Command: `python -m pip_audit -r requirements.txt --format json --output docs/security/pip_audit_report.json`

## Initial result

The first scan resolved `cryptography 45.0.7` (the newest release allowed by the
old `<46.0.0` ceiling) and reported 13 advisories (duplicated advisory ids)
against that single package, including `PYSEC-2026-2141`, `PYSEC-2026-35`,
`PYSEC-2026-36`, `PYSEC-2026-3552/3553/3554`, and `GHSA-537c-gmf6-5ccf`.

## Applied update

`requirements.txt` changed from:

```text
cryptography>=42.0.0,<46.0.0
```

to:

```text
cryptography>=51.0.1,<52.0.0
```

Justification: the audit tool listed fixed versions up to `50.0.0` for the
reported advisories; `51.0.1` is the current stable release and is within the
same major API surface used by CampusShield (`AESGCM`, `HKDF`, `PasswordHasher`
via argon2 remains separate). No application code change was required.

## Final result

```text
No known vulnerabilities found
```

- Exit status: `0`
- Dependencies audited: 28 direct/transitive entries resolved from
  `requirements.txt`
- Machine-readable report: `docs/security/pip_audit_report.json`

## Follow-up

Re-run `scripts/security/run_dependency_scan.ps1` in CI on every dependency
change and before each release. The JSON report is suitable for artifact
retention; do not commit environment-specific reports that contain local paths.
