"""Scan working-tree files (tracked and untracked, excluding ignored paths) for
committed secrets.

Usage:
    python scripts/security/scan_secrets.py [--json]

Only file paths and finding categories are printed. Matched secret values are
never emitted. Exit code is non-zero when a finding or a tracked ``.env`` file
is detected. Lines containing ``scan:allow`` are skipped for reviewed test
fixtures; use the marker sparingly and never on a real credential.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from typing import Dict, Iterable, List

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    "backups",
    "logs",
}
SKIP_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".woff",
    ".woff2",
    ".ttf",
    ".pyc",
    ".csbackup",
}
SKIP_FILES = {".env.example"}

RULES = (
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "mongo_uri_with_credentials",
        re.compile(r"mongodb(?:\+srv)?://[^:\s/]+:[^@\s]+@", re.IGNORECASE),
    ),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    (
        "hardcoded_credential",
        re.compile(
            r"(?i)\b(secret_key|api_key|apikey|password|passwd|auth_token|access_token)\b"
            r"\s*[:=]\s*[\"']([^\"']{12,})[\"']"
        ),
    ),
)

PLACEHOLDERS = (
    "replace",
    "example",
    "placeholder",
    "your-",
    "changeme",
    "dummy",
    "test",
    "isolated",
    "campusshield-local",
    "redacted",
    "<",
)


def _looks_like_placeholder(line: str) -> bool:
    lowered = line.lower()
    return any(token in lowered for token in PLACEHOLDERS)


def scan_text(text: str) -> List[str]:
    """Return rule names matched in ``text`` (never the matched value)."""
    findings: List[str] = []
    for line in text.splitlines():
        if "scan:allow" in line:
            continue
        for name, pattern in RULES:
            match = pattern.search(line)
            if not match:
                continue
            if "<" in match.group(0) or "[REDACTED]" in line:
                continue
            if name == "hardcoded_credential" and _looks_like_placeholder(line):
                continue
            findings.append(name)
    return sorted(set(findings))


def scan_file(path: str) -> List[str]:
    try:
        if os.path.getsize(path) > 2 * 1024 * 1024:
            return []
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return scan_text(handle.read())
    except OSError:
        return []


def _git_file_list(extra_args: List[str]) -> List[str]:
    result = subprocess.run(
        ["git", "-C", REPO_ROOT, "ls-files", "-z", *extra_args],
        capture_output=True,
        check=True,
    )
    return [item for item in result.stdout.decode("utf-8").split("\0") if item]


def _tracked_files() -> List[str]:
    """Return tracked files plus untracked, non-ignored working-tree files.

    New files are scanned before they are committed, while ignored runtime
    artifacts (``.env``, logs, backups, virtualenv) stay out of scope.
    """
    try:
        files = _git_file_list([])
        files.extend(_git_file_list(["--others", "--exclude-standard"]))
        seen = set()
        ordered = []
        for item in files:
            if item not in seen:
                seen.add(item)
                ordered.append(item)
        return ordered
    except (OSError, subprocess.CalledProcessError):
        files: List[str] = []
        for root, dirs, names in os.walk(REPO_ROOT):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in names:
                files.append(os.path.relpath(os.path.join(root, name), REPO_ROOT))
        return files


def scan_repository() -> Dict:
    tracked = _tracked_files()
    findings = []
    tracked_env = [path for path in tracked if os.path.basename(path) == ".env"]
    for relative in tracked:
        normalized = relative.replace("\\", "/")
        base = os.path.basename(normalized)
        if base in SKIP_FILES:
            continue
        if any(part in SKIP_DIRS for part in normalized.split("/")):
            continue
        if os.path.splitext(base)[1].lower() in SKIP_EXTENSIONS:
            continue
        absolute = os.path.join(REPO_ROOT, relative)
        for rule in scan_file(absolute):
            findings.append({"file": normalized, "rule": rule})
    return {
        "tracked_files": len(tracked),
        "tracked_env_files": tracked_env,
        "findings": findings,
        "ok": not findings and not tracked_env,
    }


def main(argv: Iterable[str] = None) -> int:
    parser = argparse.ArgumentParser(description="Scan tracked files for secrets.")
    parser.add_argument("--json", action="store_true", help="Emit a JSON report.")
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = scan_repository()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Working-tree files scanned: {report['tracked_files']}")
        if report["tracked_env_files"]:
            print("ERROR: .env is tracked by git: " + ", ".join(report["tracked_env_files"]))
        for finding in report["findings"]:
            print(f"FINDING: {finding['file']} [{finding['rule']}]")
        print("Secret scan:", "PASS" if report["ok"] else "FAIL")
    if not report["ok"]:
        _emit_scan_failed(report)
    return 0 if report["ok"] else 1


def _emit_scan_failed(report: Dict) -> None:
    """Record a metadata-only failure event without exposing matched values."""
    try:
        if REPO_ROOT not in sys.path:
            sys.path.insert(0, REPO_ROOT)
        from security.events import security_logger

        security_logger.log(
            "SECRET_SCAN_FAILED",
            severity="ERROR",
            component="security.scan",
            summary=(
                f"Secret scan failed with {len(report['findings'])} finding(s) and "
                f"{len(report['tracked_env_files'])} tracked environment file(s)."
            ),
            outcome="failed",
        )
    except Exception:
        pass


if __name__ == "__main__":
    sys.exit(main())
