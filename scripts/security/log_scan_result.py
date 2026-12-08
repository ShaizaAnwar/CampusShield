"""Emit a structured security event for a scan failure (metadata only).

Usage:
    python scripts/security/log_scan_result.py DEPENDENCY_SCAN_FAILED \
        --summary "Dependency audit reported vulnerabilities."
"""

import argparse
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from security.events import security_logger  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Record a scan failure event.")
    parser.add_argument("event_type")
    parser.add_argument(
        "--summary", default="A security scan reported a failure."
    )
    parser.add_argument("--severity", default="ERROR")
    args = parser.parse_args(argv)
    security_logger.log(
        args.event_type,
        severity=args.severity,
        component="security.scan",
        summary=args.summary,
        outcome="failed",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
