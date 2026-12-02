"""User account status rules and validation helpers."""

from typing import List, Tuple

ACCOUNT_STATUSES: List[str] = ["Active", "Inactive"]


def validate_status_change(new_status: str) -> Tuple[bool, str]:
    """Ensure account status transitions use supported values."""
    if new_status not in ACCOUNT_STATUSES:
        return False, "Account status must be either Active or Inactive."
    return True, ""
