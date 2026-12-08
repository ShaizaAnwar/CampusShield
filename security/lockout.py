"""Account lockout and progressive throttling policy helpers."""

from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from config import Config


def parse_utc_datetime(value) -> Optional[datetime]:
    """Parse an ISO timestamp string or naive/aware datetime into UTC."""
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        clean = value.strip()
        if clean.endswith(" UTC"):
            clean = clean[:-4]
        try:
            dt = datetime.fromisoformat(clean)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


class LockoutManager:
    """Computes temporary lockout durations and checks lock expiration."""

    def __init__(
        self,
        max_attempts: int = None,
        base_minutes: int = None,
        max_minutes: int = None,
    ):
        self.max_attempts = (
            max_attempts if max_attempts is not None else Config.LOCKOUT_MAX_ATTEMPTS
        )
        self.base_minutes = (
            base_minutes if base_minutes is not None else Config.LOCKOUT_BASE_MINUTES
        )
        self.max_minutes = (
            max_minutes if max_minutes is not None else Config.LOCKOUT_MAX_MINUTES
        )

    def is_locked(
        self, user_doc: dict, now: Optional[datetime] = None
    ) -> Tuple[bool, Optional[datetime]]:
        """Check whether an account is currently within a temporary lockout window."""
        current = now or datetime.now(timezone.utc)
        locked_until = parse_utc_datetime(user_doc.get("locked_until"))
        if locked_until and current < locked_until:
            return True, locked_until
        return False, None

    def compute_lockout_until(
        self, lockout_count: int, now: Optional[datetime] = None
    ) -> datetime:
        """Compute bounded progressive temporary lockout expiration."""
        current = now or datetime.now(timezone.utc)
        exponent = max(0, min(lockout_count - 1, 3))
        minutes = min(self.base_minutes * (2**exponent), self.max_minutes)
        return current + timedelta(minutes=minutes)

    @staticmethod
    def get_progressive_delay_seconds(failed_attempts: int) -> float:
        """Return a mild progressive delay (seconds) for repeated failures prior to lockout."""
        if failed_attempts >= 4:
            return 0.75
        if failed_attempts == 3:
            return 0.35
        return 0.0
