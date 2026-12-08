"""MongoDB repository for single-use, time-limited password reset token hashes."""

from datetime import datetime, timezone
from typing import Optional

from pymongo import ReturnDocument

from backend.utils.validation import safe_query_text
from database.connection import db_manager
from database.models.user_model import utc_now_iso


class PasswordResetRepository:
    """Stores and atomically consumes hashed password reset tokens in `password_resets`."""

    COLLECTION = "password_resets"

    def _col(self):
        return db_manager.get_collection(self.COLLECTION)

    def create_token(
        self, user_id: str, token_hash: str, expires_at: datetime
    ) -> str:
        """Store a new hashed reset token with UTC expiration."""
        exp_utc = (
            expires_at
            if expires_at.tzinfo
            else expires_at.replace(tzinfo=timezone.utc)
        )
        doc = {
            "user_id": user_id,
            "token_hash": token_hash,
            "used": False,
            "used_at": None,
            "created_at": utc_now_iso(),
            "expires_at": exp_utc.isoformat(),
            "expires_at_dt": exp_utc,
        }
        res = self._col().insert_one(doc)
        return str(res.inserted_id)

    def find_valid_token(self, token_hash: str) -> Optional[dict]:
        """Check whether a hashed reset token exists, is unused, and has not expired."""
        token_key = safe_query_text(token_hash, 128)
        if not token_key:
            return None
        now_iso = datetime.now(timezone.utc).isoformat()
        return self._col().find_one(
            {
                "token_hash": token_key,
                "used": False,
                "expires_at": {"$gt": now_iso},
            }
        )

    def consume_token_atomic(self, token_hash: str) -> Optional[dict]:
        """Atomically mark a valid unused token as consumed (prevents replay)."""
        token_key = safe_query_text(token_hash, 128)
        if not token_key:
            return None
        now_iso = datetime.now(timezone.utc).isoformat()
        return self._col().find_one_and_update(
            {
                "token_hash": token_key,
                "used": False,
                "expires_at": {"$gt": now_iso},
            },
            {"$set": {"used": True, "used_at": utc_now_iso()}},
            return_document=ReturnDocument.AFTER,
        )

    def invalidate_user_tokens(self, user_id: str) -> int:
        """Invalidate any remaining unused reset tokens for a user."""
        user_key = safe_query_text(user_id, 64)
        if not user_key:
            return 0
        result = self._col().update_many(
            {"user_id": user_key, "used": False},
            {"$set": {"used": True, "used_at": utc_now_iso()}},
        )
        return result.modified_count
