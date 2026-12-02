"""
Data integrity verification interface for CampusShield.

PHASE 1 STATUS:
    Not implemented. Placeholder only for Phase 2 HMAC-SHA256 verification.
"""


class IntegrityManager:
    """Placeholder contract for future HMAC-SHA256 tamper detection."""

    def compute_hmac(self, payload: dict) -> str:
        """
        Compute an HMAC-SHA256 digest over canonicalized complaint/audit fields.

        TODO (Phase 2):
            - Canonicalize fields deterministically (sorted JSON).
            - Compute hmac.new(key, canonical_bytes, hashlib.sha256).hexdigest().
        """
        return ""

    def verify_hmac(self, payload: dict, expected_digest: str) -> bool:
        """
        Verify record integrity using constant-time HMAC comparison.

        TODO (Phase 2):
            - Recompute digest and compare with hmac.compare_digest().
            - Emit a high-severity security event if verification fails.
        """
        return True
