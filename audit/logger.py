"""
Audit and security event logging interface for CampusShield.

PHASE 1 STATUS:
    Not implemented. No persistent audit logging or security event emission
    is active in Phase 1.
"""

from typing import Optional


class AuditLogger:
    """Placeholder contract for future tamper-evident audit & security logging."""

    def log_action(
        self,
        actor_id: str,
        actor_role: str,
        action: str,
        target_resource: str,
        outcome: str = "Success",
    ) -> Optional[str]:
        """
        Record an administrative or workflow event (metadata only).

        IMPORTANT:
            Never log confidential complaint descriptions or sensitive PII.

        TODO (Phase 2):
            - Compute integrity hash via security.integrity.IntegrityManager.
            - Persist entry via database.repositories.AuditLogRepository.
        """
        return None

    def log_security_event(
        self,
        event_type: str,
        severity: str,
        source_component: str,
        summary: str,
        actor_reference: Optional[str] = None,
    ) -> Optional[str]:
        """
        Record a security-relevant anomaly or verification failure.

        TODO (Phase 2):
            - Persist entry via database.repositories.SecurityEventRepository.
        """
        return None
