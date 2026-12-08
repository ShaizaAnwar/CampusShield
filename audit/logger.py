"""Audit and security event logging interface for CampusShield.

Administrative/workflow history is stored in ``audit_logs`` through the existing
:class:`backend.services.audit_service.AuditService`. Security-relevant events
use the structured, redacted, hash-chained :mod:`security.events` logger.
"""

from typing import Optional

from security.events import security_logger


class AuditLogger:
    """Metadata-only audit history plus structured security event emission."""

    def log_action(
        self,
        actor_id: str,
        actor_role: str,
        action: str,
        target_resource: str,
        outcome: str = "Success",
    ) -> Optional[str]:
        """Record an administrative or workflow event (metadata only).

        Confidential complaint descriptions and PII must never be passed here.
        """
        try:
            from backend.services.audit_service import AuditService

            AuditService().record_activity(
                user_id=actor_id,
                user_name=actor_role,
                user_role=actor_role,
                action=action,
                related_record_id=target_resource,
                details=outcome,
            )
        except Exception:
            return None
        return security_logger.log(
            action,
            severity="INFO" if outcome.lower() in ("success", "ok") else "WARNING",
            component="audit",
            summary=f"{action} on {target_resource}",
            actor_reference=actor_id,
            outcome=outcome,
        )

    def log_security_event(
        self,
        event_type: str,
        severity: str,
        source_component: str,
        summary: str,
        actor_reference: Optional[str] = None,
    ) -> Optional[str]:
        """Record a security-relevant anomaly or verification failure."""
        return security_logger.log(
            event_type,
            severity=severity,
            component=source_component,
            summary=summary,
            actor_reference=actor_reference or "",
        )
