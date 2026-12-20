"""Audit logging. Records who did what, when, to which target, without secrets or request bodies."""
import logging

from models import repository

log = logging.getLogger("netguard.audit")


def record(db_path: str, event: str, client: str | None, **detail) -> None:
    try:
        repository.write_audit(db_path, event, client, detail)
    except Exception:
        # Auditing must never break the request, but the failure must not be silent.
        log.exception("Failed to write audit event %s", event)
