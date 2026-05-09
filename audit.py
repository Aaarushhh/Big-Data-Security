"""
audit.py — Audit Logging
"""
from datetime import datetime
from flask import request


def log_event(user: str, action: str, resource: str = None,
              status: str = 'SUCCESS', severity: str = 'INFO',
              details: str = None):
    """Write a security event to the AuditLog table."""
    try:
        from models import db, AuditLog
        ip = None
        try:
            ip = request.remote_addr
        except RuntimeError:
            pass

        entry = AuditLog(
            timestamp  = datetime.utcnow(),
            user       = user,
            action     = action,
            resource   = resource,
            ip_address = ip,
            status     = status,
            severity   = severity,
            details    = details,
        )
        db.session.add(entry)
        db.session.commit()
    except Exception as e:
        print(f"[AUDIT ERROR] {e}")
