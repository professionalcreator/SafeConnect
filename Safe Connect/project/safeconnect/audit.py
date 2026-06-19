from sqlalchemy.orm import Session
from database import SessionLocal
from models.audit import AuditLog

def log_audit(
    db: Session,
    endpoint: str,
    action: str,
    ip_address: str,
    method: str,
    user_id: int = None,
    username: str = None,
    threat_level: str = "NONE",
    threat_type: str = None,
    status_code: int = None,
    response_time: float = None,
    security_tag: str = "NORMAL"
):
    """Logs an action to the database. If db session is not provided, opens a new one."""
    own_session = False
    if db is None:
        db = SessionLocal()
        own_session = True
    
    try:
        audit_entry = AuditLog(
            user_id=user_id,
            username=username,
            endpoint=endpoint,
            action=action,
            ip_address=ip_address,
            method=method,
            threat_level=threat_level,
            threat_type=threat_type,
            status_code=status_code,
            response_time=response_time,
            security_tag=security_tag
        )
        db.add(audit_entry)
        db.commit()
        db.refresh(audit_entry)
        return audit_entry
    except Exception as e:
        print(f"Error logging to audit: {e}")
        db.rollback()
    finally:
        if own_session:
            db.close()
