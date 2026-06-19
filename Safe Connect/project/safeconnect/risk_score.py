from datetime import datetime, timedelta
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from models.audit import AuditLog

def calculate_ip_risk(db: Session, ip_address: str) -> int:
    """
    Calculates a risk score from 0 to 100 for a given IP address
    based on security events logged in the last 15 minutes.
    - Low threat log: +10 risk points
    - Medium threat log: +25 risk points
    - High threat log: +50 risk points
    """
    fifteen_mins_ago = datetime.utcnow() - timedelta(minutes=15)
    
    logs = db.query(AuditLog).filter(
        AuditLog.ip_address == ip_address,
        AuditLog.timestamp >= fifteen_mins_ago
    ).all()
    
    score = 0
    for log in logs:
        if log.threat_level == "LOW":
            score += 10
        elif log.threat_level == "MEDIUM":
            score += 25
        elif log.threat_level == "HIGH":
            score += 50
            
    return min(score, 100)

def calculate_user_risk(db: Session, username: str) -> int:
    """
    Calculates a risk score from 0 to 100 for a specific user
    based on security events logged in the last 15 minutes.
    - Low threat log: +10 risk points
    - Medium threat log: +25 risk points
    - High threat log: +50 risk points
    """
    fifteen_mins_ago = datetime.utcnow() - timedelta(minutes=15)
    
    logs = db.query(AuditLog).filter(
        AuditLog.username == username,
        AuditLog.timestamp >= fifteen_mins_ago
    ).all()
    
    score = 0
    for log in logs:
        if log.threat_level == "LOW":
            score += 10
        elif log.threat_level == "MEDIUM":
            score += 25
        elif log.threat_level == "HIGH":
            score += 50
            
    return min(score, 100)
