from datetime import datetime
from sqlalchemy import Column, Float, Integer, String, DateTime
from database import Base

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, nullable=True)
    username = Column(String, nullable=True)
    endpoint = Column(String, nullable=False)
    action = Column(String, nullable=False)
    ip_address = Column(String, nullable=False)
    method = Column(String, nullable=False)
    threat_level = Column(String, default="NONE")  # NONE, LOW, MEDIUM, HIGH
    threat_type = Column(String, nullable=True)     # SPAM, BRUTE_FORCE, BOLA, SQL_INJECTION, RATE_LIMIT, SUSPICIOUS, MALWARE
    status_code = Column(Integer, nullable=True)
    response_time = Column(Float, nullable=True)
    security_tag = Column(String, default="NORMAL")
    timestamp = Column(DateTime, default=datetime.utcnow)
