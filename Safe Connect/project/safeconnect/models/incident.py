from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime
from database import Base

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String, unique=True, index=True, nullable=False)
    type = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    ip_address = Column(String, nullable=False)
    user_id = Column(Integer, nullable=True)
    username = Column(String, nullable=True)
    route = Column(String, nullable=False)
    payload = Column(String, nullable=True)
    status = Column(String, nullable=False)
    response_action = Column(String, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)
