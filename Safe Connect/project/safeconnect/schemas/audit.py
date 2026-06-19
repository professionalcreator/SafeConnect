from datetime import datetime
from typing import Optional
from pydantic import BaseModel

class AuditLogResponse(BaseModel):
    id: int
    user_id: Optional[int] = None
    username: Optional[str] = None
    endpoint: str
    action: str
    ip_address: str
    method: str
    threat_level: str
    threat_type: Optional[str] = None
    status_code: Optional[int] = None
    response_time: Optional[float] = None
    security_tag: str
    timestamp: datetime

    class Config:
        from_attributes = True
