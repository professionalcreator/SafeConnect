from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel
from schemas.user import UserResponse

class MessageCreate(BaseModel):
    content: str

class MessageSendRequest(BaseModel):
    receiver_id: int
    content: str

class MessageResponse(BaseModel):
    id: int
    conversation_id: int
    sender_id: int
    content: str
    is_read: Optional[bool] = False
    created_at: datetime

    class Config:
        from_attributes = True

class ConversationResponse(BaseModel):
    id: int
    user1: UserResponse
    user2: UserResponse
    last_message: Optional[MessageResponse] = None
    unread_count: Optional[int] = 0
    created_at: datetime

    class Config:
        from_attributes = True
