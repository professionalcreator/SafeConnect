from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel
from schemas.user import UserResponse

class PostCreate(BaseModel):
    content: str
    image_url: Optional[str] = None

class CommentCreate(BaseModel):
    content: str

class CommentResponse(BaseModel):
    id: int
    user_id: int
    post_id: int
    content: str
    created_at: datetime
    user: UserResponse

    class Config:
        from_attributes = True

class PostResponse(BaseModel):
    id: int
    user_id: int
    content: str
    image_url: Optional[str] = None
    created_at: datetime
    author: UserResponse
    likes_count: int
    comments: List[CommentResponse] = []
    is_liked: bool = False

    class Config:
        from_attributes = True

class StoryCreate(BaseModel):
    media_url: Optional[str] = None

class StoryResponse(BaseModel):
    id: int
    user_id: int
    media_url: Optional[str] = None
    created_at: datetime
    expires_at: datetime
    user: UserResponse

    class Config:
        from_attributes = True
