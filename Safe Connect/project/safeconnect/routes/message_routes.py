import uuid
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from database import get_db
from middleware.security import get_current_user
from models.user import User
from models.message import Conversation, Message, BlockedUser
from schemas.chat import MessageCreate, MessageSendRequest, MessageResponse, ConversationResponse
from services.chat_service import ChatService
from threat_engine import ThreatEngine
from audit import log_audit

router = APIRouter(prefix="/api/messages", tags=["messages"])

@router.get("/conversations", response_model=List[ConversationResponse])
def list_conversations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    convs = ChatService.get_conversations_for_user(db, current_user.id)
    result = []
    for conv in convs:
        peer = ChatService.get_conversation_peer(conv, current_user.id)
        last_msg = db.query(Message).filter(Message.conversation_id == conv.id).order_by(Message.created_at.desc()).first()
        conv.user1 = conv.user1 or db.query(User).filter(User.id == conv.user1_id).first()
        conv.user2 = conv.user2 or db.query(User).filter(User.id == conv.user2_id).first()
        conv.last_message = last_msg
        conv.unread_count = ChatService.count_unread_messages(db, conv, current_user.id)
        result.append(conv)
    return result

@router.post("/send", response_model=MessageResponse)
def send_message(
    payload: MessageSendRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    receiver_id = payload.receiver_id
    content = payload.content.strip()
    client_ip = request.client.host if request.client else "127.0.0.1"

    if not receiver_id or not content:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Receiver and content are required")

    if receiver_id == current_user.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot send message to yourself")

    receiver = db.query(User).filter(User.id == receiver_id).first()
    if not receiver:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Receiver not found")

    if ChatService.is_user_blocked(db, current_user.id, receiver_id) or ChatService.is_user_blocked(db, receiver_id, current_user.id):
        log_audit(
            db=db,
            endpoint=request.url.path,
            action=f"Message blocked due to user block relationship between {current_user.username} and {receiver.username}",
            ip_address=client_ip,
            method=request.method,
            user_id=current_user.id,
            username=current_user.username,
            threat_level="MEDIUM",
            threat_type="RATE_LIMIT",
            status_code=403,
            security_tag="BLOCKED"
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Message blocked by user preferences")

    if ThreatEngine.check_message_content(current_user.id, current_user.username, client_ip, content, db):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Suspicious message content detected and quarantined.")

    if ThreatEngine.check_messaging_limit(current_user.id, current_user.username, client_ip, db):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many messages in a short time")

    conv = ChatService.get_or_create_conversation(db, current_user.id, receiver_id)
    new_msg = Message(conversation_id=conv.id, sender_id=current_user.id, content=content)
    db.add(new_msg)
    db.commit()
    db.refresh(new_msg)

    log_audit(
        db=db,
        endpoint=request.url.path,
        action=f"Sent private message to @{receiver.username}",
        ip_address=client_ip,
        method=request.method,
        user_id=current_user.id,
        username=current_user.username,
        threat_level="NONE",
        threat_type=None,
        status_code=201,
        security_tag="NORMAL"
    )
    return new_msg

@router.get("/{conversation_id}", response_model=list[MessageResponse])
def get_message_thread(
    conversation_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    conv = db.query(Conversation).filter(Conversation.id == conversation_id).first()
    if not conv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found")

    if conv.user1_id != current_user.id and conv.user2_id != current_user.id:
        ThreatEngine.report_bola_violation(
            user_id=current_user.id,
            username=current_user.username,
            endpoint=request.url.path,
            ip_address=client_ip,
            method=request.method,
            db=db
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Unauthorized conversation access")

    messages = db.query(Message).filter(Message.conversation_id == conv.id).order_by(Message.created_at.asc()).all()
    ChatService.mark_messages_read(db, conv, current_user.id)
    return messages

@router.delete("/{message_id}")
def delete_message(
    message_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    msg = db.query(Message).filter(Message.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Message not found")
    if msg.sender_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only sender may delete this message")

    db.delete(msg)
    db.commit()
    log_audit(
        db=db,
        endpoint=request.url.path,
        action=f"Deleted message {message_id} from conversation {msg.conversation_id}",
        ip_address=client_ip,
        method=request.method,
        user_id=current_user.id,
        username=current_user.username,
        threat_level="NONE",
        threat_type=None,
        status_code=200,
        security_tag="NORMAL"
    )
    return {"detail": "Message deleted"}

@router.post("/block/{blocked_id}")
def block_user(
    blocked_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if blocked_id == current_user.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot block yourself")
    existing = db.query(BlockedUser).filter(
        BlockedUser.user_id == current_user.id,
        BlockedUser.blocked_id == blocked_id
    ).first()
    if existing:
        return {"detail": "User already blocked"}
    block = BlockedUser(user_id=current_user.id, blocked_id=blocked_id)
    db.add(block)
    db.commit()
    return {"detail": "User blocked"}
