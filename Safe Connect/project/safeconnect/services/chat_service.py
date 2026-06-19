from datetime import datetime
from sqlalchemy.orm import Session
from models.message import Conversation, Message, BlockedUser
from models.user import User
from threat_engine import ThreatEngine

class ChatService:
    @staticmethod
    def get_or_create_conversation(db: Session, user_id: int, other_user_id: int) -> Conversation:
        if user_id == other_user_id:
            raise ValueError("Cannot create self conversation")

        conv = db.query(Conversation).filter(
            ((Conversation.user1_id == user_id) & (Conversation.user2_id == other_user_id)) |
            ((Conversation.user1_id == other_user_id) & (Conversation.user2_id == user_id))
        ).first()

        if conv:
            return conv

        ordered_user1_id = min(user_id, other_user_id)
        ordered_user2_id = max(user_id, other_user_id)
        conv = Conversation(user1_id=ordered_user1_id, user2_id=ordered_user2_id)
        db.add(conv)
        db.commit()
        db.refresh(conv)
        return conv

    @staticmethod
    def get_conversations_for_user(db: Session, user_id: int):
        convs = db.query(Conversation).filter(
            (Conversation.user1_id == user_id) | (Conversation.user2_id == user_id)
        ).all()
        return convs

    @staticmethod
    def get_conversation_peer(conv: Conversation, user_id: int) -> User:
        if conv.user1_id == user_id:
            return conv.user2
        return conv.user1

    @staticmethod
    def is_user_blocked(db: Session, sender_id: int, receiver_id: int) -> bool:
        return db.query(BlockedUser).filter(
            (BlockedUser.user_id == sender_id) & (BlockedUser.blocked_id == receiver_id)
        ).first() is not None

    @staticmethod
    def mark_conversation_read(db: Session, conv: Conversation, user_id: int):
        now = datetime.utcnow()
        if conv.user1_id == user_id:
            conv.last_read_user1 = now
        elif conv.user2_id == user_id:
            conv.last_read_user2 = now
        db.commit()
        db.refresh(conv)

    @staticmethod
    def count_unread_messages(db: Session, conv: Conversation, user_id: int) -> int:
        if conv.user1_id == user_id:
            last_read = conv.last_read_user1
        else:
            last_read = conv.last_read_user2

        query = db.query(Message).filter(Message.conversation_id == conv.id)
        if last_read:
            query = query.filter(Message.created_at > last_read, Message.sender_id != user_id)
        else:
            query = query.filter(Message.sender_id != user_id)
        return query.count()

    @staticmethod
    def mark_messages_read(db: Session, conv: Conversation, user_id: int):
        messages = db.query(Message).filter(
            Message.conversation_id == conv.id,
            Message.sender_id != user_id,
            Message.is_read == False
        ).all()
        for m in messages:
            m.is_read = True
        ChatService.mark_conversation_read(db, conv, user_id)
        db.commit()
