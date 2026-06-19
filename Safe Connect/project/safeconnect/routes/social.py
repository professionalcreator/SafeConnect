import sys
import os
# Ensure project root is in python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from datetime import datetime
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from database import get_db
from models.user import User, FollowRequest, Follower
from models.post import Post, Story, Like, Comment
from models.message import Conversation, Message
from schemas.user import UserResponse, UserProfileUpdate, FollowRequestResponse
from schemas.post import PostCreate, PostResponse, StoryCreate, StoryResponse, CommentCreate, CommentResponse
from schemas.chat import MessageCreate, MessageResponse, ConversationResponse
from middleware.security import get_current_user
from services.chat_service import ChatService
from threat_engine import ThreatEngine

router = APIRouter(prefix="/api/social", tags=["social"])

# FRIENDSHIP HELPER
def are_friends(db: Session, user_a_id: int, user_b_id: int) -> bool:
    """
    Two users are friends if there is an ACCEPTED follow request between them
    (either A follows B and accepted, or B follows A and accepted).
    """
    if user_a_id == user_b_id:
        return True
    
    # Check if A follows B (ACCEPTED)
    follow_ab = db.query(Follower).filter(
        Follower.follower_id == user_a_id,
        Follower.followed_id == user_b_id
    ).first()
    
    # Check if B follows A (ACCEPTED)
    follow_ba = db.query(Follower).filter(
        Follower.follower_id == user_b_id,
        Follower.followed_id == user_a_id
    ).first()
    
    return follow_ab is not None or follow_ba is not None

# PROFILE ROUTES
@router.get("/profile/me", response_model=UserResponse)
def get_my_profile(current_user: User = Depends(get_current_user)):
    return current_user

@router.put("/profile/update", response_model=UserResponse)
def update_profile(
    profile_data: UserProfileUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if profile_data.display_name is not None:
        current_user.display_name = profile_data.display_name
    if profile_data.bio is not None:
        current_user.bio = profile_data.bio
    if profile_data.is_private is not None:
        current_user.is_private = profile_data.is_private
        
    db.commit()
    db.refresh(current_user)
    return current_user

@router.get("/profile/{username}", response_model=UserResponse)
def get_user_profile(
    username: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    target_username = username.lower().lstrip("@")
    
    target_user = db.query(User).filter(User.username == target_username).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")
        
    # BOLA check: if target user is private and they aren't friends/mutual follows,
    # raising BOLA is not required for viewing public profile card, but accessing their data is.
    # However, let's allow viewing the profile card but hide private detail.
    return target_user

@router.get("/users/search", response_model=List[UserResponse])
def search_users(
    q: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    search_query = q.lower().lstrip("@")
    if not search_query:
        return []
        
    users = db.query(User).filter(
        User.username.like(f"%{search_query}%") | 
        User.display_name.like(f"%{search_query}%")
    ).limit(10).all()
    
    return users

# FOLLOW SYSTEM ROUTES
@router.post("/follow/request/{target_id}")
def send_follow_request(
    target_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.id == target_id:
        raise HTTPException(status_code=400, detail="You cannot follow yourself")
        
    target_user = db.query(User).filter(User.id == target_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="Target user not found")
        
    # Check if request already exists
    existing_req = db.query(FollowRequest).filter(
        FollowRequest.sender_id == current_user.id,
        FollowRequest.receiver_id == target_id
    ).first()
    
    if existing_req:
        return {"status": existing_req.status, "message": "Request already exists"}
        
    # If the target is not private, auto-approve the request
    if not target_user.is_private:
        req = FollowRequest(sender_id=current_user.id, receiver_id=target_id, status="ACCEPTED")
        follower = Follower(follower_id=current_user.id, followed_id=target_id)
        db.add(req)
        db.add(follower)
        db.commit()

        # Automatically create a direct message conversation for accepted follows.
        ChatService.get_or_create_conversation(db, current_user.id, target_id)

        return {"status": "ACCEPTED", "message": f"Successfully followed @{target_user.username}"}
    else:
        req = FollowRequest(sender_id=current_user.id, receiver_id=target_id, status="PENDING")
        db.add(req)
        db.commit()
        return {"status": "PENDING", "message": f"Follow request sent to @{target_user.username}"}

@router.get("/follow/pending", response_model=List[FollowRequestResponse])
def get_pending_requests(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    return db.query(FollowRequest).filter(
        FollowRequest.receiver_id == current_user.id,
        FollowRequest.status == "PENDING"
    ).all()

@router.post("/follow/accept/{request_id}")
def accept_follow_request(
    request_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    req = db.query(FollowRequest).filter(
        FollowRequest.id == request_id,
        FollowRequest.receiver_id == current_user.id
    ).first()
    
    if not req:
        raise HTTPException(status_code=404, detail="Request not found")
        
    req.status = "ACCEPTED"
    
    # Add to followers table
    follower = Follower(follower_id=req.sender_id, followed_id=current_user.id)
    db.add(follower)
    db.commit()

    # Automatically create a direct message conversation for accepted friends.
    ChatService.get_or_create_conversation(db, req.sender_id, current_user.id)
    
    return {"status": "ACCEPTED", "message": "Follow request accepted"}

@router.post("/follow/reject/{request_id}")
def reject_follow_request(
    request_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    req = db.query(FollowRequest).filter(
        FollowRequest.id == request_id,
        FollowRequest.receiver_id == current_user.id
    ).first()
    
    if not req:
        raise HTTPException(status_code=404, detail="Request not found")
        
    req.status = "REJECTED"
    db.delete(req)
    db.commit()
    
    return {"status": "REJECTED", "message": "Follow request rejected"}

# POSTS AND FEED ROUTES
@router.post("/posts/create", response_model=PostResponse)
def create_post(
    post_in: PostCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    
    # Threat Engine Spam posting check
    if ThreatEngine.check_spam_limit(current_user.id, current_user.username, client_ip, db):
        raise HTTPException(status_code=429, detail="Too many posts. Rate limit exceeded.")
        
    new_post = Post(
        user_id=current_user.id,
        content=post_in.content,
        image_url=post_in.image_url
    )
    db.add(new_post)
    db.commit()
    db.refresh(new_post)
    
    # Build initial response mapping
    new_post.author = current_user
    new_post.likes_count = 0
    new_post.comments = []
    new_post.is_liked = False
    return new_post

@router.get("/feed", response_model=List[PostResponse])
def get_feed(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Get all users the current user is following
    following_ids = db.query(Follower.followed_id).filter(
        Follower.follower_id == current_user.id
    ).all()
    following_ids = [fid[0] for fid in following_ids]
    
    # Include current user in feed
    allowed_ids = following_ids + [current_user.id]
    
    # Query posts from these allowed users
    posts = db.query(Post).filter(
        Post.user_id.in_(allowed_ids)
    ).order_by(Post.created_at.desc()).all()
    
    # Enforce BOLA / Privacy filter dynamically
    # This prevents seeing posts of private accounts unless followed
    response_posts = []
    for post in posts:
        author = post.author
        if author.is_private and author.id not in allowed_ids:
            # Skip private posts if the current user does not follow them
            continue
            
        likes_count = db.query(Like).filter(Like.post_id == post.id).count()
        is_liked = db.query(Like).filter(
            Like.post_id == post.id, Like.user_id == current_user.id
        ).first() is not None
        
        # Load comments
        comments_list = db.query(Comment).filter(Comment.post_id == post.id).all()
        
        # Map author & details
        post.likes_count = likes_count
        post.is_liked = is_liked
        post.comments = comments_list
        response_posts.append(post)
        
    return response_posts

@router.post("/posts/{post_id}/like")
def toggle_like(
    post_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Post not found")
        
    # BOLA Privacy Protection
    post_author = post.author
    if post_author.is_private and not are_friends(db, current_user.id, post_author.id):
        # Report BOLA incident
        ThreatEngine.report_bola_violation(
            user_id=current_user.id,
            username=current_user.username,
            endpoint=f"/api/social/posts/{post_id}/like",
            ip_address=client_ip,
            method="POST",
            db=db
        )
        raise HTTPException(status_code=403, detail="BOLA Security Restriction: Unauthorized access to private post")
        
    existing_like = db.query(Like).filter(
        Like.post_id == post_id,
        Like.user_id == current_user.id
    ).first()
    
    if existing_like:
        db.delete(existing_like)
        db.commit()
        return {"liked": False, "message": "Post unliked"}
    else:
        new_like = Like(user_id=current_user.id, post_id=post_id)
        db.add(new_like)
        db.commit()
        return {"liked": True, "message": "Post liked"}

@router.post("/posts/{post_id}/comment", response_model=CommentResponse)
def add_comment(
    post_id: int,
    comment_in: CommentCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Post not found")
        
    # BOLA Privacy Protection
    post_author = post.author
    if post_author.is_private and not are_friends(db, current_user.id, post_author.id):
        ThreatEngine.report_bola_violation(
            user_id=current_user.id,
            username=current_user.username,
            endpoint=f"/api/social/posts/{post_id}/comment",
            ip_address=client_ip,
            method="POST",
            db=db
        )
        raise HTTPException(status_code=403, detail="BOLA Security Restriction: Unauthorized comment to private post")
        
    # Spam rate limiting for comments
    if ThreatEngine.check_spam_limit(current_user.id, current_user.username, client_ip, db):
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Too many comments.")
        
    new_comment = Comment(
        user_id=current_user.id,
        post_id=post_id,
        content=comment_in.content
    )
    db.add(new_comment)
    db.commit()
    db.refresh(new_comment)
    new_comment.user = current_user
    return new_comment

# STORIES ROUTES
@router.post("/stories/create", response_model=StoryResponse)
def create_story(
    story_in: StoryCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    if ThreatEngine.check_spam_limit(current_user.id, current_user.username, client_ip, db):
        raise HTTPException(status_code=429, detail="Spam rate limit exceeded.")
        
    new_story = Story(
        user_id=current_user.id,
        media_url=story_in.media_url or f"https://api.dicebear.com/7.x/shapes/svg?seed={current_user.username}"
    )
    db.add(new_story)
    db.commit()
    db.refresh(new_story)
    new_story.user = current_user
    return new_story

@router.get("/stories", response_model=List[StoryResponse])
def get_active_stories(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Show active stories (expires_at > now) of users we follow + our own stories
    following_ids = db.query(Follower.followed_id).filter(
        Follower.follower_id == current_user.id
    ).all()
    following_ids = [fid[0] for fid in following_ids]
    allowed_ids = following_ids + [current_user.id]
    
    now = datetime.utcnow()
    stories = db.query(Story).filter(
        Story.user_id.in_(allowed_ids),
        Story.expires_at > now
    ).order_by(Story.created_at.desc()).all()
    
    # Dynamically map users
    for story in stories:
        story.user = db.query(User).filter(User.id == story.user_id).first()
        
    return stories

# DIRECT MESSAGING ROUTES (Phase 4)
@router.get("/chat/conversations", response_model=List[ConversationResponse])
def get_conversations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Ensure accepted friends have a conversation record so chats are visible even before a first message.
    friend_ids = set()
    followers = db.query(Follower).filter(
        (Follower.follower_id == current_user.id) | (Follower.followed_id == current_user.id)
    ).all()
    for follower in followers:
        if follower.follower_id == current_user.id:
            friend_ids.add(follower.followed_id)
        else:
            friend_ids.add(follower.follower_id)

    for friend_id in friend_ids:
        ChatService.get_or_create_conversation(db, current_user.id, friend_id)

    convs = db.query(Conversation).filter(
        (Conversation.user1_id == current_user.id) | 
        (Conversation.user2_id == current_user.id)
    ).all()
    
    res = []
    for c in convs:
        u1 = db.query(User).filter(User.id == c.user1_id).first()
        u2 = db.query(User).filter(User.id == c.user2_id).first()
        
        last_msg = db.query(Message).filter(
            Message.conversation_id == c.id
        ).order_by(Message.created_at.desc()).first()
        
        # Populate responses
        c.user1 = u1
        c.user2 = u2
        c.last_message = last_msg
        res.append(c)
        
    return res

@router.get("/chat/history/{conversation_id}", response_model=List[MessageResponse])
def get_chat_history(
    conversation_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    conv = db.query(Conversation).filter(Conversation.id == conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
        
    # BOLA Privacy protection: Check if user belongs to conversation
    if conv.user1_id != current_user.id and conv.user2_id != current_user.id:
        ThreatEngine.report_bola_violation(
            user_id=current_user.id,
            username=current_user.username,
            endpoint=f"/api/social/chat/history/{conversation_id}",
            ip_address=client_ip,
            method="GET",
            db=db
        )
        raise HTTPException(status_code=403, detail="BOLA security block: Access to private chat forbidden")
        
    messages = db.query(Message).filter(
        Message.conversation_id == conversation_id
    ).order_by(Message.created_at.asc()).all()
    
    return messages

@router.post("/chat/send/{receiver_id}", response_model=MessageResponse)
def send_private_message(
    receiver_id: int,
    msg_in: MessageCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    
    # 1. Check if receiver exists
    receiver = db.query(User).filter(User.id == receiver_id).first()
    if not receiver:
        raise HTTPException(status_code=404, detail="Receiver not found")

    if receiver_id == current_user.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot send a message to yourself")
        
    # 2. Check if they are friends
    if not are_friends(db, current_user.id, receiver_id):
        ThreatEngine.report_bola_violation(
            user_id=current_user.id,
            username=current_user.username,
            endpoint=f"/api/social/chat/send/{receiver_id}",
            ip_address=client_ip,
            method="POST",
            db=db
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="BOLA security block: You can only message accepted friends."
        )
        
    # 3. Suspicious content detection for direct messages
    if ThreatEngine.check_message_content(
        current_user.id,
        current_user.username,
        client_ip,
        msg_in.content,
        db,
        endpoint=f"/api/social/chat/send/{receiver_id}"
    ):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Suspicious message content detected and quarantined.")

    # 4. Message frequency check
    if ThreatEngine.check_messaging_limit(current_user.id, current_user.username, client_ip, db):
        raise HTTPException(status_code=429, detail="Mass messaging detected. Slow down.")
        
    # 5. Find or create conversation using consistent ordering logic
    conv = ChatService.get_or_create_conversation(db, current_user.id, receiver_id)

    # 5. Save message
    new_message = Message(
        conversation_id=conv.id,
        sender_id=current_user.id,
        content=msg_in.content.strip()
    )
    db.add(new_message)
    db.commit()
    db.refresh(new_message)
    
    return new_message
