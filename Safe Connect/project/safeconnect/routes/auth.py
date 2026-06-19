import sys
import os
from datetime import datetime
# Ensure project root is in python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from database import get_db
from models.user import User
from schemas.user import UserRegister, UserLogin, Token, UserResponse
from auth import get_password_hash, verify_password, create_access_token
from threat_engine import ThreatEngine
from audit import log_audit

router = APIRouter(prefix="/api/auth", tags=["auth"])

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(user_in: UserRegister, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "127.0.0.1"
    
    # Enforce lowercase username and strip leading '@' if present
    username = user_in.username.lower().lstrip("@")
    
    # Check if username exists
    existing_user = db.query(User).filter(User.username == username).first()
    if existing_user:
        log_audit(
            db=db,
            endpoint="/api/auth/register",
            action=f"Registration failed: username @{username} already taken",
            ip_address=client_ip,
            method="POST",
            username=username,
            threat_level="LOW",
            status_code=400
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered"
        )
    
    # Determine if this is the first user; if so, make them an admin for dashboard testing
    user_count = db.query(User).count()
    is_admin = True if user_count == 0 else False
    
    hashed_password = get_password_hash(user_in.password)
    
    # Create user
    new_user = User(
        username=username,
        hashed_password=hashed_password,
        display_name=user_in.display_name or username.capitalize(),
        bio=user_in.bio or "",
        is_admin=is_admin,
        # Give them a default abstract avatar pattern from code
        avatar_url=f"https://api.dicebear.com/7.x/identicon/svg?seed={username}"
    )
    
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    log_audit(
        db=db,
        endpoint="/api/auth/register",
        action=f"User registered successfully: @{username}",
        ip_address=client_ip,
        method="POST",
        user_id=new_user.id,
        username=username,
        threat_level="NONE",
        status_code=201
    )
    
    return new_user

@router.post("/login", response_model=Token)
def login(login_in: UserLogin, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "127.0.0.1"
    username = login_in.username.lower().lstrip("@")
    
    user = db.query(User).filter(User.username == username).first()
    
    # Verify password or register failure
    if not user or not verify_password(login_in.password, user.hashed_password):
        # Trigger threat engine login failure tracker
        is_brute_force = ThreatEngine.track_login_failure(client_ip, username, db)
        if is_brute_force:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Too many failed login attempts. Your IP has been temporarily blocked."
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password"
            )
            
    # Update login metadata and user presence
    user.last_login_ip = client_ip
    user.last_login_user_agent = request.headers.get("user-agent", "unknown")
    user.last_login_at = datetime.utcnow()
    user.last_seen = datetime.utcnow()
    db.commit()
    db.refresh(user)

    # We create the access token
    access_token = create_access_token(data={"sub": user.username})
    
    log_audit(
        db=db,
        endpoint="/api/auth/login",
        action=f"User logged in: @{username}",
        ip_address=client_ip,
        method="POST",
        user_id=user.id,
        username=username,
        threat_level="NONE",
        status_code=200
    )
    
    return {"access_token": access_token, "token_type": "bearer"}
