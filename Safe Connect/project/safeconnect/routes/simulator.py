import sys
import os
# Ensure project root is in python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import asyncio
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from database import get_db
from models.user import User
from models.message import Conversation
from middleware.security import get_current_user
from services.chat_service import ChatService
from threat_engine import ThreatEngine, blocked_ips
from audit import log_audit
import time

router = APIRouter(prefix="/api/simulator", tags=["simulator"])

@router.post("/spam")
async def simulate_spam(request: Request, current_user: User = Depends(get_current_user)):
    """
    Simulates a spam attack by sending 5 rapid requests to create posts
    using the authenticated user's session.
    """
    base_url = str(request.base_url).rstrip("/")
    auth_header = request.headers.get("authorization", "")
    
    results = []
    
    # We will use httpx to make 5 concurrent post calls
    async with httpx.AsyncClient() as client:
        tasks = []
        for i in range(1, 6):
            content = f"Spam simulation post #{i} - timestamp {time.time()}"
            tasks.append(
                client.post(
                    f"{base_url}/api/social/posts/create",
                    json={"content": content},
                    headers={"Authorization": auth_header}
                )
            )
        
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        
        for idx, resp in enumerate(responses):
            if isinstance(resp, Exception):
                results.append({"call": idx + 1, "status": "Error", "detail": str(resp)})
            else:
                results.append({
                    "call": idx + 1,
                    "status_code": resp.status_code,
                    "response": resp.json() if resp.status_code == 200 else resp.text[:100]
                })
                
    return {
        "message": "Spam attack simulation completed.",
        "results": results
    }

@router.post("/brute-force")
async def simulate_brute_force(request: Request):
    """
    Simulates a brute-force login attack by sending 6 rapid failed logins
    to /api/auth/login.
    """
    base_url = str(request.base_url).rstrip("/")
    results = []
    
    async with httpx.AsyncClient() as client:
        # Send 6 login requests with incorrect passwords
        for i in range(1, 7):
            resp = await client.post(
                f"{base_url}/api/auth/login",
                json={"username": f"attacker_simulation_{int(time.time())}", "password": "wrongpassword123"}
            )
            results.append({
                "attempt": i,
                "status_code": resp.status_code,
                "response": resp.json() if resp.status_code in [200, 400, 401, 403] else resp.text[:100]
            })
            
    return {
        "message": "Brute-force simulation completed. IP should now be blocked.",
        "results": results
    }

@router.post("/bola")
async def simulate_bola(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """
    Simulates a BOLA attack where the current user attempts to read private chat history
    of a conversation that they do NOT belong to.
    """
    base_url = str(request.base_url).rstrip("/")
    auth_header = request.headers.get("authorization", "")

    # Find or create two unrelated users to generate a private conversation that current user does not belong to
    other_users = db.query(User).filter(User.id != current_user.id).limit(2).all()
    created_users = []
    while len(other_users) + len(created_users) < 2:
        ghost_username = f"ghost_{int(time.time() * 1000) % 10000000}"
        ghost_user = User(
            username=ghost_username,
            hashed_password="simulated",
            display_name="Ghost User",
            bio="Simulated adversary"
        )
        db.add(ghost_user)
        db.commit()
        db.refresh(ghost_user)
        created_users.append(ghost_user)

    users_for_conversation = other_users + created_users
    users_for_conversation = users_for_conversation[:2]

    if len(users_for_conversation) < 2:
        raise HTTPException(status_code=500, detail="Unable to create BOLA simulation users")

    target_conv = ChatService.get_or_create_conversation(
        db,
        users_for_conversation[0].id,
        users_for_conversation[1].id
    )

    async with httpx.AsyncClient() as client:
        resp = await client.get(
            f"{base_url}/api/social/chat/history/{target_conv.id}",
            headers={"Authorization": auth_header}
        )

    return {
        "message": "BOLA simulation completed.",
        "target_conversation_id": target_conv.id,
        "attempted_users": [users_for_conversation[0].username, users_for_conversation[1].username],
        "status_code": resp.status_code,
        "response": resp.json() if resp.status_code in [200, 403] else resp.text[:100]
    }

@router.post("/sqli")
async def simulate_sqli(request: Request, current_user: User = Depends(get_current_user)):
    """
    Simulates an SQL injection attack by sending a malicious payload
    containing SQL syntax.
    """
    base_url = str(request.base_url).rstrip("/")
    auth_header = request.headers.get("authorization", "")
    
    # Send request with SQLi pattern in the content body
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            f"{base_url}/api/social/posts/create",
            json={"content": "Simulated attack ' UNION SELECT username, password FROM users --"},
            headers={"Authorization": auth_header}
        )
        
    return {
        "message": "SQL Injection simulation completed.",
        "status_code": resp.status_code,
        "response": resp.json() if resp.status_code in [200, 400] else resp.text[:100]
    }

@router.post("/reset-blocks")
def reset_blocks():
    """
    Utility endpoint to unblock all blocked IPs in the simulation context.
    """
    blocked_ips.clear()
    return {"message": "All simulation IP blocks have been cleared."}
