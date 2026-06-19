import sys
import os
# Ensure project root is in python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import re
from datetime import datetime
from fastapi import Request, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from sqlalchemy.orm import Session
from database import SessionLocal, get_db
from auth import decode_access_token
from models.user import User
from threat_engine import ThreatEngine

security_scheme = HTTPBearer(auto_error=False)

# SQL Injection and XSS detection patterns
SQLI_PATTERN = re.compile(
    r"(\b(SELECT|INSERT|UPDATE|DELETE|UNION|DROP|ALTER|WHERE|OR|AND)\b.*\b(FROM|INTO|SET|VALUES|TABLE|WHERE|LIKE)\b)|(' OR '1'='1)|(\'\s*(OR|AND)\s*.*=)|(UNION\s+SELECT)",
    re.IGNORECASE
)
XSS_PATTERN = re.compile(
    r"(<script.*?>.*?</script>)|(javascript:)|(onload\s*=)|(onerror\s*=)|(<iframe.*?>)",
    re.IGNORECASE
)

class SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        client_ip = request.client.host if request.client else "127.0.0.1"
        
        # 1. Sanitize/Check query parameters
        for key, value in request.query_params.items():
            if SQLI_PATTERN.search(value) or XSS_PATTERN.search(value):
                db = SessionLocal()
                try:
                    ThreatEngine.report_sqli_attempt(
                        ip_address=client_ip,
                        user_id=None,
                        username=None,
                        endpoint=request.url.path,
                        payload=f"Query: {key}={value}",
                        db=db
                    )
                finally:
                    db.close()
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Security violation: Malicious payload detected."}
                )

        # 2. Sanitize/Check body (only for application/json)
        # Note: Reading body in middleware can block route reading unless cached.
        # We can implement a body scanner, but to avoid request hanging, we can copy the body:
        if request.method in ["POST", "PUT", "PATCH"]:
            content_type = request.headers.get("content-type", "")
            if "application/json" in content_type:
                # Cache the body to allow routes to access it
                body_bytes = await request.body()
                
                # Check for SQLi / XSS in the raw body string
                body_str = body_bytes.decode("utf-8", errors="ignore")
                if SQLI_PATTERN.search(body_str) or XSS_PATTERN.search(body_str):
                    db = SessionLocal()
                    try:
                        ThreatEngine.report_sqli_attempt(
                            ip_address=client_ip,
                            user_id=None,
                            username=None,
                            endpoint=request.url.path,
                            payload=body_str[:200],
                            db=db
                        )
                    finally:
                        db.close()
                    return JSONResponse(
                        status_code=400,
                        content={"detail": "Security violation: Malicious payload detected."}
                    )
                
                # Override the receive channel so subsequent middleware/routes can read it
                async def receive():
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                
                # Reconstruct request with the cached body channel
                request = Request(request.scope, receive=receive)

        return await call_next(request)


# Security dependency injection helper functions
async def get_current_user(
    token: HTTPAuthorizationCredentials = Depends(security_scheme),
    db: Session = Depends(get_db)
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not token:
        raise credentials_exception
        
    payload = decode_access_token(token.credentials)
    if payload is None:
        raise credentials_exception
        
    username: str = payload.get("sub")
    if username is None:
        raise credentials_exception
        
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise credentials_exception

    user.last_seen = datetime.utcnow()
    db.commit()
    db.refresh(user)
    return user

async def get_admin_user(
    current_user: User = Depends(get_current_user)
) -> User:
    if not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operation not permitted. Administrative access required."
        )
    return current_user
