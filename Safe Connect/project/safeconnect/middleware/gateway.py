import sys
import os
# Ensure project root is in python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import time
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from database import SessionLocal
from threat_engine import ThreatEngine
from audit import log_audit
from risk_score import calculate_ip_risk

class GatewayMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # 1. IP Tracking and Blocking
        # In a real environment behind proxies, check request.headers.get("x-forwarded-for")
        client_ip = request.client.host if request.client else "127.0.0.1"
        
        # Check if the IP is blocked in the threat engine
        if ThreatEngine.is_ip_blocked(client_ip):
            block_details = ThreatEngine.get_ip_block_details(client_ip)
            db = SessionLocal()
            try:
                log_audit(
                    db=db,
                    endpoint=request.url.path,
                    action=f"Blocked request from rate-limited IP; expires in {block_details['expires_in_seconds']}s" if block_details else "Blocked request from rate-limited IP",
                    ip_address=client_ip,
                    method=request.method,
                    threat_level="HIGH",
                    threat_type="RATE_LIMIT",
                    status_code=403,
                    security_tag="BLOCKED"
                )
            finally:
                db.close()
                
            message = f"Access denied. IP {client_ip} is temporarily blocked due to suspicious activity."
            if block_details:
                message = f"Access denied. IP {client_ip} is blocked until {block_details['expires_at']} UTC."
            return JSONResponse(
                status_code=403,
                content={"detail": message, "blocked_ip": block_details}
            )

        # 2. Track request timing
        start_time = time.time()
        
        # We will process the request
        try:
            response = await call_next(request)
            status_code = response.status_code
        except Exception as e:
            # Handle unhandled errors
            db = SessionLocal()
            try:
                log_audit(
                    db=db,
                    endpoint=request.url.path,
                    action=f"Unhandled internal server exception: {str(e)}",
                    ip_address=client_ip,
                    method=request.method,
                    threat_level="MEDIUM",
                    status_code=500
                )
            finally:
                db.close()
            raise e

        duration = time.time() - start_time
        
        # 3. Log normal API hits (exclude static assets from heavy logging to avoid clutter)
        path = request.url.path
        if path.startswith("/api"):
            db = SessionLocal()
            try:
                # Calculate current dynamic risk for logging
                ip_risk = calculate_ip_risk(db, client_ip)
                
                # Check if this IP is approaching the block limit dynamically
                if ip_risk >= 80:
                    ThreatEngine.block_ip(client_ip, 300)  # Block for 5 minutes
                    log_audit(
                        db=db,
                        endpoint=path,
                        action=f"IP automatically blocked due to risk score {ip_risk}",
                        ip_address=client_ip,
                        method=request.method,
                        threat_level="HIGH",
                        threat_type="RATE_LIMIT",
                        status_code=403
                    )
                else:
                    log_audit(
                        db=db,
                        endpoint=path,
                        action=f"API Request completed in {duration:.4f}s",
                        ip_address=client_ip,
                        method=request.method,
                        threat_level="NONE",
                        status_code=status_code
                    )
            finally:
                db.close()
                
        return response
