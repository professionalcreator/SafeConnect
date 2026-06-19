from datetime import datetime, timedelta
from typing import Dict, List
import re
import time
import uuid
from sqlalchemy.orm import Session
from audit import log_audit
from models.incident import Incident

# In-memory stores for tracking rate limits and suspicious events
# Maps IP/username -> list of timestamps
login_failures_ip: Dict[str, List[float]] = {}
login_failures_user: Dict[str, List[float]] = {}

# Maps user_id/IP -> list of timestamps
spam_posts_tracker: Dict[str, List[float]] = {}
messaging_tracker: Dict[str, List[float]] = {}

# List of blocked IPs
blocked_ips: Dict[str, float] = {}  # IP -> block expiry timestamp

# Suspicious message content patterns
suspicious_message_pattern = re.compile(
    r"(buy now|free money|click here|urgent response|limited time|winner|http://|https://|visit .*\.com|discount|prize)",
    re.IGNORECASE
)

class ThreatEngine:
    @staticmethod
    def is_ip_blocked(ip_address: str) -> bool:
        """Checks if the IP is currently temporarily blocked."""
        now = time.time()
        if ip_address in blocked_ips:
            if now < blocked_ips[ip_address]:
                return True
            else:
                del blocked_ips[ip_address]
        return False

    @staticmethod
    def get_active_blocked_ips():
        """Returns the currently active blocked IPs with expiry details."""
        now = time.time()
        active_entries = []
        for ip, expiry in list(blocked_ips.items()):
            if expiry > now:
                active_entries.append({
                    "ip_address": ip,
                    "expires_at": datetime.utcfromtimestamp(expiry).isoformat() + "Z",
                    "expires_in_seconds": max(0, int(expiry - now))
                })
            else:
                del blocked_ips[ip]
        return active_entries

    @staticmethod
    def get_ip_block_details(ip_address: str):
        """Returns the active block details for a specific IP address."""
        now = time.time()
        expiry = blocked_ips.get(ip_address)
        if expiry and expiry > now:
            return {
                "ip_address": ip_address,
                "expires_at": datetime.utcfromtimestamp(expiry).isoformat() + "Z",
                "expires_in_seconds": max(0, int(expiry - now))
            }
        if expiry:
            del blocked_ips[ip_address]
        return None

    @staticmethod
    def block_ip(ip_address: str, duration_seconds: int = 300):
        """Temporarily blocks an IP address."""
        blocked_ips[ip_address] = time.time() + duration_seconds

    @staticmethod
    def check_message_content(user_id: int, username: str, ip_address: str, content: str, db: Session, endpoint: str = "/api/messages/send") -> bool:
        """Detects suspicious direct message content and logs a spam/threat alert."""
        content = content.strip()
        if not content:
            return False

        suspicious = False
        reason = None

        if suspicious_message_pattern.search(content):
            suspicious = True
            reason = "Suspicious message content detected"
        elif len(content) > 300 and "http" in content.lower():
            suspicious = True
            reason = "Long message with external link detected"
        elif len(content) > 500:
            suspicious = True
            reason = "Excessively large message payload detected"

        if suspicious:
            log_audit(
                db=db,
                endpoint=endpoint,
                action=f"{reason}: '{content[:80]}'",
                ip_address=ip_address,
                method="POST",
                user_id=user_id,
                username=username,
                threat_level="MEDIUM",
                threat_type="SPAM",
                status_code=429,
                security_tag="SUSPICIOUS"
            )
            ThreatEngine.record_incident(
                db=db,
                incident_type="MESSAGE_SPAM",
                severity="MEDIUM",
                ip_address=ip_address,
                route="/api/social/chat/send",
                response_action="QUARANTINE",
                user_id=user_id,
                username=username,
                payload=content,
                status="OPEN"
            )
            return True
        return False

    @staticmethod
    def track_login_failure(ip_address: str, username: str, db: Session) -> bool:
        """
        Tracks failed logins by IP and username.
        Triggers BRUTE_FORCE alert if failures > 5 in 60 seconds.
        """
        now = time.time()
        
        # Track by IP
        if ip_address not in login_failures_ip:
            login_failures_ip[ip_address] = []
        login_failures_ip[ip_address] = [t for t in login_failures_ip[ip_address] if now - t < 60]
        login_failures_ip[ip_address].append(now)

        # Track by username
        if username not in login_failures_user:
            login_failures_user[username] = []
        login_failures_user[username] = [t for t in login_failures_user[username] if now - t < 60]
        login_failures_user[username].append(now)

        is_brute_force = len(login_failures_ip[ip_address]) > 5 or len(login_failures_user[username]) > 5
        
        if is_brute_force:
            log_audit(
                db=db,
                endpoint="/api/auth/login",
                action=f"Brute force attempt detected for user: {username}",
                ip_address=ip_address,
                method="POST",
                username=username,
                threat_level="HIGH",
                threat_type="BRUTE_FORCE",
                status_code=400
            )
            # Automatically block the IP for 5 minutes
            ThreatEngine.block_ip(ip_address, 300)
            return True
        else:
            log_audit(
                db=db,
                endpoint="/api/auth/login",
                action=f"Failed login attempt for user: {username}",
                ip_address=ip_address,
                method="POST",
                username=username,
                threat_level="LOW",
                threat_type=None,
                status_code=401
            )
            return False

    @staticmethod
    def check_spam_limit(user_id: int, username: str, ip_address: str, db: Session) -> bool:
        """
        Checks if a user has posted/commented > 3 times in 10 seconds.
        """
        now = time.time()
        key = str(user_id) if user_id else ip_address
        
        if key not in spam_posts_tracker:
            spam_posts_tracker[key] = []
        
        spam_posts_tracker[key] = [t for t in spam_posts_tracker[key] if now - t < 10]
        spam_posts_tracker[key].append(now)

        if len(spam_posts_tracker[key]) > 3:
            log_audit(
                db=db,
                endpoint="/api/social/posts",
                action="Spam activity detected (exceeded post rate limit)",
                ip_address=ip_address,
                method="POST",
                user_id=user_id,
                username=username,
                threat_level="MEDIUM",
                threat_type="SPAM",
                status_code=429
            )
            return True
        return False

    @staticmethod
    def check_messaging_limit(user_id: int, username: str, ip_address: str, db: Session) -> bool:
        """
        Checks if a user has sent > 5 messages in 10 seconds.
        """
        now = time.time()
        key = str(user_id) if user_id else ip_address
        
        if key not in messaging_tracker:
            messaging_tracker[key] = []
        
        messaging_tracker[key] = [t for t in messaging_tracker[key] if now - t < 10]
        messaging_tracker[key].append(now)

        if len(messaging_tracker[key]) > 5:
            log_audit(
                db=db,
                endpoint="/api/social/chat",
                action="Mass messaging detected (exceeded message rate limit)",
                ip_address=ip_address,
                method="POST",
                user_id=user_id,
                username=username,
                threat_level="MEDIUM",
                threat_type="MASS_MESSAGING",
                status_code=429
            )
            return True
        return False

    @staticmethod
    def record_incident(
        db: Session,
        incident_type: str,
        severity: str,
        ip_address: str,
        route: str,
        response_action: str,
        user_id: int = None,
        username: str = None,
        payload: str = None,
        status: str = "OPEN"
    ):
        incident = Incident(
            incident_id=str(uuid.uuid4()),
            type=incident_type,
            severity=severity,
            ip_address=ip_address,
            user_id=user_id,
            username=username,
            route=route,
            payload=payload[:500] if payload else None,
            status=status,
            response_action=response_action
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)
        return incident

    def report_bola_violation(user_id: int, username: str, endpoint: str, ip_address: str, method: str, db: Session):
        """
        Logs a BOLA (Broken Object Level Authorization) attack attempt.
        """
        log_audit(
            db=db,
            endpoint=endpoint,
            action=f"BOLA security violation: User {username} attempted unauthorized resource access",
            ip_address=ip_address,
            method=method,
            user_id=user_id,
            username=username,
            threat_level="HIGH",
            threat_type="BOLA",
            status_code=403
        )
        ThreatEngine.record_incident(
            db=db,
            incident_type="BOLA_ATTEMPT",
            severity="HIGH",
            ip_address=ip_address,
            route=endpoint,
            response_action="DENY",
            user_id=user_id,
            username=username,
            payload=None,
            status="OPEN"
        )

    @staticmethod
    def report_sqli_attempt(ip_address: str, user_id: int, username: str, endpoint: str, payload: str, db: Session):
        """
        Logs an SQL injection payload detection.
        """
        log_audit(
            db=db,
            endpoint=endpoint,
            action=f"SQL Injection payload detected in request: '{payload[:50]}'",
            ip_address=ip_address,
            method="POST",
            user_id=user_id,
            username=username,
            threat_level="HIGH",
            threat_type="SQL_INJECTION",
            status_code=400
        )
        ThreatEngine.record_incident(
            db=db,
            incident_type="SQL_INJECTION",
            severity="HIGH",
            ip_address=ip_address,
            route=endpoint,
            response_action="BLOCK",
            user_id=user_id,
            username=username,
            payload=payload,
            status="OPEN"
        )
