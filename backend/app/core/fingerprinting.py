"""Fingerprinting service for creating stable, irreversible fingerprints."""

import hashlib
import hmac
import json
from typing import Optional


class FingerprintService:
    """Service for creating stable, cryptographic fingerprints."""

    def __init__(self, secret: str):
        """Initialize with a secret key."""
        self.secret = secret.encode() if isinstance(secret, str) else secret

    def fingerprint(self, data: Optional[str]) -> str:
        """Create a stable HMAC-SHA256 fingerprint.
        
        Args:
            data: String or None to fingerprint.
            
        Returns:
            Lowercase hexadecimal digest (64 characters).
        """
        if data is None:
            data = "null"
        if isinstance(data, bytes):
            data = data.decode("utf-8", errors="replace")

        return hmac.new(self.secret, data.encode("utf-8"), hashlib.sha256).hexdigest()

    def fingerprint_ip(self, ip_address: str) -> str:
        """Create a fingerprint for an IP address."""
        return self.fingerprint(ip_address)

    def fingerprint_user_agent(self, user_agent: str) -> str:
        """Create a fingerprint for a user agent."""
        return self.fingerprint(user_agent)

    def fingerprint_body(self, body: Optional[str]) -> str:
        """Create a fingerprint for request/response body."""
        return self.fingerprint(body)

    def fingerprint_session(self, session_data: str) -> str:
        """Create a fingerprint for session data."""
        return self.fingerprint(session_data)

    def derive_session_fingerprint(
        self,
        ip_fingerprint: str,
        user_agent_fingerprint: str,
        session_cookie: Optional[str] = None,
        authorization_token: Optional[str] = None,
    ) -> tuple[str, str]:
        """Derive a session fingerprint using strongest available signal.
        
        Priority:
        1. Session cookie (if provided)
        2. Authorization token (if provided)
        3. IP fingerprint + User-Agent fingerprint (fallback)
        
        Args:
            ip_fingerprint: Fingerprint of source IP.
            user_agent_fingerprint: Fingerprint of user agent.
            session_cookie: Raw session cookie value (will be hashed).
            authorization_token: Raw authorization token (will be hashed).
            
        Returns:
            Tuple of (session_fingerprint, signal_type) where signal_type is one of:
            "cookie", "authorization", or "ip_agent".
        """
        if session_cookie:
            session_fp = self.fingerprint(session_cookie)
            return session_fp, "cookie"
        elif authorization_token:
            session_fp = self.fingerprint(authorization_token)
            return session_fp, "authorization"
        else:
            combined = f"{ip_fingerprint}:{user_agent_fingerprint}"
            session_fp = self.fingerprint(combined)
            return session_fp, "ip_agent"
