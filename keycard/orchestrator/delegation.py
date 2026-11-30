"""
delegation.py: Identity-Aware Dynamic Delegation via Local Keycard STS
======================================================================
Connects task planning with RFC 8693 OAuth 2.0 Token Exchange, preserving
root user identity (sub, sub_profile='user') and nested 'act' delegation
lineage while enforcing least-privilege scope attenuation.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import httpx
import jwt


@dataclass
class DelegatedCredential:
    access_token: str
    subject: str
    sub_profile: str
    actor: str
    audience: str
    scopes: List[str]
    session_id: str
    lineage: List[str] = field(default_factory=list)
    expires_in: int = 900


class DelegationError(Exception):
    def __init__(self, message: str, status_code: int = 403, error_code: str = "policy_denied"):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code


def extract_act_chain(claims: Dict[str, Any]) -> List[str]:
    """Reconstructs nested RFC 8693 'act' chain from oldest to newest actor."""
    chain: List[str] = []
    act = claims.get("act")
    while act and isinstance(act, dict):
        if act.get("sub"):
            chain.append(act["sub"])
        act = act.get("act")
    return list(reversed(chain))


class DelegationManager:
    """Manages user authentication and RFC 8693 token exchange with Keycard STS."""

    def __init__(self, sts_url: str = "http://127.0.0.1:8088", actor_id: str = "agent-a"):
        self.sts_url = sts_url.rstrip("/")
        self.actor_id = actor_id

    def authenticate_user(
        self,
        user_id: str = "alice",
        root_scopes: str = "support:read tasks:delegate incident:investigate db:read audit:write",
        expires_in: int = 900,
    ) -> DelegatedCredential:
        """Authenticates the human user via the local Keycard-compatible IdP simulator."""
        resp = httpx.post(
            f"{self.sts_url}/idp/login",
            json={
                "username": user_id,
                "client_id": self.actor_id,
                "scope": root_scopes,
                "expires_in": expires_in,
            },
            timeout=5.0,
        )
        if resp.status_code != 200:
            resp = httpx.post(
                f"{self.sts_url}/oauth/token",
                json={
                    "grant_type": "authorization_code",
                    "client_id": self.actor_id,
                    "user_id": user_id,
                    "scope": root_scopes,
                    "expires_in": expires_in,
                },
                timeout=5.0,
            )
        if resp.status_code != 200:
            raise DelegationError(
                f"User authentication failed: {resp.text}",
                status_code=resp.status_code,
                error_code="auth_failed",
            )

        token = resp.json()["access_token"]
        claims = jwt.decode(token, options={"verify_signature": False})
        return DelegatedCredential(
            access_token=token,
            subject=claims.get("sub", user_id),
            sub_profile=claims.get("sub_profile", "user"),
            actor=self.actor_id,
            audience=claims.get("aud", self.actor_id),
            scopes=claims.get("scope", "").split(),
            session_id=claims.get("sid", "unknown"),
            lineage=[claims.get("sub", user_id), self.actor_id],
            expires_in=expires_in,
        )

    def exchange_token(
        self,
        subject_token: str,
        audience: str,
        requested_scopes: List[str],
        actor_id: Optional[str] = None,
        expires_in: int = 900,
    ) -> DelegatedCredential:
        """
        Performs RFC 8693 Token Exchange for a specific downstream agent audience
        with attenuated scopes. Raises DelegationError on 401/403 from STS.
        """
        acting = actor_id or self.actor_id
        scope_str = " ".join(dict.fromkeys(requested_scopes))

        resp = httpx.post(
            f"{self.sts_url}/oauth/token",
            json={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": subject_token,
                "actor_token": acting,
                "audience": audience,
                "scope": scope_str,
                "expires_in": expires_in,
            },
            timeout=5.0,
        )

        if resp.status_code != 200:
            try:
                err_data = resp.json()
                err_code = err_data.get("error", "delegation_rejected")
                err_desc = err_data.get("error_description", resp.text)
            except Exception:
                err_code = "delegation_rejected"
                err_desc = resp.text
            raise DelegationError(err_desc, status_code=resp.status_code, error_code=err_code)

        token = resp.json()["access_token"]
        claims = jwt.decode(token, options={"verify_signature": False})
        sub = claims.get("sub", "unknown")
        act_chain = extract_act_chain(claims)
        lineage = [sub] + act_chain + [audience]

        return DelegatedCredential(
            access_token=token,
            subject=sub,
            sub_profile=claims.get("sub_profile", "user"),
            actor=acting,
            audience=claims.get("aud", audience),
            scopes=claims.get("scope", "").split(),
            session_id=claims.get("sid", "unknown"),
            lineage=lineage,
            expires_in=expires_in,
        )

    def revoke_session(self, session_id: str) -> Dict[str, Any]:
        resp = httpx.post(
            f"{self.sts_url}/oauth/revoke",
            json={"session_id": session_id},
            timeout=3.0,
        )
        return resp.json()

    def fetch_audit_trail(self) -> List[Dict[str, Any]]:
        resp = httpx.get(f"{self.sts_url}/audit", timeout=3.0)
        if resp.status_code == 200:
            data = resp.json()
            return data.get("audit_trail", []) if isinstance(data, dict) else data
        return []

