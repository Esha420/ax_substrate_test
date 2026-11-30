"""
discovery.py: Autonomous A2A Agent Card Discovery and Skill-Based Routing
========================================================================
Discovers agents dynamically by fetching /.well-known/agent-card.json,
parses their advertised skills, tracks availability, and matches subtasks
to suitable agents without hardcoded agent selection.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import httpx


@dataclass
class AgentSkill:
    id: str
    name: str
    description: str = ""
    tags: List[str] = field(default_factory=list)

    def searchable_tokens(self) -> set[str]:
        tokens = set()
        for text in [self.id, self.name, self.description, *self.tags]:
            for part in text.lower().replace("_", " ").replace("-", " ").split():
                tokens.add(part)
        return tokens


@dataclass
class DiscoveredAgent:
    base_url: str
    name: str
    description: str
    rpc_url: str
    skills: List[AgentSkill] = field(default_factory=list)
    available: bool = True
    error: Optional[str] = None
    raw_card: Dict[str, Any] = field(default_factory=dict)

    def skill_ids(self) -> List[str]:
        return [s.id for s in self.skills]

    def summary_for_llm(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "base_url": self.base_url,
            "rpc_url": self.rpc_url,
            "description": self.description,
            "skills": [
                {
                    "id": s.id,
                    "name": s.name,
                    "description": s.description,
                    "tags": s.tags,
                }
                for s in self.skills
            ],
        }


# Semantic keyword aliases to bridge natural-language capability names and A2A skill IDs
CAPABILITY_SYNONYMS: Dict[str, List[str]] = {
    "investigation": ["incident_investigation", "triage", "forensics", "investigate", "database", "db", "logs", "records"],
    "incident_investigation": ["incident_investigation", "triage", "forensics", "investigate", "database", "db"],
    "forensics": ["forensics", "incident_investigation", "triage", "records", "suspicious"],
    "triage": ["triage", "incident_investigation", "forensics"],
    "audit_sealing": ["audit_sealing", "cryptographic_signing", "evidence_vault", "audit", "report", "seal", "sign"],
    "cryptographic_signing": ["cryptographic_signing", "audit_sealing", "evidence_vault", "sign", "seal"],
    "evidence_vault": ["evidence_vault", "audit_sealing", "cryptographic_signing", "vault", "archive", "report"],
    "audit_report": ["audit_sealing", "evidence_vault", "cryptographic_signing", "audit", "report"],
}


class AgentRegistry:
    """Discovers and indexes A2A agents via their public Agent Cards."""

    def __init__(self, candidate_urls: List[str], timeout: float = 3.0):
        self.candidate_urls = [u.rstrip("/") for u in candidate_urls if u and u.strip()]
        self.timeout = timeout
        self.agents: List[DiscoveredAgent] = []
        self.unavailable_endpoints: List[Dict[str, str]] = []

    def discover(self) -> List[DiscoveredAgent]:
        """Fetch /.well-known/agent-card.json from all candidate endpoints."""
        self.agents = []
        self.unavailable_endpoints = []

        for url in self.candidate_urls:
            card_url = f"{url}/.well-known/agent-card.json"
            try:
                resp = httpx.get(card_url, timeout=self.timeout)
                if resp.status_code != 200:
                    self.unavailable_endpoints.append({
                        "url": url,
                        "reason": f"HTTP {resp.status_code} from {card_url}",
                    })
                    continue

                card = resp.json()
                interfaces = card.get("supportedInterfaces") or []
                rpc_url = interfaces[0].get("url") if interfaces else f"{url}/a2a/jsonrpc"

                skills = [
                    AgentSkill(
                        id=s.get("id", ""),
                        name=s.get("name", ""),
                        description=s.get("description", ""),
                        tags=s.get("tags", []),
                    )
                    for s in card.get("skills", [])
                ]

                self.agents.append(
                    DiscoveredAgent(
                        base_url=url,
                        name=card.get("name", url),
                        description=card.get("description", ""),
                        rpc_url=rpc_url,
                        skills=skills,
                        available=True,
                        raw_card=card,
                    )
                )
            except Exception as exc:
                self.unavailable_endpoints.append({
                    "url": url,
                    "reason": str(exc),
                })

        return self.agents

    def get_available_agents(self) -> List[DiscoveredAgent]:
        return [a for a in self.agents if a.available]

    def get_agent_by_name_or_url(self, identifier: str) -> Optional[DiscoveredAgent]:
        ident_lower = identifier.lower().strip()
        for agent in self.get_available_agents():
            if agent.name.lower() == ident_lower or agent.base_url.lower() == ident_lower:
                return agent
        return None

    def match_agent(
        self,
        required_capability: str,
        description: str = "",
        action: str = "",
    ) -> Tuple[Optional[DiscoveredAgent], Optional[AgentSkill], float]:
        """
        Matches a subtask's required capability/action/description to the best
        available discovered agent based on advertised A2A Agent Card skills.

        Returns:
            (matched_agent, matched_skill, score) or (None, None, 0.0) if unsuitable.
        """
        available = self.get_available_agents()
        if not available:
            return None, None, 0.0

        req_norm = required_capability.lower().strip().replace("-", "_")
        query_tokens = set()
        for text in [req_norm, description.lower(), action.lower()]:
            for tok in text.replace("_", " ").replace("-", " ").replace(":", " ").split():
                if len(tok) > 1:
                    query_tokens.add(tok)

        # Expand with known capability synonyms
        for syn in CAPABILITY_SYNONYMS.get(req_norm, []):
            for tok in syn.replace("_", " ").split():
                query_tokens.add(tok)

        best_agent: Optional[DiscoveredAgent] = None
        best_skill: Optional[AgentSkill] = None
        best_score: float = 0.0

        for agent in available:
            for skill in agent.skills:
                score = 0.0
                skill_id_norm = skill.id.lower().replace("-", "_")

                # Exact skill ID match
                if req_norm and req_norm == skill_id_norm:
                    score += 10.0

                # Synonym direct skill ID match
                if skill_id_norm in CAPABILITY_SYNONYMS.get(req_norm, []):
                    score += 6.0

                # Token overlap between query and skill metadata
                skill_tokens = skill.searchable_tokens()
                overlap = query_tokens.intersection(skill_tokens)
                score += len(overlap) * 1.5

                # Action-specific affinity
                if action in ("incident:investigate", "db:read", "db:delete", "db:drop", "db:truncate"):
                    if skill_id_norm in ("incident_investigation", "triage", "forensics"):
                        score += 3.0
                elif action in ("audit:write",):
                    if skill_id_norm in ("audit_sealing", "cryptographic_signing", "evidence_vault"):
                        score += 3.0

                if score > best_score:
                    best_score = score
                    best_agent = agent
                    best_skill = skill

        # Require a minimum relevance threshold so unrelated tasks don't false-match
        if best_score < 2.0:
            return None, None, 0.0

        return best_agent, best_skill, best_score

