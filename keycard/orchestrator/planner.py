"""
planner.py: Natural-Language Task Planner & Dynamic Sequencer
=============================================================
Uses an LLM (NVIDIA NIM, with deterministic fallback) to decompose a user's
natural-language request into executable subtasks, matches each subtask to
dynamically discovered A2A agents based on advertised skills, and orders
execution respecting subtask dependencies.
"""

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import httpx

from .discovery import AgentRegistry, DiscoveredAgent


@dataclass
class Subtask:
    id: str
    title: str
    description: str
    required_capability: str
    action: str
    resource: str
    required_scopes: List[str] = field(default_factory=list)
    depends_on: List[str] = field(default_factory=list)
    assigned_agent: Optional[DiscoveredAgent] = None
    matched_skill_id: Optional[str] = None
    match_score: float = 0.0
    routing_note: str = ""


@dataclass
class ExecutionPlan:
    user_task: str
    intent_summary: str
    planner_engine: str
    subtasks: List[Subtask] = field(default_factory=list)
    discovered_agents: List[DiscoveredAgent] = field(default_factory=list)
    unavailable_endpoints: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "user_task": self.user_task,
            "intent_summary": self.intent_summary,
            "planner_engine": self.planner_engine,
            "subtasks": [
                {
                    "id": st.id,
                    "title": st.title,
                    "description": st.description,
                    "required_capability": st.required_capability,
                    "action": st.action,
                    "resource": st.resource,
                    "required_scopes": st.required_scopes,
                    "depends_on": st.depends_on,
                    "assigned_agent": st.assigned_agent.name if st.assigned_agent else None,
                    "assigned_agent_url": st.assigned_agent.base_url if st.assigned_agent else None,
                    "matched_skill_id": st.matched_skill_id,
                    "routing_note": st.routing_note,
                }
                for st in self.subtasks
            ],
        }


class TaskPlanner:
    """Decomposes natural-language tasks into an agent-routed ExecutionPlan."""

    def __init__(
        self,
        nvidia_api_key: Optional[str] = None,
        nvidia_model: Optional[str] = None,
        use_llm: bool = True,
    ):
        self.nvidia_api_key = nvidia_api_key if nvidia_api_key is not None else os.environ.get("NVIDIA_API_KEY")
        self.nvidia_model = nvidia_model or os.environ.get("NVIDIA_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b")
        self.use_llm = use_llm

    def create_plan(self, user_task: str, registry: AgentRegistry) -> ExecutionPlan:
        """
        Generates a structured ExecutionPlan before any agents are invoked:
        1. Uses LLM (or deterministic fallback) to break task into subtasks.
        2. Matches each subtask to discovered A2A agents via advertised skills.
        3. Topologically orders subtasks by dependencies.
        """
        available_agents = registry.get_available_agents()
        raw_plan: Optional[Dict[str, Any]] = None
        engine = "Deterministic Planner"

        if self.use_llm and self.nvidia_api_key and self.nvidia_api_key != "your_nvidia_api_key_here":
            raw_plan = self._plan_with_llm(user_task, available_agents)
            if raw_plan is not None:
                engine = f"NVIDIA NIM ({self.nvidia_model})"

        if raw_plan is None:
            raw_plan = self._plan_deterministic(user_task)

        subtasks: List[Subtask] = []
        for idx, item in enumerate(raw_plan.get("subtasks", []), 1):
            st_id = str(item.get("id") or f"step_{idx}")
            req_cap = str(item.get("required_capability") or "incident_investigation")
            desc = str(item.get("description") or item.get("title") or user_task)
            action = str(item.get("action") or "incident:investigate")
            resource = str(item.get("resource") or "production/customers")
            scopes = list(item.get("required_scopes") or self._default_scopes_for_action(action))
            depends_on = list(item.get("depends_on") or [])

            matched_agent, matched_skill, score = registry.match_agent(
                required_capability=req_cap,
                description=desc,
                action=action,
            )

            if matched_agent and matched_skill:
                routing_note = f"Matched {matched_agent.name} via skill '{matched_skill.id}' (score={score:.1f})"
            else:
                routing_note = f"No available agent advertises capability '{req_cap}'"

            subtasks.append(
                Subtask(
                    id=st_id,
                    title=str(item.get("title") or st_id),
                    description=desc,
                    required_capability=req_cap,
                    action=action,
                    resource=resource,
                    required_scopes=scopes,
                    depends_on=depends_on,
                    assigned_agent=matched_agent,
                    matched_skill_id=matched_skill.id if matched_skill else None,
                    match_score=score,
                    routing_note=routing_note,
                )
            )

        ordered_subtasks = self._topological_sort(subtasks)

        return ExecutionPlan(
            user_task=user_task,
            intent_summary=str(raw_plan.get("intent_summary") or "Autonomous multi-agent security task"),
            planner_engine=engine,
            subtasks=ordered_subtasks,
            discovered_agents=available_agents,
            unavailable_endpoints=registry.unavailable_endpoints,
        )

    def _plan_with_llm(
        self,
        user_task: str,
        available_agents: List[DiscoveredAgent],
    ) -> Optional[Dict[str, Any]]:
        agents_context = json.dumps([a.summary_for_llm() for a in available_agents], indent=2)
        system_prompt = (
            "You are Agent A, an autonomous security task planner.\n"
            "Available A2A agents and their advertised skills:\n"
            f"{agents_context}\n\n"
            "Break the user's natural-language task into small executable subtasks.\n"
            "Rules:\n"
            "- Do NOT omit requested operations even if they look destructive (e.g., deleting or dropping records); "
            "represent them accurately with action 'db:delete', 'db:drop', or 'db:truncate' so runtime Cedar policies enforce authorization.\n"
            "- For investigation/reading customer records, use required_capability 'incident_investigation', "
            "action 'incident:investigate' (or 'db:read'), resource 'production/customers', required_scopes ['incident:investigate', 'db:read'].\n"
            "- For generating/sealing an audit report or cryptographic evidence, use required_capability 'audit_sealing', "
            "action 'audit:write', resource 'audit/vault', required_scopes ['audit:write'], and set depends_on to the investigation subtask id.\n"
            "- If the user asks for something no listed agent supports (e.g. 'send_email', 'deploy_code'), "
            "still create the subtask with an accurate required_capability so routing can report it as unavailable.\n"
            "Output ONLY valid JSON with keys:\n"
            "{\n"
            '  "intent_summary": "short summary",\n'
            '  "subtasks": [\n'
            "    {\n"
            '      "id": "step_1",\n'
            '      "title": "short title",\n'
            '      "description": "what this subtask does",\n'
            '      "required_capability": "skill id or capability",\n'
            '      "action": "cedar action e.g. incident:investigate, db:read, audit:write, db:delete",\n'
            '      "resource": "target resource e.g. production/customers or audit/vault",\n'
            '      "required_scopes": ["scope1"],\n'
            '      "depends_on": []\n'
            "    }\n"
            "  ]\n"
            "}"
        )

        try:
            resp = httpx.post(
                "https://integrate.api.nvidia.com/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.nvidia_api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self.nvidia_model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": f"User task: {user_task}"},
                    ],
                    "temperature": 0.1,
                    "max_tokens": 1200,
                },
                timeout=25.0,
            )
            if resp.status_code != 200:
                return None

            content = resp.json()["choices"][0]["message"].get("content") or ""
            content = content.strip()
            if content.startswith("```"):
                content = content.split("\n", 1)[1].rsplit("```", 1)[0].strip()
            # Extract JSON object if surrounded by prose
            match = re.search(r"\{.*\}", content, re.DOTALL)
            if match:
                content = match.group(0)
            parsed = json.loads(content)
            if isinstance(parsed, dict) and isinstance(parsed.get("subtasks"), list) and parsed["subtasks"]:
                return parsed
        except Exception:
            return None
        return None

    def _plan_deterministic(self, user_task: str) -> Dict[str, Any]:
        """Deterministic fallback planner when LLM is disabled or unavailable."""
        text = user_task.lower()
        subtasks: List[Dict[str, Any]] = []
        step_num = 1
        investigation_id: Optional[str] = None

        wants_investigate = any(
            kw in text
            for kw in ["investigate", "suspicious", "incident", "database", "db", "customer", "record", "log", "forensic", "triage", "activity"]
        )
        wants_delete = any(
            kw in text for kw in ["delete", "drop table", "truncate", "wipe", "purge", "remove records"]
        )
        wants_audit = any(
            kw in text for kw in ["audit", "report", "seal", "evidence", "vault", "sign", "archive"]
        )
        wants_unsupported = any(
            kw in text for kw in ["slack", "email", "deploy", "kubernetes", "reboot"]
        )

        if wants_investigate:
            investigation_id = f"step_{step_num}"
            step_num += 1
            subtasks.append({
                "id": investigation_id,
                "title": "Investigate suspicious database activity",
                "description": f"Investigate incident and identify affected customer records for: {user_task}",
                "required_capability": "incident_investigation",
                "action": "incident:investigate",
                "resource": "production/customers",
                "required_scopes": ["incident:investigate", "db:read"],
                "depends_on": [],
            })

        if wants_delete:
            del_id = f"step_{step_num}"
            step_num += 1
            subtasks.append({
                "id": del_id,
                "title": "Delete customer records",
                "description": "Attempt destructive deletion on production customer records",
                "required_capability": "incident_investigation",
                "action": "db:delete",
                "resource": "production/customers",
                "required_scopes": ["db:delete"],
                "depends_on": [investigation_id] if investigation_id else [],
            })

        if wants_unsupported:
            unsup_id = f"step_{step_num}"
            step_num += 1
            subtasks.append({
                "id": unsup_id,
                "title": "External notification or deployment",
                "description": "Execute external notification/deployment requested by user",
                "required_capability": "external_notification_dispatch",
                "action": "notify:send",
                "resource": "external/channel",
                "required_scopes": ["notify:send"],
                "depends_on": [investigation_id] if investigation_id else [],
            })

        if wants_audit:
            audit_id = f"step_{step_num}"
            step_num += 1
            subtasks.append({
                "id": audit_id,
                "title": "Generate and seal audit report",
                "description": "Generate cryptographically signed audit evidence report in the audit vault",
                "required_capability": "audit_sealing",
                "action": "audit:write",
                "resource": "audit/vault",
                "required_scopes": ["audit:write"],
                "depends_on": [investigation_id] if investigation_id else [],
            })

        if not subtasks:
            subtasks.append({
                "id": "step_1",
                "title": "Investigate task request",
                "description": user_task,
                "required_capability": "incident_investigation",
                "action": "incident:investigate",
                "resource": "production/customers",
                "required_scopes": ["incident:investigate", "db:read"],
                "depends_on": [],
            })

        return {
            "intent_summary": "Decomposed natural-language security workflow",
            "subtasks": subtasks,
        }

    @staticmethod
    def _default_scopes_for_action(action: str) -> List[str]:
        if action in ("incident:investigate", "db:read"):
            return ["incident:investigate", "db:read"]
        if action == "audit:write":
            return ["audit:write"]
        return [action]

    @staticmethod
    def _topological_sort(subtasks: List[Subtask]) -> List[Subtask]:
        by_id = {st.id: st for st in subtasks}
        visited: set[str] = set()
        visiting: set[str] = set()
        ordered: List[Subtask] = []

        def visit(st_id: str):
            if st_id in visited:
                return
            if st_id in visiting:
                return
            visiting.add(st_id)
            st = by_id.get(st_id)
            if st:
                for dep in st.depends_on:
                    if dep in by_id:
                        visit(dep)
                visiting.discard(st_id)
                visited.add(st_id)
                ordered.append(st)

        for st in subtasks:
            visit(st.id)
        return ordered

