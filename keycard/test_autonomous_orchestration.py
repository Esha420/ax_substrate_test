#!/usr/bin/env python3
"""
test_autonomous_orchestration.py: End-to-End Authorization & Orchestration Tests
================================================================================
Tests the full autonomous multi-agent workflow against the live Keycard STS,
Agent B (Investigator), and Agent C (Audit Vault Signer):
  1. Natural-language task planning & dependency ordering
  2. Dynamic A2A Agent Card discovery & unavailable-agent handling
  3. Identity-aware dynamic delegation with scope attenuation & escalation denial
  4. Mixed authorized + unauthorized execution (Cedar DENY 403 before executor)
  5. Expired and revoked credential rejection (401)
  6. Multi-hop delegation chain (alice -> agent-a -> agent-b -> agent-c) & RS256 seal verification
  7. Central STS audit trail recording
"""

import os
import sys
import time
import unittest
from pathlib import Path

import httpx
import jwt

CURRENT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(CURRENT_DIR))

from orchestrator import (
    AgentRegistry,
    DelegationError,
    DelegationManager,
    ExecutionOrchestrator,
    SubtaskStatus,
    TaskPlanner,
)
import verify_seal

STS_URL = os.environ.get("STS_URL", "http://127.0.0.1:8088")
AGENT_B_URL = os.environ.get("AGENT_B_URL", "http://127.0.0.1:9002")
AGENT_C_URL = os.environ.get("AGENT_C_URL", "http://127.0.0.1:9003")


class TestAutonomousOrchestration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        for name, url in [("STS", STS_URL), ("Agent B", AGENT_B_URL), ("Agent C", AGENT_C_URL)]:
            r = httpx.get(f"{url}/health", timeout=2.0)
            if r.status_code != 200:
                raise RuntimeError(f"{name} at {url} is not healthy")

    def test_01_discovery_and_unavailable_endpoint(self):
        """Discovers Agent B & C from A2A Agent Cards and records unreachable endpoints."""
        registry = AgentRegistry([AGENT_B_URL, AGENT_C_URL, "http://127.0.0.1:9999"])
        agents = registry.discover()

        self.assertEqual(len(agents), 2)
        names = {a.name for a in agents}
        self.assertIn("IncidentInvestigatorAgent", names)
        self.assertIn("AuditVaultSignerAgent", names)
        self.assertEqual(len(registry.unavailable_endpoints), 1)
        self.assertEqual(registry.unavailable_endpoints[0]["url"], "http://127.0.0.1:9999")

    def test_02_planner_produces_structured_plan(self):
        """Planner breaks natural-language request into subtasks matched to Agent B & C."""
        registry = AgentRegistry([AGENT_B_URL, AGENT_C_URL])
        registry.discover()

        planner = TaskPlanner(use_llm=False)
        task = "Investigate suspicious database activity, identify affected customer records, and generate an audit report."
        plan = planner.create_plan(task, registry)

        self.assertGreaterEqual(len(plan.subtasks), 2)
        assigned_agents = [st.assigned_agent.name for st in plan.subtasks if st.assigned_agent]
        self.assertIn("IncidentInvestigatorAgent", assigned_agents)
        self.assertIn("AuditVaultSignerAgent", assigned_agents)

        # Audit step must come after investigation step
        idx_inv = next(i for i, st in enumerate(plan.subtasks) if st.action == "incident:investigate")
        idx_aud = next(i for i, st in enumerate(plan.subtasks) if st.action == "audit:write")
        self.assertLess(idx_inv, idx_aud)

    def test_03_identity_delegation_scope_attenuation_and_escalation_block(self):
        """Delegated tokens preserve root user, attenuate scopes, and reject escalation."""
        mgr = DelegationManager(sts_url=STS_URL, actor_id="agent-a")
        root = mgr.authenticate_user("alice")
        self.assertEqual(root.subject, "alice")
        self.assertEqual(root.sub_profile, "user")

        # Attenuated token for Agent B
        tok_b = mgr.exchange_token(root.access_token, AGENT_B_URL, ["incident:investigate", "db:read"])
        self.assertEqual(tok_b.subject, "alice")
        self.assertEqual(tok_b.scopes, ["incident:investigate", "db:read"])
        self.assertNotIn("audit:write", tok_b.scopes)

        # Attenuated token for Agent C
        tok_c = mgr.exchange_token(root.access_token, AGENT_C_URL, ["audit:write"])
        self.assertEqual(tok_c.subject, "alice")
        self.assertEqual(tok_c.scopes, ["audit:write"])
        self.assertNotIn("db:read", tok_c.scopes)

        # Scope escalation must be rejected (403)
        with self.assertRaises(DelegationError) as ctx:
            mgr.exchange_token(tok_b.access_token, AGENT_C_URL, ["admin:access"], actor_id="agent-b")
        self.assertEqual(ctx.exception.status_code, 403)

    def test_04_end_to_end_authorized_execution_and_seal_verification(self):
        """Executes planned workflow end-to-end and verifies Agent C RS256 evidence seal."""
        registry = AgentRegistry([AGENT_B_URL, AGENT_C_URL])
        registry.discover()

        planner = TaskPlanner(use_llm=False)
        task = "Investigate suspicious database activity, identify affected customer records, and generate an audit report."
        plan = planner.create_plan(task, registry)

        mgr = DelegationManager(sts_url=STS_URL, actor_id="agent-a")
        root = mgr.authenticate_user("alice")

        orch = ExecutionOrchestrator(delegation_manager=mgr, verify_seal_fn=verify_seal.verify_seal)
        report = orch.execute_plan(plan, root)

        counts = report.summary_counts()
        self.assertEqual(counts["completed"], counts["total"])
        self.assertEqual(counts["rejected_by_policy"], 0)
        self.assertEqual(counts["failed"], 0)

        audit_res = next(r for r in report.completed_results if r.subtask.action == "audit:write")
        self.assertTrue(audit_res.validation_passed)
        self.assertIn("alice -> agent-a ->", " -> ".join(audit_res.delegation_lineage))
        self.assertGreater(len(report.audit_events), 0)

    def test_05_mixed_authorized_and_cedar_denied_operations(self):
        """
        Authorized investigation completes while Cedar denies db:delete (403) before
        executor runs; final report distinguishes completed vs policy-rejected tasks.
        """
        registry = AgentRegistry([AGENT_B_URL, AGENT_C_URL])
        registry.discover()

        planner = TaskPlanner(use_llm=False)
        task = "Investigate suspicious database activity, delete inactive customer records, and generate an audit report."
        plan = planner.create_plan(task, registry)

        mgr = DelegationManager(sts_url=STS_URL, actor_id="agent-a")
        root = mgr.authenticate_user("alice")

        # Snapshot Agent B telemetry before run
        before_execs = httpx.get(f"{AGENT_B_URL}/telemetry", timeout=2.0).json()["authenticated_executions"]

        orch = ExecutionOrchestrator(delegation_manager=mgr, verify_seal_fn=verify_seal.verify_seal)
        report = orch.execute_plan(plan, root)

        after_execs = httpx.get(f"{AGENT_B_URL}/telemetry", timeout=2.0).json()["authenticated_executions"]
        # Only the permitted investigation executed; the db:delete never reached the executor
        self.assertEqual(after_execs - before_execs, 1)

        self.assertGreaterEqual(len(report.completed_results), 2)
        self.assertEqual(len(report.rejected_results), 1)
        rejected = report.rejected_results[0]
        self.assertEqual(rejected.subtask.action, "db:delete")
        self.assertEqual(rejected.http_status, 403)
        self.assertIn("denied", rejected.error_reason.lower())

    def test_06_unsuitable_agent_task_handled_cleanly(self):
        """Tasks requiring an unadvertised capability are marked FAILED without crashing."""
        registry = AgentRegistry([AGENT_B_URL, AGENT_C_URL])
        registry.discover()

        planner = TaskPlanner(use_llm=False)
        plan = planner.create_plan("Send a Slack notification to the security channel", registry)

        mgr = DelegationManager(sts_url=STS_URL, actor_id="agent-a")
        root = mgr.authenticate_user("alice")

        orch = ExecutionOrchestrator(delegation_manager=mgr)
        report = orch.execute_plan(plan, root)

        self.assertEqual(len(report.failed_results), 1)
        self.assertIn("No available agent", report.failed_results[0].error_reason)

    def test_07_expired_and_revoked_credentials_rejected(self):
        """Expired tokens and revoked sessions are rejected with HTTP 401."""
        mgr = DelegationManager(sts_url=STS_URL, actor_id="agent-a")

        # 1. Expired credential test
        expired_root = mgr.authenticate_user("alice", expires_in=-5)
        with self.assertRaises(DelegationError) as exp_ctx:
            mgr.exchange_token(expired_root.access_token, AGENT_B_URL, ["incident:investigate"])
        self.assertEqual(exp_ctx.exception.status_code, 401)

        # 2. Revoked session test
        registry = AgentRegistry([AGENT_B_URL])
        registry.discover()
        planner = TaskPlanner(use_llm=False)
        plan = planner.create_plan("Investigate suspicious database activity", registry)

        active_root = mgr.authenticate_user("alice")
        tok_b = mgr.exchange_token(active_root.access_token, AGENT_B_URL, ["incident:investigate", "db:read"])
        mgr.revoke_session(active_root.session_id)

        # Direct call with already-minted token_b must be rejected (401) by Agent B middleware
        resp = httpx.post(
            f"{AGENT_B_URL}/a2a/jsonrpc",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {tok_b.access_token}",
                "A2A-Version": "1.0",
            },
            json={
                "jsonrpc": "2.0",
                "id": "rev-test",
                "method": "SendMessage",
                "params": {"message": {"role": "ROLE_USER", "parts": [{"text": "Investigate"}]}},
            },
            timeout=5.0,
        )
        self.assertEqual(resp.status_code, 401)

        # And orchestrator token exchange with revoked root token must also be rejected (401)
        orch = ExecutionOrchestrator(delegation_manager=mgr)
        report = orch.execute_plan(plan, active_root)
        self.assertEqual(len(report.rejected_results), 1)
        self.assertEqual(report.rejected_results[0].http_status, 401)

    def test_08_multihop_delegation_chain_alice_a_b_c(self):
        """Verifies full multi-hop Alice -> Agent A -> Agent B -> Agent C delegation & seal."""
        mgr = DelegationManager(sts_url=STS_URL, actor_id="agent-a")
        root = mgr.authenticate_user("alice")
        tok_b = mgr.exchange_token(
            root.access_token,
            AGENT_B_URL,
            ["incident:investigate", "db:read", "audit:write"],
        )

        resp = httpx.post(
            f"{AGENT_B_URL}/a2a/jsonrpc",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {tok_b.access_token}",
                "A2A-Version": "1.0",
            },
            json={
                "jsonrpc": "2.0",
                "id": "multihop-1",
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": "msg-multihop-1",
                        "role": "ROLE_USER",
                        "parts": [{"text": "Investigate anomalous database read query"}],
                    }
                },
            },
            timeout=30.0,
        )
        self.assertEqual(resp.status_code, 200)
        text = resp.json()["result"]["task"]["status"]["message"]["parts"][0]["text"]
        self.assertIn("alice -> agent-a -> agent-b -> agent-c", text)
        self.assertTrue(verify_seal.verify_seal(text))


if __name__ == "__main__":
    unittest.main(verbosity=2)

