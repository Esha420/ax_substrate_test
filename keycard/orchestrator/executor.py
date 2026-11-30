"""
executor.py: Execution State Tracking, Multi-Agent Dispatch & Result Aggregation
================================================================================
Executes an ExecutionPlan step-by-step, tracks individual subtask states
(PENDING, RUNNING, COMPLETED, REJECTED_BY_POLICY, FAILED), performs identity-aware
delegation per subtask, validates returned results (including RS256 seals),
and aggregates everything into one consolidated report for the user.
"""

from dataclasses import dataclass, field
from enum import Enum
import json
import time
from typing import Any, Dict, List, Optional
import httpx

from .delegation import DelegatedCredential, DelegationError, DelegationManager
from .planner import ExecutionPlan, Subtask


class SubtaskStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    REJECTED_BY_POLICY = "REJECTED_BY_POLICY"
    FAILED = "FAILED"


@dataclass
class SubtaskResult:
    subtask: Subtask
    status: SubtaskStatus = SubtaskStatus.PENDING
    assigned_agent: Optional[str] = None
    delegated_scopes: List[str] = field(default_factory=list)
    delegation_lineage: List[str] = field(default_factory=list)
    http_status: Optional[int] = None
    output_text: str = ""
    error_reason: Optional[str] = None
    validation_passed: Optional[bool] = None
    validation_note: str = ""
    elapsed_seconds: float = 0.0


@dataclass
class ExecutionReport:
    plan: ExecutionPlan
    root_credential: DelegatedCredential
    results: List[SubtaskResult] = field(default_factory=list)
    audit_events: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def completed_results(self) -> List[SubtaskResult]:
        return [r for r in self.results if r.status == SubtaskStatus.COMPLETED]

    @property
    def rejected_results(self) -> List[SubtaskResult]:
        return [r for r in self.results if r.status == SubtaskStatus.REJECTED_BY_POLICY]

    @property
    def failed_results(self) -> List[SubtaskResult]:
        return [r for r in self.results if r.status == SubtaskStatus.FAILED]

    @property
    def pending_results(self) -> List[SubtaskResult]:
        return [r for r in self.results if r.status == SubtaskStatus.PENDING]

    def summary_counts(self) -> Dict[str, int]:
        return {
            "total": len(self.results),
            "completed": len(self.completed_results),
            "rejected_by_policy": len(self.rejected_results),
            "failed": len(self.failed_results),
            "pending": len(self.pending_results),
        }


class ExecutionOrchestrator:
    """Executes planned subtasks with per-task delegation and state tracking."""

    def __init__(
        self,
        delegation_manager: DelegationManager,
        verify_seal_fn: Optional[Any] = None,
    ):
        self.delegation_manager = delegation_manager
        self.verify_seal_fn = verify_seal_fn

    def execute_plan(
        self,
        plan: ExecutionPlan,
        root_credential: DelegatedCredential,
        override_token: Optional[str] = None,
    ) -> ExecutionReport:
        """
        Executes each subtask in dependency order, tracking state transitions
        and aggregating all verified outcomes and policy rejections.
        """
        report = ExecutionReport(plan=plan, root_credential=root_credential)
        results_by_id: Dict[str, SubtaskResult] = {
            st.id: SubtaskResult(
                subtask=st,
                status=SubtaskStatus.PENDING,
                assigned_agent=st.assigned_agent.name if st.assigned_agent else None,
            )
            for st in plan.subtasks
        }
        report.results = [results_by_id[st.id] for st in plan.subtasks]

        has_separate_audit_step = any(
            st.action == "audit:write" and st.assigned_agent is not None
            for st in plan.subtasks
        )

        for st in plan.subtasks:
            res = results_by_id[st.id]

            # 1. Handle unroutable / unavailable agent
            if st.assigned_agent is None or not st.assigned_agent.available:
                res.status = SubtaskStatus.FAILED
                res.error_reason = st.routing_note or "No suitable or available agent discovered"
                continue

            # 2. Check dependencies (if an upstream step failed/rejected, note it;
            #    audit_sealing can still seal available findings + policy rejection evidence)
            upstream_outputs: List[str] = []
            blocked_by_dep = False
            for dep_id in st.depends_on:
                dep_res = results_by_id.get(dep_id)
                if not dep_res:
                    continue
                if dep_res.status == SubtaskStatus.COMPLETED and dep_res.output_text:
                    upstream_outputs.append(f"[{dep_res.subtask.title}]: {dep_res.output_text}")
                elif dep_res.status in (SubtaskStatus.FAILED, SubtaskStatus.REJECTED_BY_POLICY):
                    if st.action != "audit:write":
                        blocked_by_dep = True
                        res.status = SubtaskStatus.FAILED
                        res.error_reason = f"Skipped because dependency '{dep_id}' ended with {dep_res.status.value}"
                        break
                    else:
                        upstream_outputs.append(
                            f"[{dep_res.subtask.title} - {dep_res.status.value}]: {dep_res.error_reason}"
                        )
            if blocked_by_dep:
                continue

            res.status = SubtaskStatus.RUNNING
            t0 = time.time()

            # 3. Identity-aware dynamic delegation (RFC 8693 token exchange)
            subject_tok = override_token or root_credential.access_token
            # If the subtask is a prohibited action (e.g. db:delete), request the agent's
            # normal read/investigate scope so the request reaches the agent's Cedar middleware,
            # OR if STS itself blocks prohibited scopes, capture that policy rejection too.
            scopes_to_request = self._resolve_attenuated_scopes(st, root_credential.scopes)

            try:
                delegated_cred = self.delegation_manager.exchange_token(
                    subject_token=subject_tok,
                    audience=st.assigned_agent.base_url,
                    requested_scopes=scopes_to_request,
                )
                res.delegated_scopes = delegated_cred.scopes
                res.delegation_lineage = delegated_cred.lineage
            except DelegationError as exc:
                res.elapsed_seconds = time.time() - t0
                res.http_status = exc.status_code
                res.status = SubtaskStatus.REJECTED_BY_POLICY
                res.error_reason = f"Keycard STS rejected delegation ({exc.error_code}): {exc.message}"
                continue

            # 4. Build A2A JSON-RPC payload with upstream context
            task_text = st.description
            if upstream_outputs:
                context_blob = "\n".join(upstream_outputs)
                task_text = f"{st.description}\n\nContext from prior subtasks:\n{context_blob}"

            if st.action == "incident:investigate" and has_separate_audit_step:
                task_text = f"[ORCHESTRATOR_DIRECT] {task_text}"

            payload = {
                "jsonrpc": "2.0",
                "id": f"req-{st.id}-{int(time.time())}",
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": f"msg-{st.id}-{int(time.time())}",
                        "role": "ROLE_USER",
                        "parts": [{"text": task_text}],
                    }
                },
            }

            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {delegated_cred.access_token}",
                "A2A-Version": "1.0",
                "X-Requested-Action": st.action,
                "X-Target-Resource": st.resource,
            }

            try:
                resp = httpx.post(
                    st.assigned_agent.rpc_url,
                    headers=headers,
                    json=payload,
                    timeout=40.0,
                )
                res.elapsed_seconds = time.time() - t0
                res.http_status = resp.status_code

                if resp.status_code in (401, 403):
                    res.status = SubtaskStatus.REJECTED_BY_POLICY
                    raw_reason = self._extract_error_reason(resp)
                    if resp.status_code == 403:
                        res.error_reason = (
                            f"Authorization policy denied '{st.action}' on '{st.resource}' "
                            f"(HTTP 403: {raw_reason})"
                        )
                    else:
                        res.error_reason = (
                            f"Credential rejected for '{st.action}' on '{st.resource}' "
                            f"(HTTP 401: {raw_reason})"
                        )
                    continue

                if resp.status_code != 200:
                    res.status = SubtaskStatus.FAILED
                    res.error_reason = f"HTTP {resp.status_code}: {resp.text}"
                    continue

                data = resp.json()
                if "error" in data:
                    res.status = SubtaskStatus.FAILED
                    res.error_reason = json.dumps(data["error"])
                    continue

                output_text = self._extract_a2a_text(data)
                res.output_text = output_text

                # 5. Validate returned result
                valid, note = self._validate_result(st, output_text)
                res.validation_passed = valid
                res.validation_note = note
                res.status = SubtaskStatus.COMPLETED if valid else SubtaskStatus.FAILED
                if not valid:
                    res.error_reason = note

            except Exception as exc:
                res.elapsed_seconds = time.time() - t0
                res.status = SubtaskStatus.FAILED
                res.error_reason = str(exc)

        report.audit_events = self.delegation_manager.fetch_audit_trail()
        return report

    @staticmethod
    def _resolve_attenuated_scopes(st: Subtask, held_scopes: List[str]) -> List[str]:
        """
        Computes least-privilege scopes for the subtask without exceeding held scopes.
        For destructive actions (db:delete/drop/truncate), delegates only the agent's
        permitted read/investigate scopes so Cedar middleware evaluates the action.
        """
        if st.action in ("db:delete", "db:drop", "db:truncate", "admin:root"):
            base = [s for s in ("incident:investigate", "db:read") if s in held_scopes]
            return base or ["incident:investigate"]
        attenuated = [s for s in st.required_scopes if s in held_scopes]
        return attenuated or st.required_scopes

    @staticmethod
    def _extract_a2a_text(data: Dict[str, Any]) -> str:
        try:
            parts = data["result"]["task"]["status"]["message"]["parts"]
            return parts[0]["text"]
        except Exception:
            return json.dumps(data)

    @staticmethod
    def _extract_error_reason(resp: httpx.Response) -> str:
        try:
            body = resp.json()
            return body.get("error_description") or body.get("error") or resp.text
        except Exception:
            return resp.text

    def _validate_result(self, st: Subtask, output_text: str) -> tuple[bool, str]:
        if not output_text or not output_text.strip():
            return False, "Agent returned empty output"

        if st.action == "audit:write" and self.verify_seal_fn is not None:
            try:
                is_valid = bool(self.verify_seal_fn(output_text))
                if is_valid:
                    return True, "RS256 cryptographic evidence seal verified"
                return False, "RS256 cryptographic evidence seal verification failed"
            except SystemExit:
                return False, "RS256 cryptographic evidence seal verification failed"
            except Exception as exc:
                return False, f"Seal verification error: {exc}"

        return True, "Output validated"

