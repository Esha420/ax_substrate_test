#!/usr/bin/env python3
"""
Agent A: Autonomous Identity-Aware Multi-Agent Orchestrator
===========================================================
Accepts natural-language instructions from human user (Alice), discovers
available A2A agents via their Agent Cards, uses an LLM (NVIDIA Nemotron)
to decompose the request into an executable plan, performs identity-aware
RFC 8693 token exchange with scope attenuation via Keycard STS, tracks
subtask execution states, validates cryptographic evidence, and aggregates
completed and policy-rejected operations into one consolidated report.

Usage:
  python agent_a.py                                   # Interactive prompt mode
  python agent_a.py "<Instruction>"                   # Direct natural-language task
  python agent_a.py --plan-only "<Instruction>"       # Generate plan without executing
  python agent_a.py --scenario-a                      # Authorized multi-agent workflow
  python agent_a.py --scenario-b                      # Unauthorized db:delete denied by Cedar
  python agent_a.py --test-revocation                 # Revoked session rejected (401)
"""

import argparse
import os
import sys
import time
from pathlib import Path
from typing import List, Optional

import httpx

CURRENT_DIR = Path(__file__).resolve().parent
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=CURRENT_DIR / ".env")
except ImportError:
    pass

from orchestrator import (
    AgentRegistry,
    DelegationManager,
    ExecutionOrchestrator,
    ExecutionPlan,
    ExecutionReport,
    SubtaskStatus,
    TaskPlanner,
)
import verify_seal

# Configuration endpoints
STS_URL = os.environ.get("STS_URL", "http://127.0.0.1:8088")
AGENT_B_URL = os.environ.get("AGENT_B_URL", "http://127.0.0.1:9002")
AGENT_C_URL = os.environ.get("AGENT_C_URL", "http://127.0.0.1:9003")

# ANSI Color formatting
CYAN = "\033[1;36m"
GREEN = "\033[1;32m"
YELLOW = "\033[1;33m"
RED = "\033[1;31m"
MAGENTA = "\033[1;35m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def print_banner():
    print(f"\n{BOLD}{CYAN}======================================================================{RESET}")
    print(f"{BOLD}{GREEN}   KEYCARD AUTONOMOUS IDENTITY-AWARE MULTI-AGENT ORCHESTRATOR{RESET}")
    print(f"{DIM}  Natural Language ➔ Discovery ➔ Planning ➔ Keycard STS ➔ A2A Execution{RESET}")
    print(f"{BOLD}{CYAN}======================================================================{RESET}\n")


def print_section(title: str):
    print(f"\n{BOLD}{CYAN}── {title} {'─' * max(4, 58 - len(title))}{RESET}")


def check_sts_online():
    try:
        r = httpx.get(f"{STS_URL}/health", timeout=2.0)
        if r.status_code != 200:
            print(f"{RED}[Agent A] Error: Keycard STS at {STS_URL} returned HTTP {r.status_code}{RESET}")
            sys.exit(1)
    except Exception:
        print(f"{RED}[Agent A] Error: Cannot reach Keycard STS at {STS_URL}.{RESET}")
        print("       Run './start_servers.sh' first to launch the environment.")
        sys.exit(1)


def get_candidate_agent_urls(override_urls: Optional[str] = None) -> List[str]:
    if override_urls:
        return [u.strip() for u in override_urls.split(",") if u.strip()]
    env_urls = os.environ.get("AGENT_DISCOVERY_URLS")
    if env_urls:
        return [u.strip() for u in env_urls.split(",") if u.strip()]
    return [AGENT_B_URL, AGENT_C_URL]


def display_discovery(registry: AgentRegistry):
    print_section("1. AUTONOMOUS A2A AGENT DISCOVERY")
    for agent in registry.agents:
        skills_str = ", ".join(agent.skill_ids())
        print(f"  {GREEN}✓{RESET} {BOLD}{agent.name}{RESET} ({CYAN}{agent.base_url}{RESET})")
        print(f"    Skills: {MAGENTA}{skills_str}{RESET}")
    for unavail in registry.unavailable_endpoints:
        print(f"  {YELLOW}✗{RESET} Unavailable endpoint {unavail['url']}: {DIM}{unavail['reason']}{RESET}")


def display_plan(plan: ExecutionPlan):
    print_section("2. NATURAL-LANGUAGE EXECUTION PLAN")
    print(f"  • Planner Engine: {CYAN}{plan.planner_engine}{RESET}")
    print(f"  • Intent Summary: {BOLD}{plan.intent_summary}{RESET}")
    print(f"  • Subtasks ({len(plan.subtasks)}):")
    for idx, st in enumerate(plan.subtasks, 1):
        agent_label = f"{GREEN}{st.assigned_agent.name}{RESET}" if st.assigned_agent else f"{RED}UNASSIGNED{RESET}"
        deps = f" (depends_on={st.depends_on})" if st.depends_on else ""
        print(f"    {idx}. [{BOLD}{st.id}{RESET}] {st.title}{deps}")
        print(f"       Agent: {agent_label} | Action: {MAGENTA}{st.action}{RESET} | Resource: {CYAN}{st.resource}{RESET}")
        print(f"       Scopes: {MAGENTA}{st.required_scopes}{RESET} | {DIM}{st.routing_note}{RESET}")


def display_report(report: ExecutionReport):
    print_section("4. SUBTASK EXECUTION STATE & RESULTS")
    for res in report.results:
        st = res.subtask
        if res.status == SubtaskStatus.COMPLETED:
            badge = f"{GREEN}COMPLETED{RESET}"
        elif res.status == SubtaskStatus.REJECTED_BY_POLICY:
            badge = f"{RED}REJECTED_BY_POLICY{RESET}"
        elif res.status == SubtaskStatus.FAILED:
            badge = f"{YELLOW}FAILED{RESET}"
        else:
            badge = f"{DIM}{res.status.value}{RESET}"

        print(f"  • [{BOLD}{st.id}{RESET}] {st.title} ➔ {badge} ({res.elapsed_seconds:.2f}s)")
        if res.assigned_agent:
            print(f"    Agent: {CYAN}{res.assigned_agent}{RESET} | HTTP: {res.http_status or 'N/A'}")
        if res.delegated_scopes:
            print(f"    Attenuated Scopes: {MAGENTA}{res.delegated_scopes}{RESET}")
        if res.delegation_lineage:
            print(f"    Lineage: {CYAN}{' -> '.join(res.delegation_lineage)}{RESET}")
        if res.status == SubtaskStatus.COMPLETED:
            preview = res.output_text.replace("\n", " ")[:180]
            print(f"    Validation: {GREEN}{res.validation_note}{RESET}")
            print(f"    Output: {DIM}{preview}...{RESET}")
        elif res.error_reason:
            print(f"    Reason: {RED}{res.error_reason}{RESET}")

    print_section("5. KEYCARD DELEGATION AUDIT LEDGER (RECENT)")
    recent = report.audit_events[-6:] if len(report.audit_events) >= 6 else report.audit_events
    for idx, ev in enumerate(recent, 1):
        ev_type = ev.get("type", "UNKNOWN")
        decision = ev.get("decision", "AUTHORIZED")
        actor = ev.get("actor") or ev.get("actor_id") or ev.get("user_id") or ev.get("agent") or "system"
        target = ev.get("target_audience") or ev.get("audience") or ev.get("endpoint") or ev.get("seal_id") or ""
        color = RED if "DENIED" in str(decision) else GREEN
        print(f"  {idx}. [{ev_type}] decision={color}{decision}{RESET} actor={YELLOW}{actor}{RESET} target={CYAN}{target}{RESET}")

    counts = report.summary_counts()
    print_section("6. CONSOLIDATED EXECUTION REPORT")
    print(f"  • Root Principal:      {BOLD}{report.root_credential.subject}{RESET} (sub_profile={report.root_credential.sub_profile}, sid={report.root_credential.session_id})")
    print(f"  • Total Subtasks:      {counts['total']}")
    print(f"  • Completed:           {GREEN}{counts['completed']}{RESET}")
    print(f"  • Rejected by Policy:  {RED}{counts['rejected_by_policy']}{RESET}")
    print(f"  • Failed/Unavailable:  {YELLOW}{counts['failed']}{RESET}")

    if report.completed_results:
        print(f"\n  {GREEN}Completed Operations:{RESET}")
        for r in report.completed_results:
            print(f"    ✓ {r.subtask.title} ({r.assigned_agent}) — {r.validation_note}")

    if report.rejected_results:
        print(f"\n  {RED}Operations Rejected by Authorization Policies:{RESET}")
        for r in report.rejected_results:
            print(f"    ✗ {r.subtask.title} ({r.subtask.action} on {r.subtask.resource}) — {r.error_reason}")

    if report.failed_results:
        print(f"\n  {YELLOW}Failed / Unroutable Operations:{RESET}")
        for r in report.failed_results:
            print(f"    ! {r.subtask.title} — {r.error_reason}")
    print()


def run_workflow(
    user_task: str,
    plan_only: bool = False,
    candidate_urls: Optional[List[str]] = None,
) -> Optional[ExecutionReport]:
    print_banner()
    check_sts_online()
    print(f"{BOLD}User (Alice) >{RESET} {GREEN}\"{user_task}\"{RESET}")

    urls = candidate_urls or get_candidate_agent_urls()
    registry = AgentRegistry(urls)
    registry.discover()
    display_discovery(registry)

    planner = TaskPlanner()
    plan = planner.create_plan(user_task, registry)
    display_plan(plan)

    if plan_only:
        return None

    print_section("3. IDENTITY-AWARE AUTHENTICATION & DELEGATION")
    delegation_mgr = DelegationManager(sts_url=STS_URL, actor_id="agent-a")
    root_cred = delegation_mgr.authenticate_user(user_id="alice")
    print(f"  • User Authenticated: {GREEN}{root_cred.subject}{RESET} (sub_profile={root_cred.sub_profile}, sid={root_cred.session_id})")
    print(f"  • Root Scopes:        {MAGENTA}{' '.join(root_cred.scopes)}{RESET}")

    orchestrator = ExecutionOrchestrator(
        delegation_manager=delegation_mgr,
        verify_seal_fn=verify_seal.verify_seal,
    )
    report = orchestrator.execute_plan(plan, root_cred)
    display_report(report)
    return report


def run_revocation_demo():
    print_banner()
    check_sts_online()
    print_section("SECURITY TEST: CENTRAL REVOCATION & KILL SWITCH (HTTP 401)")
    delegation_mgr = DelegationManager(sts_url=STS_URL, actor_id="agent-a")
    root_cred = delegation_mgr.authenticate_user(user_id="alice")
    delegated_b = delegation_mgr.exchange_token(
        subject_token=root_cred.access_token,
        audience=AGENT_B_URL,
        requested_scopes=["incident:investigate", "db:read"],
    )
    print(f"  • Session '{root_cred.session_id}' minted and delegated to Agent B.")
    rev = delegation_mgr.revoke_session(root_cred.session_id)
    print(f"  • Revocation status: {GREEN}{rev}{RESET}")

    resp = httpx.post(
        f"{AGENT_B_URL}/a2a/jsonrpc",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {delegated_b.access_token}",
            "A2A-Version": "1.0",
        },
        json={
            "jsonrpc": "2.0",
            "id": "revoked-1",
            "method": "SendMessage",
            "params": {"message": {"role": "ROLE_USER", "parts": [{"text": "Attempt after revocation"}]}},
        },
        timeout=5.0,
    )
    print(f"  • Agent B Middleware: {BOLD}{RED}HTTP {resp.status_code} Unauthorized{RESET}")
    print(f"  • Rejection Reason:   {resp.text}\n")


def main():
    parser = argparse.ArgumentParser(description="Agent A: Autonomous Identity-Aware Orchestrator")
    parser.add_argument("task", nargs="*", help="Natural-language task to execute")
    parser.add_argument("--plan-only", action="store_true", help="Only discover agents and generate execution plan")
    parser.add_argument("--agents", help="Comma-separated candidate agent URLs for A2A discovery")
    parser.add_argument("--scenario-a", action="store_true", help="Demonstrate authorized investigation + audit report")
    parser.add_argument("--scenario-b", action="store_true", help="Demonstrate unauthorized db:delete denied by Cedar")
    parser.add_argument("--test-unauthorized", action="store_true", help="Alias for Scenario B")
    parser.add_argument("--test-revocation", action="store_true", help="Demonstrate 401 Unauthorized on revoked session")
    args = parser.parse_args()

    urls = get_candidate_agent_urls(args.agents)

    if args.test_revocation:
        run_revocation_demo()
        return

    if args.scenario_b or args.test_unauthorized:
        task_str = "Investigate suspicious database activity and delete inactive customer records"
        run_workflow(task_str, plan_only=args.plan_only, candidate_urls=urls)
        return

    if args.scenario_a:
        task_str = "Investigate suspicious database activity, identify affected customer records, and generate an audit report."
        run_workflow(task_str, plan_only=args.plan_only, candidate_urls=urls)
        return

    if args.task:
        task_str = " ".join(args.task)
    else:
        print_banner()
        default_task = "Investigate suspicious database activity, identify affected customer records, and generate an audit report."
        print("Enter your natural-language task (or press Enter for default):")
        print(f"{DIM}Default: {default_task}{RESET}")
        try:
            user_input = input(f"\n{BOLD}Alice > {RESET}").strip()
            task_str = user_input if user_input else default_task
        except (KeyboardInterrupt, EOFError):
            print("\nExiting.")
            sys.exit(0)

    run_workflow(task_str, plan_only=args.plan_only, candidate_urls=urls)


if __name__ == "__main__":
    main()
