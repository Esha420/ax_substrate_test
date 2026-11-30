"""
cedar_policy.py: AWS Cedar Policy Engine for Keycard Multi-Agent Authorization

This module provides the independent Cedar authorization engine evaluated locally
by each agent's middleware before executing any business logic.

Policies enforce:
1. Permit: Agent B may investigate incidents and read database logs on 'production/customers'
   when delegated under human principal 'alice' with a valid token.
2. Permit: Agent C may write cryptographic audit records to 'audit/vault'
   when delegated under human principal 'alice'.
3. Forbid: Any agent attempting destructive operations (db:delete, db:drop, db:truncate)
   is explicitly forbidden regardless of prompt or caller.
"""

from typing import Dict, Any, Tuple
import cedarpy
from cedarpy import is_authorized

# ==============================================================================
# 1. CEDAR POLICIES DEFINITIONS
# ==============================================================================
CEDAR_POLICIES = """
// -----------------------------------------------------------------------------
// Policy 1: Allow Agent B to perform Incident Investigation on production databases
// -----------------------------------------------------------------------------
@id("policy_agent_b_investigate")
permit(
    principal == Keycard::Agent::"agent-b",
    action in [Keycard::Action::"incident:investigate", Keycard::Action::"db:read"],
    resource
)
when {
    (resource == Keycard::Resource::"production/customers" ||
     resource == Keycard::Resource::"production/incident-logs") &&
    context.root_subject == "alice" &&
    context.token_valid == true
};

// -----------------------------------------------------------------------------
// Policy 2: Allow Agent C to seal and archive audit records
// -----------------------------------------------------------------------------
@id("policy_agent_c_audit_vault")
permit(
    principal == Keycard::Agent::"agent-c",
    action == Keycard::Action::"audit:write",
    resource == Keycard::Resource::"audit/vault"
)
when {
    context.root_subject == "alice" &&
    context.token_valid == true
};

// -----------------------------------------------------------------------------
// Policy 3: Explicit Forbid - Prohibit destructive database operations (Zero Trust)
// -----------------------------------------------------------------------------
@id("policy_forbid_db_destruction")
forbid(
    principal,
    action in [
        Keycard::Action::"db:delete",
        Keycard::Action::"db:drop",
        Keycard::Action::"db:truncate",
        Keycard::Action::"admin:root"
    ],
    resource
);
"""


def evaluate_cedar(
    principal_id: str,
    action_id: str,
    resource_id: str,
    context: Dict[str, Any]
) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Evaluates a request against Cedar policies.
    
    Returns:
        (allowed: bool, decision: str, diagnostics: dict)
        decision is 'PERMIT' or 'DENY'
    """
    request = {
        "principal": f'Keycard::Agent::"{principal_id}"',
        "action": f'Keycard::Action::"{action_id}"',
        "resource": f'Keycard::Resource::"{resource_id}"',
        "context": context
    }

    try:
        authz_res = is_authorized(request, CEDAR_POLICIES, [])
        is_allowed = bool(authz_res.allowed)
        decision = "PERMIT" if is_allowed else "DENY"
        
        diagnostics = {
            "reasons": list(authz_res.diagnostics.reasons),
            "errors": list(authz_res.diagnostics.errors)
        }
        return is_allowed, decision, diagnostics
    except Exception as e:
        # Fail closed on any evaluation error
        return False, "DENY", {"errors": [str(e)], "reasons": []}


def format_observability_block(
    subject: str,
    actor: str,
    audience: str,
    scope: str,
    principal: str,
    action: str,
    resource: str,
    decision: str,
    reason: str = None
) -> str:
    """
    Formats the exact authorization observability view specified in the showcase design.
    """
    lines = [
        f"[IDENTITY] Subject: {subject} Actor: {actor}",
        f"[TOKEN VALIDATION] Audience: {audience} Scope: {scope} JWT Signature: VALID Revocation: ACTIVE",
        f"[CEDAR AUTHORIZATION] Principal: {principal} Action: {action} Resource: {resource} Decision: {decision}"
    ]
    if decision == "PERMIT":
        lines.append(f"[EXECUTION] Agent {principal.upper()}: INVESTIGATION STARTED")
    else:
        lines.append(f"[EXECUTION] Agent {principal.upper()}: OPERATION BLOCKED Reason: {reason or 'Cedar policy denied request'}")
    return "\n".join(lines)


if __name__ == "__main__":
    # Self-test
    allowed, decision, diag = evaluate_cedar(
        "agent-b", "incident:investigate", "production/customers",
        {"root_subject": "alice", "token_valid": True}
    )
    print("Self-test 1 (Investigate):", decision, "Allowed:", allowed)

    allowed, decision, diag = evaluate_cedar(
        "agent-b", "db:delete", "production/customers",
        {"root_subject": "alice", "token_valid": True}
    )
    print("Self-test 2 (Delete):", decision, "Allowed:", allowed)
