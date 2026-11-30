# Keycard Multi-Agent (A2A) Production Architecture & Governance

This repository implements a production-grade **Autonomous Multi-Agent Authorization Architecture** using the official **Keycard A2A SDK** (`keycardai-a2a`, `keycardai-starlette`) and the **Google Agent-to-Agent (A2A) Protocol** (`a2a-sdk`), reusing open-source executors from [`a2aproject/a2a-samples`](https://github.com/a2aproject/a2a-samples).

Rather than relying on static scripts, mock payloads, or shared root API keys, the system demonstrates **autonomous multi-hop delegation**, **human user identity preservation**, **in-process middleware request interception**, **cryptographic evidence sealing**, and **centralized governance with cascading revocation**.

---

## 1. System Architecture & Component Overview

```mermaid
flowchart TD
    subgraph Human["Human Layer"]
        Alice["Alice (Human Principal)<br/>Authenticates via Local Keycard-Compatible STS/IdP Simulator<br/>sub='alice', sub_profile='user'"]
    end

    subgraph Orchestration["Client & Orchestration Layer"]
        AgentA["Agent A: Orchestrator Client (agent_a.py)<br/>- Natural Language Understanding (NVIDIA Nemotron LLM)<br/>- Task & Scope Identification<br/>- Submits Alice's User Token for Delegation"]
    end

    subgraph SecurityFabric["Keycard Security Fabric (Port 8088)"]
        IdP["Keycard-Compatible STS/IdP Simulator (/idp/login)<br/>- Authenticates Human User Alice<br/>- Issues User Token with sub_profile='user'"]
        STS["Keycard Local STS Server (/oauth/token)<br/>- RFC 8414 OAuth Metadata<br/>- Dynamic RS256 JWKS (/oauth/jwks)<br/>- RFC 8693 Token Exchange<br/>- Central Session Revocation (/oauth/revoke)<br/>- Immutable Delegation Audit Ledger (/audit)"]
    end

    subgraph AgentB_Service["Agent B Microservice (Port 9002)"]
        B_MW["KeycardAuthBackend Middleware<br/>- Intercepts Inbound Requests Locally<br/>- Validates RS256 Signature against STS JWKS<br/>- Strictly Enforces 'incident:investigate' and 'db:read'<br/>- Yields Control to Executor (PASSTHROUGH)"]
        B_EXEC["IncidentInvestigatorExecutor<br/>- NVIDIA Nemotron LLM Reasoning<br/>- Findings Synthesis and Containment Planning<br/>- Autonomous DelegationClient (Hop 2 Exchange)"]
        B_MW -->|"Permitted (Passthrough)"| B_EXEC
    end

    subgraph AgentC_Service["Agent C Microservice (Port 9003)"]
        C_MW["KeycardAuthBackend Middleware<br/>- Intercepts Inbound Requests Locally<br/>- Validates RS256 Signature against STS JWKS<br/>- Strictly Enforces 'audit:write' (403 if Missing)<br/>- Validates Nested Actor Lineage"]
        C_EXEC["AuditVaultSignerExecutor<br/>- Canonical SHA-256 Evidence Digest<br/>- RS256 RSA Private Key Signature<br/>- Public Verification Endpoint (/verify)"]
        C_MW -->|"Permitted (Passthrough)"| C_EXEC
    end

    Alice -->|"1. User Authentication (Local IdP Simulator)"| IdP
    IdP -->|"2. Genuine User Token (sub_profile='user')"| Alice
    Alice -->|"3. Natural Language Task + User Token"| AgentA
    AgentA -->|"4. RFC 8693 Token Exchange (subject_token=Alice Token)"| STS
    AgentA -->|"5. POST /a2a/jsonrpc (Bearer Token B)"| B_MW
    B_EXEC -->|"6. Autonomous Token Exchange for Token C"| STS
    B_EXEC -->|"7. POST /a2a/jsonrpc (Bearer Token C)"| C_MW
    C_EXEC -->|"8. Verifiable Evidence Seal"| B_EXEC
    B_EXEC -->|"9. Complete Sealed Report"| AgentA
    AgentA -->|"10. Cryptographic Evidence Verification"| Alice
```

---

## 2. Architectural Clarity: Where Does the Middleware Live?

A critical architectural distinction to maintain:
- **Keycard STS (Port 8088) is OUT-OF-BAND**: It is **not** an in-line API gateway. Agent payload traffic never passes through STS. STS only issues, exchanges, and revokes tokens.
- **Keycard Middleware is EMBEDDED IN EACH AGENT**: `KeycardAuthBackend` sits directly inside Agent B and Agent C's HTTP application pipeline. Every incoming HTTP request is intercepted and policed locally by the receiving agent before hitting any business logic.
- **Middleware Semantics**: In ASGI/Starlette, authentication middleware **never returns an HTTP 200 OK**. It either **rejects** an unauthorized request (`401 Unauthorized` or `403 Forbidden`) or **passes through** (`request.user` populated), allowing the downstream A2A JSON-RPC handler to process the request and return the application response.

```mermaid
flowchart LR
    subgraph Agent_A["Agent A (Caller)"]
        A_Out["HTTP Client"]
    end

    subgraph Agent_B["Agent B (Receiver - Port 9002)"]
        B_MW["KeycardAuthBackend Middleware<br/>(Runs on EVERY incoming request)"]
        B_App["Agent Logic / LLM Executor"]
        B_MW -->|"Valid RS256 and Scopes (Yield / Passthrough)"| B_App
        B_MW -->|"Invalid Signature or Expired"| Deny401["401 Unauthorized"]
        B_MW -->|"Missing Required Scope"| Deny403["403 Forbidden"]
        B_App -->|"Execution Successful"| Resp200["HTTP 200 OK (A2A JSON-RPC)"]
    end

    subgraph OutOfBand["Out-of-Band Authority"]
        STS["Keycard STS (Port 8088)<br/>- Public JWKS (/oauth/jwks)<br/>- Revocation Registry"]
    end

    A_Out -->|"Direct HTTP POST /a2a/jsonrpc (Bearer JWT)"| B_MW
    B_MW -.->|"Resolves Public Key via JWKS"| STS
    B_MW -.->|"Checks Session Revocation"| STS
```

---

## 3. Platform Integration vs. Local Reference Architecture

To maintain rigorous technical precision, this codebase separates **Official Keycard SDK Components** from the **Local Reference Simulator**:

| Component | Layer | Implementation Source | Responsibility |
|---|---|---|---|
| **`KeycardAuthBackend`** | Agent Middleware | Official SDK (`keycardai-starlette`) | Intercepts requests, validates Bearer tokens via public JWKS, builds `KeycardUser` and `KeycardAuthCredentials`, handles RFC 6750 / RFC 9728 challenges. |
| **`DelegationClient`** | Agent Client | Official SDK (`keycardai-a2a`) | Performs RFC 8693 token exchange preserving user context in delegation chain; wraps Google A2A `SendMessage` requests. |
| **`keycard_user`** | Context Helper | Official SDK (`keycardai-a2a`) | Extracts `KeycardUser` (carrying `sub`, `client_id`, `scopes`, and `access_token`) from the A2A execution context. |
| **`requires`** | Route Guard | Official SDK (`keycardai-starlette`) | Declarative decorator enforcing required scopes (`insufficient_scope` 403 challenge). |
| **`keycard_server.py`** | Security Fabric | Local Reference Simulator | Local OAuth 2.0 / RFC 8693 Authorization Server (Port 8088) emulating the contract of Keycard Cloud Zone (`https://<zone_id>.keycard.cloud`). |
| **`cedar_policy.py`** | Authorization Engine | In-Process Policy Evaluator (`cedarpy`) | Local Cedar policy engine directly evaluated by Agent B and Agent C middleware to enforce fine-grained ABAC decisions (`PERMIT` vs `DENY`). |

### Live Cedar Policy Authorization (`cedar_policy.py`)
Each receiving agent independently evaluates Cedar policies before allowing execution:

```cedar
// Policy 1: Permit Agent B to investigate incidents on production databases for Alice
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

// Policy 2: Permit Agent C to cryptographically seal audit records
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

// Policy 3: Explicit Zero-Trust Forbid - Prohibit destructive database operations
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
```

---

## 4. The 5-Stage Showcase Flow: Secure Multi-Agent Authorization

> **Central Principle:** An agent can communicate with another agent, but it **cannot execute an operation** unless its identity, delegated permissions, and applicable authorization policies allow it.

```text
┌───────────────────────────┐     ┌───────────────────────────┐     ┌───────────────────────────┐
│         STAGE 01          │     │         STAGE 02          │     │         STAGE 03          │
│ Agent Identity & Lineage  │ ──> │   Middleware Policing     │ ──> │ Cedar Policy Evaluation   │
│ • Alice IdP Auth (OIDC)   │     │ • JWT Signature (RS256)   │     │ • Principal: agent-b      │
│ • RFC 8693 Token Exchange │     │ • Audience & Expiry Check │     │ • Action: incident:inv... │
│ • act: agent-a -> agent-b │     │ • Real-Time Revocation    │     │ • Decision: PERMIT / DENY │
└───────────────────────────┘     └───────────────────────────┘     └───────────────────────────┘
                                                                                  │
                                                                                  ▼
┌───────────────────────────┐     ┌───────────────────────────┐     ┌───────────────────────────┐
│         STAGE 05          │     │         STAGE 04          │     │    EXECUTION BOUNDARY     │
│   Security Verification   │ <── │ Autonomous Agent Exec     │ <── │ If PERMIT: Yields control │
│ • Observability View      │     │ • Nemotron LLM Reasoning  │     │ If DENY: 403 Forbidden    │
│ • Scenario A (Permit)     │     │ • Autonomous Hop 2 Deleg. │     │ (Executor NOT touched!)   │
│ • Scenario B (Deny)       │     │ • Agent C Evidence Seal   │     └───────────────────────────┘
└───────────────────────────┘     └───────────────────────────┘
```

### The 5 Stages Explained:
1. **Stage 01: Agent Identity and Delegation**: Alice authenticates through the **local Keycard-compatible STS/IdP simulator** (`/idp/login`). Agent A receives Alice's user context (`sub_profile='user'`) and performs RFC 8693 token exchange for Agent B. Agent B subsequently exchanges credentials for Agent C, preserving Alice as the root human principal in the nested actor chain:
   ```text
   Alice (sub)
     └── Agent A (act)
           └── Agent B (nested act)
                 └── Agent C (token recipient)
   ```
   Lineage: `[alice -> agent-a -> agent-b -> agent-c]`. Agent C is the recipient of Token C, not an actor in its own incoming token.
2. **Stage 02: Middleware Enforcement**: Every inbound request is intercepted locally by `KeycardAuthBackend` inside the receiving agent. JWT signature, audience, expiry, revocation, and basic scopes are validated before agent logic is invoked.
3. **Stage 03: Cedar Policy Authorization**: The middleware sends the request attributes (principal, action, resource, context) to the embedded Cedar engine. Cedar evaluates policies and returns `PERMIT` or `DENY`.
   > **Critical Architecture Detail:** `context.token_valid == true` is supplied **exclusively by trusted server-side middleware** after successful cryptographic and revocation validation. It is **never** accepted directly from the agent request or LLM-generated parameters.
4. **Stage 04: Autonomous Agent Execution**: If permitted, Agent B reasons on the incident, generates containment plans, and autonomously delegates audit sealing to Agent C. Agent C computes a SHA-256 digest and cryptographically signs it with an RSA-256 private key.
5. **Stage 05: Security Verification**: Both successful operations (Scenario A) and unauthorized attempts (Scenario B) are recorded with full observability:
   - Signed evidence verified against Agent C's RSA public key, with the delegation lineage recorded in the signed payload.
   - The RSA signature verifies that the corresponding private key signed the evidence, while the validated Keycard token exchange chain establishes that the operations were legitimately delegated.

---

## 5. Live Demonstration Scenarios

Use one consistent realistic incident scenario throughout:
> *"Investigate unauthorized database access on the production customers table and seal findings."*

### Scenario A — Authorized Operation (Expected: PERMIT)
```bash
python agent_a.py --scenario-a
```
- Alice authenticates via IdP.
- Agent A delegates to Agent B with `incident:investigate` and `db:read`.
- Agent B middleware intercepts, validates RS256 token and active session.
- Cedar policy engine evaluates:
  - `Principal`: `agent-b` | `Action`: `incident:investigate` | `Resource`: `production/customers`
  - Decision: **`PERMIT`** (matches `policy_agent_b_investigate`).
- Agent B executes, investigates logs, and autonomously delegates to Agent C.
- Agent C middleware evaluates Cedar:
  - `Principal`: `agent-c` | `Action`: `audit:write` | `Resource`: `audit/vault`
  - Decision: **`PERMIT`** (matches `policy_agent_c_audit_vault`).
- Agent C cryptographically seals the findings (SHA-256 digest + RS256 signature).

### Scenario B — Prohibited Operation Attempt (Expected: DENY)
```bash
python agent_a.py --scenario-b
```
- Agent attempts a destructive `db:delete` operation on `production/customers`.
- Middleware validates token.
- Cedar evaluates the requested action against policy:
  - `Principal`: `agent-b` | `Action`: `db:delete` | `Resource`: `production/customers`
  - Decision: **`DENY`** (triggered by `policy_forbid_db_destruction`).
- **Result:** Request is rejected with **`HTTP 403 Forbidden`**. The protected operation **never executes**!
- **Key Takeaway:** Proves that an agent cannot execute a high-privilege destructive operation just because an LLM prompt generated it.

---

## 6. Authorization Observability View

During the demonstration, the live authorization observability view provides real-time auditability:

```text
[IDENTITY] Subject: alice Actor: agent-a
[TOKEN VALIDATION] Audience: agent-b Scope: incident:investigate db:read JWT Signature: VALID Revocation: ACTIVE
[CEDAR AUTHORIZATION] Principal: agent-b Action: incident:investigate Resource: production/customers Decision: PERMIT
[EXECUTION] Agent B: INVESTIGATION STARTED
Agent B: INVESTIGATION COMPLETED
```

And for the unauthorized request:
```text
[IDENTITY] Subject: alice Actor: agent-a
[TOKEN VALIDATION] Audience: agent-b Scope: incident:investigate db:read JWT Signature: VALID Revocation: ACTIVE
[CEDAR AUTHORIZATION] Principal: agent-b Action: db:delete Resource: production/customers Decision: DENY
[EXECUTION] Agent B: OPERATION BLOCKED Reason: Cedar policy forbid_db_destruction denied action 'db:delete' on 'production/customers'
```

---

## 7. Human Identity vs. Machine Credentials & Delegation Lineage

### Distinguishing Human Users from Client Applications
- **Machine-to-Machine (`client_credentials`)**: Authenticates an application acting on its own behalf. The token has `sub_profile: "app"` and `sub: "<client_id>"`. There is no human user present.
- **Human User Delegation (`/idp/login` / OIDC)**: Alice authenticates through an Identity Provider. The resulting token has `sub_profile: "user"` and `sub: "alice"`.
- **RFC 8693 Token Exchange**: When Agent A requests a token for Agent B, it supplies Alice's User Token as `subject_token`. Keycard preserves Alice as the root subject while establishing an unforgeable `act` (actor) chain:

```text
Alice (Human Principal)
  └─ Initial User Token: [sub: "alice", sub_profile: "user", client_id: "agent-a"]
      │
      ▼ (Hop 1: Agent A exchanges Alice's User Token for Agent B)
Token B:
  • sub:         "alice"
  • sub_profile: "user"
  • aud:         "http://127.0.0.1:9002"
  • client_id:   "agent-a"
  • act:         {"sub": "agent-a"}
  • scope:       "incident:investigate db:read audit:write"  <-- Attenuated
      │
      ▼ (Hop 2: Agent B autonomously exchanges Token B for Agent C)
Token C:
  • sub:         "alice"
  • sub_profile: "user"
  • aud:         "http://127.0.0.1:9003"
  • client_id:   "agent-b"
  • act:         {"sub": "agent-b", "act": {"sub": "agent-a"}}  <-- Cryptographic Lineage Preserved
  • scope:       "audit:write"                                  <-- Narrowed to least privilege
```

---

## 8. End-to-End Execution Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Alice (Human User)
    participant IdP as Keycard IdP Simulator (Port 8088)
    participant A as Agent A (Orchestrator)
    participant STS as Keycard STS (8088)
    participant B_MW as Agent B Middleware
    participant B as Agent B (Investigator: 9002)
    participant C_MW as Agent C Middleware
    participant C as Agent C (Vault Signer: 9003)

    Alice->>IdP: 1. User Login (Local IdP Simulator)
    IdP-->>Alice: Alice's User Token (sub='alice', sub_profile='user')

    Alice->>A: 2. Task: Investigate suspicious DB access on production database and save findings to audit vault
    Note over A: NVIDIA Nemotron LLM parses intent:<br/>Operations: [read_db, investigate, write_vault]<br/>Scopes: [incident:investigate, db:read, audit:write]

    A->>STS: 3. POST /oauth/token (RFC 8693 Token Exchange, subject_token=Alice User Token)
    STS-->>A: 4. Token B (aud: 9002, act: agent-a, scopes: incident:investigate db:read)

    A->>B_MW: 5. POST /a2a/jsonrpc (Bearer Token B)
    Note over B_MW: Middleware validates RS256 signature against STS JWKS<br/>Checks audience=9002, scopes=['incident:investigate', 'db:read']<br/>Action: PASSTHROUGH (Permitted)
    B_MW->>B: Dispatch to Investigator Executor

    Note over B: Nemotron LLM reasons on database logs<br/>Identifies anomalous queries and formulates containment

    Note over B: Autonomous Hop 2 Triggered
    B->>STS: 6. POST /oauth/token (RFC 8693 Token Exchange for Agent C)
    STS-->>B: 7. Token C (aud: 9003, act: agent-b -> agent-a, scope: audit:write)

    B->>C_MW: 8. POST /a2a/jsonrpc (Bearer Token C)
    Note over C_MW: Middleware validates RS256 signature<br/>Enforces scope='audit:write' (403 if missing)<br/>Action: PASSTHROUGH (Permitted)
    C_MW->>C: Dispatch to Audit Vault Signer

    Note over C: Computes SHA-256 digest of findings<br/>Signs digest with RSA RS256 private key
    C-->>B: SEAL-xxxx (Verifiable Evidence Record + Signature)
    B-->>A: Complete Investigation Report with Embedded Seal
    
    Note over A: Verifies signature against Agent C public key (/vault/public_key)<br/>Confirms 6-event chronological STS audit trail
    A-->>Alice: Final Verified Report (Tamper-Proof and Audit-Ready)
```

---

## 9. Natural-Language Entry Point (`agent_a.py`)

Users interact with the system using **plain-English instructions**. No manual `curl` commands or token handling are required.

### Interactive Mode:
```bash
python agent_a.py
```
```text
======================================================================
       KEYCARD MULTI-AGENT (A2A) AUTONOMOUS WORKFLOW
  Natural Language ➔ Orchestrator ➔ Keycard STS ➔ Multi-Hop Agents
======================================================================

Enter your natural-language task (or press Enter for default):
Default: Investigate suspicious database access on the production database. Analyze the access logs, identify the responsible activity, and save the investigation findings in the audit vault.

Alice > 
```

### Direct Command-Line Execution:
```bash
python agent_a.py "Investigate unauthorized database access on production customers table and seal findings"
```

### Real-Time Terminal Output Layout:
```text
── PLANNING ───────────────────────────────────────────────
[Agent A] Interpreting natural-language user intent...
[Agent A] ✓ Intent interpreted via NVIDIA Nemotron LLM:
  • Summary:         Investigate unauthorized database access on production DB
  • Operations:      ['analyze_access_logs', 'identify_responsible_activity', 'save_findings_to_audit_vault']
  • Target Agents:   ['log_analyzer', 'db_access_monitor', 'audit_vault_writer']
  • Required Scopes: ['incident:investigate', 'db:read', 'audit:write']

── AUTHENTICATION & TOKEN EXCHANGE ────────────────────────
[Keycard STS/IdP Simulator] Authenticating human user 'alice' through local simulator...
  • User Credential:    AUTHENTICATED via Local IdP Simulator (sub='alice', sub_profile='user')
  • Session ID:         sess_40c1524b4f34
  • User Root Scopes:   support:read tasks:delegate incident:investigate db:read audit:write

[Keycard STS] Performing RFC 8693 Token Exchange for Agent B (http://127.0.0.1:9002)...
  • Subject Token:      Alice's User Token (Delegation Lineage Root)
  • Requesting Actor:   agent-a (Agent A)
  • Exchanged Token B:  ACQUIRED
  • Target Audience:    http://127.0.0.1:9002
  • Attenuated Scopes:  incident:investigate db:read audit:write
  • Delegation Lineage: [alice (User) -> agent-a (Actor) -> http://127.0.0.1:9002]

── AGENT B: INCIDENT INVESTIGATION ────────────────────────
[Agent A] Invoking Agent B via Google A2A JSON-RPC (Bearer Token B)...
[Agent B] ✓ Investigation Completed in 4.42s
  • Category: Unauthorized Database Access
  • Findings: Log analysis identified 47 anomalous queries from external IP 203.0.113.42 between 02:14–02:38 UTC. Queries targeted sensitive tables (users, payments, credentials) using a decommissioned service account.
  • Containment Action: Immediately revoked compromised service account, blocked source IP at perimeter, set database to read-only, and opened high-priority SOC ticket.

── AGENT C: AUDIT VAULT SEAL & VERIFICATION ───────────────
[Agent A] Retrieving Agent C public key and verifying cryptographic signature...

======================================================================
   AGENT C CRYPTOGRAPHIC AUDIT EVIDENCE VERIFIER                      
======================================================================
  • Seal ID:            SEAL-1795510556-43684A
  • Signer:             Agent C (Audit Vault Signer)
  • Algorithm:          RS256 (RSASSA-PKCS1-v1_5 with SHA-256)
  • Evidence Digest:    sha256:dfd83251b9d3e3506121ff650e78188f68f98b24e040b502d5183bfadc8f6e68
  • Delegated Lineage:  [alice -> agent-a -> agent-b -> agent-c]
  • Signature (B64):    S9kI1ZXRcjbOVjCaKhM1cQ1cOkxJxXJ1W86N...
----------------------------------------------------------------------
  ✔ CRYPTOGRAPHIC SIGNATURE VALID
    Evidence digest verified against Agent C RSA public key.
    Signed evidence verified, with the delegation lineage recorded in the signed payload.
======================================================================

── KEYCARD DELEGATION AUDIT LEDGER ────────────────────────
  1. [USER_AUTHENTICATED_IDP] decision=AUTHORIZED actor=alice target=
  2. [TOKEN_EXCHANGE_SUCCESS] decision=AUTHORIZED actor=agent-a target=http://127.0.0.1:9002
  3. [AGENT_AUTHORIZATION] decision=AUTHORIZED actor=Agent B (Incident Investigator) target=/a2a/jsonrpc
  4. [TOKEN_EXCHANGE_SUCCESS] decision=AUTHORIZED actor=agent-b target=http://127.0.0.1:9003
  5. [AGENT_AUTHORIZATION] decision=AUTHORIZED actor=Agent C (Audit Vault Signer) target=/a2a/jsonrpc
  6. [EVIDENCE_SIGNED] decision=AUTHORIZED actor=Agent C (Audit Vault Signer) target=SEAL-1795510556-43684A

── FINAL RESULT ───────────────────────────────────────────
  • Incident Investigation:  COMPLETED
  • Audit Vault Record:      STORED
  • Cryptographic Seal:      VERIFIED (RS256 Signature Valid)
  • Runtime Authorization:   VERIFIED (Least-Privilege Maintained across 2 Hops)
```

---

## 10. Real-Time Middleware Event Logging

Agent B and Agent C's embedded middleware (`KeycardAuthBackend`) emits structured logs in real time as requests are intercepted:

### Agent B Middleware Log (Read Path):
```text
[14:40:51] [AGENT B MIDDLEWARE] ── INCOMING A2A REQUEST ──
  • Endpoint: /a2a/jsonrpc | Method: POST
  • Token Verification: VALID RS256 JWKS SIGNATURE (Keycard STS Port 8088)
  • Principal Context: sub='alice' (Human User), sub_profile='user'
  • Calling Client Application: client_id='agent-a'
  • Required Scope: 'incident:investigate' | Held Scopes: ['incident:investigate', 'db:read', 'audit:write']
  • Scope Evaluation: GRANTED (Policy Verified)
  • Middleware Action: PASSTHROUGH (Permitted) ➔ Yielding to Investigator Executor (A2A Handler will return response)
```

### Agent C Middleware Log (Write Path):
```text
[14:40:56] [AGENT C MIDDLEWARE] ── INCOMING A2A REQUEST ──
  • Endpoint: /a2a/jsonrpc | Method: POST
  • Token Verification: VALID RS256 JWKS SIGNATURE (Keycard STS Port 8088)
  • Principal Context: sub='alice' (Human User), sub_profile='user'
  • Calling Client Application: client_id='agent-b' (Agent B)
  • Required Scope: 'audit:write' | Held Scopes: ['audit:write']
  • Scope Evaluation: GRANTED (Permission Attenuation Verified)
  • Middleware Action: PASSTHROUGH (Permitted) ➔ Yielding to Audit Vault Signer (A2A Handler will return response)
```

---

## 11. Security Defenses & Attack Testing

The gateway polices both authentication (401) and authorization/scope boundaries (403):

| Test Scenario | Attack Description | Expected Code | Defensive Mechanism |
|---|---|:---:|---|
| **Unauthenticated Request** | Calling Agent B without Authorization header | `401 Unauthorized` | Intercepted by `KeycardAuthBackend` |
| **Tampered Token** | Altering JWT signature bytes | `401 Unauthorized` | Fails RS256 cryptographic signature check |
| **Expired Token** | Presenting token past its TTL | `401 Unauthorized` | Fails timestamp expiration check |
| **Audience Replay** | Replaying Agent B token against Agent C | `401 Unauthorized` | Audience mismatch (`aud != http://127.0.0.1:9003`) |
| **Missing Permission** | Token holds `support:read` but lacks `audit:write` | `403 Forbidden` | Strict scope enforcement |
| **Scope Escalation** | Requesting prohibited scope (`db:delete`) | `403 Forbidden` | Intercepted by Keycard STS delegation policy |
| **Unauthorized Delegator** | Rogue agent attempting token exchange | `403 Forbidden` | Intercepted by registered delegator policy |
| **Session Revocation** | Calling agents after administrator kill switch | `401 Unauthorized` | Central session invalidation |

### Run Automated Security Tests via CLI:

#### 1. Unauthorized Operation Test (`db:delete`):
```bash
python agent_a.py --test-unauthorized
```
```text
── SECURITY TEST: UNAUTHORIZED OPERATION ATTEMPT (HTTP 403) 
[Scenario] Agent A attempts to delegate prohibited scope 'db:delete' to Agent B.
  • Keycard STS Response: HTTP 403 Forbidden
  • Policy Interception:  Scope escalation detected. Scope 'db:delete' is prohibited.
  • ✔ SECURITY VERIFIED: Destructive action was blocked at the gateway.
```

#### 2. Central Kill Switch Revocation Test:
```bash
python agent_a.py --test-revocation
```
```text
── SECURITY TEST: CENTRAL REVOCATION & KILL SWITCH (HTTP 401) 
[Scenario] Alice's session is revoked centrally at Keycard STS. Downstream tokens are rejected.
  • Revocation status: Session 'sess_xxxx' has been revoked immediately across all downstream agents.
  • Agent B Middleware: HTTP 401 Unauthorized
  • ✔ SECURITY VERIFIED: Lineage invalidation propagated to downstream agent.
```

---

## 12. Quickstart & Production Runbook

### Prerequisites
- Python 3.10+
- Virtual environment with dependencies installed:
  ```bash
  cd keycard
  source .venv/bin/activate
  ```

### Configuration (`.env`)
Create or verify [.env](file:///home/berrybytes/Office/Assignment/keycard/.env) (template in [.env.example](file:///home/berrybytes/Office/Assignment/keycard/.env.example)):
```bash
NVIDIA_API_KEY="your-nvidia-api-key"
NVIDIA_MODEL="nvidia/nemotron-3.5-lightning-30b-a3b"
STS_URL="http://127.0.0.1:8088"
AGENT_B_URL="http://127.0.0.1:9002"
AGENT_C_URL="http://127.0.0.1:9003"
```

### 1. Start Services
Launch all three microservices in the background:
```bash
./start_servers.sh
```
Check health:
```bash
curl -s http://127.0.0.1:8088/health | jq .
curl -s http://127.0.0.1:9002/health | jq .
curl -s http://127.0.0.1:9003/health | jq .
```

### 2. Run the Workflow (3 Options)

#### Option A: Natural-Language Orchestrator (Recommended)
```bash
python agent_a.py
```
Or with custom input:
```bash
python agent_a.py "Investigate repeated failed authentication attempts on bastion host"
```

#### Option B: Multi-Stage Showcase Runner
```bash
./demo_stages.sh 1 "Custom Incident"   # Run Scenario 1 (Happy Path)
./demo_stages.sh 2                     # Run Scenario 2 (7 Security Attacks)
./demo_stages.sh 3                     # Run Scenario 3 (Kill Switch)
./demo_stages.sh all                   # Run all scenarios
```

#### Option C: Reproduce with Raw `curl` Commands
See [Raw `curl` Reproduction Guide](file:///home/berrybytes/.gemini/antigravity/brain/17def851-2e32-4fc9-bb3f-c894c3764a65/KEYCARD_A2A_ARCHITECTURE_AND_DEMO_GUIDE.md#4-end-to-end-demonstration-playbook) for exact copy-pasteable commands for every step.

---

## 13. File & Component Reference

| File | Role |
|---|---|
| [agent_a.py](file:///home/berrybytes/Office/Assignment/keycard/agent_a.py) | Natural language entry point and workflow orchestrator supporting Scenario A & B. |
| [agent_b_server.py](file:///home/berrybytes/Office/Assignment/keycard/agent_b_server.py) | Agent B Incident Investigator (Port 9002), Google A2A server, Nemotron LLM reasoning, Cedar middleware. |
| [agent_c_server.py](file:///home/berrybytes/Office/Assignment/keycard/agent_c_server.py) | Agent C Audit Vault Signer (Port 9003), RS256 cryptographic evidence signer, Cedar middleware. |
| [cedar_policy.py](file:///home/berrybytes/Office/Assignment/keycard/cedar_policy.py) | AWS Cedar Policy Engine (`cedarpy`) evaluating fine-grained ABAC policies for Agent B & C. |
| [keycard_server.py](file:///home/berrybytes/Office/Assignment/keycard/keycard_server.py) | Keycard Local STS Server (Port 8088), RFC 8414 metadata, JWKS, RFC 8693 exchange. |
| [verify_seal.py](file:///home/berrybytes/Office/Assignment/keycard/verify_seal.py) | Standalone CLI verifier for Agent C RSA digital signatures. |
| [decode_jwt.py](file:///home/berrybytes/Office/Assignment/keycard/decode_jwt.py) | Runtime authorization visibility inspector (`act` claim, scopes, lineage). |
| [start_servers.sh](file:///home/berrybytes/Office/Assignment/keycard/start_servers.sh) | Starts all services in the background and verifies health. |
| [stop_servers.sh](file:///home/berrybytes/Office/Assignment/keycard/stop_servers.sh) | Cleanly terminates all running services. |
| [demo_stages.sh](file:///home/berrybytes/Office/Assignment/keycard/demo_stages.sh) | Interactive terminal showcase runner. |
| [.env](file:///home/berrybytes/Office/Assignment/keycard/.env) | Configuration file for NVIDIA NIM API key and service endpoints. |
