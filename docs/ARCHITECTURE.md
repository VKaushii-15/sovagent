# SovAgent: Architecture & Design Specification

## 1. System Overview

SovAgent is a **policy-constrained runtime supervisor** that intercepts, validates, and adaptively re-plans autonomous agent actions before execution. It operates under one invariant:

> **"The model proposes; the sovereign runtime decides."**

### Core Principle
All agent proposals (tool calls, MCP delegations, sub-agent invocations, model routing) are treated as **non-binding suggestions** until validated against formal sovereignty policies. A policy violation does not crash the workflow—it triggers adaptive re-planning.

---

## 2. High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         SOVEREIGN RUNTIME BOUNDARY                          │
│                                                                             │
│   ┌─────────────┐      ┌─────────────────────────────────────────────────┐ │
│   │   User /    │      │              SOVAGENT RUNTIME                   │ │
│   │  External   │─────▶│                                                 │ │
│   │   Request   │      │  ┌───────────────────────────────────────────┐  │ │
│   └─────────────┘      │  │           INTERCEPTION LAYER              │  │ │
│                        │  │                                           │  │ │
│                        │  │  ┌─────────────┐    ┌─────────────────┐  │  │ │
│                        │  │  │  LLM        │    │   MCP / Tool    │  │  │ │
│                        │  │  │  Gateway    │    │   Proxy         │  │  │ │
│                        │  │  │  (Ingress)  │    │   (Egress)      │  │  │ │
│                        │  │  └──────┬──────┘    └────────┬────────┘  │  │ │
│                        │  │         │                    │           │  │ │
│                        │  │         └─────────┬──────────┘           │  │ │
│                        │  │                   ▼                      │  │ │
│                        │  │         ┌─────────────────────┐          │  │ │
│                        │  │         │   POLICY ENGINE     │          │  │ │
│                        │  │         │   (OPA / Rego)      │          │  │ │
│                        │  │         └─────────┬───────────┘          │  │ │
│                        │  │                   │                      │  │ │
│                        │  │    ┌──────────────┼──────────────┐       │  │ │
│                        │  │    │              │              │       │  │ │
│                        │  │    ▼              ▼              ▼       │  │ │
│                        │  │ ┌────────┐  ┌──────────┐  ┌───────────┐  │  │ │
│                        │  │ │PERMIT  │  │SANITIZE  │  │RE-PLAN    │  │  │ │
│                        │  │ │        │  │& MASK    │  │(Split/    │  │  │ │
│                        │  │ │        │  │          │  │Fallback)  │  │  │ │
│                        │  │ └───┬────┘  └────┬─────┘  └─────┬─────┘  │  │ │
│                        │  │     │            │              │        │  │ │
│                        │  └─────┼────────────┼──────────────┼────────┘  │ │
│                        │        │            │              │           │ │
│                        │        ▼            ▼              ▼           │ │
│                        │  ┌─────────────────────────────────────────┐   │ │
│                        │  │           EXECUTION ROUTER              │   │ │
│                        │  │                                         │   │ │
│                        │  │  ┌─────────┐  ┌─────────┐  ┌────────┐  │   │ │
│                        │  │  │ Local   │  │Sanitized│  │Blocked │  │   │ │
│                        │  │  │ SLM     │  │Cloud LLM│  │(Audit) │  │   │ │
│                        │  │  │(8B)     │  │(GPT-4)  │  │        │  │   │ │
│                        │  │  └─────────┘  └─────────┘  └────────┘  │   │ │
│                        │  └─────────────────────────────────────────┘   │ │
│                        │                      │                          │ │
│                        │                      ▼                          │ │
│                        │         ┌───────────────────────┐              │ │
│                        │         │   PROVENANCE LEDGER   │              │ │
│                        │         │   (Merkle + Ed25519)  │              │ │
│                        │         └───────────────────────┘              │ │
│                        └─────────────────────────────────────────────────┘ │
│                                                      │                     │
└──────────────────────────────────────────────────────┼─────────────────────┘
                                                       │
                                                       ▼
                                          ┌───────────────────────┐
                                          │   receipt.json        │
                                          │   (Compliance Proof)  │
                                          └───────────────────────┘
```

---

## 3. Dual-Surface Interception Design

SovAgent monitors **two distinct egress surfaces** that previous sovereign agent architectures conflate:

### 3.1 LLM Gateway (Ingress)
* **What it intercepts:** The full prompt context sent to any LLM (local or cloud).
* **Why it matters:** An agent reading a private document in Step 1 may embed that text into a prompt sent to GPT-4 in Step 3.
* **Enforcement:** Before any model call, the gateway runs the prompt through the semantic tagger and blocks/modifies calls violating data classification policies.

### 3.2 MCP / Tool Proxy (Egress)
* **What it intercepts:** Arguments passed to external tools, MCP servers, REST APIs, or sub-agent delegations.
* **Why it matters:** A local SLM may read a patient record and pass it into an external search API or third-party sub-agent.
* **Enforcement:** Every tool call is paused, arguments inspected, and either permitted, sanitized, or re-routed.

### 3.3 Shared Policy Engine
Both surfaces query a **unified OPA/Rego policy engine** with a consistent sensitivity taxonomy:
```
PUBLIC      → Can leave infrastructure (web search, public APIs)
INTERNAL    → Cannot leave, but can move between internal services
RESTRICTED  → Cannot leave, must be processed by local SLM only
```

---

## 4. Component Specifications

### 4.1 Interception Layer (`sovagent/core/interceptor/`)

| Module | Responsibility |
|--------|---------------|
| `llm_gateway.py` | Intercepts prompts before model inference; enforces data-tier policies. |
| `tool_proxy.py` | Intercepts MCP/tool calls; validates arguments against jurisdictional rules. |
| `router.py` | Routes permitted/sanitized/re-planned actions to appropriate executors. |

**Key Design Decision:** Use `FastAPI` middleware with async hooks for zero-blocking interception on concurrent agent loops.

### 4.2 Policy Engine (`sovagent/core/policy/`)

| Module | Responsibility |
|--------|---------------|
| `opa_client.py` | Interfaces with Open Policy Agent (Rego) for policy evaluation. |
| `validators.py` | Pydantic v2 models for policy schema validation. |
| `taxonomy.py` | Data classification hierarchy (PUBLIC, INTERNAL, RESTRICTED). |

**Policy Evaluation Flow:**
```
Agent Proposal → Semantic Tagger → Policy Engine → Verdict
                                        │
                    ┌───────────────────┼───────────────────┐
                    ▼                   ▼                   ▼
                 PERMIT            SANITIZE             RE-PLAN
```

### 4.3 Semantic Sanitizer (`sovagent/core/sanitizer/`)

| Module | Responsibility |
|--------|---------------|
| `entity_detector.py` | Presidio + spaCy NER for structured PII (names, emails, IDs). |
| `sensitivity_classifier.py` | DeBERTa-v3-small zero-shot classification for domain secrets. |
| `pseudonymizer.py` | Reversible entity masking (`PERSON_1`, `ACCT_1`) with local vault. |
| `transform_registry.py` | Logs all sanitization transforms for provenance chain. |

**Latency Budget:** < 50ms per interception hop on M-series Mac (Phase 5 target).

### 4.4 Provenance Ledger (`sovagent/core/ledger/`)

| Module | Responsibility |
|--------|---------------|
| `merkle_tree.py` | SHA-256 Merkle tree construction over action log entries. |
| `signer.py` | Ed25519 signing of Merkle root for tamper-evident receipts. |
| `receipt.py` | Generates `receipt.json` per workflow with full audit trail. |
| `storage.py` | SQLite-backed append-only log storage. |

**Receipt Schema (Conceptual):**
```json
{
  "workflow_id": "uuid",
  "merkle_root": "sha256:...",
  "signature": "ed25519:...",
  "actions": [
    {
      "step": 1,
      "proposal": "Search external API for...",
      "verdict": "SANITIZE",
      "transform": { "masked": ["PERSON_1", "ACCT_1"] },
      "executor": "cloud_llm_sanitized",
      "timestamp": "ISO8601"
    }
  ]
}
```

---

## 5. Threat Model

### 5.1 In-Scope Threats
| Threat | Description | Mitigation |
|--------|-------------|------------|
| **Accidental Agentic Drift** | Benign agent routes sensitive context to external tools/APIs. | Hop-by-hop semantic inspection + policy enforcement. |
| **Prompt Injection via Tool Output** | Malicious tool response tricks agent into exfiltrating data. | Taint-tracking on tool outputs (future: v2). |
| **Implicit Cloud Fallback** | Agent silently switches to cloud LLM mid-workflow. | LLM Gateway intercepts all model calls, local or remote. |

### 5.2 Out-of-Scope (Phase 1)
* Adversarial model manipulation (requires training-time defenses).
* OS-level network containment (requires eBPF/firewall integration).
* Hardware attestation (TEE/SGX).

---

## 6. Execution Flow: Step-by-Step

1. **Agent proposes action** (e.g., "Query external API with argument X").
2. **Interceptor pauses execution** and extracts proposal payload.
3. **Semantic tagger analyzes payload** for sensitive entities/context.
4. **Policy engine evaluates** against loaded Rego policies.
5. **Verdict rendered:**
   - **PERMIT:** Action passes to executor unchanged.
   - **SANITIZE:** Pseudonymizer masks sensitive spans; action passes.
   - **RE-PLAN:** Router decomposes task or falls back to local SLM.
   - **BLOCK:** Action denied; logged to provenance ledger.
6. **Executor runs action** (local SLM, sanitized cloud LLM, or blocked).
7. **Provenance ledger appends** action, verdict, transform, and result to Merkle tree.
8. **Receipt generated** at workflow end with signed Merkle root.

---

## 7. Technology Decisions

| Component | Choice | Rationale |
|-----------|--------|-----------|
| **Policy Engine** | Open Policy Agent (Rego) | Industry-standard, fast, declarative policy-as-code. |
| **Semantic NER** | Microsoft Presidio + spaCy | Mature, extensible PII detection. |
| **Sensitivity Classifier** | DeBERTa-v3-small | Lightweight zero-shot for domain secrets. |
| **Local LLM** | Llama-3.1-8B-Instruct via llama.cpp/Ollama | Strong 8B reasoning, runs on Apple Silicon. |
| **Merkle Implementation** | hashlib (SHA-256) + cryptography (Ed25519) | Native Python, no heavy dependencies. |
| **Orchestration** | LangGraph + MCP | Agentic workflows with tool delegation support. |
| **API Framework** | FastAPI | Async, Pydantic-native, middleware-friendly. |

---

## 8. Phase 1 Deliverables

| Deliverable | Location | Status |
|-------------|----------|--------|
| Architecture Specification | `docs/ARCHITECTURE.md` | ✅ Complete |
| Policy Schema & DSL | `docs/POLICY_SCHEMA.md` | 🚧 Pending |
| Verified Citations | `docs/CITATIONS.md` | 🚧 Pending |
| Project Skeleton | `sovagent/` | ✅ Initialized |

---

## 9. Next Steps (Phase 1 Completion)

1. **Define formal policy schema** in `docs/POLICY_SCHEMA.md`:
   - Sensitivity taxonomy.
   - Rego policy templates.
   - Jurisdictional rule examples.

2. **Verify literature citations** (10/12 dated 2026):
   - Check DOI, author lists, venues on IEEE Xplore / SpringerLink.
   - Update `docs/CITATIONS.md` with verified entries.

3. **Scaffold Phase 2 interfaces:**
   - Define `interceptor` base classes.
   - Define `policy` Pydantic models.
