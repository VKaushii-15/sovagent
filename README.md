# SovAgent: Policy-Constrained Runtime Supervisor for Sovereign Autonomous Agents

A framework for deploying autonomous AI agents in regulated institutions without data sovereignty risks. SovAgent decouples stochastic LLM reasoning from deterministic policy-enforced execution, enabling adaptive re-planning and cryptographic compliance provenance.

## Project Status
**Phase 1: Formalization & Design** (W1–W2) - COMPLETE
**Phase 2: Pre-Execution Interception Proxy** (W3–W4) - COMPLETE

## Quick Links
- [Architecture & Design](docs/ARCHITECTURE.md)
- [Policy Schema & Formal Spec](docs/POLICY_SCHEMA.md)
- [Core Components](sovagent/core/)
- [SovBench Benchmark Suite](benchmarks/)
- [Test Suite](tests/)
- [API Documentation](docs/API.md)

## Five Core Epics
1. **Formal Policy DSL** (YAML/Rego specification) - COMPLETE
2. **Pre-Execution Interception Proxy** (FastAPI middleware) - COMPLETE
   - Dual-surface interception (LLM prompts + MCP tool calls)
   - Policy evaluation before model inference and tool execution
   - Four verdict paths: permitted → execute, sanitized → route, replan → local model, blocked → reject
   - Tool-call arguments checked, PII sanitized, restricted data routed to the local model
   - YAML policies validated with Pydantic; optional OPA/Rego evaluation
   - FastAPI server: `uvicorn sovagent.core.interceptor.app:create_app --factory` (API keys required; see CONTRIBUTING.md)
   - Caller identity from API keys, path normalization, bounded verdict cache, OPA restart recovery
3. **Adaptive Local Re-Planning** (Sanitization, task splitting, local SLM fallback) ✅
   - Step 1 done: Presidio name/place detection, checksum-validated IDs (cards, Aadhaar, PAN), rule-based domain-secret detection
   - Step 2 done: reversible masking (mask/redact transforms, per-user session vault, `/v1/rehydrate`)
   - Step 3 done: Groq and Ollama executors, re-planner (cloud → mask → split → local → block), model and jurisdiction rules
   - Step 4 done: LangGraph agent loop, MCP proxy, `/v1/run`, `examples/demo.py`
4. **Cryptographic Merkle Ledger** (Tamper-evident compliance receipts) - PENDING
5. **SovBench Evaluation** (100 enterprise tasks, sovereignty–utility Pareto frontier) - PENDING

## Key Innovation
**Adaptive re-planning instead of binary "admit-or-crash" containment.** When a proposed agent action violates sovereignty policy, SovAgent automatically rewrites the execution path via sanitization, hybrid decomposition, or local fallback—completing tasks safely without human intervention.

## Repository Structure
```text
sovagent/
├── core/
│   ├── interceptor/      # Dual-surface egress interception (LLM + MCP/Tool)
│   ├── policy/           # OPA/Rego policy engine & Pydantic validators
│   ├── sanitizer/        # Semantic PII/sensitivity detection & pseudonymization
│   ├── ledger/           # SHA-256 Merkle + Ed25519 provenance
│   └── __init__.py
├── benchmarks/           # SovBench: 100-task evaluation framework
├── docs/
│   ├── ARCHITECTURE.md   # Dual-surface flow, threat model, design rationale
│   ├── POLICY_SCHEMA.md  # Formal policy DSL specification
│   └── CITATIONS.md      # Verified IEEE/Springer citations (Phase 1)
├── tests/                # pytest suite (TDD-driven)
└── requirements.txt      # Python dependencies
```

## Development Environment
- **Python:** 3.11+
- **Local LLM:** `llama.cpp` / `Ollama` (Llama-3.1-8B-Instruct)
- **Orchestration:** `LangGraph` + `MCP` protocol
- **Policy Engine:** Open Policy Agent (`Rego`)
- **Semantic Tagging:** `Microsoft Presidio` + `spaCy` + `DeBERTa-v3-small`
- **Provenance:** `cryptography` (Ed25519) + `hashlib` (SHA-256 Merkle)

## Getting Started (Phase 1-2)
1. Clone and set up the Python environment
2. Read `docs/ARCHITECTURE.md` for the dual-surface interception design
3. Review `docs/POLICY_SCHEMA.md` for formal policy semantics
4. Study `docs/CITATIONS.md` for verified references
5. Run the test suite to verify implementation

## SDG Alignment
- **SDG 9 (Industry, Innovation & Infrastructure):** Breaks dependency on foreign cloud AI monopolies
- **SDG 16 (Peace, Justice & Strong Institutions):** Deterministic governance + cryptographic accountability

*---\n*SovAgent: The model proposes; the sovereign runtime decides.*