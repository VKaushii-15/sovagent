# SovAgent: Policy-Constrained Runtime Supervisor for Sovereign Autonomous Agents

A framework for deploying autonomous AI agents in regulated institutions without data sovereignty risks. SovAgent decouples stochastic LLM reasoning from deterministic policy-enforced execution, enabling adaptive re-planning and cryptographic compliance provenance.

## Project Status
**Phase 1: Formalization & Design** (W1–W2)

## Quick Links
- [Architecture & Design](docs/ARCHITECTURE.md)
- [Policy Schema & Formal Spec](docs/POLICY_SCHEMA.md)
- [Core Components](sovagent/core/)
- [SovBench Benchmark Suite](benchmarks/)

## Five Core Epics
1. **Formal Policy DSL** (YAML/Rego specification)
2. **Pre-Execution Interception Proxy** (FastAPI middleware)
3. **Adaptive Local Re-Planning** (Sanitization, task splitting, local SLM fallback)
4. **Cryptographic Merkle Ledger** (Tamper-evident compliance receipts)
5. **SovBench Evaluation** (100 enterprise tasks, sovereignty–utility Pareto frontier)

## Key Innovation
**Adaptive re-planning instead of binary "admit-or-crash" containment.** When a proposed agent action violates sovereignty policy, SovAgent automatically rewrites the execution path via sanitization, hybrid decomposition, or local fallback—completing tasks safely without human intervention.

## Repository Structure
```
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

## Getting Started (Phase 1)
1. Clone and set up the Python environment.
2. Read `docs/ARCHITECTURE.md` for the dual-surface interception design.
3. Review `docs/POLICY_SCHEMA.md` for formal policy semantics.
4. Study `docs/CITATIONS.md` for verified references.

## SDG Alignment
- **SDG 9 (Industry, Innovation & Infrastructure):** Breaks dependency on foreign cloud AI monopolies.
- **SDG 16 (Peace, Justice & Strong Institutions):** Deterministic governance + cryptographic accountability.

---

*SovAgent: The model proposes; the sovereign runtime decides.*
