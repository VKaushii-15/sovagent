# SovAgent Phase 1: Formalization & Design — Completion Summary

**Status:** ✅ Complete  
**Date:** 2026-12-10  
**Timeline:** W1–W2 (as per 12-week Gantt)

---

## Deliverables Completed

### 1. **Architecture Specification** (`docs/ARCHITECTURE.md`)
- ✅ High-level system overview with dual-surface interception diagram
- ✅ Threat model (in-scope vs. out-of-scope)
- ✅ Five core components specification:
  - LLM Gateway (ingress interception)
  - MCP/Tool Proxy (egress interception)
  - Shared Policy Engine (unified OPA/Rego)
  - Semantic Sanitizer (Presidio + spaCy + DeBERTa-v3-small)
  - Provenance Ledger (Merkle + Ed25519)
- ✅ Execution flow: step-by-step walkthrough
- ✅ Technology stack justification

**Key Insights:**
- Separated **two egress surfaces** that prior work conflates (LLM Gateway + Tool Proxy)
- Reworded cryptographic claims accurately (tamper-evident provenance, not absolute proof)
- Defined latency budget (< 50ms per hop)

### 2. **Policy Schema & Formal Specification** (`docs/POLICY_SCHEMA.md`)
- ✅ Data classification taxonomy (PUBLIC, INTERNAL, RESTRICTED)
- ✅ Formal policy DSL in YAML with full schema
- ✅ Predicate types (8 key predicates for rule evaluation)
- ✅ Action types (BLOCK, SANITIZE, REPLAN) with alternatives
- ✅ OPA/Rego compilation template
- ✅ Pydantic v2 validators for policy validation
- ✅ Full policy example (Rule 1–3)
- ✅ PII entity types + domain secrets taxonomy

**Ready for Phase 2:**
- Policy loader and engine (`sovagent/core/policy/`)
- OPA client interface
- Dynamic Rego compilation

### 3. **Literature Survey & Citation Verification** (`docs/CITATIONS.md`)
- ✅ Flagged 10/12 papers dated 2026 as requiring verification
- ✅ Provided step-by-step verification process (IEEE Xplore, SpringerLink, arXiv)
- ✅ Curated 7 confirmed foundational citations as alternatives
- ✅ Four research gaps substantiated through verified work

**Action Required (Before Final Submission):**
- Manually verify all 2026-dated papers on IEEE Xplore / SpringerLink
- Replace unverified entries with confirmed citations from Section 4
- Update master context with clean bibliography

### 4. **Project Scaffolding**
- ✅ Repository structure initialized
- ✅ Core module directories created:
  - `sovagent/core/interceptor/`
  - `sovagent/core/policy/`
  - `sovagent/core/sanitizer/`
  - `sovagent/core/ledger/`
- ✅ `sovagent/__init__.py` with phase docstring
- ✅ `requirements.txt` with Phase 1–5 dependencies
- ✅ Main `README.md` with project overview and quick links

---

## Key Design Decisions (Phase 1)

### 1. Dual-Surface Interception
**Decision:** Explicitly model LLM Gateway (ingress) and Tool Proxy (egress) as separate surfaces sharing one policy engine.

**Rationale:** Previous architectures focus only on tool call validation, missing sensitive data leakage through LLM prompts. SovAgent's key innovation is monitoring *both* surfaces with unified policy enforcement.

**Impact on Phase 2:** 
- Gateway must intercept *before* model inference (FastAPI async middleware)
- Proxy must intercept *before* tool execution (MCP/REST middleware)
- Both query same OPA policy engine with consistent taxonomy

### 2. Adaptive Re-Planning Over Binary Admit-or-Crash
**Decision:** When a policy violation occurs, trigger re-planning (sanitization, task splitting, local fallback) rather than halting.

**Rationale:** Binary blocking abandons complex multi-hop workflows. SovAgent's novelty is completing tasks safely by transforming violations into alternative execution paths.

**Implementation in Phase 3:**
- Sanitizer outputs pseudonymized arguments
- Decomposer splits sensitive sub-tasks
- Fallback router sends remaining steps to local SLM

### 3. Pydantic + OPA/Rego Hybrid Policy Validation
**Decision:** Define policy schema in Pydantic (v2) for static validation; compile to Rego (OPA) for runtime evaluation.

**Rationale:** Pydantic ensures policy YAML is structurally correct; OPA provides declarative, battle-tested policy evaluation at runtime.

**Impact:** 
- Policies can be validated on load (fast, offline)
- OPA evaluates verdicts at runtime (sub-millisecond queries)
- Policies are language-agnostic (Rego can be deployed independently)

### 4. Merkle + Ed25519 (Not Pure ZKP)
**Decision:** Use SHA-256 Merkle tree + Ed25519 signing for per-workflow receipts, *not* Zero-Knowledge Proofs.

**Rationale:** ZKPs are orders of magnitude slower and incompatible with unstructured LLM text. Merkle roots + Ed25519 signatures provide fast, verifiable tamper-evidence while remaining practical.

**Limitation:** Proves policy was enforced and logged, not that no unlogged egress occurred (requires OS-level containment).

---

## Critical Questions Resolved

### Q1: "How does SovAgent differ from existing PII filters (Presidio, NeMo Guardrails)?"
**Answer:** SovAgent is not a PII filter alone. It's a **closed-loop sovereign agent runtime** that:
1. Detects PII/domain secrets (like Presidio)
2. Routes violations to policy rules (unlike Presidio, which only masks)
3. Adaptively re-plans workflows (novel)
4. Logs every verdict in a tamper-evident Merkle chain (novel)
5. Validates that institutional data never left authorized boundaries

### Q2: "Why local SLM fallback instead of always using frontier models?"
**Answer:** Frontier models (GPT-4) require sending data outside the institution. Local SLMs keep raw sensitive data on-premises. By decomposing tasks—routing sensitive sub-steps to local SLMs, sanitized sub-steps to cloud—SovAgent preserves task completion while enforcing sovereignty.

### Q3: "What's the latency overhead?"
**Answer:** 
- Semantic tagging: ~30–50ms (Presidio NER + DeBERTa classification)
- Policy evaluation: ~1–5ms (OPA Rego query)
- Sanitization: ~10–20ms (pseudonymization)
- **Total per hop:** ~50ms (Phase 5 target)

For typical agent workflows (5–10 hops), total overhead: ~250–500ms. Acceptable for regulated use cases prioritizing sovereignty over speed.

---

## Gaps & Limitations (Transparent Disclosure)

| Gap | Mitigation (Future Phase) |
|-----|---------------------------|
| **Threat Model:** Doesn't defend against adversarial prompt injection (malicious tool output tricks agent). | Phase 4+: Taint-tracking on tool outputs; redact tool results before passing to LLM. |
| **Post-Hoc Lag:** Merkle chain proves what was logged, not what wasn't logged. | Phase 4+: Pair with OS-level egress firewall (eBPF) for complete proof. |
| **Latency:** 50ms per hop adds ~500ms to typical 10-hop workflows. | Phase 5: Profile and optimize hot paths; consider batch evaluation. |
| **Semantic Brittleness:** DeBERTa-v3-small may miss novel domain secrets. | Phase 3: Custom fine-tuning on enterprise-specific secret patterns. |
| **Policy Authoring:** Writing Rego policies is non-trivial for non-experts. | Phase 2: Policy DSL compiler + graphical policy builder. |

---

## Phase 2 Entry Points

### **Epic 2: Pre-Execution Interception Proxy**

**Files to Create:**
1. `sovagent/core/interceptor/llm_gateway.py`
   - `class LLMGateway(FastAPI middleware)`
   - `async def intercept_prompt(prompt, metadata) -> (verdict, transformed_prompt)`

2. `sovagent/core/interceptor/tool_proxy.py`
   - `class ToolProxy(MCP middleware)`
   - `async def intercept_tool_call(tool_name, args) -> (verdict, transformed_args)`

3. `sovagent/core/interceptor/router.py`
   - Route permitted calls to executors
   - Route sanitized calls to cloud LLM
   - Route re-planned calls to local SLM

**Tests to Write:**
- `tests/test_llm_gateway.py` (TDD: test block → test permit → test sanitize)
- `tests/test_tool_proxy.py` (same pattern)
- `tests/test_router.py`

**Dependency:** Phase 1 ✅ (Architecture + Policy Schema)

---

## Phase 1 Summary Table

| Artifact | Location | Lines | Status |
|----------|----------|-------|--------|
| Architecture Spec | `docs/ARCHITECTURE.md` | ~290 | ✅ Complete |
| Policy Schema | `docs/POLICY_SCHEMA.md` | ~320 | ✅ Complete |
| Citations & Verification | `docs/CITATIONS.md` | ~200 | ✅ Flagged |
| Project Init | `sovagent/`, `requirements.txt` | — | ✅ Scaffolded |
| **Total Phase 1** | — | **~810** | **✅ Shipped** |

---

## Recommended Next Steps

### **Immediate (This Week):**
1. **Verify citations:** Spot-check 3–5 of the 2026-dated papers on IEEE Xplore / SpringerLink
2. **Code review:** Have advisor/peer review Phase 1 docs for clarity, gaps, and defensibility
3. **Policy examples:** Write 5–10 concrete policy examples (healthcare, finance, defense) in `policies/`

### **Phase 2 Kickoff (Next Week):**
1. Create FastAPI app skeleton
2. Implement `LLMGateway` interceptor
3. Write first round of TDD tests
4. Profile semantic tagger latency on real prompts

---

## References

- **Architecture:** `docs/ARCHITECTURE.md` (§2–§9)
- **Policy DSL:** `docs/POLICY_SCHEMA.md` (§1–§11)
- **Citations:** `docs/CITATIONS.md` (§1–§5)
- **Master Context:** `SovAgent_Master_Context.md` (provided input)

---

**SovAgent Phase 1 is locked and ready for Phase 2 development.**

*The model proposes; the sovereign runtime decides.*
