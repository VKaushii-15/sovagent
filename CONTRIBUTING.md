# SovAgent: Contributing Guide for Claude Agents

This guide explains how to set up and contribute to **SovAgent** (Policy-Constrained Runtime Supervisor for Sovereign Autonomous Agents) using Claude Code agents.

---

## Table of Contents

1. [Project Overview](#project-overview)  
2. [Phase Breakdown](#phase-breakdown)  
3. [Environment Setup](#environment-setup)  
4. [Dependencies](#dependencies)  
5. [Running Components](#running-components)  
6. [Code Structure](#code-structure)  
7. [Testing](#testing)  
8. [Contributing Guidelines](#contributing-guidelines)  
9. [Quick Start](#quick-start)

---

## Project Overview

**SovAgent** is a policy-constrained runtime supervisor for sovereign autonomous agents. It decouples stochastic reasoning from deterministic execution to ensure data privacy in regulated environments.

### Key Innovations

1. **Dual-Surface Interception**: LLM prompt + tool call interception layer
2. **Adaptive Re-planning**: Sanitization, task-splitting, local fallback instead of blocking
3. **Merkle Provenance**: Tamper-evident audit trail with Ed25519 signatures
4. **SovBench**: Joint benchmark of data leakage vs. task completion

---

## Phase Breakdown

| Phase | Name | Week Range | Key Deliverables |
|-------|------|------------|------------------|
| **P1** | Formalization & Design | W1–W2 | Architecture docs, Policy DSL, Citation survey |
| **P2** | Core Runtime Development | W3–W5 | FastAPI proxy, LLM Gateway, Tool Proxy |
| **P3** | Adaptive Re-Planning | W5–W7 | Sanitizer, local fallback, task decomposition |
| **P4** | Cryptographic Provenance | W7–W9 | Merkle ledger, `receipt.json`, SQLite audit |
| **P5** | SovBench Evaluation | W9–W11 | 100-task benchmark suite |
| **P6** | Analysis & Writeup | W11–W12 | Final paper, presentation |

**Current Status:** P1 and P2 complete. Ready for P3.

---

## Environment Setup

### Prerequisites

```yaml
OS: Windows 10/11, macOS or Linux
Python: 3.11+ (current code tested on 3.11-3.14; Phase 3 packages: prefer 3.11-3.12)
Disk: ~200 MB for Phase 2; 5-10 GB once Phase 3 models are added
RAM: 16 GB recommended for Phase 3+ (local LLM)
```

### Quick Setup

Run from the folder you cloned the repo into.

**Windows (PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`venv/` and `.venv/` are git-ignored: everyone makes their own. (An old
macOS `venv/` used to be committed; if you still have one, delete it and
create `.venv` as above.)

### API keys for the server

The server needs an API key file unless you run it in dev mode:

```bash
# Generate a key; prints the key and the entry to paste into the file
python -m sovagent.core.interceptor.auth --user-id me --role analyst
```

Copy `config/api_keys.example.yaml` to `config/api_keys.yaml` (git-ignored) and
put your entries there. For quick local testing you can skip keys with
`SOVAGENT_DEV_MODE=1`, which trusts whatever role the request claims.

### Phase 3+ setup

```bash
pip install -r requirements-phase3.txt
python -m spacy download en_core_web_sm
```

Local LLM via Ollama: install from https://ollama.com (Windows/macOS/Linux
installers; `brew install ollama` also works on macOS), then:

```bash
ollama pull llama3.2      # the Ollama app/service serves it on localhost:11434
```

---

## Dependencies

- `requirements.txt`: what the current code needs (FastAPI, Pydantic, PyYAML, httpx, pytest).
- `requirements-phase3.txt`: packages planned for Phase 3 onwards (LangGraph, MCP, Presidio,
  spaCy, Transformers/PyTorch, Ollama, cryptography, SQLAlchemy, pandas). Not yet install-tested.
- OPA (optional): download the `opa` binary from https://www.openpolicyagent.org/docs/latest/#running-opa
  to evaluate policies with OPA and to run the OPA tests locally.

---

## Running Components

### Phase 2: Interception Proxy

```bash
# Start FastAPI server (loads policies/ and config/api_keys.yaml by default)
uvicorn sovagent.core.interceptor.app:create_app --factory --reload --port 8000

# Environment variables (all optional):
#   SOVAGENT_POLICY_PATH=policies/default.yaml   policy file or folder
#   SOVAGENT_API_KEYS_PATH=config/api_keys.yaml  API keys file
#   SOVAGENT_DEV_MODE=1                          run without keys (local testing only)
#   SOVAGENT_OPA_URL=http://localhost:8181       evaluate rules with OPA
#   (start OPA with: opa run --server; the engine uploads the Rego program itself)

# Test endpoints
curl http://localhost:8000/health
curl -X POST http://localhost:8000/v1/intercept/prompt \
     -H "Authorization: Bearer <your key>" \
     -H "Content-Type: application/json" \
     -d '{"prompt": "SSN 123-45-6789"}'
```

Endpoints: `GET /health` (no key needed), `POST /v1/intercept/prompt`, `POST /v1/intercept/tool`,
`POST /v1/route/prompt`, `POST /v1/route/tool`, `GET /metrics`.

- **Identity comes from the API key.** `user_id`, `user_role` and the minimum `data_classification`
  are taken from the key; the same fields in a request body are ignored (a request may raise the
  classification, never lower it).
- **Policies** are YAML files in `policies/`; see `policies/default.yaml` for the rule format.
- **Paths** are normalized before matching (`..`, `\\`, `%2e`, case), so `/srv/../etc/shadow` matches `/etc/*`.
- **OPA**: every answer carries the policy revision; if OPA restarted and lost the policies the
  engine re-uploads them, and blocks if it still can't get a trustworthy answer.

### Phase 3: Adaptive Re-Planning

**Step 1, sensitive-data detection** (`sovagent/core/sanitizer/`), done:

- `RegexDetector`: structured IDs with checksums: cards (Luhn), Aadhaar (Verhoeff), PAN,
  SSN, email, IPv4, Indian and US phone numbers. Always available.
- `PresidioDetector`: names and places (`PERSON`, `LOCATION`) via Presidio + spaCy.
- `RuleBasedClassifier` (default): domain secrets for the `contains_domain_secret` rule:
  `FINANCIAL_DATA` (an amount near a financial term), `PROJECT_CODE` ("Project X", "Operation X",
  or names listed in the rule's `project_names`), `LEGAL_CLAUSE` (contract-language cues).
  No extra packages.
- `ZeroShotClassifier` (optional, `SOVAGENT_CLASSIFIER=rules+model`): an extra legal-clause check
  with `MoritzLaurer/deberta-v3-base-zeroshot-v2.0`. We compared three zero-shot models: they either
  flagged ordinary text constantly or missed financial figures entirely, and took up to ~8 s per
  text on CPU, so rules are the default.
- The engine refuses to load a rule it can't enforce (e.g. `PERSON` with only the regex detector),
  so rules never silently fail to match.

```bash
# Needs the Phase 3 packages (see "Phase 3+ setup" above)
SOVAGENT_POLICY_PATH=policies,policies/extended \
SOVAGENT_DEV_MODE=1 \
uvicorn sovagent.core.interceptor.app:create_app --factory --port 8000

curl http://localhost:8000/health   # shows the detector, entity types and classifier in use
```

| Variable | Values |
|---|---|
| `SOVAGENT_DETECTOR` | `auto` (default: Presidio if installed, else regex), `presidio`, `regex` |
| `SOVAGENT_CLASSIFIER` | `rules` (default), `rules+model` (adds the zero-shot legal-clause check), `off` |
| `SOVAGENT_CLASSIFIER_MODEL` | Zero-shot model for `rules+model`; default `MoritzLaurer/deberta-v3-base-zeroshot-v2.0` |

Opt-in tests for the zero-shot model: `SOVAGENT_RUN_MODEL_TESTS=1 python -m pytest -k RealZeroShot`.

#### Reversible masking (step 2)

A `sanitize` rule picks what happens to a value with `transform`:

- `mask` (default): `[EMAIL_1]`; the real value can be restored.
- `redact`: `[SSN_REDACTED]`; the value is not kept. `redact` wins if two rules cover a type.

`policies/default.yaml` redacts Aadhaar, SSN and card numbers and masks the rest.
New transforms can be added with `register_transform()` (`sanitizer/transforms.py`).

When something is masked, the API response includes a `session_id`:

1. Send it with later requests of the same task to keep the same placeholders.
2. `POST /v1/rehydrate` with `{"session_id": ..., "content": ...}` puts real values back into a model's answer.
3. `DELETE /v1/sessions/{session_id}` discards them.

Sessions are held in memory, work only for the user who created them, and expire after
`SOVAGENT_SESSION_TTL_S` seconds (default 3600) without use. Each server process has its
own, so run one worker (or route a session to the same one).

#### Executors and re-planner (step 3)

`Replanner(engine, OllamaExecutor(), GroqExecutor()).run(prompt, PolicyContext(...))` tries, in order:
send to cloud → mask and send → split a numbered list so only sensitive tasks stay local → local model → block.
Data never moves from the local plan back to the cloud. A `block` rule is final.

| Setting | Default |
|---|---|
| `GROQ_API_KEY` | none (each developer uses their own; never commit it) |
| `SOVAGENT_CLOUD_MODEL` / `SOVAGENT_CLOUD_REGION` | `openai/gpt-oss-120b` / `US` |
| `SOVAGENT_LOCAL_MODEL` / `SOVAGENT_OLLAMA_URL` | `llama3.2` / `http://localhost:11434` |

Run `ollama pull llama3.2` once. New rule predicates: `model_not_authorized` (`allowed_models`)
and `out_of_jurisdiction` (`allowed_regions`); both ignore the local model and default to
`local_fallback`.

Splitting only happens for numbered lists whose tasks don't refer to each other; the check for
that is a simple word match, so a hidden dependency can give a weaker answer (it does not send
anything extra to the cloud).

#### Agent loop, MCP proxy and demos (step 4)

```bash
python examples/demo.py            # 5 scenarios on real models (GROQ_API_KEY + Ollama)
python examples/demo.py --offline  # same flow with scripted models
```

- **Tools** are registered as `Tool(name, description, func, ...)`. External tools (the default)
  receive masked arguments or are refused; `external=False` tools get real values, and only block
  rules stop them. `output_classification` keeps the rest of a task local after a sensitive result.
- **`POST /v1/run`** `{"task": ...}` runs the LangGraph agent. The response `trace` lists where each
  model call ran and what happened to each tool call, without any values. No tools are registered
  unless you pass them to `create_app(tools=...)` or set `SOVAGENT_DEMO_TOOLS=1`.
- **MCP proxy** puts the same gate in front of any stdio MCP server, and masks tool results before
  the client's model sees them:
  `python -m sovagent.core.mcp_proxy --policy policies --internal read_file -- <server command>`

Known limit: an external tool that needs a real value to work (an email service needs the address)
gets the placeholder instead. There is no per-argument exception yet.

### Phase 4: Provenance Ledger

```bash
# Test Merkle receipt generation
python -m sovagent.core.ledger.test_receipt

# View receipt format
cat docs/PROVENANCE_FORMAT.md
```

### Phase 5: SovBench

```bash
# Run benchmark suite
pytest benchmarks/sovbench/ -v --tb=short

# Specific phase tests
pytest tests/test_interceptor.py -v
pytest tests/test_policy.py -v
pytest tests/test_sanitizer.py -v
```

---

## Code Structure

```
sovagent/
├── core/
│   ├── interceptor/
│   │   ├── llm_gateway.py      # FastAPI middleware for prompts
│   │   ├── tool_proxy.py       # MCP/REST tool interception
│   │   ├── router.py           # Execution routing logic
│   │   └── app.py              # FastAPI entry point
│   ├── policy/
│   │   ├── opa_client.py       # OPA/Rego evaluation
│   │   ├── validators.py       # Pydantic policy models
│   │   ├── loader.py           # Load YAML policies
│   │   └── taxonomy.py         # Data classification hierarchy
│   ├── sanitizer/
│   │   ├── entity_detector.py  # Presidio NER
│   │   ├── sensitivity_classifier.py  # DeBERTa classifier
│   │   ├── pseudonymizer.py    # Mask/Pseudonymize PII
│   │   └── transform_registry.py # Track all sanitizations
│   └── ledger/
│       ├── merkle_tree.py      # SHA-256 Merkle construction
│       ├── signer.py           # Ed25519 signing
│       ├── receipt.py          # Generate receipt.json
│       └── storage.py          # SQLite append-only log
├── benchmarks/
│   ├── sovbench.py             # 100-task benchmark runner
│   └── fixtures/               # Test data
├── docs/
│   ├── ARCHITECTURE.md
│   ├── POLICY_SCHEMA.md
│   ├── CITATIONS.md
│   └── PROVENANCE_FORMAT.md
├── tests/
│   ├── test_interceptor.py
│   ├── test_policy.py
│   ├── test_sanitizer.py
│   └── test_ledger.py
├── policies/
│   └── default.yaml            # Sample policy file
├── requirements.txt
└── PHASE_1_SUMMARY.md
```

---

## Testing

### Run All Tests

```bash
# Activate your environment first (see Quick Setup)

# Run full test suite (tests live in sovagent/tests, set in pytest.ini)
python -m pytest -v --tb=short --cov=sovagent

# Run specific tests
python -m pytest sovagent/tests/test_policy_engine.py -v
python -m pytest sovagent/tests/test_app.py -v
```

The OPA parity tests in `sovagent/tests/test_opa.py` start a real OPA server and
are skipped unless `opa` is on PATH or `SOVAGENT_OPA_BIN` points to the binary.

### Test Coverage Goals

| Module | Target Coverage |
|--------|-----------------|
| `interceptor/` | 85% |
| `policy/` | 90% |
| `sanitizer/` | 80% |
| `ledger/` | 85% |

---

## Contributing Guidelines

### Workflow

1. **Fork** the repository
2. **Create branch** from `main` (e.g., `feature/policy-validator`)
3. **Write tests** first (TDD)
4. **Implement code**
5. **Run tests**: `pytest tests/ --cov`
6. **Submit PR** with description

### Code Standards

```python
# Follow PEP 8 + Black formatting
# Use type hints everywhere
def evaluate_policy(proposal: Dict[str, Any], policies: List[Policy]) -> Verdict:
    """Evaluate proposal against policies with OPA backend."""
    ...

# Tests in TDD style
def test_policy_violation_block():
    """Should BLOCK when RESTRICTED data in cloud LLM call."""
    result = check_policy(restricted_prompt, policies)
    assert result.verdict == Verdict.BLOCK
    assert result.reason == "RESTRICTED data may not be sent to cloud models"
```

### Commit Messages

```
feat: Add LLM Gateway interception middleware
fix: Policy comparison bug in opa_client.py
test: Add unit tests for pseudonymizer
docs: Update ARCHITECTURE.md with dual-surface diagram
```

---

## Quick Start

From the repo folder, after the setup above:

```bash
python -m pytest                 # all tests (OPA tests skip without an opa binary)
SOVAGENT_DEV_MODE=1 uvicorn sovagent.core.interceptor.app:create_app --factory --port 8000
```

On Windows PowerShell set the variable first: `$env:SOVAGENT_DEV_MODE = "1"`.

Tests also run on GitHub for every push (`.github/workflows/tests.yml`),
including the OPA tests.

---

## Contact & Resources

- **Repository:** https://github.com/VKaushii-15/sovagent
- **Phase 1 Summary:** See `PHASE_1_SUMMARY.md`
- **Architecture Docs:** See `docs/ARCHITECTURE.md`
- **Policy Schema:** See `docs/POLICY_SCHEMA.md`

---

**"The model proposes; the sovereign runtime decides."**
