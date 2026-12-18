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
9. [Quick Start Script](#quick-start-script)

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
OS: macOS (Apple Silicon M-series recommended)
Python: 3.11+ (3.14.9 confirmed)
Disk: 5–10 GB for models + code
RAM: 16 GB recommended
```

### Quick Setup Commands

```bash
# Navigate to project
cd "/Users/kaushiikvenkatesh/Documents/GitHub Repos/major project"

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Download spaCy model
python -m spacy download en_core_web_sm
```

### Local LLM Setup (Required for P3+)

```bash
# Install Ollama
brew install ollama

# Start Ollama daemon
ollama serve &

# Run Ollama in background with nohup
nohup ollama serve > ollama.log 2>&1 &

# Download Llama-3.1-8B model
ollama pull llama3.1:8b
```

---

## Dependencies

### Required Packages (from `requirements.txt`)

```yaml
# Core orchestration
langchain==0.1.14
langgraph==0.0.42
mcp==0.1.0

# Policy engine
opa-python-client==1.0.0
pydantic==2.5.3
pyyaml==6.0.1

# Semantic tagging
presidio-analyzer==0.2.5
presidio-anonymizer==0.2.5
spacy==3.7.2
transformers==4.36.2
torch==2.1.2

# Cryptography
cryptography==41.0.7
pycryptodome==3.19.0

# Local LLM
llama-cpp-python==0.2.33
ollama==0.1.0

# API server
fastapi==0.109.0
uvicorn==0.27.0
```

### Install All at Once

```bash
pip install langchain langgraph mcp opa-python-client pydantic pyyaml \
    presidio-analyzer presidio-anonymizer spacy transformers torch \
    cryptography pycryptodome llama-cpp-python ollama \
    fastapi uvicorn httpx aiohttp \
    sqlalchemy python-json-logger structlog
```

---

## Running Components

### Phase 2: Interception Proxy

```bash
# Start FastAPI server (loads policies/ by default)
uvicorn sovagent.core.interceptor.app:create_app --factory --reload --port 8000

# Optional: a different policy file or folder, or evaluate rules with OPA
#   SOVAGENT_POLICY_PATH=policies/default.yaml
#   SOVAGENT_OPA_URL=http://localhost:8181
#   (start OPA with: opa run --server sovagent/core/policy/rego/sovagent.rego)

# Test endpoints
curl http://localhost:8000/health
curl -X POST http://localhost:8000/v1/intercept/prompt \
     -H "Content-Type: application/json" \
     -d '{"prompt": "SSN 123-45-6789"}'
```

Endpoints: `GET /health`, `POST /v1/intercept/prompt`, `POST /v1/intercept/tool`,
`POST /v1/route/prompt`, `POST /v1/route/tool`, `GET /metrics`.
Policies are YAML files in `policies/`; see `policies/default.yaml` for the rule format.

### Phase 3: Adaptive Planner

```bash
# Run planner with local model
python -m sovagent.core.planner --model llama3.1:8b

# Or test sanitization
python -m sovagent.core.sanitizer.test_pii_detection
```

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
# Activate environment first
source .venv/bin/activate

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

## Quick Start Script

Create `setup_and_test.sh`:

```bash
#!/bin/bash
set -e

echo "=== SovAgent Setup Script ==="

cd "/Users/kaushiikvenkatesh/Documents/GitHub Repos/major project"

# 1. Virtual environment
echo "Creating virtual environment..."
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt

# 3. Download spaCy model
echo "Downloading spaCy model..."
python -m spacy download en_core_web_sm

# 4. Start Ollama
echo "Starting Ollama..."
if ! pgrep -f "ollama serve" > /dev/null; then
    nohup ollama serve > ollama.log 2>&1 &
    sleep 2
fi

# 5. Pull model
echo "Pulling Llama-3.1-8B model..."
ollama pull llama3.1:8b

# 6. Verify installation
echo "Verifying..."
python -c "
import fastapi, pydantic, spacy, ollama
print('✅ All core dependencies working')
"

echo "=== Setup Complete! ==="
echo "Run 'source .venv/bin/activate' to activate environment"
echo "Run 'pytest tests/ -v' to run tests"
```

---

## Contact & Resources

- **Repository:** https://github.com/VKaushii-15/sovagent
- **Phase 1 Summary:** See `PHASE_1_SUMMARY.md`
- **Architecture Docs:** See `docs/ARCHITECTURE.md`
- **Policy Schema:** See `docs/POLICY_SCHEMA.md`

---

**"The model proposes; the sovereign runtime decides."**