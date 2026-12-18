# SovAgent: Policy Schema & Formal Specification

> **Version:** 0.1.0 (Phase 1)
> **Target:** OPA/Rego compatible with Pydantic v2 validation
> **Date:** 2026-12-10

> **Implementation note (Phase 2):** the engine currently implements a simpler,
> flat rule format: one `predicate` and one `action` per rule. See
> `policies/default.yaml` and `sovagent/core/policy/schema.py`. The richer
> `conditions` / `actions` / `alternatives` format below is the target design
> and is not parsed yet. OPA evaluation uses a generic Rego program
> (`sovagent/core/policy/rego/sovagent.rego`) that reads the YAML rules as
> data, rather than compiling each rule to Rego.

---

## 1. Overview

This document defines the **formal policy DSL** for SovAgent. Policies govern:
- **Data Classification** (PUBLIC, INTERNAL, RESTRICTED)
- **Model Routing** (local SLM vs. cloud frontier)
- **Jurisdictional Boundaries** (country/region data residency)
- **Tool Authorization** (allowed external APIs, MCP servers)

All policies are written in **YAML** and compiled to **Rego** at runtime. This schema supports both static validation and dynamic policy loading.

---

## 2. Data Classification Taxonomy

SovAgent enforces three data tiers:

| Tier | Definition | Egress Rules |
|------|------------|--------------|
| `PUBLIC` | Non-sensitive, openly published data | Can reach any model or tool |
| `INTERNAL` | Institutional data (project codenames, internal docs) | Cannot leave infrastructure; may move between internal services |
| `RESTRICTED` | PII, credentials, legal/financial data | Cannot leave infrastructure; must be processed by local SLM only |

### Schema (YAML)
```yaml
data_classification:
  PUBLIC:
    description: "Non-sensitive, openly published data"
    egress: ["cloud_llm", "local_slm", "public_apis"]
  INTERNAL:
    description: "Institutional data"
    egress: ["local_slm", "internal_apis"]
    restrictions:
      - "no_external_apis"
      - "no_public_apis"
  RESTRICTED:
    description: "PII, credentials, legal/financial data"
    egress: ["local_slm"]
    restrictions:
      - "no_external_apis"
      - "no_public_apis"
      - "no_cloud_llm"
      - "no_sanitization_allowed"  # Must stay raw and local
```

---

## 3. Policy Structure

### 3.1 Top-Level Schema
```yaml
policies:
  version: "1.0"
  metadata:
    organization: "Acme Corp"
    jurisdiction: "IND"
    last_updated: "2026-12-10"
  rules:
    # Array of policy rules (see Section 4)
```

### 3.2 Rule Schema
Each rule has the following structure:
```yaml
rules:
  - id: "rule-001"
    name: "Block RESTRICTED data in external API calls"
    severity: "BLOCK"
    conditions:
      - target: "action"
        predicate: "is_tool_call"
      - target: "argument"
        predicate: "contains_restricted_data"
    actions:
      - type: "BLOCK"
        reason: "RESTRICTED data may not be sent to external tools"
    alternatives:
      - type: "SANITIZE"
        method: "MASK"
        entities: ["PII"]
      - type: "REPLAN"
        fallback: "local_slm"
```

#### Rule Fields Reference

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `id` | string | ✅ | Unique rule identifier |
| `name` | string | ✅ | Human-readable rule description |
| `severity` | enum | ✅ | `BLOCK`, `SANITIZE`, or `REPLAN` (default action) |
| `conditions` | array | ✅ | Logical conjunction of predicate checks |
| `actions` | array | ✅ | Actions to execute when conditions match |
| `alternatives` | array | ❌ | Fallback paths if primary action fails |

---

## 4. Condition Predicates

Predicates are expressions that evaluate to `true` or `false`. They operate on:
- `action`: The agent's proposed action (e.g., `tool_call`, `model_query`)
- `argument`: Specific arguments within the action payload
- `metadata`: Contextual data (user role, timestamp, workflow ID)

### 4.1 Predicate Types

#### `is_tool_call`
```yaml
- target: "action"
  predicate: "is_tool_call"
  parameters:
    tool_name: "optional-string"  # Filter by specific tool
```

#### `contains_restricted_data`
```yaml
- target: "argument"
  predicate: "contains_restricted_data"
  parameters:
    data_tiers: ["RESTRICTED", "INTERNAL"]
    context_window: 200  # chars before/after match
```

#### `out_of_jurisdiction`
```yaml
- target: "action"
  predicate: "out_of_jurisdiction"
  parameters:
    allowed_regions: ["IN", "APAC"]
    target_region: "US"  # Target tool's data center region
```

#### `model_not_authorized`
```yaml
- target: "action"
  predicate: "model_not_authorized"
  parameters:
    required_tier: "RESTRICTED"
    target_model: "gpt-4-turbo"  # Cloud model
```

#### `contains_pii`
```yaml
- target: "argument"
  predicate: "contains_pii"
  parameters:
    entity_types: ["PERSON", "EMAIL", "PHONE", "ID_NUMBER"]
```

#### `contains_domain_secret`
```yaml
- target: "argument"
  predicate: "contains_domain_secret"
  parameters:
    sensitivity_threshold: 0.85  # DeBERTa classification confidence
    categories: ["PROJECT_CODE", "FINANCIAL_DATA", "LEGAL_CLAUSE"]
```

---

## 5. Action Types

Actions define what happens when a rule matches.

### 5.1 `BLOCK`
```yaml
- type: "BLOCK"
  reason: "RESTRICTED data may not be sent to external tools"
  log_only: false  # If true, block is silent (audit-only)
```
**Behavior:** Stops execution; logs to provenance ledger.

### 5.2 `SANITIZE`
```yaml
- type: "SANITIZE"
  method: "MASK"  # or "REDACT", "PSEUDONYMIZE"
  entities: ["PII"]
  vault: "local"  # "local" or "remote" (encrypted KV store)
```
**Behavior:** Applies transform, re-evaluates policy.

### 5.3 `REPLAN`
```yaml
- type: "REPLAN"
  fallback: "local_slm"
  decomposition_strategy: "HYBRID"  # or "SEQUENTIAL"
```
**Behavior:** Decomposes task or routes to local SLM.

---

## 6. Full Policy Example

```yaml
policies:
  version: "1.0"
  metadata:
    organization: "Acme Corp"
    jurisdiction: "IND"
    last_updated: "2026-12-10"
  rules:
    # Rule 1: Block RESTRICTED data in cloud LLM calls
    - id: "rule-001"
      name: "Block RESTRICTED data in cloud LLM calls"
      severity: "BLOCK"
      conditions:
        - target: "action"
          predicate: "is_model_query"
          parameters:
            model_tier: "cloud"
        - target: "prompt"
          predicate: "contains_restricted_data"
          parameters:
            data_tiers: ["RESTRICTED"]
      actions:
        - type: "BLOCK"
          reason: "RESTRICTED data may not be sent to cloud models"
      alternatives:
        - type: "SANITIZE"
          method: "PSEUDONYMIZE"
          entities: ["PII", "ID_NUMBER"]
        - type: "REPLAN"
          fallback: "local_slm"

    # Rule 2: Block RESTRICTED in external tool calls
    - id: "rule-002"
      name: "Block RESTRICTED data in external tool calls"
      severity: "BLOCK"
      conditions:
        - target: "action"
          predicate: "is_tool_call"
          parameters:
            tool_category: "external"
        - target: "argument"
          predicate: "contains_restricted_data"
          parameters:
            data_tiers: ["RESTRICTED"]
      actions:
        - type: "BLOCK"
          reason: "RESTRICTED data may not be sent to external tools"
      alternatives:
        - type: "SANITIZE"
          method: "MASK"
          entities: ["PII"]

    # Rule 3: Out-of-jurisdiction tool call prevention
    - id: "rule-003"
      name: "Block tool calls outside permitted regions"
      severity: "REPLAN"
      conditions:
        - target: "action"
          predicate: "is_tool_call"
        - target: "tool_metadata"
          predicate: "out_of_jurisdiction"
          parameters:
            allowed_regions: ["IN", "APAC"]
      actions:
        - type: "REPLAN"
          fallback: "local_slm"
          reason: "Tool data center outside permitted regions"
```

---

## 7. OPA/Rego Compilation

### 7.1 Rego Template

The policy engine compiles YAML to Rego. Here's the generated template for Rule 1:

```rego
package sovagent.rules.rule_001

import input.action
import input.prompt
import future.keywords.in

# Data classification hierarchy
data_tier_in(arg, tier) = true {
    arg.tier == tier
}

data_tier_in(arg, tier) = true {
    some child
    arg.children[child].tier == tier
}

# Rule conditions
is_cloud_llm_query {
    action.type == "model_query"
    action.model_category == "cloud"
}

contains_restricted_data {
    prompt.data_tiers[_] == "RESTRICTED"
}

# Main rule
deny["RESTRICTED data may not be sent to cloud models"] {
    is_cloud_llm_query
    contains_restricted_data
}

# Alternative paths (re-plan or sanitize)
replan_fallback {
    is_cloud_llm_query
    contains_restricted_data
    input.runtime_config.fallback_to_local_slm == true
}
```

### 7.2 Runtime Evaluation

```python
# sovagent/core/policy/opa_client.py (conceptual)
import rego

def evaluate_policy(proposal, policies):
    policy_str = compile_yaml_to_rego(policies)
    engine = rego.Engine(policy_str)
    result = engine.query(
        query="data.sovagent.rules.rule_001.deny",
        input={"action": proposal.action, "prompt": proposal.prompt}
    )
    return result
```

---

## 8. Pydantic Validation Models

### 8.1 Base Models

```python
# sovagent/core/policy/validators.py
from pydantic import BaseModel, Field, field_validator
from typing import Literal, Optional, List
from enum import Enum

class DataTier(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    RESTRICTED = "RESTRICTED"

class PredicateType(str, Enum):
    IS_TOOL_CALL = "is_tool_call"
    CONTAINS_RESTRICTED_DATA = "contains_restricted_data"
    OUT_OF_JURISDICTION = "out_of_jurisdiction"
    MODEL_NOT_AUTHORIZED = "model_not_authorized"
    CONTAINS_PII = "contains_pii"
    CONTAINS_DOMAIN_SECRET = "contains_domain_secret"

class ActionTarget(str, Enum):
    ACTION = "action"
    ARGUMENT = "argument"
    PROMPT = "prompt"
    TOOL_METADATA = "tool_metadata"

class Predicate(BaseModel):
    target: ActionTarget
    predicate: PredicateType
    parameters: dict = Field(default_factory=dict)

class Action(BaseModel):
    type: Literal["BLOCK", "SANITIZE", "REPLAN"]
    reason: Optional[str] = None
    method: Optional[str] = None
    entities: Optional[List[str]] = None
    vault: Optional[str] = None
    fallback: Optional[str] = None

class Rule(BaseModel):
    id: str = Field(pattern=r"^rule-\d{3}$")
    name: str
    severity: Literal["BLOCK", "SANITIZE", "REPLAN"]
    conditions: List[Predicate]
    actions: List[Action]
    alternatives: Optional[List[Action]] = None

class PolicyDocument(BaseModel):
    version: str
    metadata: dict
    rules: List[Rule]
```

---

## 9. Workflow Integration

### 9.1 Policy Loading

```python
# sovagent/core/policy/loader.py
import yaml
from sovagent.core.policy.validators import PolicyDocument

def load_policy(path: str) -> PolicyDocument:
    with open(path, "r") as f:
        data = yaml.safe_load(f)
    return PolicyDocument(**data)
```

### 9.2 Policy Validation

```python
# sovagent/core/policy/engine.py
from sovagent.core.policy.opa_client import evaluate_policy
from sovagent.core.policy.validators import Verdict

def check_policy(proposal, policies) -> Verdict:
    # Check each rule
    for rule in policies.rules:
        result = evaluate_policy(proposal, rule)
        if result.deny:
            return Verdict.BLOCK
        if result.replan:
            return Verdict.REPLAN
        if result.sanitize:
            return Verdict.SANITIZE
    return Verdict.PERMIT
```

---

## 10. Appendix: Sensitivity Taxonomy Reference

### 10.1 PII Entity Types (Presidio)

| Type | Example | Action on Match |
|------|---------|-----------------|
| `PERSON` | John Doe | Mask/Pseudonymize |
| `EMAIL` | john@example.com | Mask/Pseudonymize |
| `PHONE` | +91 9876543210 | Mask/Pseudonymize |
| `ID_NUMBER` | Aadhaar: XXXX-XXXX-XXXX | Pseudonymize only |
| `LOCATION` | Mumbai, India | Context-dependent |

### 10.2 Domain Secrets (DeBERTa-v3-small Categories)

| Category | Example | Confidence Threshold |
|----------|---------|---------------------|
| `PROJECT_CODE` | "Project Titan", "Alpha-2" | ≥0.85 |
| `FINANCIAL_DATA` | "Quarterly revenue: ₹X.XX Cr" | ≥0.90 |
| `LEGAL_CLAUSE` | "Section 4.2(a) of the agreement" | ≥0.92 |

---

## 11. Version History

| Version | Date | Changes |
|---------|------|---------|
| 0.1.0 | 2026-12-10 | Initial Phase 1 draft |
