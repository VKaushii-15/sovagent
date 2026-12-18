"""
Policy schema for SovAgent, validated with Pydantic v2.

A policy file is YAML (or a dict) of this shape:

    name: default
    version: "1.0"
    rules:
      - id: pii-sanitize
        predicate: contains_pii
        pii_types: [SSN, CREDIT_CARD]
        action: sanitize

Every rule has exactly one predicate. When the predicate matches, the rule's
action applies. If several rules match, the strictest action wins:
block > local_fallback > sanitize.
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sovagent.core.sanitizer.transforms import DEFAULT_TRANSFORM, TRANSFORMS

Classification = Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
PiiType = Literal[
    "CREDIT_CARD", "AADHAAR", "PAN", "SSN", "EMAIL", "IP_ADDRESS", "PHONE",
    "PERSON", "LOCATION",  # need the Presidio detector
]
DomainSecretCategory = Literal["PROJECT_CODE", "FINANCIAL_DATA", "LEGAL_CLAUSE"]
Predicate = Literal[
    "contains_pii",            # content contains one of pii_types
    "contains_domain_secret",  # classifier scores a category >= threshold
    "classification_above",    # context.data_classification > min_classification
    "path_restricted",         # a resource/argument path matches restricted_paths
    "role_not_allowed",        # context.user_role is in forbidden_roles
    "tool_restricted",         # tool name matches one of tools (tool calls only)
    "model_not_authorized",    # external target model not in allowed_models
    "out_of_jurisdiction",     # external target region not in allowed_regions
]
Action = Literal["block", "sanitize", "local_fallback"]
ContentType = Literal["prompt", "tool_call"]

CLASSIFICATION_LEVELS: Dict[str, int] = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
}

# Strictness order used to pick the winning action when several rules match.
ACTION_PRIORITY: Dict[str, int] = {"sanitize": 1, "local_fallback": 2, "block": 3}


class PolicyRule(BaseModel):
    """One policy rule."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    description: str = ""
    predicate: Predicate
    action: Optional[Action] = None
    applies_to: List[ContentType] = Field(default_factory=lambda: ["prompt", "tool_call"])
    applicable_roles: List[str] = Field(default_factory=list)

    # How a sanitize rule rewrites a value: "mask" (restorable, the default)
    # or "redact" (removed for good). See sanitizer/transforms.py.
    transform: Optional[str] = None

    # Predicate parameters
    pii_types: List[PiiType] = Field(default_factory=list)
    categories: List[DomainSecretCategory] = Field(
        default_factory=lambda: ["PROJECT_CODE", "FINANCIAL_DATA", "LEGAL_CLAUSE"]
    )
    threshold: float = Field(default=0.85, gt=0.0, le=1.0)
    # Your organisation's confidential project names (contains_domain_secret,
    # PROJECT_CODE), matched as whole words, case-insensitive.
    project_names: List[str] = Field(default_factory=list)
    min_classification: Classification = "PUBLIC"
    restricted_paths: List[str] = Field(default_factory=list)
    forbidden_roles: List[str] = Field(default_factory=list)
    tools: List[str] = Field(default_factory=list)
    allowed_models: List[str] = Field(default_factory=list)   # '*' wildcards allowed
    allowed_regions: List[str] = Field(default_factory=list)  # e.g. ["IN", "APAC"]

    # Legacy flag from the Phase 2 rule format: classification rules fall back
    # to the local model unless this is false. Only used when action is unset.
    fallback_to_local: bool = True

    @model_validator(mode="after")
    def _check_parameters(self) -> "PolicyRule":
        required = {
            "contains_pii": "pii_types",
            "contains_domain_secret": "categories",
            "path_restricted": "restricted_paths",
            "role_not_allowed": "forbidden_roles",
            "tool_restricted": "tools",
            "model_not_authorized": "allowed_models",
            "out_of_jurisdiction": "allowed_regions",
        }
        param = required.get(self.predicate)
        if param and not getattr(self, param):
            raise ValueError(f"rule '{self.id}': predicate {self.predicate} needs a non-empty '{param}'")

        if self.action is None:
            if self.predicate in ("model_not_authorized", "out_of_jurisdiction") or (
                self.predicate == "classification_above" and self.fallback_to_local
            ):
                self.action = "local_fallback"
            else:
                self.action = "block"

        if self.action == "sanitize" and self.predicate != "contains_pii":
            raise ValueError(
                f"rule '{self.id}': action 'sanitize' only works with predicate contains_pii"
            )

        if self.action == "sanitize":
            self.transform = self.transform or DEFAULT_TRANSFORM
            if self.transform not in TRANSFORMS:
                raise ValueError(
                    f"rule '{self.id}': unknown transform {self.transform!r} (have {sorted(TRANSFORMS)})"
                )
        elif self.transform is not None:
            raise ValueError(f"rule '{self.id}': 'transform' only works with action sanitize")

        self.allowed_models = [m.lower() for m in self.allowed_models]
        self.allowed_regions = [r.upper() for r in self.allowed_regions]

        # Paths are matched case-insensitively with '/' separators, so store
        # the patterns that way (the engine normalizes paths the same way).
        self.restricted_paths = [p.replace("\\", "/").lower() for p in self.restricted_paths]
        return self


class Policy(BaseModel):
    """A named set of rules."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    version: str = "1.0"
    description: str = ""
    metadata: Dict[str, Any] = Field(default_factory=dict)
    rules: List[PolicyRule]
