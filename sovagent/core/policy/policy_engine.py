"""
Policy Engine for SovAgent.

This module provides the core policy evaluation engine that:
- Loads and validates policy configurations
- Evaluates prompts and tool calls against policies
- Returns structured verdicts with transformation hints
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List
from enum import Enum
import hashlib
import json
import time
import logging

logger = logging.getLogger(__name__)


class VerdictType(Enum):
    """Classification of policy evaluation result."""
    PERMITTED = "permitted"
    BLOCKED = "blocked"
    SANITIZED = "sanitized"
    REPLAN = "replan"


@dataclass
class PolicyVerdict:
    """
    Result of a policy evaluation.

    Attributes:
        allowed: Whether the action is permitted
        reason: Human-readable explanation of the verdict
        verdict_type: Detailed classification of the verdict
        requires_sanitization: Whether sanitization is required
        sanitized_prompt: Prompt with sensitive data replaced (if applicable)
        sanitized_args: Args with sensitive data replaced (if applicable)
        requires_local_fallback: Whether to route to local SLM
        policy_id: ID of the policy that triggered this verdict
        metadata: Additional context about the evaluation
    """
    allowed: bool
    reason: str
    verdict_type: VerdictType = VerdictType.PERMITTED
    requires_sanitization: bool = False
    sanitized_prompt: Optional[str] = None
    sanitized_args: Optional[Dict[str, Any]] = None
    requires_local_fallback: bool = False
    policy_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        """Set verdict_type based on allowed flag if not explicitly set."""
        if self.verdict_type == VerdictType.PERMITTED:
            if not self.allowed:
                self.verdict_type = VerdictType.BLOCKED
            elif self.requires_sanitization:
                self.verdict_type = VerdictType.SANITIZED
            elif self.requires_local_fallback:
                self.verdict_type = VerdictType.REPLAN


@dataclass
class PolicyContext:
    """Context passed to policy evaluation.

    Attributes:
        user_id: Identifier for the user making the request
        user_role: Role of the user (e.g., analyst, admin)
        resource_type: Type of resource being accessed
        resource_path: Path to the resource (for files, APIs, etc.)
        data_classification: Classification of data involved
        metadata: Additional context-specific data
    """
    user_id: Optional[str] = None
    user_role: Optional[str] = None
    resource_type: Optional[str] = None
    resource_path: Optional[str] = None
    data_classification: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class PolicyEngine:
    """
    Core policy evaluation engine for SovAgent.

    The PolicyEngine is responsible for:
    1. Loading and validating policy configurations
    2. Evaluating prompts and tool calls against loaded policies
    3. Returning structured PolicyVerdict objects

    This implementation uses a rule-based evaluation system that can be
    extended to use OPA/Rego for complex policy scenarios.
    """

    def __init__(self, opa_url: Optional[str] = None, cache_ttl: int = 300):
        """
        Initialize the policy engine.

        Args:
            opa_url: URL of Open Policy Agent server (optional)
            cache_ttl: Time-to-live for policy cache in seconds
        """
        self._policies: Dict[str, Dict[str, Any]] = {}
        self._opa_url = opa_url
        self._cache_ttl = cache_ttl
        self._cache: Dict[str, PolicyVerdict] = {}
        self._cache_timestamps: Dict[str, float] = {}

        logger.info(f"PolicyEngine initialized (OPA: {opa_url})")

    def load_policy(self, policy_id: str, policy_data: Dict[str, Any]) -> bool:
        """
        Load and validate a policy configuration.

        Args:
            policy_id: Unique identifier for the policy
            policy_data: Policy configuration dictionary

        Returns:
            True if policy loaded successfully, False otherwise
        """
        try:
            # Validate required fields
            required_fields = ["name", "rules"]
            for field in required_fields:
                if field not in policy_data:
                    logger.error(f"Policy {policy_id} missing required field: {field}")
                    return False

            # Validate rules structure
            for rule in policy_data.get("rules", []):
                if "predicate" not in rule:
                    logger.error(f"Policy {policy_id} rule missing 'predicate'")
                    return False

            self._policies[policy_id] = policy_data
            logger.info(f"Policy loaded: {policy_id}")
            return True

        except Exception as e:
            logger.error(f"Failed to load policy {policy_id}: {e}")
            return False

    def evaluate(
        self,
        content: str,
        context: PolicyContext,
        content_type: str = "prompt"
    ) -> PolicyVerdict:
        """
        Evaluate content against all loaded policies.

        Args:
            content: The content to evaluate (prompt or tool args)
            context: The policy evaluation context
            content_type: Type of content ("prompt" or "tool_call")

        Returns:
            PolicyVerdict with the evaluation result
        """
        # Check cache first
        cache_key = self._get_cache_key(content, context)
        cached = self._get_cached_verdict(cache_key)
        if cached is not None:
            return cached

        # Collect all applicable rules
        applicable_rules = self._get_applicable_rules(context)

        # Evaluate content against rules
        verdict = self._evaluate_rules(content, context, applicable_rules)

        # Cache the result
        self._cache_verdict(cache_key, verdict)

        return verdict

    def evaluate_tool_call(
        self,
        tool_name: str,
        args: Dict[str, Any],
        context: PolicyContext
    ) -> PolicyVerdict:
        """
        Evaluate a tool call against all loaded policies.

        Args:
            tool_name: Name of the tool being called
            args: Arguments to the tool
            context: The policy evaluation context

        Returns:
            PolicyVerdict with the evaluation result
        """
        content = json.dumps({"tool": tool_name, "args": args})
        return self.evaluate(content, context, content_type="tool_call")

    def _get_applicable_rules(self, context: PolicyContext) -> List[Dict[str, Any]]:
        """Get rules applicable to the current context."""
        applicable = []
        for policy in self._policies.values():
            # Filter rules by user role if specified
            for rule in policy.get("rules", []):
                roles = rule.get("applicable_roles", [])
                if not roles or (context.user_role and context.user_role in roles):
                    applicable.append(rule)
        return applicable

    def _evaluate_rules(
        self,
        content: str,
        context: PolicyContext,
        rules: List[Dict[str, Any]]
    ) -> PolicyVerdict:
        """
        Evaluate content against a list of rules.

        Returns the first blocking verdict, or permits if all rules pass.
        """
        for rule in rules:
            verdict = self._evaluate_rule(content, context, rule)
            if not verdict.allowed:
                return verdict

        return PolicyVerdict(
            allowed=True,
            reason="All policy rules satisfied",
            verdict_type=VerdictType.PERMITTED,
            metadata={"rules_evaluated": len(rules)}
        )

    def _evaluate_rule(
        self,
        content: str,
        context: PolicyContext,
        rule: Dict[str, Any]
    ) -> PolicyVerdict:
        """Evaluate a single rule against content."""
        predicate = rule.get("predicate", "")

        # PII detection predicates
        if "contains_pii" in predicate:
            pii_types = rule.get("pii_types", [])
            if self._detect_pii(content, pii_types):
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Content contains restricted PII type: {pii_types}",
                    verdict_type=VerdictType.BLOCKED,
                    policy_id=rule.get("id"),
                    requires_sanitization=rule.get("action") == "sanitize"
                )

        # Classification-based predicates
        if "classification_above" in predicate:
            min_level = rule.get("min_classification", "PUBLIC")
            if context.data_classification:
                if self._classification_level(context.data_classification) > \
                   self._classification_level(min_level):
                    return PolicyVerdict(
                        allowed=False,
                        reason=f"Data classification {context.data_classification} exceeds {min_level}",
                        verdict_type=VerdictType.BLOCKED,
                        policy_id=rule.get("id"),
                        requires_local_fallback=rule.get("fallback_to_local", True)
                    )

        # Path-based predicates for tool calls
        if "path_restricted" in predicate:
            restricted_paths = rule.get("restricted_paths", [])
            if context.resource_path:
                for path_pattern in restricted_paths:
                    if self._path_matches(context.resource_path, path_pattern):
                        return PolicyVerdict(
                            allowed=False,
                            reason=f"Access to restricted path: {context.resource_path}",
                            verdict_type=VerdictType.BLOCKED,
                            policy_id=rule.get("id")
                        )

        # Role-based predicates
        if "role_not_allowed" in predicate:
            forbidden_roles = rule.get("forbidden_roles", [])
            if context.user_role in forbidden_roles:
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Role {context.user_role} not permitted for this operation",
                    verdict_type=VerdictType.BLOCKED,
                    policy_id=rule.get("id")
                )

        return PolicyVerdict(
            allowed=True,
            reason=f"Rule {rule.get('id', 'default')} passed",
            verdict_type=VerdictType.PERMITTED
        )

    def _detect_pii(self, content: str, pii_types: List[str]) -> bool:
        """Detect if content contains specified PII types."""
        # Simplified detection - in production, use Presidio
        import re

        pii_patterns = {
            "CREDIT_CARD": r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b',
            "SSN": r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b',
            "EMAIL": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            "PHONE": r'\b\+?1?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
            "IP_ADDRESS": r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
        }

        for pii_type in pii_types:
            if pii_type in pii_patterns:
                if re.search(pii_patterns[pii_type], content):
                    return True

        return False

    def _classification_level(self, classification: str) -> int:
        """Get numeric level for classification (higher = more restricted)."""
        levels = {
            "PUBLIC": 0,
            "INTERNAL": 1,
            "CONFIDENTIAL": 2,
            "RESTRICTED": 3
        }
        return levels.get(classification, 0)

    def _path_matches(self, path: str, pattern: str) -> bool:
        """Check if path matches pattern (supports wildcards)."""
        import fnmatch
        return fnmatch.fnmatch(path, pattern)

    def _get_cache_key(self, content: str, context: PolicyContext) -> str:
        """Generate cache key for verdict lookup."""
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:16]
        context_data = {
            "user_id": context.user_id,
            "user_role": context.user_role,
            "resource_path": context.resource_path,
            "data_classification": context.data_classification
        }
        context_hash = hashlib.sha256(json.dumps(context_data).encode()).hexdigest()[:16]
        return f"{content_hash}:{context_hash}"

    def _get_cached_verdict(self, key: str) -> Optional[PolicyVerdict]:
        """Get cached verdict if valid."""
        if key in self._cache:
            timestamp = self._cache_timestamps.get(key, 0)
            if time.time() - timestamp < self._cache_ttl:
                cached = self._cache[key]
                return cached
            # Expired - remove from cache
            del self._cache[key]
            del self._cache_timestamps[key]
        return None

    def _cache_verdict(self, key: str, verdict: PolicyVerdict) -> None:
        """Cache a verdict."""
        self._cache[key] = verdict
        self._cache_timestamps[key] = time.time()

    def list_policies(self) -> List[str]:
        """List all loaded policy IDs."""
        return list(self._policies.keys())

    def clear_cache(self) -> None:
        """Clear the policy verdict cache."""
        self._cache.clear()
        self._cache_timestamps.clear()
        logger.info("Policy cache cleared")