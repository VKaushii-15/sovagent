"""
Policy Engine for SovAgent.

This module provides the core policy evaluation engine that:
- Loads and validates policy configurations (Pydantic, see schema.py)
- Evaluates prompts and tool calls (including their arguments) against policies
- Returns structured verdicts: permitted, sanitized (with the cleaned text),
  replan (run on the local model) or blocked

Rules can be matched in-process or by an Open Policy Agent server. With OPA,
the loaded policies are pushed to OPA as data and the generic Rego program in
rego/sovagent.rego evaluates them, so YAML stays the only place rules are
written. Either way, when several rules match the strictest action wins:
block > local_fallback > sanitize.
"""

from collections import OrderedDict
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple, Union
from urllib.parse import unquote
import fnmatch
import hashlib
import json
import logging
import posixpath
import re
import time

import httpx

from sovagent.core.policy.schema import (
    ACTION_PRIORITY,
    CLASSIFICATION_LEVELS,
    Policy,
)

logger = logging.getLogger(__name__)

# Regexes for the built-in PII detector. Kept RE2-compatible so OPA can use
# the same patterns. Order matters for sanitization: more specific first.
PII_PATTERNS: Dict[str, str] = {
    "CREDIT_CARD": r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b",
    "SSN": r"\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b",
    "EMAIL": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "IP_ADDRESS": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "PHONE": r"\b\+?1?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
}
_COMPILED_PII = {name: re.compile(p) for name, p in PII_PATTERNS.items()}

# Argument keys whose string values are treated as paths for path_restricted.
_PATH_KEY_HINTS = ("path", "file", "dir")

# Where the policies and patterns live inside OPA's data tree.
OPA_DATA_ROOT = "sovagent_config"
OPA_DECISION_PATH = "sovagent/policy/decision"
OPA_MODULE_ID = "sovagent"
REGO_FILE = Path(__file__).parent / "rego" / "sovagent.rego"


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
        allowed: Whether the action may go ahead (possibly sanitized or locally)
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
        """Set verdict_type based on the flags if not explicitly set."""
        if self.verdict_type == VerdictType.PERMITTED:
            if not self.allowed:
                self.verdict_type = VerdictType.BLOCKED
            elif self.requires_local_fallback:
                self.verdict_type = VerdictType.REPLAN
            elif self.requires_sanitization:
                self.verdict_type = VerdictType.SANITIZED


@dataclass
class PolicyContext:
    """Context passed to policy evaluation.

    Attributes:
        user_id: Identifier for the user making the request
        user_role: Role of the user (e.g., analyst, admin)
        resource_type: Type of resource being accessed
        resource_path: Path to the resource (for files, APIs, etc.)
        data_classification: Classification of data involved
        metadata: Additional context-specific data. For tool calls the engine
            reads "tool_name" and "args" from here.
    """
    user_id: Optional[str] = None
    user_role: Optional[str] = None
    resource_type: Optional[str] = None
    resource_path: Optional[str] = None
    data_classification: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class _Match:
    """A rule whose predicate matched."""
    policy_id: str
    rule_id: str
    predicate: str
    action: str
    pii_types: List[str] = field(default_factory=list)


class PolicyEngine:
    """
    Core policy evaluation engine for SovAgent.

    The PolicyEngine is responsible for:
    1. Loading and validating policy configurations
    2. Evaluating prompts and tool calls against loaded policies
    3. Returning structured PolicyVerdict objects, with sanitized content
       when the verdict is "sanitized"

    If opa_url is given, rule matching is done by OPA. Every OPA answer
    carries the revision of the policies OPA holds; if it doesn't match
    (e.g. OPA restarted and lost them), the engine re-uploads the policies,
    and the Rego program if needed, then retries once. If OPA still can't
    give a trustworthy answer the engine fails closed (blocks).
    """

    def __init__(
        self,
        opa_url: Optional[str] = None,
        cache_ttl: int = 300,
        opa_timeout_s: float = 2.0,
        http_client: Optional[httpx.Client] = None,
        max_cache_entries: int = 10_000,
    ):
        """
        Initialize the policy engine.

        Args:
            opa_url: URL of an Open Policy Agent server (optional)
            cache_ttl: Time-to-live for the verdict cache in seconds
            opa_timeout_s: Timeout for each OPA request
            http_client: httpx client to use for OPA (for tests); created if None
            max_cache_entries: Maximum cached verdicts; least recently used
                entries are dropped beyond this
        """
        if max_cache_entries < 1:
            raise ValueError("max_cache_entries must be at least 1")
        self._policies: Dict[str, Dict[str, Any]] = {}
        self._opa_url = opa_url.rstrip("/") if opa_url else None
        self._cache_ttl = cache_ttl
        self._max_cache_entries = max_cache_entries
        # key -> (verdict, time stored); order = least recently used first
        self._cache: "OrderedDict[str, Tuple[PolicyVerdict, float]]" = OrderedDict()
        self._http: Optional[httpx.Client] = None

        if self._opa_url:
            self._http = http_client or httpx.Client(timeout=opa_timeout_s)

        logger.info(f"PolicyEngine initialized (OPA: {self._opa_url})")

    @property
    def opa_url(self) -> Optional[str]:
        return self._opa_url

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def load_policy(self, policy_id: str, policy_data: Union[Dict[str, Any], Policy]) -> bool:
        """
        Load and validate a policy configuration.

        Args:
            policy_id: Unique identifier for the policy
            policy_data: Policy as a dict (validated against the schema) or a Policy

        Returns:
            True if policy loaded successfully, False otherwise
        """
        try:
            policy = policy_data if isinstance(policy_data, Policy) else Policy.model_validate(policy_data)
        except ValueError as e:
            logger.error(f"Policy {policy_id} is invalid: {e}")
            return False

        normalized = policy.model_dump()

        previous = self._policies.get(policy_id)
        self._policies[policy_id] = normalized
        if self._opa_url:
            try:
                self._push_opa_data()
            except Exception as e:
                logger.error(f"Could not push policy {policy_id} to OPA: {e}")
                if previous is None:
                    del self._policies[policy_id]
                else:
                    self._policies[policy_id] = previous
                return False

        self.clear_cache()
        logger.info(f"Policy loaded: {policy_id} ({len(policy.rules)} rules)")
        return True

    def load_policy_path(self, path: Union[str, Path]) -> List[str]:
        """
        Load a YAML policy file, or every policy file in a directory.

        Returns the ids of the policies loaded. Raises PolicyLoadError if a
        file is invalid, or RuntimeError if OPA rejects one.
        """
        from sovagent.core.policy.loader import load_policies

        loaded = []
        for policy_id, policy in load_policies(path).items():
            if not self.load_policy(policy_id, policy):
                raise RuntimeError(f"Could not load policy {policy_id}")
            loaded.append(policy_id)
        return loaded

    # ------------------------------------------------------------------
    # Evaluation
    # ------------------------------------------------------------------

    def evaluate(
        self,
        content: str,
        context: PolicyContext,
        content_type: str = "prompt"
    ) -> PolicyVerdict:
        """
        Evaluate content against all loaded policies.

        Args:
            content: The content to evaluate. For tool calls this should
                include the arguments (the proxy passes a JSON string).
            context: The policy evaluation context. For tool calls,
                context.metadata["tool_name"] and ["args"] are used for
                tool/path rules and to produce sanitized args.
            content_type: "prompt" or "tool_call"

        Returns:
            PolicyVerdict with the evaluation result
        """
        cache_key = self._get_cache_key(content, context, content_type)
        cached = self._get_cached_verdict(cache_key)
        if cached is not None:
            return cached

        tool_name = context.metadata.get("tool_name") if content_type == "tool_call" else None
        args = context.metadata.get("args") if content_type == "tool_call" else None
        paths = self._collect_paths(context, args)

        if self._opa_url:
            try:
                matches = self._match_rules_opa(content, context, content_type, tool_name, paths)
            except Exception as e:
                # Fail closed and do not cache: OPA may come back.
                logger.error(f"OPA evaluation failed, blocking: {e}")
                return PolicyVerdict(
                    allowed=False,
                    reason="Policy server unavailable; blocked to be safe",
                    verdict_type=VerdictType.BLOCKED,
                    metadata={"error": str(e)},
                )
        else:
            matches = self._match_rules_local(content, context, content_type, tool_name, paths)

        verdict = self._resolve(matches, content, args, content_type)
        self._cache_verdict(cache_key, verdict)
        return verdict

    def evaluate_tool_call(
        self,
        tool_name: str,
        args: Dict[str, Any],
        context: PolicyContext
    ) -> PolicyVerdict:
        """
        Evaluate a tool call (name and arguments) against all loaded policies.
        """
        content = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, default=str)
        ctx = replace(context, metadata={**context.metadata, "tool_name": tool_name, "args": args})
        return self.evaluate(content, ctx, content_type="tool_call")

    # ------------------------------------------------------------------
    # Rule matching
    # ------------------------------------------------------------------

    def _match_rules_local(
        self,
        content: str,
        context: PolicyContext,
        content_type: str,
        tool_name: Optional[str],
        paths: List[str],
    ) -> List[_Match]:
        """Match rules in-process."""
        matches = []
        for policy_id, policy in self._policies.items():
            for rule in policy["rules"]:
                if content_type not in rule["applies_to"]:
                    continue
                roles = rule["applicable_roles"]
                if roles and context.user_role not in roles:
                    continue
                if self._rule_matches(rule, content, context, tool_name, paths):
                    matches.append(_Match(
                        policy_id=policy_id,
                        rule_id=rule["id"],
                        predicate=rule["predicate"],
                        action=rule["action"],
                        pii_types=list(rule["pii_types"]),
                    ))
        return matches

    def _rule_matches(
        self,
        rule: Dict[str, Any],
        content: str,
        context: PolicyContext,
        tool_name: Optional[str],
        paths: List[str],
    ) -> bool:
        predicate = rule["predicate"]
        if predicate == "contains_pii":
            return self._detect_pii(content, rule["pii_types"])
        if predicate == "classification_above":
            return bool(context.data_classification) and (
                self._classification_level(context.data_classification)
                > self._classification_level(rule["min_classification"])
            )
        if predicate == "path_restricted":
            return any(self._path_matches(p, pat) for p in paths for pat in rule["restricted_paths"])
        if predicate == "role_not_allowed":
            return context.user_role in rule["forbidden_roles"]
        if predicate == "tool_restricted":
            return bool(tool_name) and any(fnmatch.fnmatchcase(tool_name, t) for t in rule["tools"])
        return False

    def _match_rules_opa(
        self,
        content: str,
        context: PolicyContext,
        content_type: str,
        tool_name: Optional[str],
        paths: List[str],
    ) -> List[_Match]:
        """
        Ask OPA which rules match. Raises on any transport or format error.

        If OPA's answer doesn't carry our policy revision (it restarted, lost
        its data, or never had the Rego program), re-sync and retry once.
        """
        payload = {
            "input": {
                "content": content,
                "content_type": content_type,
                "tool_name": tool_name,
                "paths": paths,
                "context": {
                    "user_id": context.user_id,
                    "user_role": context.user_role,
                    "data_classification": context.data_classification,
                },
            }
        }
        expected = self._state_revision()
        body = self._query_opa(payload)

        if not self._decision_current(body, expected):
            module_missing = "result" not in body
            logger.warning(
                "OPA policy state is stale or missing (restart?); re-syncing"
                + (" and uploading the Rego program" if module_missing else "")
            )
            if module_missing:
                self._upload_rego_module()
            self._push_opa_data()
            body = self._query_opa(payload)
            if not self._decision_current(body, expected):
                raise RuntimeError("OPA does not hold the current policies even after re-sync")

        return [
            _Match(
                policy_id=m["policy_id"],
                rule_id=m["rule_id"],
                predicate=m["predicate"],
                action=m["action"],
                pii_types=list(m.get("pii_types") or []),
            )
            for m in body["result"]["triggered"]
        ]

    def _query_opa(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        resp = self._http.post(f"{self._opa_url}/v1/data/{OPA_DECISION_PATH}", json=payload)
        resp.raise_for_status()
        return resp.json()

    @staticmethod
    def _decision_current(body: Dict[str, Any], expected_revision: str) -> bool:
        result = body.get("result")
        return (
            isinstance(result, dict)
            and result.get("revision") == expected_revision
            and isinstance(result.get("triggered"), list)
        )

    def _state_revision(self) -> str:
        """Fingerprint of everything pushed to OPA; changes whenever policies change."""
        state = json.dumps({"policies": self._policies, "pii_patterns": PII_PATTERNS}, sort_keys=True)
        return hashlib.sha256(state.encode()).hexdigest()

    def _push_opa_data(self) -> None:
        """Replace OPA's copy of the policies, patterns and revision in one write."""
        resp = self._http.put(
            f"{self._opa_url}/v1/data/{OPA_DATA_ROOT}",
            json={
                "policies": self._policies,
                "pii_patterns": PII_PATTERNS,
                "revision": self._state_revision(),
            },
        )
        resp.raise_for_status()

    def _upload_rego_module(self) -> None:
        resp = self._http.put(
            f"{self._opa_url}/v1/policies/{OPA_MODULE_ID}",
            content=REGO_FILE.read_text(encoding="utf-8"),
            headers={"Content-Type": "text/plain"},
        )
        resp.raise_for_status()

    # ------------------------------------------------------------------
    # Turning matches into a verdict
    # ------------------------------------------------------------------

    def _resolve(
        self,
        matches: List[_Match],
        content: str,
        args: Optional[Dict[str, Any]],
        content_type: str,
    ) -> PolicyVerdict:
        """Pick the strictest action among matched rules and build the verdict."""
        if not matches:
            return PolicyVerdict(
                allowed=True,
                reason="All policy rules satisfied",
                verdict_type=VerdictType.PERMITTED,
                metadata={"rules_matched": []},
            )

        top = max(matches, key=lambda m: ACTION_PRIORITY[m.action])
        matched_ids = [m.rule_id for m in matches]
        meta: Dict[str, Any] = {"rules_matched": matched_ids}

        if top.action == "block":
            return PolicyVerdict(
                allowed=False,
                reason=f"Blocked by rule {top.rule_id} ({top.predicate})",
                verdict_type=VerdictType.BLOCKED,
                policy_id=top.policy_id,
                metadata=meta,
            )

        if top.action == "local_fallback":
            return PolicyVerdict(
                allowed=True,
                reason=f"Rule {top.rule_id} ({top.predicate}) requires the local model",
                verdict_type=VerdictType.REPLAN,
                requires_local_fallback=True,
                policy_id=top.policy_id,
                metadata=meta,
            )

        # Sanitize: mask every PII type named by any matched sanitize rule.
        pii_types = sorted({t for m in matches if m.action == "sanitize" for t in m.pii_types})
        counts: Dict[str, int] = {}
        if content_type == "tool_call" and args is not None:
            sanitized_args, counts = self._sanitize_value(args, pii_types)
            sanitized_prompt = None
        else:
            sanitized_prompt, counts = self._sanitize_text(content, pii_types)
            sanitized_args = None

        if not counts:
            # A sanitize rule matched but nothing could be masked (e.g. the
            # match came from the JSON wrapper, not an argument). Fail closed.
            return PolicyVerdict(
                allowed=False,
                reason=f"Rule {top.rule_id} required sanitization but none could be applied",
                verdict_type=VerdictType.BLOCKED,
                policy_id=top.policy_id,
                metadata=meta,
            )

        meta["redactions"] = counts
        return PolicyVerdict(
            allowed=True,
            reason=f"Sanitized {sum(counts.values())} item(s) per rule {top.rule_id}",
            verdict_type=VerdictType.SANITIZED,
            requires_sanitization=True,
            sanitized_prompt=sanitized_prompt,
            sanitized_args=sanitized_args,
            policy_id=top.policy_id,
            metadata=meta,
        )

    def _sanitize_text(
        self, text: str, pii_types: List[str], state: Optional[Dict[str, Any]] = None
    ) -> Tuple[str, Dict[str, int]]:
        """
        Replace PII with numbered placeholders such as [SSN_1].

        The same value always gets the same placeholder within one call (or
        one shared state), so the text stays readable.
        """
        state = state if state is not None else {"seen": {}, "counts": {}}
        for pii_type in PII_PATTERNS:  # fixed order: specific patterns first
            if pii_type not in pii_types:
                continue

            def _sub(m: "re.Match[str]", pii_type: str = pii_type) -> str:
                key = (pii_type, m.group(0))
                if key not in state["seen"]:
                    state["counts"][pii_type] = state["counts"].get(pii_type, 0) + 1
                    state["seen"][key] = f"[{pii_type}_{state['counts'][pii_type]}]"
                return state["seen"][key]

            text = _COMPILED_PII[pii_type].sub(_sub, text)
        return text, dict(state["counts"])

    def _sanitize_value(
        self, value: Any, pii_types: List[str], state: Optional[Dict[str, Any]] = None
    ) -> Tuple[Any, Dict[str, int]]:
        """Recursively sanitize every string inside a dict/list structure."""
        state = state if state is not None else {"seen": {}, "counts": {}}
        if isinstance(value, str):
            out, _ = self._sanitize_text(value, pii_types, state)
        elif isinstance(value, dict):
            out = {k: self._sanitize_value(v, pii_types, state)[0] for k, v in value.items()}
        elif isinstance(value, (list, tuple)):
            out = [self._sanitize_value(v, pii_types, state)[0] for v in value]
        else:
            out = value
        return out, dict(state["counts"])

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _detect_pii(self, content: str, pii_types: List[str]) -> bool:
        """Detect if content contains any of the given PII types (regex based)."""
        return any(
            pii_type in _COMPILED_PII and _COMPILED_PII[pii_type].search(content)
            for pii_type in pii_types
        )

    def _classification_level(self, classification: str) -> int:
        """Get numeric level for classification (higher = more restricted)."""
        return CLASSIFICATION_LEVELS.get(classification, 0)

    def _path_matches(self, path: str, pattern: str) -> bool:
        """Check if path matches pattern ('*' also matches '/'); case-insensitive."""
        return fnmatch.fnmatchcase(path.lower(), pattern.lower())

    @staticmethod
    def _normalize_path(path: str) -> List[str]:
        """
        Normalize a path so tricks can't dodge path rules.

        Decodes URL escapes (%2e%2e, repeatedly), turns '\\' into '/',
        collapses '//', resolves '.' and '..', and lowercases. A relative path
        that climbs with '../' can't be resolved without knowing the working
        directory, so it is also checked as if anchored at '/' (stricter).
        """
        for _ in range(3):  # handle double/triple encoding
            decoded = unquote(path)
            if decoded == path:
                break
            path = decoded
        path = re.sub(r"/+", "/", path.replace("\\", "/")).lower()
        normalized = posixpath.normpath(path) if path else path
        candidates = [normalized]
        if normalized.startswith(".."):
            stripped = re.sub(r"^(\.\./)+", "", normalized + "/").rstrip("/")
            candidates.append("/" + stripped)
        return [c for c in candidates if c and c != "."]

    def _collect_paths(self, context: PolicyContext, args: Optional[Dict[str, Any]]) -> List[str]:
        """Paths checked by path_restricted: the resource path plus path-like args, normalized."""
        raw = [context.resource_path] if context.resource_path else []

        def walk(value: Any, key: str = "") -> None:
            if isinstance(value, dict):
                for k, v in value.items():
                    walk(v, str(k))
            elif isinstance(value, (list, tuple)):
                for v in value:
                    walk(v, key)
            elif isinstance(value, str) and any(h in key.lower() for h in _PATH_KEY_HINTS):
                raw.append(value)

        if isinstance(args, dict):
            walk(args)

        paths: List[str] = []
        for p in raw:
            for candidate in self._normalize_path(p):
                if candidate not in paths:
                    paths.append(candidate)
        return paths

    def _get_cache_key(self, content: str, context: PolicyContext, content_type: str = "prompt") -> str:
        """Generate cache key for verdict lookup."""
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:16]
        context_data = {
            "content_type": content_type,
            "user_id": context.user_id,
            "user_role": context.user_role,
            "resource_path": context.resource_path,
            "data_classification": context.data_classification,
            "tool_name": context.metadata.get("tool_name"),
            "args": context.metadata.get("args"),
        }
        context_hash = hashlib.sha256(
            json.dumps(context_data, sort_keys=True, default=str).encode()
        ).hexdigest()[:16]
        return f"{content_hash}:{context_hash}"

    def _get_cached_verdict(self, key: str) -> Optional[PolicyVerdict]:
        """Get cached verdict if still fresh, marking it recently used."""
        entry = self._cache.get(key)
        if entry is None:
            return None
        verdict, stored_at = entry
        if time.time() - stored_at >= self._cache_ttl:
            del self._cache[key]
            return None
        self._cache.move_to_end(key)
        return verdict

    def _cache_verdict(self, key: str, verdict: PolicyVerdict) -> None:
        """Cache a verdict, dropping expired and least recently used entries."""
        now = time.time()
        self._cache[key] = (verdict, now)
        self._cache.move_to_end(key)

        # Expired entries tend to sit at the least-recently-used end.
        while self._cache:
            oldest_key, (_, stored_at) = next(iter(self._cache.items()))
            if now - stored_at < self._cache_ttl:
                break
            del self._cache[oldest_key]

        while len(self._cache) > self._max_cache_entries:
            self._cache.popitem(last=False)

    @property
    def cache_size(self) -> int:
        return len(self._cache)

    def list_policies(self) -> List[str]:
        """List all loaded policy IDs."""
        return list(self._policies.keys())

    def clear_cache(self) -> None:
        """Clear the policy verdict cache."""
        self._cache.clear()
