"""
Policy Engine for SovAgent.

This module provides the core policy evaluation engine that:
- Loads and validates policy configurations (Pydantic, see schema.py)
- Detects sensitive content with pluggable detectors (regex with checksums,
  or Presidio for names/places) and a domain-secret classifier
- Evaluates prompts and tool calls (including their arguments) against policies
- Returns structured verdicts: permitted, sanitized (with the masked text),
  replan (run on the local model) or blocked

Detection always runs in Python. Rule matching runs in Python or in an Open
Policy Agent server: with OPA, the loaded policies are pushed to OPA as data,
the detection results are sent as input, and the generic Rego program in
rego/sovagent.rego decides which rules match. Either way, when several rules
match the strictest action wins: block > local_fallback > sanitize.
"""

from collections import OrderedDict
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple, Union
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
from sovagent.core.sanitizer.entities import Entity
from sovagent.core.sanitizer.entity_detector import EntityDetector, RegexDetector
from sovagent.core.sanitizer.pseudonymizer import MaskingSession
from sovagent.core.sanitizer.transforms import DEFAULT_TRANSFORM, stricter
from sovagent.core.sanitizer.sensitivity_classifier import RuleBasedClassifier, SensitivityClassifier

logger = logging.getLogger(__name__)

# target_region of a model running on our own machines. Model and jurisdiction
# rules are about sending data outside, so they never match it.
LOCAL_REGION = "LOCAL"

# Argument keys whose string values are treated as paths for path_restricted.
_PATH_KEY_HINTS = ("path", "file", "dir")

# Where the policies live inside OPA's data tree.
OPA_DATA_ROOT = "sovagent_config"
OPA_DECISION_PATH = "sovagent/policy/decision"
OPA_MODULE_ID = "sovagent"
REGO_FILE = Path(__file__).parent / "rego" / "sovagent.rego"

LeafPath = Tuple[Any, ...]

_DEFAULT = object()  # "use the default" marker for constructor arguments


class PolicyCapabilityError(ValueError):
    """A policy needs a detector or classifier this engine doesn't have."""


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
        metadata: Additional context about the evaluation (never real values)
        pseudonym_map: Placeholder -> real value for a sanitized verdict.
            Sensitive: keep local, never log or return to remote callers.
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
    pseudonym_map: Dict[str, str] = field(default_factory=dict, repr=False)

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
        target_model: Model the content is about to be sent to, if known
        target_region: Where that model runs, e.g. "US"; LOCAL_REGION for
            a local model
        metadata: Additional context-specific data. For tool calls the engine
            reads "tool_name" and "args" from here.
    """
    user_id: Optional[str] = None
    user_role: Optional[str] = None
    resource_type: Optional[str] = None
    resource_path: Optional[str] = None
    data_classification: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    target_model: Optional[str] = None
    target_region: Optional[str] = None

    def external_target(self) -> Tuple[Optional[str], Optional[str]]:
        """(model, region) normalized for rule matching; (None, None) if local."""
        region = self.target_region.upper() if self.target_region else None
        if region == LOCAL_REGION:
            return None, None
        return (self.target_model.lower() if self.target_model else None), region


@dataclass
class _Match:
    """A rule whose predicate matched."""
    policy_id: str
    rule_id: str
    predicate: str
    action: str
    pii_types: List[str] = field(default_factory=list)
    transform: Optional[str] = None


@dataclass
class _Analysis:
    """What detection found in one prompt or tool call."""
    # Text pieces checked: () is the prompt; ("tool_name",) the tool name;
    # ("args", ...) a string inside the arguments.
    entities: Dict[LeafPath, List[Entity]]
    domain_secrets: Dict[str, float]

    @property
    def detected_types(self) -> Set[str]:
        return {e.type for ents in self.entities.values() for e in ents}


def _string_leaves(value: Any, path: LeafPath = ()) -> Iterator[Tuple[LeafPath, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _string_leaves(v, path + (k,))
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            yield from _string_leaves(v, path + (i,))


def _replace_leaves(value: Any, replacements: Dict[LeafPath, str], path: LeafPath = ()) -> Any:
    if path in replacements:
        return replacements[path]
    if isinstance(value, dict):
        return {k: _replace_leaves(v, replacements, path + (k,)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_replace_leaves(v, replacements, path + (i,)) for i, v in enumerate(value)]
    return value


class PolicyEngine:
    """
    Core policy evaluation engine for SovAgent.

    Args:
        opa_url: URL of an Open Policy Agent server (optional). Every OPA
            answer carries the revision of the policies OPA holds; if it is
            stale (e.g. OPA restarted) the engine re-uploads the policies,
            and the Rego program if needed, then retries once. If OPA still
            can't give a trustworthy answer the engine fails closed (blocks).
        cache_ttl: Time-to-live for the verdict cache in seconds
        opa_timeout_s: Timeout for each OPA request
        http_client: httpx client to use for OPA (for tests); created if None
        max_cache_entries: Maximum cached verdicts (least recently used dropped)
        detector: Entity detector (default: RegexDetector, structured IDs only)
        classifier: Domain-secret classifier (default: RuleBasedClassifier;
            pass None for no classifier)

    Policies that need something this engine can't detect (e.g. PERSON with
    the regex detector, or contains_domain_secret without a classifier) are
    refused at load time, so a rule never silently fails to match.
    """

    def __init__(
        self,
        opa_url: Optional[str] = None,
        cache_ttl: int = 300,
        opa_timeout_s: float = 2.0,
        http_client: Optional[httpx.Client] = None,
        max_cache_entries: int = 10_000,
        detector: Optional[EntityDetector] = None,
        classifier: Any = _DEFAULT,
    ):
        if max_cache_entries < 1:
            raise ValueError("max_cache_entries must be at least 1")
        self._policies: Dict[str, Dict[str, Any]] = {}
        self._opa_url = opa_url.rstrip("/") if opa_url else None
        self._cache_ttl = cache_ttl
        self._max_cache_entries = max_cache_entries
        # key -> (verdict, time stored); order = least recently used first
        self._cache: "OrderedDict[str, Tuple[PolicyVerdict, float]]" = OrderedDict()
        self._http: Optional[httpx.Client] = None
        self.detector: EntityDetector = detector or RegexDetector()
        self.classifier: Optional[SensitivityClassifier] = (
            RuleBasedClassifier() if classifier is _DEFAULT else classifier
        )

        if self._opa_url:
            self._http = http_client or httpx.Client(timeout=opa_timeout_s)

        logger.info(
            f"PolicyEngine initialized (OPA: {self._opa_url}, detector: {self.detector.name}, "
            f"classifier: {self.classifier.name if self.classifier else None})"
        )

    @property
    def opa_url(self) -> Optional[str]:
        return self._opa_url

    def capabilities(self) -> Dict[str, Any]:
        return {
            "detector": self.detector.name,
            "entity_types": sorted(self.detector.supported_types),
            "classifier": self.classifier.name if self.classifier else None,
        }

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def check_capabilities(self, policy: Policy) -> List[str]:
        """Problems that would stop this engine enforcing the policy (empty if none)."""
        problems = []
        for rule in policy.rules:
            if rule.predicate == "contains_pii":
                missing = sorted(set(rule.pii_types) - self.detector.supported_types)
                if missing:
                    problems.append(
                        f"rule '{rule.id}' needs entity types {missing}, which the "
                        f"'{self.detector.name}' detector can't find (use the Presidio detector)"
                    )
            if rule.predicate == "contains_domain_secret" and self.classifier is None:
                problems.append(f"rule '{rule.id}' needs the domain-secret classifier, which is not loaded")
        return problems

    def load_policy(self, policy_id: str, policy_data: Union[Dict[str, Any], Policy]) -> bool:
        """
        Load and validate a policy configuration.

        Returns True if loaded, False if invalid, unenforceable by this
        engine (see check_capabilities), or rejected by OPA.
        """
        try:
            policy = policy_data if isinstance(policy_data, Policy) else Policy.model_validate(policy_data)
        except ValueError as e:
            logger.error(f"Policy {policy_id} is invalid: {e}")
            return False

        problems = self.check_capabilities(policy)
        if problems:
            logger.error(f"Policy {policy_id} can't be enforced: " + "; ".join(problems))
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
        file is invalid, PolicyCapabilityError if this engine can't enforce
        it, or RuntimeError if OPA rejects it.
        """
        from sovagent.core.policy.loader import load_policies

        loaded = []
        for policy_id, policy in load_policies(path).items():
            problems = self.check_capabilities(policy)
            if problems:
                raise PolicyCapabilityError(f"{policy_id}: " + "; ".join(problems))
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
        content_type: str = "prompt",
        masking_session: Optional[MaskingSession] = None,
    ) -> PolicyVerdict:
        """
        Evaluate content against all loaded policies.

        Args:
            content: The prompt, or for tool calls a JSON string of the call
                (used for detection only if context.metadata has no "args").
            context: The policy evaluation context. For tool calls,
                context.metadata["tool_name"] and ["args"] are used for
                tool/path rules, detection, and to produce sanitized args.
            content_type: "prompt" or "tool_call"
            masking_session: Reuse this session's placeholders when
                sanitizing (e.g. across the steps of one task)

        Returns:
            PolicyVerdict with the evaluation result
        """
        cache_key = self._get_cache_key(content, context, content_type)
        cached = self._get_cached_verdict(cache_key)
        # A sanitized verdict depends on the session's numbering, so it is
        # never shared with (or taken from) a caller-supplied session.
        if cached is not None and not (masking_session is not None and cached.verdict_type == VerdictType.SANITIZED):
            return cached

        tool_name = context.metadata.get("tool_name") if content_type == "tool_call" else None
        args = context.metadata.get("args") if content_type == "tool_call" else None
        paths = self._collect_paths(context, args)

        try:
            analysis = self._analyze(content, content_type, tool_name, args)
        except Exception as e:
            logger.error(f"Detection failed, blocking: {e}")
            return PolicyVerdict(
                allowed=False,
                reason="Sensitive-data detection failed; blocked to be safe",
                verdict_type=VerdictType.BLOCKED,
                metadata={"error": str(e)},
            )

        if self._opa_url:
            try:
                matches = self._match_rules_opa(context, content_type, tool_name, paths, analysis)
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
            matches = self._match_rules_local(context, content_type, tool_name, paths, analysis)

        verdict = self._resolve(matches, content, args, content_type, analysis, masking_session)
        if not (masking_session is not None and verdict.verdict_type == VerdictType.SANITIZED):
            self._cache_verdict(cache_key, verdict)
        return verdict

    def evaluate_tool_call(
        self,
        tool_name: str,
        args: Dict[str, Any],
        context: PolicyContext,
        masking_session: Optional[MaskingSession] = None,
    ) -> PolicyVerdict:
        """Evaluate a tool call (name and arguments) against all loaded policies."""
        content = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, default=str)
        ctx = replace(context, metadata={**context.metadata, "tool_name": tool_name, "args": args})
        return self.evaluate(content, ctx, content_type="tool_call", masking_session=masking_session)

    # ------------------------------------------------------------------
    # Detection
    # ------------------------------------------------------------------

    def _rules_for(self, content_type: str) -> List[Dict[str, Any]]:
        return [r for p in self._policies.values() for r in p["rules"] if content_type in r["applies_to"]]

    def _analyze(
        self,
        content: str,
        content_type: str,
        tool_name: Optional[str],
        args: Optional[Dict[str, Any]],
    ) -> _Analysis:
        """Run only the detection the loaded rules need."""
        rules = self._rules_for(content_type)
        wanted_types = {t for r in rules if r["predicate"] == "contains_pii" for t in r["pii_types"]}
        secret_rules = [r for r in rules if r["predicate"] == "contains_domain_secret"]
        wanted_cats = {c for r in secret_rules for c in r["categories"]}
        project_names = sorted({n for r in secret_rules for n in r.get("project_names", [])})

        if content_type == "tool_call" and isinstance(args, dict):
            pieces: List[Tuple[LeafPath, str]] = [(("tool_name",), tool_name or "")]
            pieces += [(("args",) + p, s) for p, s in _string_leaves(args)]
        else:
            pieces = [((), content)]

        entities: Dict[LeafPath, List[Entity]] = {}
        if wanted_types:
            for path, text in pieces:
                found = self.detector.detect(text, wanted_types)
                if found:
                    entities[path] = found

        secrets: Dict[str, float] = {}
        if wanted_cats and self.classifier is not None:
            joined = "\n".join(text for _, text in pieces if text)
            secrets = self.classifier.classify(joined, sorted(wanted_cats), project_names)

        return _Analysis(entities=entities, domain_secrets=secrets)

    # ------------------------------------------------------------------
    # Rule matching
    # ------------------------------------------------------------------

    def _match_rules_local(
        self,
        context: PolicyContext,
        content_type: str,
        tool_name: Optional[str],
        paths: List[str],
        analysis: _Analysis,
    ) -> List[_Match]:
        """Match rules in-process."""
        detected = analysis.detected_types
        matches = []
        for policy_id, policy in self._policies.items():
            for rule in policy["rules"]:
                if content_type not in rule["applies_to"]:
                    continue
                roles = rule["applicable_roles"]
                if roles and context.user_role not in roles:
                    continue
                if self._rule_matches(rule, context, tool_name, paths, detected, analysis.domain_secrets):
                    matches.append(_Match(
                        policy_id=policy_id,
                        rule_id=rule["id"],
                        predicate=rule["predicate"],
                        action=rule["action"],
                        pii_types=list(rule["pii_types"]),
                        transform=rule["transform"],
                    ))
        return matches

    def _rule_matches(
        self,
        rule: Dict[str, Any],
        context: PolicyContext,
        tool_name: Optional[str],
        paths: List[str],
        detected: Set[str],
        secrets: Dict[str, float],
    ) -> bool:
        predicate = rule["predicate"]
        if predicate == "contains_pii":
            return bool(detected & set(rule["pii_types"]))
        if predicate == "contains_domain_secret":
            return any(secrets.get(c, 0.0) >= rule["threshold"] for c in rule["categories"])
        if predicate == "classification_above":
            return bool(context.data_classification) and (
                self._classification_level(context.data_classification)
                > self._classification_level(rule["min_classification"])
            )
        if predicate == "path_restricted":
            return any(self._path_matches(p, pat) for p in paths for pat in rule["restricted_paths"])
        if predicate == "role_not_allowed":
            return context.user_role in rule["forbidden_roles"]
        if predicate == "model_not_authorized":
            model, _ = context.external_target()
            return bool(model) and not any(fnmatch.fnmatchcase(model, p) for p in rule["allowed_models"])
        if predicate == "out_of_jurisdiction":
            _, region = context.external_target()
            return bool(region) and region not in rule["allowed_regions"]
        if predicate == "tool_restricted":
            return bool(tool_name) and any(fnmatch.fnmatchcase(tool_name, t) for t in rule["tools"])
        return False

    def _match_rules_opa(
        self,
        context: PolicyContext,
        content_type: str,
        tool_name: Optional[str],
        paths: List[str],
        analysis: _Analysis,
    ) -> List[_Match]:
        """
        Ask OPA which rules match. Raises on any transport or format error.

        If OPA's answer doesn't carry our policy revision (it restarted, lost
        its data, or never had the Rego program), re-sync and retry once.
        """
        model, region = context.external_target()
        payload = {
            "input": {
                "target_model": model,
                "target_region": region,
                "content_type": content_type,
                "tool_name": tool_name,
                "paths": paths,
                "detected_types": sorted(analysis.detected_types),
                "domain_secrets": analysis.domain_secrets,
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
                # Looked up locally: the rules are ours, OPA only says which matched.
                transform=self._transform_of(m["policy_id"], m["rule_id"]),
            )
            for m in body["result"]["triggered"]
        ]

    def _transform_of(self, policy_id: str, rule_id: str) -> Optional[str]:
        for rule in self._policies[policy_id]["rules"]:
            if rule["id"] == rule_id:
                return rule["transform"]
        raise KeyError(f"OPA matched unknown rule {policy_id}/{rule_id}")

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
        """Fingerprint of the policies pushed to OPA; changes whenever they change."""
        state = json.dumps({"policies": self._policies}, sort_keys=True)
        return hashlib.sha256(state.encode()).hexdigest()

    def _push_opa_data(self) -> None:
        """Replace OPA's copy of the policies and revision in one write."""
        resp = self._http.put(
            f"{self._opa_url}/v1/data/{OPA_DATA_ROOT}",
            json={"policies": self._policies, "revision": self._state_revision()},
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
        analysis: _Analysis,
        masking_session: Optional[MaskingSession] = None,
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
        meta: Dict[str, Any] = {
            "rules_matched": [m.rule_id for m in matches],
            "detected_types": sorted(analysis.detected_types),
        }
        if analysis.domain_secrets:
            meta["domain_secrets"] = analysis.domain_secrets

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

        # Sanitize every entity type named by any matched sanitize rule; if two
        # rules cover a type, the stricter transform (redact) wins.
        mask_types: Dict[str, str] = {}
        for m in matches:
            if m.action == "sanitize":
                for t in m.pii_types:
                    transform = m.transform or DEFAULT_TRANSFORM
                    mask_types[t] = stricter(mask_types.get(t, transform), transform)
        session = masking_session if masking_session is not None else MaskingSession()
        sanitized_prompt: Optional[str] = None
        sanitized_args: Optional[Dict[str, Any]] = None
        replaced = 0

        if content_type == "tool_call" and isinstance(args, dict):
            name_hits = [e for e in analysis.entities.get(("tool_name",), []) if e.type in mask_types]
            if name_hits:
                # A tool name can't be rewritten; fail closed.
                return PolicyVerdict(
                    allowed=False,
                    reason=f"Rule {top.rule_id}: sensitive data in the tool name can't be sanitized",
                    verdict_type=VerdictType.BLOCKED,
                    policy_id=top.policy_id,
                    metadata=meta,
                )
            replacements: Dict[LeafPath, str] = {}
            for _, text in _string_leaves(args):
                session.reserve(text)  # all of them, before any placeholder is assigned
            for path, text in _string_leaves(args):
                ents = analysis.entities.get(("args",) + path, [])
                masked, n = session.mask(text, ents, mask_types)
                if n:
                    replacements[path] = masked
                    replaced += n
            sanitized_args = _replace_leaves(args, replacements)
        else:
            sanitized_prompt, replaced = session.mask(content, analysis.entities.get((), []), mask_types)

        if not replaced:
            # A sanitize rule matched but nothing could be masked. Fail closed.
            return PolicyVerdict(
                allowed=False,
                reason=f"Rule {top.rule_id} required sanitization but none could be applied",
                verdict_type=VerdictType.BLOCKED,
                policy_id=top.policy_id,
                metadata=meta,
            )

        # Distinct values replaced in this request, per type (no real values).
        found: Dict[str, Set[str]] = {}
        texts = (
            {("args",) + p: s for p, s in _string_leaves(args)}
            if content_type == "tool_call" and isinstance(args, dict) else {(): content}
        )
        for path, text in texts.items():
            for e in analysis.entities.get(path, []):
                if e.type in mask_types:
                    found.setdefault(e.type, set()).add(text[e.start:e.end])
        meta["redactions"] = {t: len(v) for t, v in sorted(found.items())}
        return PolicyVerdict(
            allowed=True,
            reason=f"Sanitized {replaced} item(s) per rule {top.rule_id}",
            verdict_type=VerdictType.SANITIZED,
            requires_sanitization=True,
            sanitized_prompt=sanitized_prompt,
            sanitized_args=sanitized_args,
            policy_id=top.policy_id,
            metadata=meta,
            pseudonym_map=session.mapping,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _detect_pii(self, content: str, pii_types: List[str]) -> bool:
        """True if the detector finds any of the given types in content."""
        return bool(self.detector.detect(content, pii_types))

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
            "target": context.external_target(),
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
