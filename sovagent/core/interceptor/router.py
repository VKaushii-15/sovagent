"""
Router: Routes evaluated prompts and tool calls to appropriate targets.

Based on policy verdicts, routes traffic to:
- Cloud LLM (for compliant, sanitized prompts)
- Local SLM (for sensitive data requiring on-premises processing)
- Executor (for compliant tool calls)
- Blocked (for policy violations)
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, Any, List, Callable
import asyncio
import logging
import time

from sovagent.core.policy.policy_engine import PolicyEngine, PolicyContext, PolicyVerdict

logger = logging.getLogger(__name__)


class ExecutionTarget(Enum):
    """Where to route an execution."""
    CLOUD_LLM = "cloud_llm"
    LOCAL_SLM = "local_slm"
    EXECUTOR = "executor"
    BLOCKED = "blocked"


class RouteReason(Enum):
    """Why a route decision was made."""
    COMPLIANT = "compliant"
    SANITIZED = "sanitized"
    SENSITIVE_TASK = "sensitive_task"
    RESTRICTED = "restricted"
    FALLBACK = "fallback"


@dataclass
class RouteDecision:
    """Decision made by the router."""
    target: ExecutionTarget
    reason: RouteReason
    transformed_payload: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RouterConfig:
    """Configuration for the Router.

    Attributes:
        default_target: Where to route if no special rules apply
        local_slm_url: URL of the local SLM service
        enable_fallback: Enable fallback to local SLM on cloud failures
        max_retries: Maximum retry attempts for cloud calls
        cloud_health_check: Optional callable returning True if the cloud
            LLM is reachable; used by route_with_fallback when the caller
            does not say whether the cloud is available
    """
    default_target: ExecutionTarget = ExecutionTarget.CLOUD_LLM
    local_slm_url: str = "http://localhost:11434"
    enable_fallback: bool = True
    max_retries: int = 3
    cloud_health_check: Optional[Callable[[], bool]] = None


class Router:
    """
    Router for execution targets.

    Routes prompts and tool calls based on policy verdicts to appropriate executors.
    """

    def __init__(self, policy_engine: PolicyEngine, config: Optional[RouterConfig] = None):
        """
        Initialize the Router.

        Args:
            policy_engine: PolicyEngine instance for evaluation
            config: RouterConfig instance
        """
        self._policy_engine = policy_engine
        self.config = config or RouterConfig()
        self._metrics: Dict[str, Any] = {
            "total_routes": 0,
            "cloud_llm_routes": 0,
            "local_slm_routes": 0,
            "executor_routes": 0,
            "blocked_routes": 0
        }

        logger.info(f"Router initialized (default_target={self.config.default_target.value})")

    def route_prompt(
        self,
        prompt: str,
        metadata: Optional[Dict[str, Any]] = None,
        masking_session: Optional[Any] = None,
    ) -> RouteDecision:
        """
        Route a prompt to appropriate target.

        Args:
            prompt: The prompt to route
            metadata: Additional metadata

        Returns:
            RouteDecision with target and reason
        """
        decision = self._decide_prompt(prompt, metadata, masking_session)
        self._record_route(decision)
        return decision

    def _decide_prompt(
        self,
        prompt: str,
        metadata: Optional[Dict[str, Any]] = None,
        masking_session: Optional[Any] = None,
    ) -> RouteDecision:
        """Evaluate a prompt and decide its route, without recording metrics."""
        metadata = metadata or {}

        context = PolicyContext(
            user_id=metadata.get("user_id"),
            user_role=metadata.get("user_role"),
            resource_type="llm_prompt",
            resource_path=metadata.get("resource_path"),
            data_classification=metadata.get("data_classification"),
            metadata=metadata
        )

        extra = {"masking_session": masking_session} if masking_session is not None else {}
        verdict = self._policy_engine.evaluate(prompt, context, "prompt", **extra)
        return self._make_route_decision(verdict, {"prompt": prompt})

    def route_tool_call(
        self,
        tool_name: str,
        args: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
        masking_session: Optional[Any] = None,
    ) -> RouteDecision:
        """
        Route a tool call to appropriate target.

        Args:
            tool_name: Name of the tool
            args: Tool arguments
            metadata: Additional metadata

        Returns:
            RouteDecision with target and reason
        """
        metadata = metadata or {}

        context = PolicyContext(
            user_id=metadata.get("user_id"),
            user_role=metadata.get("user_role"),
            resource_type="tool_call",
            resource_path=metadata.get("resource_path"),
            data_classification=metadata.get("data_classification"),
            metadata=metadata
        )

        # Evaluate against policy
        extra = {"masking_session": masking_session} if masking_session is not None else {}
        verdict = self._policy_engine.evaluate_tool_call(tool_name, args, context, **extra)

        # Make routing decision
        decision = self._make_route_decision(
            verdict,
            {"tool_name": tool_name, "args": args}
        )

        self._record_route(decision)
        return decision

    async def route_prompt_async(
        self,
        prompt: str,
        metadata: Optional[Dict[str, Any]] = None,
        masking_session: Optional[Any] = None,
    ) -> RouteDecision:
        """Async version of route_prompt."""
        return await asyncio.to_thread(self.route_prompt, prompt, metadata, masking_session)

    async def route_tool_call_async(
        self,
        tool_name: str,
        args: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
        masking_session: Optional[Any] = None,
    ) -> RouteDecision:
        """Async version of route_tool_call."""
        return await asyncio.to_thread(
            self.route_tool_call,
            tool_name,
            args,
            metadata,
            masking_session
        )

    def route_with_fallback(
        self,
        prompt: str,
        metadata: Optional[Dict[str, Any]],
        primary_target: ExecutionTarget,
        cloud_available: Optional[bool] = None,
        masking_session: Optional[Any] = None,
    ) -> RouteDecision:
        """
        Route a prompt, falling back to the local SLM when the cloud can't be used.

        Policy always comes first: a blocked prompt stays blocked and a
        local-only prompt stays local. Fallback only ever moves a prompt from
        the cloud to the local model, never the other way.

        Args:
            prompt: The prompt to route
            metadata: Additional metadata
            primary_target: The caller's preferred target. LOCAL_SLM keeps
                every allowed prompt on the local model.
            cloud_available: Whether the cloud LLM can be reached. If None,
                config.cloud_health_check is called; with no health check the
                cloud is assumed to be available.

        Returns:
            RouteDecision. reason is FALLBACK when the prompt was moved to
            the local model because the cloud was unavailable.
        """
        decision = self._decide_prompt(prompt, metadata, masking_session)

        if decision.target == ExecutionTarget.CLOUD_LLM:
            if primary_target == ExecutionTarget.LOCAL_SLM:
                decision = self._local_decision(prompt, RouteReason.COMPLIANT, "caller requested local model")
            elif self.config.enable_fallback and not self._cloud_is_available(cloud_available):
                decision = self._local_decision(prompt, RouteReason.FALLBACK, "cloud LLM unavailable")

        self._record_route(decision)
        return decision

    def _cloud_is_available(self, cloud_available: Optional[bool]) -> bool:
        if cloud_available is not None:
            return cloud_available
        if self.config.cloud_health_check is None:
            return True
        try:
            return bool(self.config.cloud_health_check())
        except Exception as e:
            logger.warning(f"Cloud health check failed: {e}")
            return False

    @staticmethod
    def _local_decision(prompt: str, reason: RouteReason, why: str) -> RouteDecision:
        # The local model runs on-premises, so it gets the original prompt
        # rather than a sanitized copy.
        return RouteDecision(
            target=ExecutionTarget.LOCAL_SLM,
            reason=reason,
            transformed_payload={"prompt": prompt},
            metadata={"reason": why}
        )

    def _make_route_decision(
        self,
        verdict: PolicyVerdict,
        payload: Dict[str, Any]
    ) -> RouteDecision:
        """
        Make routing decision based on policy verdict.

        Returns:
            RouteDecision with target and reason
        """
        # Blocked by policy
        if not verdict.allowed:
            return RouteDecision(
                target=ExecutionTarget.BLOCKED,
                reason=RouteReason.RESTRICTED,
                transformed_payload=payload,
                metadata={"policy_id": verdict.policy_id, "reason": verdict.reason}
            )

        is_tool_call = "tool_name" in payload

        # Sensitive task - route to local SLM. Checked before sanitization:
        # when both apply, keeping the data on-premises is the safer choice.
        # For a tool call this means the step is handed to the local model
        # to re-plan (Phase 3).
        if verdict.requires_local_fallback:
            return RouteDecision(
                target=ExecutionTarget.LOCAL_SLM,
                reason=RouteReason.SENSITIVE_TASK,
                transformed_payload=payload,
                metadata={"reason": verdict.reason, "policy_id": verdict.policy_id}
            )

        # Sanitized - prompts go to the cloud LLM, tool calls to the executor,
        # both with the sanitized content
        if verdict.requires_sanitization:
            transformed = payload.copy()
            if is_tool_call:
                if not verdict.sanitized_args:
                    return self._blocked_unsanitizable(verdict, payload)
                transformed["args"] = verdict.sanitized_args
            else:
                if not verdict.sanitized_prompt:
                    return self._blocked_unsanitizable(verdict, payload)
                transformed["prompt"] = verdict.sanitized_prompt

            return RouteDecision(
                target=ExecutionTarget.EXECUTOR if is_tool_call else ExecutionTarget.CLOUD_LLM,
                reason=RouteReason.SANITIZED,
                transformed_payload=transformed,
                metadata={"sanitization_applied": True, **verdict.metadata}
            )

        # Tool calls go to executor
        if is_tool_call:
            return RouteDecision(
                target=ExecutionTarget.EXECUTOR,
                reason=RouteReason.COMPLIANT,
                transformed_payload=payload,
                metadata={"tool": payload.get("tool_name")}
            )

        # Default: compliant prompt to cloud
        return RouteDecision(
            target=self.config.default_target,
            reason=RouteReason.COMPLIANT,
            transformed_payload=payload,
            metadata={"reason": verdict.reason}
        )

    @staticmethod
    def _blocked_unsanitizable(verdict: PolicyVerdict, payload: Dict[str, Any]) -> RouteDecision:
        """Sanitization was required but no clean content exists: fail safe."""
        return RouteDecision(
            target=ExecutionTarget.BLOCKED,
            reason=RouteReason.RESTRICTED,
            transformed_payload=payload,
            metadata={"policy_id": verdict.policy_id, "reason": "sanitization required but not available"}
        )

    def _record_route(self, decision: RouteDecision) -> None:
        """Record routing metrics."""
        self._metrics["total_routes"] += 1

        if decision.target == ExecutionTarget.CLOUD_LLM:
            self._metrics["cloud_llm_routes"] += 1
        elif decision.target == ExecutionTarget.LOCAL_SLM:
            self._metrics["local_slm_routes"] += 1
        elif decision.target == ExecutionTarget.EXECUTOR:
            self._metrics["executor_routes"] += 1
        elif decision.target == ExecutionTarget.BLOCKED:
            self._metrics["blocked_routes"] += 1

    def get_metrics(self) -> Dict[str, Any]:
        """Get router metrics."""
        return self._metrics.copy()

    def reset_metrics(self) -> None:
        """Reset all metrics to zero."""
        self._metrics = {
            "total_routes": 0,
            "cloud_llm_routes": 0,
            "local_slm_routes": 0,
            "executor_routes": 0,
            "blocked_routes": 0
        }
        logger.info("Router metrics reset")