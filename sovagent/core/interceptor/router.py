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
from typing import Optional, Dict, Any, List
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
    """
    default_target: ExecutionTarget = ExecutionTarget.CLOUD_LLM
    local_slm_url: str = "http://localhost:11434"
    enable_fallback: bool = True
    max_retries: int = 3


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
        metadata: Optional[Dict[str, Any]] = None
    ) -> RouteDecision:
        """
        Route a prompt to appropriate target.

        Args:
            prompt: The prompt to route
            metadata: Additional metadata

        Returns:
            RouteDecision with target and reason
        """
        metadata = metadata or {}

        # Build context
        context = PolicyContext(
            user_id=metadata.get("user_id"),
            user_role=metadata.get("user_role"),
            data_classification=metadata.get("data_classification"),
            metadata=metadata
        )

        # Evaluate against policy
        verdict = self._policy_engine.evaluate(prompt, context, "prompt")

        # Make routing decision
        decision = self._make_route_decision(verdict, {"prompt": prompt})

        self._record_route(decision)
        return decision

    def route_tool_call(
        self,
        tool_name: str,
        args: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None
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

        # Build context
        context = PolicyContext(
            user_id=metadata.get("user_id"),
            user_role=metadata.get("user_role"),
            resource_type="tool_call",
            resource_path=tool_name,
            metadata=metadata
        )

        # Evaluate against policy
        verdict = self._policy_engine.evaluate_tool_call(tool_name, args, context)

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
        metadata: Optional[Dict[str, Any]] = None
    ) -> RouteDecision:
        """Async version of route_prompt."""
        return await asyncio.to_thread(self.route_prompt, prompt, metadata)

    async def route_tool_call_async(
        self,
        tool_name: str,
        args: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None
    ) -> RouteDecision:
        """Async version of route_tool_call."""
        return await asyncio.to_thread(
            self.route_tool_call,
            tool_name,
            args,
            metadata
        )

    def route_with_fallback(
        self,
        prompt: str,
        metadata: Optional[Dict[str, Any]],
        primary_target: ExecutionTarget
    ) -> RouteDecision:
        """
        Route with fallback capability.

        If primary target is cloud and fallback is enabled, can retry with local SLM.

        Args:
            prompt: The prompt to route
            metadata: Additional metadata
            primary_target: Initial target choice

        Returns:
            RouteDecision (may be different from primary if fallback is triggered)
        """
        if not self.config.enable_fallback or primary_target != ExecutionTarget.CLOUD_LLM:
            return self.route_prompt(prompt, metadata)

        # For now, return the primary target
        # In Phase 3, this would implement actual fallback logic
        return self.route_prompt(prompt, metadata)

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

        # Sanitized - route to cloud with sanitized content
        if verdict.requires_sanitization:
            transformed = payload.copy()
            if verdict.sanitized_prompt:
                transformed["prompt"] = verdict.sanitized_prompt
            if verdict.sanitized_args:
                transformed["args"] = verdict.sanitized_args

            return RouteDecision(
                target=ExecutionTarget.CLOUD_LLM,
                reason=RouteReason.SANITIZED,
                transformed_payload=transformed,
                metadata={"sanitization_applied": True}
            )

        # Sensitive task - route to local SLM
        if verdict.requires_local_fallback:
            return RouteDecision(
                target=ExecutionTarget.LOCAL_SLM,
                reason=RouteReason.SENSITIVE_TASK,
                transformed_payload=payload,
                metadata={"reason": verdict.reason}
            )

        # Tool calls go to executor
        if "tool_name" in payload:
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