"""
Tool Proxy: Egress interceptor for tool calls.

Intercepts tool calls before execution, evaluates the tool name and its
arguments against policy, and returns either the original args, sanitized
args, a local-replan decision, or a block decision.
"""

from dataclasses import dataclass, field
from typing import Tuple, Optional, Dict, Any
import asyncio
import json
import logging
import time

from sovagent.core.policy.policy_engine import PolicyEngine, PolicyContext, PolicyVerdict

logger = logging.getLogger(__name__)


@dataclass
class ToolProxyConfig:
    """Configuration for Tool Proxy.

    Attributes:
        enabled: Whether the proxy is active
        timeout_ms: Maximum time to wait for policy evaluation
        audit_enabled: Whether to log all decisions
        whitelisted_tools: List of allowed tools (empty = all allowed)
    """
    enabled: bool = True
    timeout_ms: int = 30000
    audit_enabled: bool = True
    whitelisted_tools: list = field(default_factory=list)

    def __post_init__(self):
        """Validate configuration."""
        if self.timeout_ms <= 0:
            raise ValueError("timeout_ms must be positive")


class ToolProxy:
    """
    Tool Proxy Interceptor.

    Intercepts tool calls before execution and enforces policy.
    Supports four outcomes:
    1. PERMITTED: Tool call is passed through unchanged
    2. SANITIZED: Tool arguments are transformed (sensitive data redacted)
    3. REPLAN: The step must be re-planned on the local model
    4. BLOCKED: Tool call is rejected
    """

    def __init__(self, policy_engine: PolicyEngine, config: Optional[ToolProxyConfig] = None):
        """
        Initialize the Tool Proxy.

        Args:
            policy_engine: PolicyEngine instance for evaluation
            config: ToolProxyConfig instance
        """
        self._policy_engine = policy_engine
        self.config = config or ToolProxyConfig()
        self._tool_registry: Dict[str, Dict[str, Any]] = {}
        self._metrics: Dict[str, Any] = self._empty_metrics()

        logger.info(f"ToolProxy initialized (enabled={self.config.enabled})")

    @staticmethod
    def _empty_metrics() -> Dict[str, Any]:
        return {
            "total_calls": 0,
            "permitted": 0,
            "blocked": 0,
            "sanitized": 0,
            "replan": 0,
            "avg_latency_ms": 0.0,
            "_latencies": []
        }

    async def intercept_tool_call(
        self,
        tool_name: str,
        args: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
        masking_session: Optional[Any] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        """
        Intercept and evaluate a tool call.

        Args:
            tool_name: Name of the tool being called
            args: Arguments to the tool (these are checked for sensitive data)
            metadata: Optional caller context (user_id, user_role,
                data_classification, resource_path)

        Returns:
            Tuple of (verdict_type, transformed_args)
            verdict_type: "permitted", "sanitized", "replan" or "blocked"
            transformed_args: Original or sanitized arguments
        """
        if not self.config.enabled:
            self._record_metric("permitted", 0)
            return ("permitted", args)

        start_time = time.time()
        metadata = metadata or {}

        if self.config.whitelisted_tools and tool_name not in self.config.whitelisted_tools:
            self._record_metric("blocked", (time.time() - start_time) * 1000)
            if self.config.audit_enabled:
                logger.info(f"Tool call evaluation: tool={tool_name}, verdict=blocked, reason=not whitelisted")
            return ("blocked", args)

        try:
            context = PolicyContext(
                user_id=metadata.get("user_id"),
                user_role=metadata.get("user_role"),
                resource_type="tool_call",
                resource_path=metadata.get("resource_path"),
                data_classification=metadata.get("data_classification"),
                metadata={**metadata, "tool_name": tool_name, "args": args}
            )

            # The name AND the arguments are evaluated, so sensitive data in
            # the arguments is caught.
            content = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, default=str)

            verdict = await asyncio.wait_for(
                asyncio.to_thread(
                    self._policy_engine.evaluate,
                    content,
                    context,
                    "tool_call",
                    *([masking_session] if masking_session is not None else []),
                ),
                timeout=self.config.timeout_ms / 1000.0
            )

            verdict_type, transformed = self._process_verdict(verdict, args)

            latency_ms = (time.time() - start_time) * 1000
            self._record_metric(verdict_type, latency_ms)

            if self.config.audit_enabled:
                logger.info(
                    f"Tool call evaluation: tool={tool_name}, verdict={verdict_type}, "
                    f"reason={verdict.reason}, latency_ms={latency_ms:.2f}"
                )

            return (verdict_type, transformed)

        except asyncio.TimeoutError:
            logger.warning(f"Policy evaluation timeout (>{self.config.timeout_ms}ms) for tool {tool_name}")
            self._record_metric("blocked", (time.time() - start_time) * 1000)
            return ("blocked", args)

        except Exception as e:
            logger.error(f"Unexpected error in tool proxy: {e}")
            # Fail safe: block on error
            self._record_metric("blocked", (time.time() - start_time) * 1000)
            return ("blocked", args)

    def register_tool(self, name: str, schema: Dict[str, Any]) -> None:
        """
        Register a tool with its schema.

        Args:
            name: Tool name
            schema: JSON Schema for the tool's parameters
        """
        self._tool_registry[name] = {
            "name": name,
            "schema": schema,
            "registered_at": time.time()
        }
        logger.info(f"Tool registered: {name}")

    def get_tool_schema(self, tool_name: str) -> Optional[Dict[str, Any]]:
        """Get the schema for a registered tool."""
        if tool_name in self._tool_registry:
            return self._tool_registry[tool_name]["schema"]
        return None

    def _process_verdict(
        self,
        verdict: PolicyVerdict,
        original_args: Dict[str, Any]
    ) -> Tuple[str, Dict[str, Any]]:
        """
        Process a policy verdict into proxy response.

        Returns:
            Tuple of (verdict_type_str, transformed_args)
        """
        if not verdict.allowed:
            return ("blocked", original_args)

        if verdict.requires_local_fallback:
            return ("replan", original_args)

        if verdict.requires_sanitization:
            if verdict.sanitized_args:
                return ("sanitized", verdict.sanitized_args)
            # Sanitization was required but no clean args exist: fail safe.
            return ("blocked", original_args)

        return ("permitted", original_args)

    def _record_metric(self, verdict_type: str, latency_ms: float) -> None:
        """Record metrics for a tool call evaluation."""
        self._metrics["total_calls"] += 1

        if verdict_type in ("permitted", "blocked", "sanitized", "replan"):
            self._metrics[verdict_type] += 1

        latencies = self._metrics["_latencies"]
        latencies.append(latency_ms)
        # Keep only last 1000 latencies
        if len(latencies) > 1000:
            latencies.pop(0)
        self._metrics["avg_latency_ms"] = sum(latencies) / len(latencies)

    def get_metrics(self) -> Dict[str, Any]:
        """Get proxy metrics (excludes raw latency list)."""
        metrics = self._metrics.copy()
        del metrics["_latencies"]
        return metrics

    def reset_metrics(self) -> None:
        """Reset all metrics to zero."""
        self._metrics = self._empty_metrics()
