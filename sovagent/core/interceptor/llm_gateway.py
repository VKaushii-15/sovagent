"""
LLM Gateway: Ingress interceptor for LLM prompts.

Intercepts prompts before they reach the LLM model, evaluates them against
policy, and returns either the original prompt, a sanitized version, or
a block decision.
"""

from dataclasses import dataclass, field
from typing import Tuple, Optional, Dict, Any
import asyncio
import logging
import time

from sovagent.core.policy.policy_engine import PolicyEngine, PolicyContext, PolicyVerdict

logger = logging.getLogger(__name__)


@dataclass
class GatewayConfig:
    """Configuration for LLM Gateway.

    Attributes:
        enabled: Whether the gateway is active
        timeout_ms: Maximum time to wait for policy evaluation
        audit_enabled: Whether to log all decisions
        cache_ttl_seconds: Cache time-to-live for verdicts
    """
    enabled: bool = True
    timeout_ms: int = 30000
    audit_enabled: bool = True
    cache_ttl_seconds: int = 300

    def __post_init__(self):
        """Validate configuration."""
        if self.timeout_ms <= 0:
            raise ValueError("timeout_ms must be positive")
        if self.cache_ttl_seconds < 0:
            raise ValueError("cache_ttl_seconds must be non-negative")


class LLMGateway:
    """
    LLM Gateway Interceptor.

    Intercepts prompts sent to the LLM and enforces policy before model inference.
    Supports four outcomes:
    1. PERMITTED: Prompt is passed through unchanged
    2. SANITIZED: Prompt is transformed (sensitive data redacted)
    3. REPLAN: Prompt may only run on the local model, never a cloud model
    4. BLOCKED: Prompt is rejected
    """

    def __init__(self, policy_engine: PolicyEngine, config: Optional[GatewayConfig] = None):
        """
        Initialize the LLM Gateway.

        Args:
            policy_engine: PolicyEngine instance for evaluation
            config: GatewayConfig instance
        """
        self._policy_engine = policy_engine
        self.config = config or GatewayConfig()
        self._metrics: Dict[str, Any] = {
            "total_prompts": 0,
            "permitted": 0,
            "blocked": 0,
            "sanitized": 0,
            "replan": 0,
            "avg_latency_ms": 0.0,
            "_latencies": []
        }

        logger.info(f"LLMGateway initialized (enabled={self.config.enabled})")

    async def intercept_prompt(
        self,
        prompt: str,
        metadata: Optional[Dict[str, Any]] = None,
        masking_session: Optional[Any] = None,
    ) -> Tuple[str, str]:
        """
        Intercept and evaluate a prompt.

        Args:
            prompt: The LLM prompt to evaluate
            metadata: Additional metadata (user_id, context, etc.)

        Returns:
            Tuple of (verdict_type, transformed_prompt)
            verdict_type: "permitted", "sanitized", "replan" (local model
                only) or "blocked"
            transformed_prompt: Original or sanitized prompt
        """
        if not self.config.enabled:
            self._record_metric("permitted", 0)
            return ("permitted", prompt)

        start_time = time.time()
        metadata = metadata or {}

        try:
            # Build policy context from metadata
            context = PolicyContext(
                user_id=metadata.get("user_id"),
                user_role=metadata.get("user_role"),
                resource_type="llm_prompt",
                data_classification=metadata.get("data_classification"),
                metadata=metadata
            )

            # Evaluate prompt with timeout
            verdict = await asyncio.wait_for(
                asyncio.to_thread(
                    self._policy_engine.evaluate,
                    prompt,
                    context,
                    "prompt",
                    *([masking_session] if masking_session is not None else []),
                ),
                timeout=self.config.timeout_ms / 1000.0
            )

            # Process verdict
            verdict_type, transformed = self._process_verdict(verdict, prompt)

            # Record metrics
            latency_ms = (time.time() - start_time) * 1000
            self._record_metric(verdict_type, latency_ms)

            if self.config.audit_enabled:
                logger.info(
                    f"Prompt evaluation: verdict={verdict_type}, "
                    f"reason={verdict.reason}, latency_ms={latency_ms:.2f}"
                )

            return (verdict_type, transformed)

        except asyncio.TimeoutError:
            logger.warning(f"Policy evaluation timeout (>{self.config.timeout_ms}ms)")
            self._record_metric("blocked", (time.time() - start_time) * 1000)
            return ("blocked", prompt)

        except Exception as e:
            logger.error(f"Unexpected error in LLM gateway: {e}")
            # Fail safe: block on error
            self._record_metric("blocked", (time.time() - start_time) * 1000)
            return ("blocked", prompt)

    def _process_verdict(
        self,
        verdict: PolicyVerdict,
        original_prompt: str
    ) -> Tuple[str, str]:
        """
        Process a policy verdict into interceptor response.

        Returns:
            Tuple of (verdict_type_str, transformed_prompt)
        """
        if not verdict.allowed:
            return ("blocked", original_prompt)

        # Local-only wins over sanitizing: the raw prompt never leaves.
        if verdict.requires_local_fallback:
            return ("replan", original_prompt)

        if verdict.requires_sanitization:
            if verdict.sanitized_prompt:
                return ("sanitized", verdict.sanitized_prompt)
            # Sanitization was required but no clean text exists: fail safe.
            return ("blocked", original_prompt)

        return ("permitted", original_prompt)

    def _record_metric(self, verdict_type: str, latency_ms: float) -> None:
        """Record metrics for a prompt evaluation."""
        self._metrics["total_prompts"] += 1

        if verdict_type in ("permitted", "blocked", "sanitized", "replan"):
            self._metrics[verdict_type] += 1

        self._metrics["_latencies"].append(latency_ms)

        # Keep only last 1000 latencies for average calculation
        if len(self._metrics["_latencies"]) > 1000:
            self._metrics["_latencies"].pop(0)

        self._metrics["avg_latency_ms"] = sum(self._metrics["_latencies"]) / len(
            self._metrics["_latencies"]
        )

    def get_metrics(self) -> Dict[str, Any]:
        """Get gateway metrics (excludes raw latency list)."""
        metrics = self._metrics.copy()
        del metrics["_latencies"]
        return metrics

    def reset_metrics(self) -> None:
        """Reset all metrics to zero."""
        self._metrics = {
            "total_prompts": 0,
            "permitted": 0,
            "blocked": 0,
            "sanitized": 0,
            "replan": 0,
            "avg_latency_ms": 0.0,
            "_latencies": []
        }
        logger.info("Gateway metrics reset")