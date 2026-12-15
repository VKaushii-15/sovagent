"""
Interceptor module: Pre-execution interception for dual-surface policy enforcement.

Provides:
- LLMGateway: Ingress interception (prompts before LLM inference)
- ToolProxy: Egress interception (tool calls before execution)
- Router: Route decisions based on policy verdicts
"""

from sovagent.core.interceptor.llm_gateway import LLMGateway, GatewayConfig
from sovagent.core.interceptor.tool_proxy import ToolProxy, ToolProxyConfig
from sovagent.core.interceptor.router import (
    Router,
    RouterConfig,
    ExecutionTarget,
    RouteReason,
    RouteDecision,
)

__all__ = [
    "LLMGateway",
    "GatewayConfig",
    "ToolProxy",
    "ToolProxyConfig",
    "Router",
    "RouterConfig",
    "ExecutionTarget",
    "RouteReason",
    "RouteDecision",
]