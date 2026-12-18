"""
FastAPI server for the SovAgent interception layer.

Run it with:

    uvicorn sovagent.core.interceptor.app:create_app --factory --port 8000

Environment variables:
    SOVAGENT_POLICY_PATH  Policy YAML file or directory (default: policies)
    SOVAGENT_OPA_URL      Open Policy Agent server URL (optional). If set,
                          rules are evaluated by OPA; OPA must be running with
                          sovagent/core/policy/rego/sovagent.rego loaded.
"""

import logging
import os
from typing import Any, Dict, Optional

from fastapi import FastAPI
from pydantic import BaseModel, Field

from sovagent.core.interceptor.llm_gateway import LLMGateway, GatewayConfig
from sovagent.core.interceptor.router import ExecutionTarget, RouteDecision, Router
from sovagent.core.interceptor.tool_proxy import ToolProxy, ToolProxyConfig
from sovagent.core.policy.policy_engine import PolicyEngine

logger = logging.getLogger(__name__)

DEFAULT_POLICY_PATH = "policies"


class PromptRequest(BaseModel):
    prompt: str
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ToolCallRequest(BaseModel):
    tool_name: str
    args: Dict[str, Any] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class RoutePromptRequest(PromptRequest):
    prefer_local: bool = False
    cloud_available: Optional[bool] = None


def _route_response(decision: RouteDecision) -> Dict[str, Any]:
    return {
        "target": decision.target.value,
        "reason": decision.reason.value,
        "payload": decision.transformed_payload,
        "metadata": decision.metadata,
    }


def create_app(
    policy_engine: Optional[PolicyEngine] = None,
    policy_path: Optional[str] = None,
    opa_url: Optional[str] = None,
    gateway_config: Optional[GatewayConfig] = None,
    proxy_config: Optional[ToolProxyConfig] = None,
) -> FastAPI:
    """
    Build the FastAPI app.

    Pass a ready PolicyEngine (tests), or let this build one from
    policy_path / opa_url, which default to the environment variables above.
    """
    if policy_engine is None:
        opa_url = opa_url or os.environ.get("SOVAGENT_OPA_URL") or None
        policy_path = policy_path or os.environ.get("SOVAGENT_POLICY_PATH", DEFAULT_POLICY_PATH)
        policy_engine = PolicyEngine(opa_url=opa_url)
        if os.path.exists(policy_path):
            loaded = policy_engine.load_policy_path(policy_path)
            logger.info(f"Loaded policies {loaded} from {policy_path}")
        else:
            logger.warning(
                f"No policies found at {policy_path}: every request will be permitted. "
                "Set SOVAGENT_POLICY_PATH."
            )

    gateway = LLMGateway(policy_engine, gateway_config)
    proxy = ToolProxy(policy_engine, proxy_config)
    router = Router(policy_engine)

    app = FastAPI(
        title="SovAgent Interception Layer",
        description="Checks LLM prompts and tool calls against sovereignty policy before they run.",
        version="0.2.0",
    )

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "policies": policy_engine.list_policies(),
            "opa_url": policy_engine.opa_url,
        }

    @app.post("/v1/intercept/prompt")
    async def intercept_prompt(req: PromptRequest) -> Dict[str, Any]:
        """Check a prompt before it is sent to an LLM."""
        verdict, prompt = await gateway.intercept_prompt(req.prompt, req.metadata)
        return {"verdict": verdict, "prompt": prompt}

    @app.post("/v1/intercept/tool")
    async def intercept_tool(req: ToolCallRequest) -> Dict[str, Any]:
        """Check a tool call (name and arguments) before it runs."""
        verdict, args = await proxy.intercept_tool_call(req.tool_name, req.args, req.metadata)
        return {"verdict": verdict, "args": args}

    @app.post("/v1/route/prompt")
    async def route_prompt(req: RoutePromptRequest) -> Dict[str, Any]:
        """Decide where a prompt should run: cloud LLM, local model, or nowhere."""
        primary = ExecutionTarget.LOCAL_SLM if req.prefer_local else ExecutionTarget.CLOUD_LLM
        decision = router.route_with_fallback(
            req.prompt, req.metadata, primary, cloud_available=req.cloud_available
        )
        return _route_response(decision)

    @app.post("/v1/route/tool")
    async def route_tool(req: ToolCallRequest) -> Dict[str, Any]:
        """Decide where a tool call should go: executor, local model, or nowhere."""
        decision = await router.route_tool_call_async(req.tool_name, req.args, req.metadata)
        return _route_response(decision)

    @app.get("/metrics")
    def metrics() -> Dict[str, Any]:
        return {
            "gateway": gateway.get_metrics(),
            "tool_proxy": proxy.get_metrics(),
            "router": router.get_metrics(),
        }

    return app
