"""
FastAPI server for the SovAgent interception layer.

Run it with:

    uvicorn sovagent.core.interceptor.app:create_app --factory --port 8000

Every endpoint except /health needs an API key, sent as
"Authorization: Bearer <key>" or "X-API-Key: <key>". The caller's user id,
role and minimum data classification come from the key (see auth.py); the
request body can't override them.

When something is masked, the response includes a session_id. Send it with
later requests to keep the same placeholders, and to /v1/rehydrate to put the
real values back. A session only works for the user who created it.

Environment variables:
    SOVAGENT_POLICY_PATH    Policy YAML file(s) or directory(ies), comma-separated
                            (default: policies). E.g. policies,policies/extended
    SOVAGENT_DETECTOR       auto (default: Presidio if installed, else regex),
                            presidio, or regex
    SOVAGENT_CLASSIFIER     rules (default), rules+model (adds the zero-shot model
                            as an extra legal-clause check; slow on CPU), or off
    SOVAGENT_CLASSIFIER_MODEL  Hugging Face zero-shot model for rules+model
    SOVAGENT_SESSION_TTL_S  Seconds an unused masking session is kept (default 3600)
    SOVAGENT_API_KEYS_PATH  API keys file (default: config/api_keys.yaml)
    SOVAGENT_DEV_MODE       Set to 1 to run without a keys file. Requests are
                            then trusted as sent, including user_role: for
                            local development only.
    SOVAGENT_OPA_URL        Open Policy Agent server URL (optional)
    SOVAGENT_DEMO_TOOLS     Set to 1 to give /v1/run the pretend demo tools
    GROQ_API_KEY, SOVAGENT_CLOUD_MODEL, SOVAGENT_LOCAL_MODEL, ...
                            models used by /v1/run (see core/executor/)
"""

import importlib.util
import logging
import os
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, Field

from sovagent.core.agent.demo_tools import demo_tools
from sovagent.core.agent.tools import Tool
from sovagent.core.executor import GroqExecutor, ModelExecutor, OllamaExecutor
from sovagent.core.interceptor.auth import (
    Identity,
    authenticate,
    effective_metadata,
    load_api_keys,
)
from sovagent.core.interceptor.llm_gateway import LLMGateway, GatewayConfig
from sovagent.core.interceptor.router import ExecutionTarget, RouteDecision, Router
from sovagent.core.interceptor.tool_proxy import ToolProxy, ToolProxyConfig
from sovagent.core.policy.policy_engine import PolicyContext, PolicyEngine
from sovagent.core.replanner import Replanner
from sovagent.core.policy.schema import CLASSIFICATION_LEVELS
from sovagent.core.sanitizer import (
    MaskingSession,
    MaskingVault,
    SessionNotFound,
    build_classifier,
    build_detector,
)

logger = logging.getLogger(__name__)

DEFAULT_POLICY_PATH = "policies"
DEFAULT_API_KEYS_PATH = "config/api_keys.yaml"


class PromptRequest(BaseModel):
    prompt: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    session_id: Optional[str] = None


class ToolCallRequest(BaseModel):
    tool_name: str
    args: Dict[str, Any] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    session_id: Optional[str] = None


class RunRequest(BaseModel):
    task: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    session_id: Optional[str] = None


class RehydrateRequest(BaseModel):
    session_id: str
    content: Any  # a string, or any JSON containing placeholders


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


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def _classifier_from_env():
    mode = os.environ.get("SOVAGENT_CLASSIFIER", "rules").strip().lower()
    if mode == "rules+model" and importlib.util.find_spec("transformers") is None:
        logger.warning("SOVAGENT_CLASSIFIER=rules+model but transformers is not installed; using rules only")
        mode = "rules"
    return build_classifier(mode, os.environ.get("SOVAGENT_CLASSIFIER_MODEL") or None)


def create_app(
    policy_engine: Optional[PolicyEngine] = None,
    policy_path: Optional[str] = None,
    opa_url: Optional[str] = None,
    gateway_config: Optional[GatewayConfig] = None,
    proxy_config: Optional[ToolProxyConfig] = None,
    api_keys: Optional[Dict[str, Identity]] = None,
    api_keys_path: Optional[str] = None,
    dev_mode: Optional[bool] = None,
    vault: Optional[MaskingVault] = None,
    tools: Optional[List[Tool]] = None,
    local_executor: Optional[ModelExecutor] = None,
    cloud_executor: Optional[ModelExecutor] = None,
) -> FastAPI:
    """
    Build the FastAPI app.

    Pass a ready PolicyEngine and api_keys (tests), or let this build them
    from the arguments / environment variables above. Raises RuntimeError if
    there are no API keys and dev mode is off.
    """
    if policy_engine is None:
        opa_url = opa_url or os.environ.get("SOVAGENT_OPA_URL") or None
        policy_path = policy_path or os.environ.get("SOVAGENT_POLICY_PATH", DEFAULT_POLICY_PATH)
        policy_engine = PolicyEngine(
            opa_url=opa_url,
            detector=build_detector(os.environ.get("SOVAGENT_DETECTOR", "auto")),
            classifier=_classifier_from_env(),
        )
        loaded_any = False
        for path in [p.strip() for p in policy_path.split(",") if p.strip()]:
            if os.path.exists(path):
                loaded = policy_engine.load_policy_path(path)
                logger.info(f"Loaded policies {loaded} from {path}")
                loaded_any = True
            else:
                logger.warning(f"Policy path {path} does not exist")
        if not loaded_any:
            logger.warning("No policies loaded: every request will be permitted. Set SOVAGENT_POLICY_PATH.")

    if dev_mode is None:
        dev_mode = _env_flag("SOVAGENT_DEV_MODE")
    if api_keys is None:
        api_keys_path = api_keys_path or os.environ.get("SOVAGENT_API_KEYS_PATH", DEFAULT_API_KEYS_PATH)
        if os.path.exists(api_keys_path):
            api_keys = load_api_keys(api_keys_path)
            logger.info(f"Loaded {len(api_keys)} API key(s) from {api_keys_path}")
        elif not dev_mode:
            raise RuntimeError(
                f"No API keys file at {api_keys_path}. Create one (see "
                "config/api_keys.example.yaml) or set SOVAGENT_DEV_MODE=1 for local development."
            )
    if not api_keys:
        api_keys = {}
        logger.warning("DEV MODE: no API keys; requests are trusted as sent, including user_role.")

    auth_mode = "api_key" if api_keys else "dev_mode"

    def identify(
        authorization: Optional[str] = Header(default=None),
        x_api_key: Optional[str] = Header(default=None),
    ) -> Optional[Identity]:
        if not api_keys:
            return None  # dev mode
        key = x_api_key
        if not key and authorization and authorization.lower().startswith("bearer "):
            key = authorization[7:].strip()
        identity = authenticate(key, api_keys)
        if identity is None:
            raise HTTPException(
                status_code=401,
                detail="Missing or invalid API key",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return identity

    def caller_metadata(identity: Optional[Identity], metadata: Dict[str, Any]) -> Dict[str, Any]:
        try:
            if identity is None:
                requested = metadata.get("data_classification")
                if requested is not None and requested not in CLASSIFICATION_LEVELS:
                    raise ValueError(f"unknown data_classification {requested!r}")
                return metadata
            return effective_metadata(identity, metadata)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))

    gateway = LLMGateway(policy_engine, gateway_config)
    proxy = ToolProxy(policy_engine, proxy_config)
    router = Router(policy_engine)
    if vault is None:
        vault = MaskingVault(ttl_seconds=float(os.environ.get("SOVAGENT_SESSION_TTL_S", "3600")))

    def owner_of(identity: Optional[Identity]) -> str:
        return identity.user_id if identity else "dev_mode"

    def open_session(identity: Optional[Identity], session_id: Optional[str]) -> MaskingSession:
        if session_id is None:
            return MaskingSession()  # stored only if something gets masked
        try:
            return vault.get(session_id, owner_of(identity))
        except SessionNotFound:
            raise HTTPException(status_code=404, detail="Unknown or expired session")

    def with_session(
        response: Dict[str, Any],
        identity: Optional[Identity],
        session_id: Optional[str],
        session: MaskingSession,
    ) -> Dict[str, Any]:
        if session_id is None and session.mapping:
            session_id = vault.add(owner_of(identity), session)
        if session_id is not None:
            response["session_id"] = session_id
        return response

    if tools is None:
        tools = demo_tools() if _env_flag("SOVAGENT_DEMO_TOOLS") else []
    try:
        from sovagent.core.agent.loop import Agent
    except ImportError:
        agent = None
        logger.warning("langgraph is not installed: /v1/run is unavailable")
    else:
        agent = Agent(
            Replanner(policy_engine, local_executor or OllamaExecutor(), cloud_executor or GroqExecutor()),
            tools,
        )

    app = FastAPI(
        title="SovAgent Interception Layer",
        description="Checks LLM prompts and tool calls against sovereignty policy before they run.",
        version="0.2.1",
    )

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "auth": auth_mode,
            "policies": policy_engine.list_policies(),
            "opa_url": policy_engine.opa_url,
            **policy_engine.capabilities(),
        }

    @app.post("/v1/intercept/prompt")
    async def intercept_prompt(
        req: PromptRequest, identity: Optional[Identity] = Depends(identify)
    ) -> Dict[str, Any]:
        """Check a prompt before it is sent to an LLM."""
        session = open_session(identity, req.session_id)
        verdict, prompt = await gateway.intercept_prompt(
            req.prompt, caller_metadata(identity, req.metadata), session
        )
        return with_session({"verdict": verdict, "prompt": prompt}, identity, req.session_id, session)

    @app.post("/v1/intercept/tool")
    async def intercept_tool(
        req: ToolCallRequest, identity: Optional[Identity] = Depends(identify)
    ) -> Dict[str, Any]:
        """Check a tool call (name and arguments) before it runs."""
        session = open_session(identity, req.session_id)
        verdict, args = await proxy.intercept_tool_call(
            req.tool_name, req.args, caller_metadata(identity, req.metadata), session
        )
        return with_session({"verdict": verdict, "args": args}, identity, req.session_id, session)

    @app.post("/v1/route/prompt")
    async def route_prompt(
        req: RoutePromptRequest, identity: Optional[Identity] = Depends(identify)
    ) -> Dict[str, Any]:
        """Decide where a prompt should run: cloud LLM, local model, or nowhere."""
        primary = ExecutionTarget.LOCAL_SLM if req.prefer_local else ExecutionTarget.CLOUD_LLM
        session = open_session(identity, req.session_id)
        decision = router.route_with_fallback(
            req.prompt,
            caller_metadata(identity, req.metadata),
            primary,
            cloud_available=req.cloud_available,
            masking_session=session,
        )
        return with_session(_route_response(decision), identity, req.session_id, session)

    @app.post("/v1/route/tool")
    async def route_tool(
        req: ToolCallRequest, identity: Optional[Identity] = Depends(identify)
    ) -> Dict[str, Any]:
        """Decide where a tool call should go: executor, local model, or nowhere."""
        session = open_session(identity, req.session_id)
        decision = await router.route_tool_call_async(
            req.tool_name, req.args, caller_metadata(identity, req.metadata), session
        )
        return with_session(_route_response(decision), identity, req.session_id, session)

    @app.post("/v1/run")
    def run_task(
        req: RunRequest, identity: Optional[Identity] = Depends(identify)
    ) -> Dict[str, Any]:
        """Run a task with the agent: every model and tool call is policy-checked."""
        if agent is None:
            raise HTTPException(status_code=501, detail="langgraph is not installed")
        meta = caller_metadata(identity, req.metadata)
        context = PolicyContext(
            user_id=meta.get("user_id"),
            user_role=meta.get("user_role"),
            data_classification=meta.get("data_classification"),
        )
        session = open_session(identity, req.session_id)
        result = agent.run(req.task, context, session)
        response = {"status": result.status, "answer": result.answer, "trace": result.trace}
        return with_session(response, identity, req.session_id, session)

    @app.post("/v1/rehydrate")
    def rehydrate(
        req: RehydrateRequest, identity: Optional[Identity] = Depends(identify)
    ) -> Dict[str, Any]:
        """Put the real values back into a model's answer."""
        session = open_session(identity, req.session_id)
        return {"content": session.restore(req.content)}

    @app.delete("/v1/sessions/{session_id}", status_code=204)
    def forget_session(session_id: str, identity: Optional[Identity] = Depends(identify)) -> Response:
        """Discard a session and the real values it holds."""
        try:
            vault.delete(session_id, owner_of(identity))
        except SessionNotFound:
            raise HTTPException(status_code=404, detail="Unknown or expired session")
        return Response(status_code=204)

    @app.get("/metrics")
    def metrics(identity: Optional[Identity] = Depends(identify)) -> Dict[str, Any]:
        return {
            "gateway": gateway.get_metrics(),
            "tool_proxy": proxy.get_metrics(),
            "router": router.get_metrics(),
            "policy_cache_entries": policy_engine.cache_size,
        }

    return app
