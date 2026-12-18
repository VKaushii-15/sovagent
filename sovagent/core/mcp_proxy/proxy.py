"""
Policy-checking MCP proxy (stdio).

    MCP client (the agent)  <->  this proxy  <->  upstream MCP server (tools)

The client's model is assumed to be outside the organisation, so:
- every tool call is checked (see agent/tools.py); placeholders the client
  sends back are restored first
- tool results are checked too, and masked or withheld before the client
  sees them
- only text results are passed on

Run:
    python -m sovagent.core.mcp_proxy --policy policies --internal read_file -- <server command...>
"""

from typing import Any, Iterable, Optional

from mcp import types
from mcp.server.lowlevel import Server

from sovagent.core.agent.tools import check_tool_call
from sovagent.core.policy.policy_engine import PolicyContext, PolicyEngine, VerdictType
from sovagent.core.sanitizer.pseudonymizer import MaskingSession


def _text(message: str, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=message)], is_error=is_error)


class McpPolicyProxy:
    def __init__(
        self,
        engine: PolicyEngine,
        upstream: Any,                       # an initialized mcp ClientSession
        context: Optional[PolicyContext] = None,
        internal_tools: Iterable[str] = (),  # everything else counts as external
        region: str = "US",                  # where the client's model and external tools run
    ):
        self.engine = engine
        self.upstream = upstream
        self.context = context or PolicyContext()
        self.internal_tools = set(internal_tools)
        self.region = region
        self.session = MaskingSession()      # one per client connection

    async def list_tools(self) -> types.ListToolsResult:
        return await self.upstream.list_tools()

    async def call_tool(self, name: str, arguments: Optional[dict]) -> types.CallToolResult:
        args = self.session.restore(arguments or {})
        decision = check_tool_call(
            self.engine, name, args, self.context,
            external=name not in self.internal_tools, region=self.region, session=self.session,
        )
        if decision.action == "refuse":
            return _text(f"Refused by SovAgent policy: {decision.reason}", is_error=True)

        result = await self.upstream.call_tool(name, decision.args)
        return self._screen(result)

    def _screen(self, result: Any) -> types.CallToolResult:
        """Check what goes back to the client's model."""
        texts = [c.text for c in result.content if isinstance(c, types.TextContent)]
        if result.structured_content is not None and not texts:
            texts = [str(result.structured_content)]
        text = "\n".join(texts)
        if not text:
            return _text("(no text result)", is_error=bool(result.is_error))

        ctx = PolicyContext(
            user_id=self.context.user_id,
            user_role=self.context.user_role,
            data_classification=self.context.data_classification,
            target_region=self.region,
        )
        verdict = self.engine.evaluate(text, ctx, "prompt", masking_session=self.session)
        if verdict.verdict_type == VerdictType.PERMITTED:
            return _text(text, bool(result.is_error))
        if verdict.verdict_type == VerdictType.SANITIZED and verdict.sanitized_prompt:
            return _text(verdict.sanitized_prompt, bool(result.is_error))
        return _text(f"Result withheld by SovAgent policy: {verdict.reason}", is_error=True)


def build_server(proxy: McpPolicyProxy) -> Server:
    async def on_list_tools(ctx, params):
        return await proxy.list_tools()

    async def on_call_tool(ctx, params):
        return await proxy.call_tool(params.name, params.arguments)

    return Server("sovagent-proxy", on_list_tools=on_list_tools, on_call_tool=on_call_tool)
