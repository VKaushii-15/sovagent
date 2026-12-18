"""
End-to-end test of the MCP proxy: client -> proxy process -> tool server process.
"""

import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")
from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
UPSTREAM = Path(__file__).with_name("mcp_upstream.py")


@pytest.mark.asyncio
async def test_proxy_checks_calls_and_results():
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "sovagent.core.mcp_proxy", "--policy", str(ROOT / "policies" / "default.yaml"),
              "--internal", "directory", "--", sys.executable, str(UPSTREAM)],
        cwd=str(ROOT),
        env=dict(os.environ),
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()
            assert [t.name for t in (await client.list_tools()).tools] == ["echo", "directory"]

            async def call(name, args):
                r = await client.call_tool(name, args)
                return r.content[0].text, bool(r.is_error)

            # Results from an internal tool are masked before the client sees them.
            assert await call("directory", {}) == ("Asha: [EMAIL_1]", False)
            # External tools only ever receive placeholders.
            text, error = await call("echo", {"to": "[EMAIL_1]"})
            assert "asha@x.in" not in text and "[EMAIL_1]" in text and not error
            # Blocked and local-only calls never reach the server.
            for args in ({"path": "/etc/shadow"}, {"q": "revenue of Rs 412 crore"}):
                text, error = await call("echo", args)
                assert error and "Refused by SovAgent policy" in text
