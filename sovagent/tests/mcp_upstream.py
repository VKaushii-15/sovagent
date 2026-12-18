"""A tiny MCP tool server used by the proxy tests."""

import asyncio
import json

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server


async def on_list_tools(ctx, params):
    return types.ListToolsResult(tools=[
        types.Tool(name=n, description=n, input_schema={"type": "object"}) for n in ("echo", "directory")
    ])


async def on_call_tool(ctx, params):
    if params.name == "directory":
        text = "Asha: asha@x.in"
    else:
        text = "got " + json.dumps(params.arguments, sort_keys=True)
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)])


async def main():
    server = Server("upstream", on_list_tools=on_list_tools, on_call_tool=on_call_tool)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
