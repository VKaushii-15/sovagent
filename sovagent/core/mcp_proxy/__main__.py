"""Command line for the MCP proxy (see proxy.py)."""

import argparse
import asyncio
import logging
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.stdio import stdio_server

from sovagent.core.mcp_proxy.proxy import McpPolicyProxy, build_server
from sovagent.core.policy.policy_engine import PolicyContext, PolicyEngine


async def serve(args: argparse.Namespace) -> None:
    engine = PolicyEngine()
    for path in args.policy.split(","):
        engine.load_policy_path(path.strip())
    # The default environment is used, so cloud API keys aren't handed to tools.
    params = StdioServerParameters(command=args.server[0], args=args.server[1:])
    async with stdio_client(params) as (up_read, up_write):
        async with ClientSession(up_read, up_write) as upstream:
            await upstream.initialize()
            proxy = McpPolicyProxy(
                engine,
                upstream,
                PolicyContext(user_role=args.role),
                internal_tools=[t for t in args.internal.split(",") if t],
                region=args.region,
            )
            server = build_server(proxy)
            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m sovagent.core.mcp_proxy")
    parser.add_argument("--policy", default="policies", help="policy file(s) or folder(s), comma-separated")
    parser.add_argument("--internal", default="", help="tools whose data stays on our machines")
    parser.add_argument("--role", default="analyst")
    parser.add_argument("--region", default="US", help="where the client model and external tools run")
    parser.add_argument("server", nargs="+", help="command that starts the upstream MCP server")
    args = parser.parse_args()
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)  # stdout carries the protocol
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()
