"""Minimal MCP client: lists ASL tools and runs one scenario through the stdio server."""
import asyncio, json, os, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main(profile, scenario):
    params = StdioServerParameters(command="python3", args=["-m", "asl.mcp_server"], cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = await s.list_tools()
            print("tools:", [t.name for t in tools.tools])
            res = await s.call_tool("asl_scenario_run", {"profile": profile, "scenario_json": open(scenario).read(), "tries": 3})
            out = json.loads(res.content[0].text)
            print("verdict:", out["verdict"], [(x["instances"], x.get("failed")) for x in out["runs"]])

asyncio.run(main(*sys.argv[1:]))
