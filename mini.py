import sys, anyio
# sys tells where python is installed, anyio runs async functions

from mcp import ClientSession
# client session allows client to talk with server

from mcp.client.stdio import StdioServerParameters, stdio_client
# StdioServerParameters- describes how we start server
# stdio_client- used to start server

SERVER = StdioServerParameters(command=sys.executable, args=["downstream_server.py"])
# sys.execuatbale- the exact python running in this program now

async def main():
    async with stdio_client(SERVER) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()
            for tool in result.tools:
                print(tool.name, "->", tool.description)

anyio.run(main)