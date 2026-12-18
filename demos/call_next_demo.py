import anyio
from fastmcp import FastMCP, Client
from fastmcp.server.middleware import Middleware

# 1. the real server: one tool
server = FastMCP("real-server")

@server.tool
def add_numbers(a: int, b: int) -> int:
    print("      REAL SERVER: adding", a, "+", b)
    return a + b

# 2. the guard
class Guard(Middleware):
    async def on_call_tool(self, context, call_next):
        print("   GUARD: before call_next. request =", context.message.name, context.message.arguments)
        result = await call_next(context)
        print("   GUARD: after call_next. answer =", result.content[0].text)
        return result

server.add_middleware(Guard())

# 3. the client (like test_client.py)
async def main():
    async with Client(server) as client:
        print("CLIENT: asking for add_numbers(3, 4)")
        result = await client.call_tool("add_numbers", {"a": 3, "b": 4})
        print("CLIENT: got", result.content[0].text)

anyio.run(main)
