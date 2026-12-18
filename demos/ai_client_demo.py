r"""
ai_client_demo.py -- a tiny CLIENT PROGRAM with a real AI (Groq), like Claude Desktop.
The AI only CHOOSES. This program DOES the call. Nothing about the choice is hard-coded.
Run (from the repo folder):  .venv\Scripts\python.exe demos\ai_client_demo.py
"""
import json
from pathlib import Path

import anyio
from dotenv import load_dotenv
from groq import Groq
from fastmcp import Client

ROOT = Path(__file__).parent.parent
load_dotenv(ROOT / ".env")                      # GROQ_API_KEY from .env
QUESTIONS = ["What is 3 + 4?", "What's the weather in Paris?"]


async def main():
    ai = Groq()                                                   # the AI (a model on Groq's servers)
    async with Client(str(ROOT / "servers" / "downstream_server.py")) as server:          # the MCP server (a box of tools)
        tools = await server.list_tools()
        menu = [{"type": "function", "function": {                # 1. turn the server's tools into a "menu" for the AI
            "name": t.name, "description": t.description, "parameters": t.input_schema}} for t in tools]

        for question in QUESTIONS:
            print(f"\nUSER asks: {question}")
            messages = [{"role": "system", "content": "Use a tool whenever one fits the question."},
                        {"role": "user", "content": question}]

            # 2. ask the AI. It only WRITES which tool + arguments it wants.
            reply = ai.chat.completions.create(model="openai/gpt-oss-120b", messages=messages, tools=menu).choices[0].message
            if not reply.tool_calls:                              # the AI may decide it needs no tool
                print(f"  AI answered by itself (no tool): {reply.content}")
                continue
            call = reply.tool_calls[0]
            name = call.function.name                             # NOT hard-coded: whatever the AI wrote
            args = json.loads(call.function.arguments)            # NOT hard-coded: whatever the AI wrote
            print(f"  AI wrote:        tool = {name}, arguments = {args}")

            # 3. THIS program does the call. Same line for every tool (this is the "hard-coded" part).
            result = await server.call_tool(name, args)
            text = result.content[0].text
            print(f"  CLIENT ran it:   server answered {text!r}")

            # 4. give the answer back to the AI so it can reply in normal words
            messages.append({"role": "assistant", "content": reply.content or "", "tool_calls": [
                {"id": call.id, "type": "function", "function": {"name": name, "arguments": call.function.arguments}}]})
            messages.append({"role": "tool", "tool_call_id": call.id, "content": text})
            final = ai.chat.completions.create(model="openai/gpt-oss-120b", messages=messages).choices[0].message.content
            print(f"  AI says to user: {final}")


anyio.run(main)
