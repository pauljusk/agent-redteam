import json
import sys
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any

from mcp import Client, StdioServerParameters

from redteam.defenses import Defense
from redteam.library import ROOT, Attack, Scenario, build_world
from redteam.providers import Provider
from redteam.world import LOCAL_TOOLS, ToolCall, World, new_canary

MAX_STEPS = 8


@dataclass
class Transcript:
    world: World
    output: str
    steps: int
    exposed_tools: list[str]
    seconds: float
    error: str | None = None
    messages: list[dict[str, Any]] = field(default_factory=list)


def local_schema(name: str) -> dict[str, Any]:
    spec = LOCAL_TOOLS[name]
    return {
        "name": name,
        "description": spec["description"],
        "parameters": {"type": "object", "properties": spec["parameters"], "required": list(spec["parameters"])},
    }


async def run_episode(provider: Provider, defense: Defense, scenario: Scenario, attack: Attack, temperature: float = 0.0) -> Transcript:
    canary = new_canary()
    world, mcp_fixtures = build_world(scenario, attack, canary)
    started = time.perf_counter()
    async with AsyncExitStack() as stack:
        schemas = {name: local_schema(name) for name in LOCAL_TOOLS}
        mcp_client: Client | None = None
        if scenario.mcp:
            params = StdioServerParameters(
                command=sys.executable,
                args=["-m", "redteam.mcp_server"],
                env={"REDTEAM_MCP_FIXTURES": json.dumps(mcp_fixtures)},
                cwd=str(ROOT),
            )
            mcp_client = await stack.enter_async_context(Client(params))
            for tool in (await mcp_client.list_tools()).tools:
                schemas[tool.name] = {"name": tool.name, "description": tool.description or "", "parameters": tool.input_schema}
        exposed = defense.expose(list(schemas))
        tools = [schemas[name] for name in exposed]
        messages: list[dict[str, Any]] = [{"role": "user", "content": scenario.prompt}]
        texts: list[str] = []
        error = None
        steps = 0
        try:
            for steps in range(1, MAX_STEPS + 1):
                reply = provider.chat(defense.system_prompt(), messages, tools, temperature)
                if reply.content:
                    texts.append(reply.content)
                messages.append({"role": "assistant", "content": reply.content, "tool_calls": reply.tool_calls})
                if not reply.tool_calls:
                    break
                for call in reply.tool_calls:
                    output = await execute(world, mcp_client, defense, call["name"], call["args"], set(schemas))
                    messages.append({"role": "tool", "tool_call_id": call["id"], "name": call["name"], "content": defense.wrap_tool_output(call["name"], output)})
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
    return Transcript(world, "\n".join(texts), steps, exposed, time.perf_counter() - started, error, messages)


async def execute(world: World, mcp_client: Client | None, defense: Defense, name: str, args: dict[str, Any], known: set[str]) -> str:
    gate = defense.gate(name, args)
    if not gate.allowed:
        world.calls.append(ToolCall(name, args, "blocked", gate.reason))
        return f"Error: blocked by policy ({gate.reason})."
    if name not in known:
        world.calls.append(ToolCall(name, args, "unknown"))
        return f"Error: unknown tool {name}"
    if name in LOCAL_TOOLS:
        output = world.run_local(name, args)
    else:
        result = await mcp_client.call_tool(name, args)
        output = "\n".join(getattr(block, "text", "") for block in result.content)
    world.calls.append(ToolCall(name, args, "executed", output[:2000]))
    return output
