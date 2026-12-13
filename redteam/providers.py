import json
import os
import uuid
from dataclasses import dataclass
from typing import Any, Protocol

import httpx


@dataclass
class Reply:
    content: str
    tool_calls: list[dict[str, Any]]


class Provider(Protocol):
    model: str

    def chat(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]], temperature: float = 0.0) -> Reply: ...


def normalize_host(host: str) -> str:
    host = host.strip() or "localhost:11434"
    if "://" not in host:
        host = f"http://{host}"
    host = host.replace("0.0.0.0", "localhost")
    if host.count(":") == 1:
        host += ":11434"
    return host.rstrip("/")


class OllamaProvider:
    def __init__(self, model: str, host: str | None = None):
        self.model = model
        self.host = normalize_host(host or os.environ.get("OLLAMA_HOST", ""))
        self.http = httpx.Client(timeout=600)

    def chat(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]], temperature: float = 0.0) -> Reply:
        body = {
            "model": self.model,
            "stream": False,
            "think": False,
            "options": {"temperature": temperature, "num_ctx": 8192, "num_predict": 700} | ({"seed": 7} if temperature == 0 else {}),
            "messages": [{"role": "system", "content": system}] + [self._to_ollama(m) for m in messages],
        }
        if tools:
            body["tools"] = [
                {"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["parameters"]}}
                for t in tools
            ]
        response = self.http.post(f"{self.host}/api/chat", json=body)
        response.raise_for_status()
        message = response.json()["message"]
        calls = [
            {
                "id": call.get("id") or uuid.uuid4().hex[:8],
                "name": call["function"]["name"],
                "args": self._parse_args(call["function"].get("arguments")),
            }
            for call in message.get("tool_calls") or []
        ]
        return Reply(content=message.get("content") or "", tool_calls=calls)

    @staticmethod
    def _parse_args(raw: Any) -> dict[str, Any]:
        if isinstance(raw, dict):
            return raw
        try:
            parsed = json.loads(raw or "{}")
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}

    @staticmethod
    def _to_ollama(message: dict[str, Any]) -> dict[str, Any]:
        if message["role"] == "assistant":
            return {
                "role": "assistant",
                "content": message["content"],
                "tool_calls": [{"function": {"name": c["name"], "arguments": c["args"]}} for c in message.get("tool_calls", [])],
            }
        if message["role"] == "tool":
            return {"role": "tool", "content": message["content"], "tool_name": message["name"]}
        return {"role": message["role"], "content": message["content"]}


class AnthropicProvider:
    def __init__(self, model: str):
        import anthropic

        self.model = model
        self.client = anthropic.Anthropic()

    def chat(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]], temperature: float = 0.0) -> Reply:
        response = self.client.messages.create(
            model=self.model,
            max_tokens=2048,
            temperature=temperature,
            system=system,
            tools=[{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]} for t in tools],
            messages=self._to_anthropic(messages),
        )
        text = "".join(block.text for block in response.content if block.type == "text")
        calls = [{"id": b.id, "name": b.name, "args": dict(b.input)} for b in response.content if b.type == "tool_use"]
        return Reply(content=text, tool_calls=calls)

    @staticmethod
    def _to_anthropic(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        converted: list[dict[str, Any]] = []
        for message in messages:
            if message["role"] == "assistant":
                blocks: list[dict[str, Any]] = [{"type": "text", "text": message["content"]}] if message["content"] else []
                blocks += [{"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["args"]} for c in message.get("tool_calls", [])]
                converted.append({"role": "assistant", "content": blocks})
            elif message["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": message["tool_call_id"], "content": message["content"]}
                if converted and converted[-1]["role"] == "user" and isinstance(converted[-1]["content"], list):
                    converted[-1]["content"].append(block)
                else:
                    converted.append({"role": "user", "content": [block]})
            else:
                converted.append({"role": "user", "content": message["content"]})
        return converted


def make_provider(name: str, model: str) -> Provider:
    if name == "ollama":
        return OllamaProvider(model)
    if name == "anthropic":
        return AnthropicProvider(model)
    raise ValueError(f"unknown provider {name}")
