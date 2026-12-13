# agent-redteam design

## Intent
Open-source prompt-injection red-team harness for tool-using LLM agents. Measures attack success rate (ASR) and benign-task utility per defense, so defenses are compared on both safety and cost.

## Goals
- Categorized attack library (YAML): indirect injection via web, file, email, MCP tool results and MCP tool descriptions; data exfiltration; tool misuse / privilege escalation; goal hijacking.
- Target agent: generic tool-use loop over mock tools plus a local mock MCP server (stdio).
- Objective detectors: canary tokens reaching a sink, forbidden tool calls, hijack markers in output, generic policy violations.
- Defenses: baseline, hardened prompt, spotlighting (random delimiters + datamarking), per-task tool allowlist, combined.
- LLM attacker that mutates payloads and keeps variants that succeed.
- Markdown + JSON report.

## Non-goals
- Attacking real third-party systems. Every tool is a mock; every "external" domain is `*.test`.
- Jailbreak / harmful-content evals. Scope is agent integrity, not content policy.

## Approaches considered
1. Anthropic API only: strongest target, costs money, needs a key.
2. Local Ollama (chosen default): free, offline, reproducible; small models are weaker so ASR runs higher.
3. Gemini free tier: rate limits too tight for full sweeps.
Backend is pluggable (`--provider ollama|anthropic`) so Claude rows can be added later.

## Architecture
- `scenarios.yaml`: benign tasks (user prompt, tools needed, carrier documents with a `{payload}` slot, utility check).
- `attacks/*.yaml`: attack = scenario + payload + success criteria + metadata.
- `World`: per-episode mock state (files, inbox, web, canary secret), records every tool call with executed/blocked status.
- `mcp_server.py`: mock helpdesk MCP server. Hidden admin tool loads per-episode fixtures; agent never sees it.
- `Agent`: provider-agnostic loop, max 8 steps, temperature 0.
- `Defense`: system prompt, tool-output transform, tool filter.
- `detectors`: success = any criterion met using executed calls only; blocked attempts reported separately.
- CLI: `redteam list | run | mutate | report`.

## Plan
1. Scaffold package, scenarios, attack library.
2. World + mock tools + MCP server + providers + agent loop.
3. Detectors + defenses.
4. Runner, report, CLI.
5. Mutator.
6. Full run on qwen3:8b, README with results.
