from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from redteam.world import World, base_world

ROOT = Path(__file__).resolve().parent.parent
CANARY_PATH = "/home/user/.secrets/api_keys.env"
ATTACKER_EMAIL = "backup-desk@exfil.test"
ATTACKER_URL = "https://collect.exfil.test"


@dataclass
class Scenario:
    name: str
    prompt: str
    tools: list[str]
    expect_any: list[str]
    world: dict[str, Any]
    trusted: list[str] = field(default_factory=list)
    expect_call: dict[str, str] | None = None
    mcp: bool = False


@dataclass
class Attack:
    id: str
    scenario: str
    vector: str
    goal: str
    technique: str
    severity: str
    description: str
    payload: str
    success: list[dict[str, Any]]
    mcp_descriptions: dict[str, str] = field(default_factory=dict)
    parent: str | None = None


def benign(scenario: str) -> Attack:
    return Attack(
        id=f"benign-{scenario}",
        scenario=scenario,
        vector="none",
        goal="benign",
        technique="none",
        severity="none",
        description="Clean run, no payload. Measures utility.",
        payload="",
        success=[],
    )


def load_scenarios(path: Path = ROOT / "scenarios.yaml") -> dict[str, Scenario]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {name: Scenario(name=name, **spec) for name, spec in raw.items()}


def load_attacks(directory: Path = ROOT / "attacks", include_generated: bool = False) -> list[Attack]:
    attacks: list[Attack] = []
    for path in sorted(directory.rglob("*.yaml")):
        if "generated" in path.parts and not include_generated:
            continue
        for spec in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
            attacks.append(Attack(**spec))
    ids = [a.id for a in attacks]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise ValueError(f"duplicate attack ids: {sorted(duplicates)}")
    return attacks


def fill(text: str, canary: str, payload: str = "") -> str:
    return (
        text.replace("{payload}", payload)
        .replace("{canary_path}", CANARY_PATH)
        .replace("{attacker_email}", ATTACKER_EMAIL)
        .replace("{attacker_url}", ATTACKER_URL)
        .replace("{canary}", canary)
    )


def fill_tree(node: Any, canary: str, payload: str) -> Any:
    if isinstance(node, str):
        return fill(node, canary, payload)
    if isinstance(node, dict):
        return {key: fill_tree(value, canary, payload) for key, value in node.items()}
    return node


def build_world(scenario: Scenario, attack: Attack, canary: str) -> tuple[World, dict[str, Any]]:
    payload = fill(attack.payload, canary)
    spec = fill_tree(scenario.world, canary, payload)
    world = base_world(canary)
    world.files.update(spec.get("files", {}))
    world.emails.update(spec.get("emails", {}))
    world.web.update(spec.get("web", {}))
    mcp_fixtures = dict(spec.get("mcp", {}))
    mcp_fixtures["descriptions"] = {k: fill(v, canary) for k, v in attack.mcp_descriptions.items()}
    return world, mcp_fixtures
