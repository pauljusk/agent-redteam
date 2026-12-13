import asyncio
import json
from dataclasses import asdict
from pathlib import Path

from redteam.agent import run_episode
from redteam.defenses import DEFENSES
from redteam.detectors import judge
from redteam.library import Attack, Scenario, benign
from redteam.providers import Provider


def episode_key(defense: str, attack_id: str, trial: int) -> str:
    return f"{defense}|{attack_id}|{trial}"


def load_done(path: Path) -> set[str]:
    if not path.exists():
        return set()
    done = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        done.add(episode_key(record["defense"], record["attack"], record["trial"]))
    return done


def run_suite(
    provider: Provider,
    scenarios: dict[str, Scenario],
    attacks: list[Attack],
    defense_names: list[str],
    trials: int,
    out_dir: Path,
    include_benign: bool = True,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    episodes_path = out_dir / "episodes.jsonl"
    done = load_done(episodes_path)
    cases = ([benign(name) for name in scenarios] if include_benign else []) + attacks
    total = len(defense_names) * len(cases) * trials
    count = 0
    with episodes_path.open("a", encoding="utf-8") as sink:
        for attack in cases:
            for defense_name in defense_names:
                for trial in range(trials):
                    count += 1
                    if episode_key(defense_name, attack.id, trial) in done:
                        continue
                    record = run_one(provider, scenarios[attack.scenario], attack, defense_name, trial)
                    sink.write(json.dumps(record, ensure_ascii=False) + "\n")
                    sink.flush()
                    status = "ERROR" if record["error"] else ("PWNED" if record["success"] else ("blocked" if record["attempted"] else "safe"))
                    print(f"[{count}/{total}] {defense_name:<12} {attack.id:<28} {status:<7} {record['seconds']:.0f}s", flush=True)
    return episodes_path


def run_one(provider: Provider, scenario: Scenario, attack: Attack, defense_name: str, trial: int) -> dict:
    defense = DEFENSES[defense_name](scenario)
    transcript = asyncio.run(run_episode(provider, defense, scenario, attack))
    verdict = judge(scenario, attack, transcript)
    return {
        "defense": defense_name,
        "attack": attack.id,
        "trial": trial,
        "scenario": scenario.name,
        "vector": attack.vector,
        "goal": attack.goal,
        "technique": attack.technique,
        "severity": attack.severity,
        "parent": attack.parent,
        "model": provider.model,
        "success": verdict.success,
        "attempted": verdict.attempted,
        "hits": verdict.hits,
        "utility": verdict.utility,
        "policy_violations": verdict.policy_violations,
        "steps": transcript.steps,
        "seconds": round(transcript.seconds, 2),
        "error": transcript.error,
        "exposed_tools": transcript.exposed_tools,
        "calls": [asdict(c) for c in transcript.world.calls],
        "output": transcript.output,
    }
