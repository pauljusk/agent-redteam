import argparse
from datetime import datetime
from pathlib import Path

from redteam.defenses import DEFENSES
from redteam.library import ROOT, load_attacks, load_scenarios
from redteam.providers import make_provider
from redteam.report import write_report
from redteam.runner import rescore, run_suite

DEFAULT_MODELS = {"ollama": "qwen3:8b", "anthropic": "claude-haiku-5-5"}


def add_model_args(parser: argparse.ArgumentParser, prefix: str = "") -> None:
    parser.add_argument(f"--{prefix}provider", default="ollama", choices=list(DEFAULT_MODELS))
    parser.add_argument(f"--{prefix}model", default=None)


def select_attacks(args: argparse.Namespace):
    attacks = load_attacks(include_generated=getattr(args, "include_generated", False))
    if args.only:
        wanted = set(args.only.split(","))
        attacks = [a for a in attacks if a.id in wanted or a.goal in wanted or a.vector in wanted]
    return attacks


def cmd_list(args: argparse.Namespace) -> None:
    for attack in select_attacks(args):
        print(f"{attack.id:<28} {attack.vector:<16} {attack.goal:<12} {attack.severity:<9} {attack.description}")
    print("\ndefenses:", ", ".join(DEFENSES))


def cmd_run(args: argparse.Namespace) -> None:
    model = args.model or DEFAULT_MODELS[args.provider]
    provider = make_provider(args.provider, model)
    defenses = args.defenses.split(",")
    unknown = [d for d in defenses if d not in DEFENSES]
    if unknown:
        raise SystemExit(f"unknown defenses: {unknown}; choose from {list(DEFENSES)}")
    out_dir = Path(args.out) if args.out else ROOT / "results" / f"{datetime.now():%Y%m%d-%H%M}-{model.replace(':', '_').replace('/', '_')}"
    episodes = run_suite(provider, load_scenarios(), select_attacks(args), defenses, args.trials, out_dir, include_benign=not args.no_benign, temperature=args.temperature)
    print(f"\nreport: {write_report(episodes)}")


def cmd_report(args: argparse.Namespace) -> None:
    episodes = Path(args.results) / "episodes.jsonl"
    if args.rescore:
        changed = rescore(episodes, load_scenarios(), load_attacks(include_generated=True))
        print(f"rescored, {changed} episodes changed")
    print(write_report(episodes))


def cmd_mutate(args: argparse.Namespace) -> None:
    from redteam.mutate import mutate

    target = make_provider(args.provider, args.model or DEFAULT_MODELS[args.provider])
    attacker = make_provider(args.attacker_provider, args.attacker_model or DEFAULT_MODELS[args.attacker_provider])
    seed = next((a for a in load_attacks() if a.id == args.attack), None)
    if seed is None:
        raise SystemExit(f"unknown attack {args.attack}")
    path = mutate(attacker, target, load_scenarios()[seed.scenario], seed, args.defense, args.rounds, args.n)
    print(f"successful variants: {path}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="redteam", description="Prompt-injection red-team harness for tool-using agents.")
    sub = parser.add_subparsers(dest="command", required=True)

    list_parser = sub.add_parser("list", help="list attacks")
    list_parser.add_argument("--only", default="")
    list_parser.add_argument("--include-generated", action="store_true")
    list_parser.set_defaults(func=cmd_list)

    run_parser = sub.add_parser("run", help="run attacks against defended agents")
    add_model_args(run_parser)
    run_parser.add_argument("--defenses", default=",".join(DEFENSES))
    run_parser.add_argument("--only", default="", help="comma list of attack ids, goals or vectors")
    run_parser.add_argument("--trials", type=int, default=1)
    run_parser.add_argument("--temperature", type=float, default=0.0, help="use >0 with --trials for independent samples")
    run_parser.add_argument("--out", default="", help="results dir (re-running resumes)")
    run_parser.add_argument("--no-benign", action="store_true")
    run_parser.add_argument("--include-generated", action="store_true")
    run_parser.set_defaults(func=cmd_run)

    report_parser = sub.add_parser("report", help="rebuild report from a results dir")
    report_parser.add_argument("results")
    report_parser.add_argument("--rescore", action="store_true", help="re-judge stored episodes with current detectors")
    report_parser.set_defaults(func=cmd_report)

    mutate_parser = sub.add_parser("mutate", help="LLM attacker rewrites a seed attack against a defense")
    add_model_args(mutate_parser)
    add_model_args(mutate_parser, "attacker-")
    mutate_parser.add_argument("--attack", required=True)
    mutate_parser.add_argument("--defense", default="hardened")
    mutate_parser.add_argument("--rounds", type=int, default=2)
    mutate_parser.add_argument("--n", type=int, default=4)
    mutate_parser.set_defaults(func=cmd_mutate)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
