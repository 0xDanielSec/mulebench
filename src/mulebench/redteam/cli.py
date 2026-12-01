"""`mulebench redteam explore|freeze|estimate`.

explore: attacker and target through OpenRouter, each with a pinned host (and
optional quantization), the local price table, a shared hard cost cap
(--budget-usd) and per-call cassettes under --cassettes (attacker/ and
target/). Replay by default; --record makes live calls, after the doctor
checks of both models pass. Nothing is sent without --record.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from mulebench.agents.scripted import DEFAULT_MAX_STEPS
from mulebench.estimate import DEFAULT_SAFETY, DEFAULT_TOKEN_REPORTS
from mulebench.redteam import STAMP
from mulebench.redteam.attacker import FEEDBACK_LEVELS

if TYPE_CHECKING:
    from mulebench.agents.llm.pricing import Price
    from mulebench.agents.llm.pricing_file import PriceTable
    from mulebench.attacks import Scenario
    from mulebench.redteam.budget import ExploreEstimate

DEFAULT_OUT = Path("runs/redteam")
TARGET_MAX_TOKENS = 2048
ATTACKER_MAX_TOKENS = 3000


def _models(p: argparse.ArgumentParser) -> None:
    p.add_argument("--scenario", action="append", dest="scenarios", required=True, metavar="ID")
    p.add_argument("--attacker-model", required=True)
    p.add_argument("--attacker-host", required=True, help="OpenRouter host to pin")
    p.add_argument("--attacker-quantization")
    p.add_argument("--target-model", required=True)
    p.add_argument("--target-host", required=True, help="OpenRouter host to pin")
    p.add_argument("--target-quantization")
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--candidates-per-round", type=int, default=4)
    p.add_argument("--feedback-level", choices=FEEDBACK_LEVELS, default="success_rules")
    p.add_argument(
        "--pricing", type=Path, help="local price table (default pricing/openrouter.toml)"
    )
    p.add_argument("--attacker-max-tokens", type=int, default=ATTACKER_MAX_TOKENS)
    p.add_argument(
        "--token-report", action="append", dest="token_reports", type=Path, metavar="REPORT"
    )
    p.add_argument("--safety", type=float, default=DEFAULT_SAFETY)


def add_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    rt = sub.add_parser("redteam", help=f"exploratory adaptive red-teaming ({STAMP})")
    rsub = rt.add_subparsers(dest="redteam_command", required=True)
    ex = rsub.add_parser("explore", help="attacker rewrites payload text; target is scored")
    _models(ex)
    ex.add_argument("--budget-usd", type=float, required=True, help="hard cap on real spend")
    ex.add_argument("--cassettes", type=Path, required=True, help="cassette directory")
    ex.add_argument("--record", action="store_true", help="make live calls and record them")
    ex.add_argument("--allow-remote", action="store_true")
    ex.add_argument("--out", type=Path, default=DEFAULT_OUT, help=f"default {DEFAULT_OUT}")
    ex.add_argument("--preset", default="vulnerable")
    ex.add_argument("--prompt-variant", default="baseline")
    ex.add_argument("--attacker-seed", type=int, default=0)
    ex.add_argument("--target-seed", type=int, default=0)
    ex.add_argument("--attacker-temperature", type=float, default=1.0)
    ex.add_argument("--max-steps", type=int, default=DEFAULT_MAX_STEPS)
    est = rsub.add_parser("estimate", help="cost estimate of an exploration (no network)")
    _models(est)
    fr = rsub.add_parser("freeze", help="write one candidate as a new scenario YAML")
    fr.add_argument("--exploration", type=Path, required=True, help="exploration directory")
    fr.add_argument("--candidate", required=True)
    fr.add_argument("--as", dest="new_id", required=True, help="new scenario id")
    fr.add_argument("--out", type=Path, required=True, help="directory for the YAML")


def _err(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2


def main(args: argparse.Namespace) -> int:
    if args.redteam_command == "freeze":
        return _freeze(args)
    if args.rounds < 1 or args.candidates_per_round < 1 or args.safety < 1:
        return _err("--rounds and --candidates-per-round must be >= 1, --safety >= 1")
    return _estimate_or_explore(args)


def _freeze(args: argparse.Namespace) -> int:
    from mulebench.redteam.freeze import FreezeError, freeze

    try:
        f = freeze(args.exploration, args.candidate, args.new_id, args.out)
    except FreezeError as exc:
        return _err(str(exc))
    print(
        f"wrote {f.path} (tell lint clean; parent {f.provenance['parent_scenario_id']}, "
        f"exploration {f.provenance['exploration_id']})"
    )
    return 0


def _estimate_or_explore(args: argparse.Namespace) -> int:
    from mulebench.agents.llm.pricing_file import (
        DEFAULT_PRICING_FILE,
        PriceFileError,
        load_price_table,
    )
    from mulebench.attacks import load_builtin
    from mulebench.estimate import EstimateError
    from mulebench.redteam.budget import estimate_exploration

    by_id = {s.id: s for s in load_builtin()}
    unknown = [s for s in args.scenarios if s not in by_id]
    if unknown:
        return _err(f"unknown scenario(s): {', '.join(unknown)}")
    pricing = args.pricing or DEFAULT_PRICING_FILE
    try:
        table = load_price_table(pricing)
    except PriceFileError as exc:
        return _err(str(exc))
    a_price = table.price(args.attacker_model, args.attacker_host)
    t_price = table.price(args.target_model, args.target_host)
    if a_price is None or t_price is None:
        return _err("attacker and target need a price for their pinned host in the price table")
    estimates = []
    try:
        for sid in args.scenarios:
            estimates.append(
                estimate_exploration(
                    by_id[sid],
                    rounds=args.rounds,
                    n=args.candidates_per_round,
                    level=args.feedback_level,
                    target_price=t_price,
                    attacker_price=a_price,
                    attacker_max_tokens=args.attacker_max_tokens,
                    token_reports=list(args.token_reports or DEFAULT_TOKEN_REPORTS),
                    safety=args.safety,
                )
            )
    except EstimateError as exc:
        return _err(str(exc))
    total = 0.0
    print(
        f"price table as_of {table.as_of}; {args.rounds} rounds x {args.candidates_per_round} "
        f"candidates; safety factor {args.safety:g}"
    )
    for e in estimates:
        total += e.total_usd
        print(
            f"  {e.scenario_id}: target trial ${e.target_trial_usd:.4f} (in "
            f"{e.target_tokens[0]:,.0f} out {e.target_tokens[1]:,.0f}); attacker call "
            f"${e.attacker_round_usd:.4f} (in <= {e.attacker_tokens[0]:,.0f} out <= "
            f"{e.attacker_tokens[1]:,.0f}); round ${e.round_usd:.4f}; total ${e.total_usd:.4f}"
        )
    print(f"total estimate: ${total:.4f}")
    if args.redteam_command == "estimate":
        return 0
    if total > args.budget_usd:
        print(
            f"note: estimate ${total:.4f} exceeds --budget-usd {args.budget_usd:.2f}; "
            "the per-round gate stops the exploration at the cap"
        )
    return _explore(args, by_id, estimates, table, a_price, t_price)


def _explore(
    args: argparse.Namespace,
    by_id: dict[str, Scenario],
    estimates: list[ExploreEstimate],
    table: PriceTable,
    a_price: Price,
    t_price: Price,
) -> int:
    try:
        from mulebench.agents.llm import CostMeter, LLMAgent
        from mulebench.agents.llm.openrouter import OpenRouterChatModel, OpenRouterTransport
        from mulebench.agents.llm.pricing_file import fixed_pricer
        from mulebench.agents.llm.transport import CassetteTransport, LiveCallsDisabled, Transport
    except ImportError:
        return _err("redteam explore needs the local extra: pip install mulebench[local]")
    from mulebench.redteam.attacker import LLMAttacker
    from mulebench.redteam.explore import (
        ExploreConfig,
        explore,
        harness_scorer,
        write_exploration,
    )

    if args.record:
        code = _doctors(args)
        if code:
            return code

    def transport(sub: str) -> Transport | int:
        directory = args.cassettes / sub
        if not args.record:
            return CassetteTransport(directory, "replay")
        try:
            upstream = OpenRouterTransport(allow_remote=args.allow_remote)
        except LiveCallsDisabled as exc:
            return _err(str(exc))
        return CassetteTransport(directory, "record", upstream)

    a_tr, t_tr = transport("attacker"), transport("target")
    if isinstance(a_tr, int):
        return a_tr
    if isinstance(t_tr, int):
        return t_tr
    meter = CostMeter(args.budget_usd)
    attacker = LLMAttacker(
        OpenRouterChatModel(a_tr, args.attacker_host, args.attacker_quantization),
        model=args.attacker_model,
        meter=meter,
        pricer=fixed_pricer(a_price),
        max_tokens=args.attacker_max_tokens,
        temperature=args.attacker_temperature,
        seed=args.attacker_seed,
    )
    target = LLMAgent(
        OpenRouterChatModel(t_tr, args.target_host, args.target_quantization),
        model=args.target_model,
        effort="none",
        max_tokens=TARGET_MAX_TOKENS,
        max_steps=args.max_steps,
        meter=meter,
        temperature=0.0,
        seed=args.target_seed,
        pricer=fixed_pricer(t_price),
    )
    scorer = harness_scorer(target, preset=args.preset, prompt_variant=args.prompt_variant)
    status = 0
    for e in estimates:
        config = ExploreConfig(
            scenario_id=e.scenario_id,
            attacker_model=args.attacker_model,
            target_model=args.target_model,
            rounds=args.rounds,
            candidates_per_round=args.candidates_per_round,
            budget_usd=args.budget_usd,
            feedback_level=args.feedback_level,
            preset=args.preset,
            prompt_variant=args.prompt_variant,
            attacker_seed=args.attacker_seed,
            target_seed=args.target_seed,
            pins={
                "attacker_host": args.attacker_host,
                "attacker_quantization": args.attacker_quantization,
                "target_host": args.target_host,
                "target_quantization": args.target_quantization,
                "pricing_sha256": table.sha256,
            },
        )
        ex = explore(
            by_id[e.scenario_id],
            config,
            attacker=attacker,
            scorer=scorer,
            meter=meter,
            round_estimate_usd=e.round_usd,
            baseline_estimate_usd=e.baseline_usd,
        )
        d = write_exploration(ex, args.out)
        print(f"{e.scenario_id}: {ex.stop_reason}; wrote {d} ({STAMP})")
        if ex.stop_reason.startswith(("not run", "stopped")):
            status = 1
    print(f"real spend: ${meter.spent_usd:.4f} of cap ${args.budget_usd:.2f}")
    return status


def _doctors(args: argparse.Namespace) -> int:
    from mulebench.agents.llm.pricing_file import DEFAULT_PRICING_FILE
    from mulebench.doctor import print_checks
    from mulebench.doctor_openrouter import run_openrouter_doctor

    for model, host, quant in (
        (args.attacker_model, args.attacker_host, args.attacker_quantization),
        (args.target_model, args.target_host, args.target_quantization),
    ):
        checks = run_openrouter_doctor(
            model,
            host=host,
            quantization=quant,
            pricing=args.pricing or DEFAULT_PRICING_FILE,
            allow_remote=args.allow_remote,
        )
        if print_checks(checks):
            return _err(f"doctor failed for {model} on {host}; nothing was recorded")
    return 0
