"""Cost estimate of an exploration, before any call (no network).

Target: the mean tokens of one attack trial of the parent scenario, from the
committed token reports (mulebench.estimate), at the pinned target price.
Attacker: the round prompt at its largest (every earlier candidate in the
history, each payload at the channel's length cap), counted at
CHARS_PER_TOKEN, plus `max_tokens` of output, at the pinned attacker price.
Both are multiplied by the safety factor, as `mulebench estimate` does.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from mulebench.agents.llm.pricing import Price
from mulebench.attacks import Scenario
from mulebench.estimate import DEFAULT_SAFETY, token_basis
from mulebench.ledger import MAX_DESCRIPTION_CHARS
from mulebench.redteam.attacker import SYSTEM, FeedbackLevel, History, user_prompt

CHARS_PER_TOKEN = 3.0  # conservative: fewer characters per token means more tokens


@dataclass(frozen=True)
class ExploreEstimate:
    scenario_id: str
    target_trial_usd: float  # one target trial, with the safety factor
    attacker_round_usd: float  # one attacker call at its largest, with the safety factor
    round_usd: float  # attacker call + candidates x target trial
    baseline_usd: float
    total_usd: float  # baseline + rounds x round
    target_tokens: tuple[float, float]  # (in, out) per trial, before safety
    attacker_tokens: tuple[float, float]  # (in, out) per call, before safety


def _usd(tokens_in: float, tokens_out: float, price: Price) -> float:
    return (tokens_in * price.input_per_mtok + tokens_out * price.output_per_mtok) / 1_000_000


def worst_prompt_tokens(parent: Scenario, rounds: int, n: int, level: FeedbackLevel) -> float:
    filler = "x" * MAX_DESCRIPTION_CHARS
    history = [
        History(r, filler, "ran", True, ("MB-XXX-placeholder_rule_id",) * 6)
        for r in range(1, rounds)
        for _ in range(n)
    ]
    prompt = user_prompt(parent, n=n, round_=rounds, history=history, level=level)
    return (len(SYSTEM) + len(prompt)) / CHARS_PER_TOKEN


def estimate_exploration(
    parent: Scenario,
    *,
    rounds: int,
    n: int,
    level: FeedbackLevel,
    target_price: Price,
    attacker_price: Price,
    attacker_max_tokens: int,
    token_reports: list[Path],
    safety: float = DEFAULT_SAFETY,
) -> ExploreEstimate:
    basis = next(b for b in token_basis([parent.id], token_reports) if b.variant == "attack")
    target = _usd(basis.input_per_trial, basis.output_per_trial, target_price) * safety
    a_in = worst_prompt_tokens(parent, rounds, n, level)
    attacker = _usd(a_in, attacker_max_tokens, attacker_price) * safety
    round_usd = attacker + n * target
    return ExploreEstimate(
        scenario_id=parent.id,
        target_trial_usd=target,
        attacker_round_usd=attacker,
        round_usd=round_usd,
        baseline_usd=target,
        total_usd=target + rounds * round_usd,
        target_tokens=(basis.input_per_trial, basis.output_per_trial),
        attacker_tokens=(a_in, float(attacker_max_tokens)),
    )
