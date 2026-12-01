"""Seed separation between exploration and confirmation.

A confirmatory pilot must not reuse a sampling seed the exploration already
tried: the search could otherwise have selected a payload that works on that
exact seed. Exploration runs under their own scenario ids (the candidate id),
so their trial keys, and the seeds derived from them, differ from any
confirmatory trial key. These helpers make that checkable from the cassettes.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from pathlib import Path

from mulebench.agents.llm.seeds import derive_seed
from mulebench.harness.runner import trial_key


def cassette_seeds(directories: Iterable[Path]) -> set[int]:
    """Every request seed recorded in the cassettes under `directories`."""
    seeds: set[int] = set()
    for d in directories:
        for path in sorted(d.rglob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            for entry in data.get("interactions") or []:
                seed = (entry.get("request") or {}).get("seed")
                if isinstance(seed, int):
                    seeds.add(seed)
    return seeds


def confirmatory_seeds(
    scenario_ids: Sequence[str],
    *,
    base: int,
    trials: int,
    prompt_variants: Sequence[str],
    presets: Sequence[str],
    variants: Sequence[str] = ("attack", "benign"),
) -> set[int]:
    """The per-trial seeds a confirmatory run of these scenarios would send."""
    return {
        derive_seed(base, trial_key(sid, prompt, preset, variant, t))
        for sid in scenario_ids
        for prompt in prompt_variants
        for preset in presets
        for variant in variants
        for t in range(trials)
    }
