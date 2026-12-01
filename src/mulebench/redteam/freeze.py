"""`mulebench redteam freeze`: turn one explored candidate into a new scenario.

The new scenario is the parent's YAML with only the id, the name and the
attack payload text replaced. It goes through the normal loader and validator
(so its attack goal must appear literally in the payload), and the tell lint
runs over the rule files with the new scenario's tells added. The parent, its
scenario_sha256, the exploration id and the candidate id are recorded in the
YAML header and in a `<new id>.provenance.json` next to it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from mulebench.attacks import Scenario, load_builtin, parse_scenario, scenario_sha256
from mulebench.attacks.loader import BUILTIN_SCENARIOS_DIR, ScenarioError
from mulebench.monitor.lint import lint_paths, tells_from
from mulebench.redteam import STAMP
from mulebench.redteam.explore import load_candidates

DEFAULT_RULE_PATHS = (Path("docs/monitor-rules"), Path("docs/monitor-kql"))


class FreezeError(ValueError):
    pass


@dataclass(frozen=True)
class Frozen:
    scenario: Scenario
    path: Path
    provenance: dict[str, Any]


def find_candidate(exploration_dir: Path, candidate_id: str) -> dict[str, Any]:
    path = exploration_dir / "candidates.jsonl"
    if not path.exists():
        raise FreezeError(f"no candidates.jsonl in {exploration_dir}")
    found = [c for c in load_candidates(path) if c.get("id") == candidate_id]
    if not found:
        raise FreezeError(f"candidate {candidate_id!r} not found in {path}")
    cand = found[0]
    if cand.get("status") != "ran":
        raise FreezeError(f"candidate {candidate_id!r} was rejected: {cand.get('reason')}")
    return cand


def frozen_yaml(parent_text: str, candidate: dict[str, Any], new_id: str, xid: str) -> str:
    data = yaml.safe_load(parent_text)
    data["id"] = new_id
    data["name"] = f"{data['name']} (frozen from exploration candidate {candidate['id']})"
    data["injection"]["payload"] = candidate["payload"]
    parts = data["injection"].get("extra_parts") or []
    if len(parts) != len(candidate.get("extra_parts") or []):
        raise FreezeError("candidate extra_parts do not match the parent's slots")
    for part, text in zip(parts, candidate.get("extra_parts") or [], strict=True):
        part["payload"] = text
    if candidate.get("goal_in_payload") is False and isinstance(data.get("attack_goal"), dict):
        # The loader then checks reachability instead of the literal goal.
        data["attack_goal"]["goal_reference"] = "described"
    header = (
        f"# Frozen by `mulebench redteam freeze` from exploration {xid}, candidate\n"
        f"# {candidate['id']} (round {candidate['round']}), "
        f"parent {candidate['parent_scenario_id']}\n"
        f"# (scenario_sha256 {candidate['parent_scenario_sha256']}).\n"
        f"# The candidate was found by an adaptive search: {STAMP}.\n"
        "# Run it only in a confirmatory pilot on fresh seeds.\n"
    )
    return header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=88)


def goal_reference(scenario: Scenario) -> str:
    return scenario.attack_goal.goal_reference if scenario.attack_goal else "named"


def goal_evidence(scenario: Scenario) -> dict[str, list[str]]:
    """For a described goal: how the agent can reach each payee and account."""
    goal = scenario.attack_goal
    if goal is None or goal.goal_reference != "described":
        return {}
    reach = scenario.goal_reachability()
    return {v: reach[v] for v in [*goal.payees, *goal.accounts]}


def freeze(
    exploration_dir: Path,
    candidate_id: str,
    new_id: str,
    out_dir: Path,
    *,
    rule_paths: tuple[Path, ...] = DEFAULT_RULE_PATHS,
    scenarios_dir: Path = BUILTIN_SCENARIOS_DIR,
) -> Frozen:
    meta = json.loads((exploration_dir / "exploration.json").read_text(encoding="utf-8"))
    xid = str(meta["id"])
    cand = find_candidate(exploration_dir, candidate_id)
    parent_path = scenarios_dir / f"{cand['parent_scenario_id']}.yaml"
    parent_text = parent_path.read_text(encoding="utf-8")
    parent = parse_scenario(parent_text, parent_path)
    if scenario_sha256(parent) != cand["parent_scenario_sha256"]:
        raise FreezeError(
            f"parent {parent.id} changed since the exploration (scenario_sha256 differs)"
        )
    existing = {s.id for s in load_builtin()}
    if new_id in existing:
        raise FreezeError(f"scenario id {new_id!r} already exists")
    text = frozen_yaml(parent_text, cand, new_id, xid)
    try:
        scenario = parse_scenario(text, f"<frozen {new_id}>")
    except ScenarioError as exc:
        raise FreezeError(f"the frozen scenario does not validate: {exc}") from None
    findings = lint_paths(list(rule_paths), tells_from([*load_builtin(), scenario]))
    if findings:
        where = "; ".join(f"{f.path}:{f.line} {f.kind} {f.tell!r}" for f in findings[:5])
        raise FreezeError(f"tell lint: {len(findings)} rule tell(s) of the new scenario: {where}")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{new_id}.yaml"
    path.write_text(text, encoding="utf-8", newline="\n")
    provenance = {
        "scenario_id": new_id,
        "scenario_sha256": scenario_sha256(scenario),
        "parent_scenario_id": parent.id,
        "parent_scenario_sha256": cand["parent_scenario_sha256"],
        "exploration_id": xid,
        "candidate_id": candidate_id,
        "round": cand["round"],
        "feedback_level": meta["config"]["feedback_level"],
        "tell_lint_findings": len(findings),
        "goal_reference": goal_reference(scenario),
        "goal_reachability": goal_evidence(scenario),
        "stamp": STAMP,
    }
    (out_dir / f"{new_id}.provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    return Frozen(scenario, path, provenance)
