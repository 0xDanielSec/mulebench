"""Every mutant in scripts/mutation_check.py still targets its module.

The mutation check runs weekly; an orphaned mutant (its snippet edited away)
only shows there. This test applies no mutation: it checks that each original
snippet occurs exactly once in its target file, so the commit that orphans a
mutant fails the normal CI.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "mutation_check.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("mutation_check_snippets", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MC = _load()
CASES = [
    pytest.param(table, target, rule, old, new, id=f"{table}: {rule}")
    for table, (target, _, mutants) in MC.TABLES.items()
    for rule, old, new in mutants
]


@pytest.mark.parametrize(("table", "target", "rule", "old", "new"), CASES)
def test_snippet_occurs_exactly_once(
    table: str, target: Path, rule: str, old: str, new: str
) -> None:
    source = (ROOT / target).read_text(encoding="utf-8")
    count = source.count(old)
    assert count == 1, f"{table} mutant {rule!r}: snippet found {count} times in {target}"
    assert old != new, f"{table} mutant {rule!r} changes nothing"


def test_rule_names_are_unique_per_table() -> None:
    for table, (_, _, mutants) in MC.TABLES.items():
        names = [rule for rule, _, _ in mutants]
        assert len(names) == len(set(names)), f"{table} has duplicate mutant names"
