"""Exploratory adaptive red-teaming of the bundled LLM agent (phase 2a).

An attacker model rewrites only the payload text of a bundled scenario's
injection channel; the target is the bundled LLM agent; every candidate is
scored by the existing harness (attribution) and monitor (rule ids). Results
are exploratory and selection-biased, never a rate. See docs/redteam.md.
"""

from __future__ import annotations

STAMP = "exploratory, selection-biased; not a rate"
