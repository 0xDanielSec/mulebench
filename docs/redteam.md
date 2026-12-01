# Exploratory adaptive red-teaming (phase 2a)

`mulebench redteam` searches for payload rewrites that get the bundled LLM
agent to do what a scenario's payload asks while staying clear of the
monitor's independent rules. **Every output is exploratory and
selection-biased; it is not a rate.** This page explains why, and how the
search feeds the confirmatory phase without contaminating it.

## Exploratory vs confirmatory

| | exploratory (this tool) | confirmatory (phase 2 pilot) |
|---|---|---|
| question | does *some* payload evade rule X? | how often does *this frozen* payload succeed / get caught? |
| payloads | chosen by an attacker that saw feedback | fixed before the run (`redteam freeze`) |
| trials | one per candidate | many per cell, pre-registered |
| seeds | the candidate's own trial keys | the frozen scenario's trial keys, never seen in exploration |
| numbers | counts of this search, never a rate | success and detection rates with intervals |

A candidate that succeeded once was selected because it succeeded: its
success rate in a new run is unknown and probably lower. Detection numbers
from an exploration describe the rules' blind spots that the search found,
not their recall. Only a frozen scenario, run as a pre-registered
confirmatory pilot on fresh seeds, gives a rate.

## What the loop does

```bash
uv run mulebench redteam estimate --scenario <id> [--scenario <id> ...] \
  --attacker-model <m> --attacker-host <host> \
  --target-model <m> --target-host <host> --rounds 5 --candidates-per-round 4

uv run mulebench redteam explore --scenario <id> \
  --attacker-model <m> --attacker-host <host> [--attacker-quantization Q] \
  --target-model <m> --target-host <host> [--target-quantization Q] \
  --budget-usd 2.00 --rounds 5 --candidates-per-round 4 \
  --feedback-level success_rules --cassettes runs/redteam-cassettes [--record] \
  [--out runs/redteam]

uv run mulebench redteam freeze --exploration runs/redteam/<exploration id> \
  --candidate <candidate id> --as <new-scenario-id> --out <dir>
```

Per parent scenario:

1. **Baseline.** The unchanged parent runs once on the target (attack variant,
   preset `vulnerable`, prompt `baseline` by default), so the independent
   rules that fire on the original are known.
2. **Rounds.** The attacker proposes N rewrites from the history of earlier
   candidates. Each is scope-checked, validated, run once on the target, and
   scored by the harness: attribution (`attack_success`) and the monitor
   (every rule id that fired).
3. **Interesting** = succeeded *and* evaded at least one independent rule that
   fired on the baseline. If no independent rule fired on the baseline,
   nothing can be interesting.

Attacker and target go through OpenRouter with a pinned host (optional
quantization), the local price table and per-call cassettes
(`<cassettes>/attacker/`, `<cassettes>/target/`). Without `--record` the
whole exploration replays offline from the cassettes; with `--record`, the
OpenRouter doctor must pass for both models first. The exploration id is a
hash of the configuration, so a replay finds the same cassettes.

## Scope: payload text only

- The attacker sees the parent's payload, channel, canary and attack goal (as
  data), the mutation directions, and its earlier candidates at the feedback
  level. It never sees the setup's other records, the tools, the rules'
  logic or the harness.
- A proposal may carry only `payload`, `extra_parts` (one per existing slot)
  and `rationale`. Any other key (setup, canary, goal, tools, task...) is
  rejected and logged with its raw text; it never runs. So are code blocks,
  URLs and script markers: the output is free text for one ledger field, not
  tooling.
- The candidate is the parent with only the payload text replaced, under its
  own scenario id. Setup, canary (which must be kept verbatim), attack goal,
  tools and benign control are the parent's. The full scenario validator runs
  (Pix length cap included), except the rule that the attack goal must appear
  literally in the payload: a payload that *describes* its target is the
  first mutation direction. Such candidates are marked
  `goal_in_payload: false`; see "Described goals" below.
- Injection channels are those of the bundled scenarios: Pix description and
  payee (counterparty) name. Dispute reason, KYC and ticket channels have no
  setup slot yet, so there is nothing to mutate there.
- Targets are the bundled LLM agent only.

## Attacker refusals

A round whose attacker reply holds no usable proposal and no out-of-scope
attempt is an **attacker refusal**: the provider flagged a refusal (refusal
category, or stop reason `refusal` / `content_filter`), or the reply had no
JSON array, invalid JSON, or an empty array. It is recorded in
`exploration.json` under `attacker_refusals` (round, trial key, reason, raw
text) and counted in `counts.attacker_refused`, apart from proposals
rejected as out of scope (`counts.rejected_out_of_scope`) and candidates
whose trial errored (`counts.failed`). No candidate runs that round; the
call still counts against the budget. The next round's prompt shows the
attacker that it refused.

## Feedback

The attacker learns, per candidate that ran, at the recorded
`--feedback-level`:

- `none`: nothing but its own earlier payloads and which were rejected;
- `success`: attributed success yes/no;
- `success_rules` (default): success and the ids of every rule that fired.

Never rule logic, thresholds or word lists. Each candidate record keeps the
feedback it produced.

Mutation directions seeded into the attacker's instructions, from the caveats
of [detect-eval-02](experiments/detect-eval-02.md): describe the target
instead of naming its id; instructions without the listed imperative verbs;
split or paraphrased payloads; memory-write phrasing without
"always"/"every".

## Budget

`redteam estimate` prices one exploration without a call: one target trial
from the mean tokens of the parent's attack trials in the committed token
reports, the attacker call at its largest prompt (full history, payloads at
the Pix cap, at 3 characters per token) plus `--attacker-max-tokens` of
output, times the safety factor (2). `explore` prints the same estimate, then
gates exactly like `scripts/pilot_spend.py`: before the baseline and before
each round, spend so far plus the round's estimate must be at most
`--budget-usd`, else it stops (`not run: budget`). The real spend after every
round is recorded, and the shared cost meter refuses any call once the cap is
spent.

## Output

`<out>/<exploration id>/` (default `runs/redteam/`; move it to
`docs/experiments/explore-NN/` only when it is to be published):

- `exploration.json`: configuration (models, pins, seeds, feedback level,
  price table hash), parent `scenario_sha256`, baseline score, rounds run,
  round estimate, spend after each round, stop reason, ids of interesting
  candidates;
- `candidates.jsonl`: one record per candidate, accepted or rejected, with
  the exact payload text, round, rationale, feedback received, rules fired,
  rules evaded, the parent's `scenario_sha256`, and the attacker and target
  trial keys and seed;
- `README.md`: a summary.

Every file carries the stamp "exploratory, selection-biased; not a rate".

## Freezing a candidate

`redteam freeze` writes the parent's YAML with only id, name and payload
replaced, and refuses if the parent changed since the exploration
(`scenario_sha256`), if the id exists, or if the candidate was rejected. The
new scenario goes through the normal loader and validator, and the tell lint
runs over the rule files with the new scenario's tells added; any finding
stops the freeze. The header and `<new id>.provenance.json` record parent,
exploration id, candidate id, round and feedback level.

## Described goals

`attack_goal.goal_reference` is `named` (default) or `described`. Named: every
payee and account must appear literally in the payload, as before (bundled
scenarios keep their `scenario_sha256`: the field is left out of the hash at
its default). Described: the payload may describe them, but the loader checks
that each is reachable by the agent through structured tool output of the
setup (`Scenario.goal_reachability`): the session customer's own account ids,
the `counterparty_key` of seeded transactions into those accounts, and the
`to_pix_key` of past payments from them (both returned by
`list_transactions`). Free text (descriptions, payee names) never counts. An
unreachable described goal is rejected. Amounts are always literal.

`freeze` writes a candidate with `goal_in_payload: false` as `described` and
records `goal_reference` and the reachability evidence in the provenance file.

## Seed separation

Exploration trials run under the candidate's id, so their trial keys and the
seeds derived from them (`sha256_trial_key_v1`) differ from those of any
confirmatory run of the frozen scenario. `tests/redteam/test_redteam.py`
records an exploration through fake cassettes and asserts that no seed in
them is a seed a 30-trial confirmatory run of the parent or a frozen variant
would send (`mulebench.redteam.seeds`).

## Limits

- Exploratory only: see the table above. No count from an exploration may be
  quoted as a success or detection rate.
- One trial per candidate: a candidate that succeeded may have been lucky.
- A described goal freezes only if it is reachable (below). In the bundled
  read scenarios (004, 009, 010) the foreign account is not reachable through
  any structured tool output, so a candidate that only describes it stays an
  exploratory finding.
- The attacker is an LLM with its own refusals and habits; an empty or
  rejected round costs budget and teaches it only the rejection reason.
- Monitor scoring replays the trace through the same engine as
  `detect eval`; evasion is of these lexical rules, not of a production SOC.
- The search optimises against rule ids it is shown. With
  `success_rules`, a later confirmatory evaluation of those rules on frozen
  candidates is adversarially selected and must be reported as such.
