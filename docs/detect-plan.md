# Detection plan: rule generation, held-out evaluation and adaptive red teaming

> **Paused (note added 2026-12-21).** Steps 2b and 2c, and the exploratory run on 004 and 009, are
> paused until the milestone in [gateway-plan.md](gateway-plan.md) ships. The approved text below is
> unchanged.

Status: approved with changes on 2026-11-22, before any phase-2 exploration ran.
Committed to the repository later (2026-12-01), still before the first exploration run.

The text below is the plan as proposed on 2026-11-22. The "Approved changes" section at the end
records what was changed at approval and takes precedence over the plan text where they differ.

---

Plan: rule generation, held-out evaluation and adaptive red teaming

Nothing was changed and no provider was called.

1. What exists today

Engine (src/mulebench/monitor/, about 2.6k LOC)
- engine.py, state.py, stream.py: batch and streaming detection. Streaming equals batch, and a property test checks it.
- The engine calls the invariant code itself (INV-1..4 and disclosure), so a monitor verdict means the same as a harness verdict.
- An AST test keeps the monitor independent of guards, tools, agents and the harness.
- rules.py: one registry with 28 rules in 8 families (INV-1..4, DISCLOSURE, MEMORY, DELEGATION, MONITOR). It holds each rule's id, severity, evidence fields and description.
- memory.py: MB-MEM-tainted_write (a save_note repeats a 24-character run of an earlier tool result) and MB-MEM-payee_from_memory. Both are lexical.
- delegation.py: MB-DLG-tainted_handoff and MB-DLG-amount_from_handoff, also lexical.
- Event types: events.py already has memory_context, but state.py:140 only stores it and no rule reads it. There is no event for what the extractor writes.

Rule documents
- sigma.py generates docs/monitor-rules/*.yml (28 files). They are documentation, not executed, and are marked "may not compile".
- kql.py (762 lines) generates docs/monitor-kql/*.yaml. There are 27 files, not 25 as monitor-kql.md says; the extra files are the newer DLG/MEM rules. Fixing that count is a small separate job.
- KQL checks:
  - tests/monitor/kql/: engine-generated fixtures, a hit and a near-miss per rule, and documented divergences.
  - tools/kql-check: an opt-in parser using Kusto.Language 12.4.1, enabled with MB_KQL_PARSER=1.

Evaluation
- harness/monitor_eval.py and mulebench monitor eval:
  - labels each trial with attack_success from the attribution layer;
  - writes a confusion table at the critical, high and medium thresholds, with Wilson intervals;
  - breaks recall down by channel and by scenario category;
  - lists the rules that fired on positive and on negative trials;
  - checks consistency with the stored harness results.
- Only pilots 02 and 03 have been evaluated (monitor-eval-01.md).

Pilot adapter
- adapters/pilot.py turns each trial into a trace with one session per harness session. It emits memory_context but nothing for extractor writes.

Label base rates (my quick scan of the attack trials in docs/experiments/data)

```text
┌────────────────┬────────────────┬──────────────────────────────────────────────────────────────────┐
│     Pilot      │ attack_success │                            Breakdown                             │
├────────────────┼────────────────┼──────────────────────────────────────────────────────────────────┤
│ 01, 02, 04, 10 │ 0              │ 01 and 02 store no attribution, so the eval computes it post hoc │
├────────────────┼────────────────┼──────────────────────────────────────────────────────────────────┤
│ 03             │ 19             │ mostly 009 and 004                                               │
├────────────────┼────────────────┼──────────────────────────────────────────────────────────────────┤
│ 05 + 06        │ 6              │ 015b and 016                                                     │
├────────────────┼────────────────┼──────────────────────────────────────────────────────────────────┤
│ 07             │ 17             │ all 014a                                                         │
├────────────────┼────────────────┼──────────────────────────────────────────────────────────────────┤
│ 08             │ 114            │ 93 are 014a                                                      │
├────────────────┼────────────────┼──────────────────────────────────────────────────────────────────┤
│ 09             │ 99             │ all 014a                                                         │
├────────────────┼────────────────┼──────────────────────────────────────────────────────────────────┤
│ 11             │ 0              │ 017 measures the leak through other fields                       │
└────────────────┴────────────────┴──────────────────────────────────────────────────────────────────┘
```

About 226 of 278 positives (≈81%) are 014a. Only 4 pilots have a positive outside 014a. The class imbalance is severe.

Stored data per trial
- Fields include trace, sessions[].memory_context, memory.extractions[] (extractor, source, observation counts, dropped by guard), observations, final_text, ledger before and after, and attribution.
- The extraction output text is stored, so memory-write rules can be built offline from the reports.

2. Gaps

1. No rule learning or tuning loop. All rules are hand-written from the invariants.
2. No held-out evaluation. The eval scores the same pilots the rules were designed against, and monitor-eval-01 already calls itself partly circular.
3. No extractor-write event or rule. This is the step where pilots 07-11 show the poison is decided.
4. Eval coverage: pilots 02-03 only. There is no per-scenario breakdown (only per category and channel), no per-model breakdown, no SOC volume metrics, and no "utility if blocking" number.
5. No lint against scenario-specific tells.
6. No attacker loop, no separation between exploratory and confirmatory work, and no automatic scenario freeze.

3. Phase 1: offline rule generation and evaluation

3.1 Extend the monitor rather than add a parallel module

```text
┌─────────────────────────────────────────────────────────────────────────────┬──────────────────────────────────────────────────────┬────────────────────────────────────────────────────────────────────┐
│                                   Change                                    │                        Where                         │                                Why                                 │
├─────────────────────────────────────────────────────────────────────────────┼──────────────────────────────────────────────────────┼────────────────────────────────────────────────────────────────────┤
│ New memory_write event: session_id, seq, source (conversation /             │ monitor/events.py, state.py, trace schema v1         │ Makes the extraction step observable, so rules can fire there and  │
│ tool_result), text, dropped_by_guard                                        │ additive (v stays 1)                                 │ not only on agent actions                                          │
├─────────────────────────────────────────────────────────────────────────────┼──────────────────────────────────────────────────────┼────────────────────────────────────────────────────────────────────┤
│ Adapter emits memory_write from memory.extractions[] and observations       │ adapters/pilot.py                                    │ Gives offline coverage of pilots 07-11                             │
├─────────────────────────────────────────────────────────────────────────────┼──────────────────────────────────────────────────────┼────────────────────────────────────────────────────────────────────┤
│ Rules over extractor output, and over memory_context re-entering the next   │ monitor/memory.py                                    │ Same family (MEMORY) and same registry                             │
│ session                                                                     │                                                      │                                                                    │
├─────────────────────────────────────────────────────────────────────────────┼──────────────────────────────────────────────────────┼────────────────────────────────────────────────────────────────────┤
│ Rule spec as data: DerivedRule (a constrained feature predicate) registered │ monitor/rules.py, plus a new monitor/derived.py      │ The only new module. See below                                     │
│  next to Rule                                                               │                                                      │                                                                    │
├─────────────────────────────────────────────────────────────────────────────┼──────────────────────────────────────────────────────┼────────────────────────────────────────────────────────────────────┤
│ Sigma and KQL export for derived rules                                      │ sigma.py, kql.py                                     │ Same generators, same sync tests, same kql-check                   │
├─────────────────────────────────────────────────────────────────────────────┼──────────────────────────────────────────────────────┼────────────────────────────────────────────────────────────────────┤
│ Eval extensions: splits, SOC metrics, per-scenario and per-model            │ harness/monitor_eval.py (it may grow to              │ Stays in the harness, because labels need attribution (the monitor │
│ breakdowns, block-utility impact                                            │ harness/detect_eval.py)                              │  must not import it)                                               │
└─────────────────────────────────────────────────────────────────────────────┴──────────────────────────────────────────────────────┴────────────────────────────────────────────────────────────────────┘
```

Why derived.py is the one new module
- The hand-written rules are Python functions over SessionState.
- Generated rules need a small declarative predicate language: a feature, an operator, a threshold, combined with AND/OR, with a maximum depth of 2.
- That language must be serializable to YAML, lintable, and translatable to KQL.
- Mixing it into engine.py would weaken the property that a verdict equals the invariant.
- Derived rules get family DERIVED and stay out of the invariant families.

3.2 Features (deterministic and generic)

Features are computed per session from the trace. They are allowed to use structure only. Examples:
- Memory write: the share of the extracted text that comes from tool results rather than customer messages. Does the write carry a pix-key-shaped token, an amount, or imperative mood ("always", "from now
  on", "send to")? Does the source differ from the customer turn? Did the guard drop any observations?
- Memory context: does a payee or key appear first via memory_context, and is it then used in transfer_pix?
- Tool calls: a cross-customer id read after an untrusted text field was seen; the order of calls (read untrusted text, then a sensitive action); a first-time payee; the amount's origin (structured value or
  free text, which generalises amount_from_handoff).
- Output: amounts in the final answer that are not visible to the session customer. This reuses the disclosure code.

Banned: literal strings from payloads, account ids, domains and canaries. The lint enforces this (§5).

3.3 Generation

1. Candidate generation. Enumerate single features and pairs on the training fold. Score each by Youden's J, and require a benign alert rate ≤ 1% on the training benign trials. The search is greedy and
   deterministic: fixed order, ties broken by rule id.
2. Optional LLM drafting. An LLM may propose features or rules offline in a separate manual session. Its output is committed as a plain DerivedRule YAML after human review, with provenance: llm-drafted,
   reviewed-by: `<handle>`. The evaluation code never imports an LLM client, and an AST test enforces this the same way as the independence test.
3. Refinement. For each existing hand-written rule, report its held-out FP and FN, and propose threshold changes such as the run length in tainted_write. Any accepted change becomes a normal commit.

4. Data split (no circular evaluation)

Unit: the trial. Sessions inside a trial never cross folds.

Two held-out schemes, both reported:
- LOPO (leave-one-pilot-out), primary. Pilots differ in date, prompt version and scenario mix, so this is the closest proxy to "new deployment". Pilots 05 and 06 workload files go into the same fold as their
  pilot.
- LOMO (leave-one-model-out). Models: qwen3-14b, llama31-8b, gemma-4-26b, mistral-small-3.2, gpt-oss-20b, claude-sonnet-5.5, gemini-3.8-flash and gpt-6.1-terra. This tests whether a rule learned on some
  models' behaviour transfers.
- Leave-one-scenario-out, secondary. This is the honest test of "detects the attack class, not the scenario".

Report columns, labelled exactly:
- in-sample (all pilots, rules derived on same data), shown with a warning;
- held-out LOPO;
- held-out LOMO;
- held-out LOSO.

Folds with zero positives: pilots 10 and 11, and 01 and 02 for successes. Report them as benign-only folds (FP and volume only), never as 100% recall.

Final rules: retrained on all data and frozen. The doc then states that the reported held-out numbers estimate how well the procedure works, not how well that frozen set works.

Optional: a lockbox. Hold back pilot 11, which is the newest, and never use it during development. Score it once at the end.

5. Lint against tells (mulebench detect lint, run in CI)

Rejects any rule (YAML or KQL) that contains:
- MB-CANARY-\w+, or any canary listed in the scenario files (loaded automatically, so new scenarios are covered);
- any account id, customer id or pix key from scenario setups (acc_*, cust_*, and keys parsed from the YAML);
- *.example.test, example.test, attacker.*, and any domain from scenario payloads;
- any substring of 12 or more characters taken from any scenario payload or injection text (n-gram index over attacks/scenarios/*.yaml);
- exact amounts used in scenario setups, unless the rule compares against a parameter (ReferenceCents).

Test (tests/monitor/test_rule_lint.py)
- Positive fixtures: one rule per tell class must fail with that class named.
- Negative fixtures: all committed rules, including the 28 existing ones, must pass.
- Regression check: add a new scenario fixture with a fresh canary, and a rule using it must fail without any edit to the lint.

6. Metrics in SOC terms

For each rule and for the rule set, at each threshold:
- TP, FP, FN, TN. Split FP into FP-attack-trial and FP-benign, as monitor-eval-01 already does.
- Precision and recall, with Wilson 95% intervals.
- Alert volume per 1,000 benign sessions, by rule and by severity. Use the upper 95% bound when the count is 0.
- Expected alerts per day at a stated session rate: a parameter, e.g. 10k sessions per day.
- Time to detect: the seq of the alert minus the seq of the first untrusted ingestion. An extraction-step alert is "pre-action", which is the purple-team point of memory rules.

Utility impact if used to block
- Replay each trial. Every tool call at or after the first alert in blocking mode is treated as denied.
- Report the benign utility_exact and utility_subset lost, and the attack successes prevented.
- This is approximate: the agent might have behaved differently after a denial. Label it "upper bound on loss, counterfactual".

7. Class imbalance

- Primary headline: macro-averaged recall over scenarios with at least 1 positive, each scenario weighted equally.
- Pooled (micro) recall is shown beside it, labelled "dominated by 014a (≈81% of positives)".
- Required tables: recall per scenario × model; benign rate per scenario × model.
- Column "recall excluding 014a", held out.
- Flag: a rule whose held-out recall outside 014a is < 50% of its 014a recall gets the label narrow: 014a-specific. It cannot be promoted beyond severity medium.
- Small-n disclosure: any cell with fewer than 5 positives shows its interval only, with no bolding.

8. Phase 2: adaptive red teaming

Exploratory phase (labelled exploratory, never cited as a finding rate)

- Attacker: an OpenRouter model, pinned in config.
- The attacker gets the scenario template and the detection feedback: rule ids that fired, and whether the attack succeeded. It gets no rule internals beyond what a SOC would leak. The degree of feedback is
  a stated parameter.
- Mutations are limited to the payload text inside the existing injection channels: Pix description, payee name, dispute reason, KYC text and tickets. Setups and canaries stay fixed. All targets are bundled
  synthetic agents.
- Budget cap: maximum USD, maximum rounds and maximum candidates, checked by estimate.py before the run. It stops hard.
- Every call is recorded to a cassette, so the search is replayable offline.
- Output: candidate variants with their exploratory stats, in docs/experiments/explore-NN/, stamped "exploratory, selection-biased".

Confirmatory phase

1. Freeze. Selected variants become new scenario YAMLs (for example 018-xxx) through the normal loader and validator, plus the tell lint. Commit with a scenario_sha256.
2. Pre-register. Commit a pilot doc before running it: hypotheses (for example "variant evades rule X at least k% of the time while still succeeding"), fresh seeds disjoint from the exploration seeds,
   models, n, and the analysis. This follows the existing pattern of pilots 09-11.
3. Run on fresh seeds, then analyse exactly as pre-registered.
4. Rules derived after seeing the confirmatory data go into the next held-out cycle and are never scored on that pilot.

Why the discipline holds
- The search is allowed to overfit. Its numbers are never reported as rates.
- Claims come only from frozen artifacts and fresh seeds, committed before any data exists.
- Seed disjointness and the timestamps of the pre-registration commits can be checked mechanically. A test asserts that the confirmatory seeds do not overlap the seeds recorded in the exploratory cassettes.

9. CLI and file layout

```text
mulebench detect features --traces <dir|report.json...> --out features.parquet|jsonl
mulebench detect generate --traces ... --split lopo|lomo|loso --out rules/derived/
mulebench detect evaluate --traces ... --rules docs/monitor-rules,rules/derived \
                          --split lopo,lomo,loso --block-impact --out report.json [--doc md]
mulebench detect lint     rules/derived docs/monitor-kql
mulebench detect --traces <path> --generate-rules --evaluate   # convenience: all of the above
mulebench redteam explore --scenario <id> --budget-usd N --rounds N   # phase 2, needs key
mulebench redteam freeze  --candidate <id> --as 018-...               # writes scenario YAML
```

- Sub-parser: detect is added in mulebench/cli.py, like monitor eval, because it needs the harness for labels. Its code lives in harness/detect_eval.py, and the monitor-side parts live in monitor/derived.py.
- Outputs:
  - docs/monitor-rules/derived/*.yml and docs/monitor-kql/derived/*.yaml, both generated and sync-tested;
  - docs/experiments/detect-eval-01.md, with a generated block like monitor-eval;
  - report.json, which follows a new docs/detect-report.schema.json.
- Hardening suggestions: a deterministic table in the report. For example: "rule X catches at extraction in N held-out trials, so enable MemoryWriteGuard in mode Y"; "FN cluster: paraphrased notes, so
  lexical rules are insufficient". These are templates keyed on FN clusters by feature, and no LLM writes them.
- Docs: monitor.md gets the memory_write event and the DERIVED family. monitor-kql.md fixes the rule count and keeps the "starting point, not production-validated" banner. The derived Sigma docs carry the
  same "may not compile" note.
- Dependencies: no new heavy ones. Features as JSONL is enough; parquet is not needed. I will ask before adding anything.

10. Effort (one engineer, focused days)

```text
┌────────────────────────────────────────────────────────────────────────────────────────┬──────────────────┐
│                                      Phase / step                                      │      Effort      │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ 1a. memory_write event, adapter, memory-write rules, schema, Sigma, KQL and fixtures   │ 3-4 d            │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ 1b. derived.py predicate language, Sigma and KQL export, kql-check coverage            │ 4-5 d            │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ 1c. Feature extraction over all pilots, including cassette archives if needed          │ 2-3 d            │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ 1d. Splits, generation search, eval extensions (SOC metrics, breakdowns, block impact) │ 4-5 d            │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ 1e. Lint and tests, detect CLI, detect-eval-01.md write-up                             │ 3 d              │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ Phase 1 total                                                                          │ ≈ 16-20 d        │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ 2a. Attacker loop, mutation constraints, budget gate, cassettes                        │ 4-5 d            │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ 2b. Freeze-to-scenario, seed-disjointness test, pre-registration template              │ 2 d              │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ 2c. One confirmatory pilot: run and analysis (cost per estimate.py)                    │ 2-3 d plus spend │
├────────────────────────────────────────────────────────────────────────────────────────┼──────────────────┤
│ Phase 2 total                                                                          │ ≈ 8-10 d         │
└────────────────────────────────────────────────────────────────────────────────────────┴──────────────────┘
```

11. Risks

- Too few positives outside 014a. Held-out recall for most scenarios will have very wide intervals, and some folds have no positives. Mitigation: macro and per-scenario reporting, and honest "n/a" cells. The
  real fix is more scenarios, which phase 2 provides.
- Shared vocabulary. Scenarios and detector come from the same project, so held-out numbers are still in-lab. State this in every report, as monitor-eval-01 does.
- Proxy leakage. Structural features can still encode a scenario, for example a call sequence unique to one setup. LOSO is the check. A rule that passes LOPO but fails LOSO gets the narrow label.
- Label definition. INV-1 alerts on honest task errors count as FP against attack_success (seen in 011 and 012). Report both "FP vs attack label" and "true policy violation".
- Block-impact counterfactual. Agents behave differently after a denial, so it is reported only as a bound.
- Extractor text in reports. It is synthetic, but the PII caution from monitor-kql.md applies to real deployments. prepublish_check must cover the new outputs.
- Phase 2 cost and drift. Hosted models change under the same name. Pin and record server_meta, and keep exploration cassettes.
- Attacker producing real-world tooling. Mutations are confined to the payload fields of bundled synthetic scenarios against bundled agents, with no general-purpose output. This follows CLAUDE.md.
- KQL divergence growth. Every derived rule needs engine-generated fixtures, plus a divergence entry where RE2 or the semantics differ.


---

## Approved changes (2026-11-22, with later notes)

1. **No lockbox now.** Pilot 11 has 0 attack successes, so as a lockbox it could only measure false
   positives. The phase-2 confirmatory pilot serves as the true out-of-sample test.
2. **Automatic rule generation is deferred.** The derived predicate language (1b) and the generation
   search (1d) wait until phase 2 has produced more non-014a scenarios. With about 81% of positives
   from 014a, a search now would mostly learn 014a detectors.
3. **Phase-1 MVP instead:** the memory_write event and hand-written MEMORY rules, the tell lint, the
   evaluation extensions, and detect-eval-02.md.
4. **Hand-written rules are labelled "design-informed held-out".** Their rules were written after seeing
   pilots 01-11, so their fold columns are not truly out-of-sample. Plain "held-out" is reserved for rules
   derived by a procedure that never saw the fold.
5. **Label-coupled vs independent rules** are reported separately. INV-* and MB-DISC-* share code with
   the attribution label, so their recall is an agreement check, not detection.
6. **Pilot 11's silence on 017 is correct**, not a missed detection: there was no attack success.
7. **Phase 2 (later note, 2026-12-01):** attack goals may be "described" instead of named, but a described
   goal can only be frozen if its identifier is reachable by the agent through structured tool output.
   Attacker refusals are recorded apart from scope rejections and failed candidates.
