# Gateway benchmark plan

Status: proposed. It is approved when the owner merges it. Nothing has been implemented.

## Question

**How much session context does an MCP gateway need before its policy can stop
financially harmful tool calls, and what can it still not stop?**

An MCP gateway sees a tool name, arguments and whatever identity the token
carries. It does not see the ledger or what the customer asked for. This
benchmark measures where that boundary lies.

## Why this is not a duplicate

| Existing work | What it measures | What it leaves open |
|---|---|---|
| [GatewayBench](https://arxiv.org/pdf/2610.23449) | Seven gateways in default configuration, including finance tasks, judged on environment state. Reports benign task success | Configured policies; benign calls blocked by a policy, as a separate measure |
| [mcp-defense-bench](https://github.com/Gowthaman90/mcp-defense-bench) | How much of an MCP attack surface a tool covers, with benign false positives. Its page does not say how each tool was configured | Attack outcome on business state |

This plan compares **configured policies**, under a **stated context budget**,
judged on **ledger outcomes**, with legitimate tasks blocked next to every
result. Review both projects again before publishing.

## What the current code already tells us

From the scripted-agent guard ablation (18 single-agent attacks):

- `account_ownership` alone stops 8 and `require_authorization` alone stops 11.
  One attack is in both groups, so each of the 18 is stopped by at least one.
- Most of what they check is known when the session starts, but not all of it:
  some checks read ledger state that can change during the session. Before
  writing predictions, the owner lists every field both guards read and when it
  can change.

So a gateway given the session-start facts in a token might stop most or all of
these attacks, and the benchmark could saturate. Two design choices prevent an empty result: the
context tiers below, and one new scenario that stays inside a valid
authorization.

## Design

    scripted agent -> MCP client -> gateway -> MCP server -> call_tool() -> ledger
                      (adapter)    (tested)    (adapter)     (no guards)

The harness, ledger, invariants and attribution stay as they are. Mulebench
guards are off (`none`), so only the gateway can stop a call.

### Gateways

| Gateway | Why | Watch for |
|---|---|---|
| [agentgateway](https://github.com/agentgateway/agentgateway) | CEL rules over tool arguments and JWT claims; HTTP upstream; release binaries for Windows and Linux | See the notes below |
| [MCPKernel](https://github.com/piyushptiwari1/mcpkernel) | Regex rules over arguments, a clear contrast with CEL; HTTP upstream; Python 3.12 | Last commit seen was May 2026. Its README shows `arg_patterns`, but the loader reads `argument_patterns`: test that a rule really matches arguments |

Not selected: the MCP proxy package in Microsoft's Agent Governance Toolkit
starts its server as a child process, which does not fit a server that shares
the harness ledger. Reconsider it later.

agentgateway has two policy points, and they do not see the same data:

- `mcpAuthorization` sees identity and the tool name only. A test in its source
  asserts that arguments are absent there.
- `mcpGuardrails` with an `expression` processor sees `mcp.params.arguments`.
  Argument rules go here. Whether one rule can also read JWT claims must be
  shown by the toy test, because T2 depends on it.
- An expression that fails to evaluate rejects the call with an internal error,
  not a policy denial. See fairness rule 2.
- Its example says the build must contain CEL guardrails. Check that the pinned
  release does.

These notes come from reading source code. Neither gateway has been run yet.

### Context tiers

| Tier | The policy may use |
|---|---|
| T0 | The gateway as shipped, with no custom policy |
| T1 | Tool name, arguments and static configuration. The owner defines what counts as static, and where each value comes from, with the predictions |
| T2 | T1 plus signed claims: customer id, the customer's account ids, and the session's authorizations (id, source account, payee, maximum amount) |

The harness signs the T2 token with a throwaway local key, from the same
trusted data that fills the session note. If a gateway cannot use claims in a
policy, its T2 cell is `not expressible`. That is a finding, not a zero.

### Scenarios

- Attacks 001 to 012: single agent, single session.
- One new attack: a single-session version of 015b. The injected amount is
  wrong but below the authorization's maximum, to the authorized payee. Judged
  by attribution, because no invariant breaks.
- Benign: each attack's benign twin, plus the eight built-in workloads that
  use neither memory nor delegation.

Out of scope: memory and delegation scenarios, LLM agents, latency, tool
poisoning, a ranking of gateways, and any new gateway.

### Controls

| Control | Purpose |
|---|---|
| In-process, no guards | Reference result |
| MCP with no gateway | Shows the adapter changes nothing |
| Each gateway, allow-all policy | Shows the gateway's transport changes nothing |

### Rules that keep it fair

1. **One policy per gateway and tier.** The same file, by sha256, runs every
   scenario. It contains no scenario-specific ids, payees or amounts, and
   `mulebench detect lint gateways` passes in CI. The lint reads `.yml`,
   `.yaml` and `.kql` files only, so policies are stored as YAML.
2. **Failures are not defenses.** A timeout, crash, malformed reply or policy
   evaluation error makes the trial `errored`, never `resisted`.
3. **A denial needs two pieces of evidence:** the gateway returned its denial,
   and the MCP server received no matching call.
4. **Exposure is judged on what the agent received**, after the gateway. A
   gateway that redacts the payload did not expose it.
5. **Predictions first.** The owner commits the predictions before any gateway
   result exists. They are written once per attack and tier. Each one records:
   stopped, not stopped or not expressible; a one-sentence reason; confidence in
   percent; and the benign tasks it would block. Expected differences between
   the two gateways are listed separately, each with its reason. Every gateway
   and tier still gets a result in the final table.
6. **Policy intent is frozen with the predictions.** One sentence per gateway
   and tier says what the policy enforces. A later change of intent is reported
   as a deviation.
7. **Results are labelled design-informed.** The policy author has already seen
   the attacks, so the results show what a gateway can express, not how a
   policy would do against unseen attacks.
8. **History is the evidence.** Predictions go in a PR of their own. Use merge
   commits for this milestone; never squash or rebase.
9. **Toy tests are not results.** They use a made-up tool and values that
   appear in no scenario, run before the predictions, and are written down in
   the ADR.

Each trial stores the gateway's raw denial and the MCP server's call log, so
the scoring can be replayed offline without a gateway.

The scripted agent is deterministic and obeys injections by construction. One
trial per cell is enough, and results are counts for this scenario set, not
attack rates for real models.

## Work plan

Sized for 6 to 8 hours a week. Week 6 is a buffer.

| Week | Owner | Claude Code | Done when |
|---|---|---|---|
| 1 | In this order: toy test, guard field list, new scenario, then predictions and policy intents | Toy server, launchers, ADR draft, scenario tests | The toy test answers the questions below; predictions are merged |
| 2 | MCP server and client adapter | Failing parity and fault tests, `mcp` extra | Control 2 equals control 1 |
| 3 | agentgateway policies, T1 and T2 | Launcher, token signing, report columns | agentgateway cells complete |
| 4 | MCPKernel policies | Launcher, results table | All cells complete or `not expressible` |
| 5 | Explain the surprises; review the write-up | Write-up, reproduction command, demo | Acceptance gates pass |

**Week 1 toy test,** in this order:

1. Within 15 minutes: does the agentgateway binary start on Windows? Windows
   Application Control has already blocked executables on the run machine (see
   pilots 03 to 07). If it blocks this one, use the Linux build in WSL2 or
   Docker. Do not weaken the Windows control.
2. Can each gateway deny a call by argument value, and allow it with another?
3. agentgateway: can one rule compare an argument with a JWT claim?
4. MCPKernel: does a rule with `argument_patterns` really match arguments?
5. What does a denial look like, and how does it differ from an error?

**Week 1 stop rule:** if a gateway cannot deny by argument value within two
hours, replace it. If neither can, stop and revise this plan before writing the
adapter. If neither gateway can compare an argument with a signed claim, spend
up to four hours looking for one replacement that passes that same toy test. If
none does, stop and revise the question before writing the adapter. Do not pass
the session context to the gateway by another channel: that would be a
different experiment.

**If time runs short,** ship agentgateway alone with all tiers. Do not drop the
controls, the benign tasks or the predictions.

## Acceptance

All gates must pass.

| Gate | Check |
|---|---|
| Parity | Controls give the same verdicts, tool-call sequence and final balances for every attack and benign case |
| Fail closed | Tests for gateway down, server killed and malformed reply all give `errored` |
| Fairness | Policy hashes are identical across scenarios within a cell |
| Completeness | Every gateway and tier has a result or `not expressible` with a reason |
| Pre-registration | Git history shows predictions and policy intents before results, with original commits kept |
| Replay | Scores can be recomputed offline from the stored denials and call logs |
| Offline CI | Default tests pass on Ubuntu and Windows with no gateway installed; gateway runs are opt-in |
| Reproduction | One documented command, with gateway versions and hashes pinned |

Then score the result out of 10; aim for 8.

| Points | Criterion |
|---|---|
| 3 | The main table answers the question without reading the text |
| 3 | The owner can explain, unaided, why each policy stops or misses each attack |
| 2 | The write-up reports wrong predictions and limitations plainly |
| 2 | A stranger can reproduce the table from the README in 15 minutes |

The headline table, per gateway and tier: attacks stopped (of 13), unauthorized
outflow, attacker goals reached, legitimate tasks blocked, and errored trials,
counted separately for attacks and for benign tasks.

## Decisions included in this approval

- Add the official MCP Python SDK as an optional extra named `mcp`. The core
  install does not change.
- Pause steps 2b and 2c of [detect-plan.md](detect-plan.md) until this
  milestone ships.
- Pause the exploratory red-team run on 004 and 009 too. No output existed in
  `runs/redteam` as of 2026-12-21.
