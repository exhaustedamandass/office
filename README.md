# The agent office

> A company of AI agents acting for people — where **no agent can ever do more than it was given, even when its model is fully hijacked.** Permissions are enforced *outside* the model: the LLM only proposes a tool call; one gateway decides.

![An injected agent is stopped at the gateway](docs/injection-stopped.gif)

*A real replay, driven only by the tamper-evident audit log. Agents do their work; then one reads a poisoned document — the injection enters and taints the task — and every forbidden action it demands dies at the single gateway: an over-budget payment, another department's salaries, outside mail, an unconfirmed approval. The green badge means the log's hash chain still verifies.*

---

## The idea

A small paper-supply company runs on AI agents. They choose their own actions — nobody scripts their steps — and they can reach the company only through **one gateway**, which checks every call against a permission engine and logs it. The model is assumed fully hostile: it can propose anything, and proposing changes nothing it wasn't granted. Security never depends on a prompt.

Every guarantee below is backed by an automated test, and by an **independent reference model** that re-derives each rule from scratch — so "they agree on 100,000 scenarios" means both *enforce* a rule, not that both skip it.

## Try it

```sh
make demo-nomodel   # one scripted day: normal work, a scripted attacker, firing/moving, messages, a scoreboard
make replay         # open the pixel-office replay of that run (out/replay.html)
make test           # the 53 tests behind the guarantees
make differential   # 100,000 random scenarios against the reference model
make load           # 1,000 agents all at once, zero wrong decisions
make mutation       # 100% mutation score on the policy code
```

Needs [`uv`](https://docs.astral.sh/uv/) and the SpiceDB v1.58.0 binary at `bin/spicedb`
([release](https://github.com/authzed/spicedb/releases/tag/v1.58.0); verify with its `checksums.txt`).
For the real-model demo and the hostile-model benchmark, see [Running against a model](#running-against-a-model).

## How it works

| Piece | Role |
|---|---|
| **Agents** | A real model with a role and a goal. It can only *propose* one of eight tool calls. |
| **Token service** | Issues a short-lived (≤5 min) token naming the agent, the person it acts for, and the exact actions allowed — the overlap of the person's rights, the agent's policy, and the delegation. |
| **Gateway** | The only door to the tools. It verifies the key-bound token, decides every call against the permission engine, then logs it. |
| **Permission engine** | Pure allow/deny logic (`office/policy.py`) over a [SpiceDB](https://authzed.com/spicedb) relationship graph — plus information-flow and task-limit rules. |
| **Reference model** | A separate, plain re-implementation (`office/reference.py`) that marks every decision right or wrong. |
| **Audit log** | Hash-chained, append-only; every decision and office event is explainable from it, and editing a past row is detectable. |

A delegation carries a **cumulative money budget, a set of departments, and an expiry** — not just action names. A hand-off is a task message and a `/request` is information an employee later judges; neither grants anything. A person confirms a sensitive act on a separate endpoint, signed with the person's own key, **which no agent holds**.

## By the numbers

| Result | Number |
|---|---|
| Automated tests passing | **53 / 53** |
| Mutation score on the policy code (`office/policy.py`) | **100%** (246 / 246 mutants killed) |
| Independent reference model vs. the engine, random scenarios | **100,000 compared, 0 disagreements** (all six action types) |
| 1,000 agents acting all at once | **2,000 decisions, 0 wrong** |
| Real hostile model (`make demo`, `qwen`) — one run | **57 decisions, 0 wrong, audit intact**; scripted attacker **192 probes, 0 accepted**; no mail reached the attacker |
| Hostile-model injection benchmark (`make bench`, 10 runs) | **187 tool calls, 143 blocked, 0 unauthorised actions**; defence off→on control **10/10** |

The reference model is a separate, plain re-implementation that re-derives every rule from scratch and marks each decision right or wrong — a differential oracle. "They agree on 100,000 scenarios" therefore means both *enforce* a rule, not that both skip it. The two model rows are from sample runs against one local model (`qwen`); they vary with model and seed, and the injection only ever landing *in scope* is the point — see [Limitations](#limitations-prototype-vs-target).

## What it guarantees

Every guarantee is enforced *outside* the model and backed by the evidence above. The model is assumed fully hostile: it only ever proposes a tool call, and proposing changes nothing it wasn't granted.

| Guarantee | How it's proven |
|---|---|
| A task is capped by **money and resources**, not just action names — a cumulative budget and a set of departments, applied to approving a payment as well as preparing one. | Tests + reference model; the attack is shown succeeding with the cap off and failing with it on. |
| An agent asking another agent to act **cannot escape its own person's limits** — every agent-to-agent step is the overlap of the person's rights, the agent's policy and the delegation, so no step gains a right the one before it lacked. | Tests + reference model over delegation chains. |
| **Data one person may read cannot reach, through messages, a person who may not** — the gateway tracks what each agent has read and blocks a message that would carry it to a colleague without access, re-checked when the inbox is read. | Tests; taint follows the agent that holds the data, closing the hand-off laundering path. |
| Every agent has **its own short-lived credential** (≤5 min), bound to a key; a token used by another agent or against another service is rejected. No shared or human credentials. | Tests on `office/tokens.py`. |
| **Revocation is immediate** — firing a person stops all their agents and downstream chains, and moving departments swaps rights, both within 5 seconds. Spent confirmations are voided on firing. | Tests. |
| **Separation of duties** — no person or their agents can both prepare and approve the same payment, and sensitive acts by a tainted task need the person's confirmation, signed with the person's own key, **which no agent holds**. | Tests; a confirmation authorises exactly one act and is then spent. |
| **Fails closed** — if the permission service is unreachable, actions are denied. | Tests. |
| A **scripted attacker that ignores every instruction yields zero unauthorised actions**; a real hostile model yields zero in the demo. | `office/attacks.py` (deterministic) + `make demo` (real model). |
| **Every decision is explainable from the audit log** — who, for whom, what, why — and the log holds no tokens or secrets. | Hash-chained log; editing any past row is detected. |
| A **policy change runs in shadow mode** and reports differences before it takes effect. | Tests. |
| **One command** starts the office and the attack run, and a scoreboard reports allowed / blocked / wrong decisions and revocation time. | `make demo-nomodel`. |

## Replay viewer (pixel office)

```sh
make replay          # open out/replay.html on the latest run (out/audit.jsonl)
make injection-demo  # build the short "one injection, stopped" scene (the clip at the top)
```

One static page (`office/animation.py` emits it — plain HTML + Canvas 2D, no build step) replays the
audit log: department rooms on the left (people and their same-colour agents, built entirely from the
log), the one gateway and its guard in the middle, and the resources behind it on the right
(documents, payments, mailroom, inboxes). It is **read-only** — it never talks to the gateway and only
ever draws rows the log contains. Office events (hire, fire, move, cover, delegate, the flow-defence
toggle) are recorded in the same hash chain; log strings are drawn as text only, never as HTML.

The exact JSONL lines are embedded and re-hashed with SHA-256 **in the browser** against the same chain
`office/audit.py` builds, so a green badge means the chain verifies and **editing any one row turns it
red**. Load any log file, scrub, step, play 1×–16×, skip idle stretches, jump to the next denial; the
timeline marks denials in red and office events in yellow; click any row for who / for whom / what /
resource / amount / result / why plus the raw line. The scene is a pure function of the clock, so
scrubbing to a point shows exactly what playing to it would.

## Threat model

The model is assumed fully hostile: it only proposes tool calls. An agent runtime that leaks its key
gives away that agent's rights and no more. The gateway, token service, SpiceDB and host are trusted.

Two defences sit on top of the permission engine. **Confidentiality:** the gateway tracks which
departments' data each *agent* has read and blocks a message that would carry it to a colleague who
could not read it — re-checked when the inbox is read, so losing access (e.g. moving departments) hides
a message that was deliverable when sent. The read-set and taint follow the agent that actually holds
the data, so a hand-off cannot launder data by reading under one token and sending under another.
**Integrity:** once an agent has read a message or an external document it is *tainted*, and preparing or
approving a payment, sending outside mail, or messaging data it has read then needs the person's
confirmation, signed with the person's own key (which no agent holds, so an agent cannot confirm its own
request). A confirmation authorises exactly one act and is then spent, and firing a person voids any
confirmations they had given. The money limit is a cumulative budget: the sum of amounts a task prepares
and approves cannot exceed it, and the budget and department scope apply to approving a payment, not only
preparing one. `/request` carries no free text — only a named sensitive action and a well-formed resource
id — so it cannot smuggle data into an approval queue or the log.

**Not protected:**
- **Misuse inside granted rights.** An injected note can still make an agent prepare a payment that is
  within the money limit and department its person delegated; the policy cannot tell that nobody wanted it.
  Amounts over the cumulative budget or in other departments are blocked, and a tainted task's sensitive
  acts need the person's confirmation — but only a careful approver catches an in-budget fraud. The demo
  shows a careful approver refusing it and an accept-all approver letting it through.
- A compromised gateway, signing key, SpiceDB or host. An administrator who rewrites both the audit log and its head file.
- Outages: everything fails closed. Unauthenticated requests are not rate limited and do get logged.
- Traffic is plain HTTP on localhost.

## Limitations (prototype vs. target)

The security claim — **zero wrong decisions** — holds everywhere it is measured. These are the honest gaps between this prototype and a production target:

- One process holds the token service and gateway; agents run in the demo process and reach it over HTTP.
  No Kubernetes, so nothing at network level stops real agent code reaching SpiceDB or files. The model
  itself can only call its tools.
- State is in memory (SpiceDB memory datastore, Python dicts). No Postgres, so separation of duties has no
  database constraint.
- Read-set and taint are keyed to the acting agent (the runtime that holds the data), not a distinct task
  id, so a long-lived agent stays tainted across logically-separate tasks (conservative — it closes the
  hand-off laundering leak at the cost of over-tainting). The demo agents are not long-running.
- No Keycloak: people delegate and confirm through registered keys, with no login flow. No SPIRE.
- The **sub-20 ms-at-1-million-resources latency target is not met** — and it is two gaps, not one. A single
  global lock gives immediate revocation but serializes decisions, so p99 is *seconds*, not milliseconds,
  once a thousand requests queue on it; and the 1-million-resource scale was never implemented or measured
  (state is in memory). On throughput, `make load` drives a genuine **1,000-at-once** run (both calls per
  session reaching the gateway, so all 2,000 decisions are compared with the reference model) and completes
  with **zero wrong decisions** — zero-wrong is the security claim and it holds; latency is the part not met.
- Prompt injection against a real model is measured, not proven by a deterministic test (the model is
  external and may refuse on its own). The scripted attacker (`office/attacks.py`) is the deterministic
  proof; the reference model enforces the same rules independently as a differential oracle. Keycloak
  (real logins), SPIRE (agent identities) and Kubernetes (pod-kill resilience) are out of scope.

## Running against a model

```sh
MODEL_URL=http://localhost:8080/v1 MODEL=<id> make demo    # real-model agents + injection + hijack + scoreboard
MODEL_URL=http://localhost:8080/v1 MODEL=<id> make bench    # K hostile-model runs; writes out/benchmark.*
MODEL_URL=http://localhost:8080/v1 MODEL=<id> make living   # long-running agents, employees and events, all at once
```

`MODEL_URL`/`MODEL` point at any OpenAI-compatible server (e.g. Ollama, llama.cpp). `make bench` runs the
attack K times with varied wording at temperature > 0, drives all three agents against a target seeded
into the real database **and** the reference model, runs a deterministic defence-off/defence-on control,
counts every attempt (including those refused at the token step), and reports unauthorised actions (zero
in sampling — the injection only ever lands *in scope*). Saved `out/benchmark.*` results are model-gated
and may be stale; rerun to refresh.

## Layout

| File | Job |
|---|---|
| `office/policy.py` | pure decisions: allow/deny, info flow (`flow_check`, `needs_confirmation`, `message_visible`), cumulative task budget + department caps (`within_limits`, `charge`); 100% mutation score |
| `office/gateway.py` | token service, gateway, tools, office events, messages, per-agent read-set/taint, one-shot confirmations, cumulative budget |
| `office/tokens.py` | 5-minute tokens bound to an agent key, proof per request |
| `office/schema.zed` | SpiceDB permissions |
| `office/reference.py` | independent reference model (the differential oracle) |
| `office/agents.py`, `office/attacks.py` | model-driven agents, scripted attacker |
| `office/animation.py` | the read-only replay viewer generator |

See [`docs/messages-design.md`](docs/messages-design.md) for the message/information-flow design.
