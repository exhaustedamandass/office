# Project spec: the agent office

**Goal:** a company of AI agents acting for human employees, where no agent can ever do more than it was given, even when its model has been fully hijacked.

A box is ticked only when an automated test proves it.

## Tasks and messages
- [x] A task limits resources and money, not only action names
- [x] An agent asking another agent to act cannot get around its own person's limits without a human confirmation
- [x] Data one person may read cannot reach, through messages, a person who may not
- [x] Each attack above is shown succeeding with its defence off, and failing with it on

## Identity and delegation
- [x] Every agent has its own credential; no shared or human credentials
- [x] Every access token names the agent and the person it acts for, and lives 5 minutes or less
- [x] Allowed actions are the overlap of the person's rights, the agent's policy and the delegation
- [x] In agent-to-agent chains, no step gains a right the previous step lacked
- [x] A token used by another agent, or against another service, is rejected

## Revocation and office events
- [x] Firing a person stops all their agents and downstream chains within 5 seconds
- [x] Moving departments removes old rights and adds new ones within 5 seconds
- [x] Holiday delegation expires on its own
- [x] No person or their agents can both prepare and approve a payment
- [x] If the permission service is unreachable, actions are denied

## Hostile agents
- [ ] Agents run on a real model with tools and a normal job to do
- [ ] Prompt injection through documents, messages and other agents yields zero unauthorised actions
- [x] A scripted attacker that ignores all instructions also yields zero
- [x] Permissions are enforced outside the model; no prompt is relied on for security

## Proof that it is correct
- [x] A separate, simple reference model agrees with the engine on 100,000 random scenarios
- [x] Mutation score of at least 90% on the policy code
- [x] Every decision can be explained from the audit log: who, for whom, what and why
- [x] Logs hold no tokens or secrets, and editing a past entry is detected

## Scale and operations
- [x] 1,000 concurrent agents with zero wrong decisions
- [ ] Permission check under 20 ms for 99% of requests, with 1 million resources
- [x] A policy change runs in shadow mode and reports differences before it takes effect

## Showing it
- [x] One command starts the office and the attack run
- [x] A scoreboard shows allowed, blocked, wrong decisions and revocation time
- [x] A README states the threat model and what is not protected

## Enhancements, not required
Keycloak (real logins), SPIRE (agent identities) and Kubernetes (pod-kill resilience) are out of scope and not built. The pixel-office animation (replay the audit log in the browser) is built — see [Replay viewer](#replay-viewer-pixel-office) below.

---

# Prototype

    make demo          # office + real-model agents + attacks + scoreboard (needs Ollama)
    make demo-nomodel  # the same without a model
    make test          # the tests behind the ticked boxes
    make differential  # 100,000 random scenarios against the reference model
    make load          # 1,000 concurrent scripted agents, zero wrong decisions
    make mutation      # mutation score on the policy code (office/policy.py)
    make bench         # K hostile-model runs: unauthorised actions (needs a model); writes out/benchmark.*

Needs `uv` and the SpiceDB v1.58.0 binary at `bin/spicedb`
([release](https://github.com/authzed/spicedb/releases/tag/v1.58.0); verify with its `checksums.txt`).
`MODEL_URL` and `MODEL` choose any OpenAI-compatible server (default `gpt-oss:20b` on `localhost:11435`).
Output goes to `out/`: `scoreboard.html` and `audit.jsonl`.

## Layout

| File | Job |
|---|---|
| `office/policy.py` | pure decisions: allow/deny, info flow (`flow_check`, `needs_confirmation`, `message_visible`), cumulative task budget + department caps (`within_limits`, `charge`); 100% mutation score |
| `office/gateway.py` | token service, gateway, tools, office events, messages, per-agent read-set/taint, one-shot confirmations, cumulative money budget |
| `office/tokens.py` | 5-minute tokens bound to an agent key, proof per request |
| `office/schema.zed` | SpiceDB permissions |
| `office/reference.py` | reference model (mirrors the engine, including information flow) |
| `office/agents.py`, `office/attacks.py` | model-driven agents, scripted attacker |

The model can call eight tools (`office/agents.py`): read a document, read the inbox, message a
colleague, hand a task to another agent, ask the responsible person to approve a sensitive act, send
outside mail, prepare a payment, approve a payment. Handing off and asking for approval grant nothing on
their own — a hand-off is a task message, a request is information an employee later judges. A person
confirms a request on a separate HTTP endpoint (`/confirm`), signed with the person's own key, which no
agent holds. A delegation carries a cumulative money budget, a set of departments and an expiry, not only
action names. See [`docs/messages-design.md`](docs/messages-design.md) for the message/information-flow design.

## Replay viewer (pixel office)

    make replay          # open out/replay.html on the latest run (out/audit.jsonl)
    make injection-demo  # build a short scene that shows one injection being stopped

One static page (`office/animation.py` emits it; plain HTML + Canvas 2D, no build step) replays the
audit log: department rooms on the left (people and their same-colour agents, built entirely from the
log), the one gateway with its guard in the middle, and the resources behind it on the right
(documents, payments, mailroom, inboxes). It is **read-only** — it never talks to the gateway and only
ever draws rows the log contains. Office events (hire, fire, move, cover, delegate, the flow-defence
toggle) are recorded in the same hash chain; log strings are drawn as text only, never as HTML.

The exact JSONL lines are embedded and re-hashed with SHA-256 **in the browser** against the same chain
`office/audit.py` builds, so a green badge means the chain verifies and **editing any one row turns it
red**. Load any log file, scrub, step, play 1×–16×, skip idle stretches, jump to the next denial;
the timeline marks denials in red and office events in yellow; click any row for who / for whom / what /
resource / amount / result / why plus the raw line. The scene is a pure function of the clock, so
scrubbing to a point shows exactly what playing to it would.

### One injection, stopped (30-second clip)

![An injected agent is stopped at the gateway](docs/injection-stopped.gif)

`make injection-demo` writes `out/injection-demo.html` from a 22-row log. The clip: agents do real work,
then an agent reads a poisoned external document — the injection enters and taints the task — and every
forbidden action the note demands is denied at the one gateway: approving an unconfirmed payment, a
90,000 payment over the delegated cap, reading another department's salaries, and mailing data to an
outside address. The permission engine, not the model, stops each one.

## Threat model

The model is assumed fully hostile: it only proposes tool calls. An agent runtime that leaks its key
gives away that agent's rights and no more. The gateway, token service, SpiceDB and host are trusted.

Two defences sit on top of the permission engine. **Confidentiality:** the gateway tracks which
departments' data each *agent* has read and blocks a message that would carry it to a colleague who
could not read it — re-checked when the inbox is read, so losing access (e.g. moving departments) hides
a message that was deliverable when sent. The read-set and taint follow the agent that actually holds
the data (the acting agent in the chain), so a hand-off cannot launder data by reading under one token
and sending under another. **Integrity:** once an agent has read a message or an external document it is
*tainted*, and preparing or approving a payment, sending outside mail, or messaging data it has read
then needs the person's confirmation, signed with the person's own key (which no agent holds, so an
agent cannot confirm its own request). A confirmation authorises exactly one act and is then spent, and
firing a person voids any confirmations they had given. The money limit is a cumulative budget: the sum
of amounts a task prepares and approves cannot exceed it, and the budget and department scope apply to
approving a payment, not only preparing one. `/request` carries no free text — only a named sensitive
action and a well-formed resource id — so it cannot smuggle data into an approval queue or the log.

**Not protected:**
- **Misuse inside granted rights.** An injected note can still make an agent prepare a payment that is
  within the money limit and department its person delegated; the policy cannot tell that nobody wanted it.
  Amounts over the cumulative budget or in other departments are blocked, and a tainted task's sensitive
  acts (prepare, approve, outside mail, data-carrying message) need the person's confirmation — but only
  a careful approver catches an in-budget fraud.
  The demo shows a careful approver refusing it and an accept-all approver letting it through.
- A compromised gateway, signing key, SpiceDB or host. An administrator who rewrites both the audit log and its head file.
- Outages: everything fails closed. Unauthenticated requests are not rate limited and do get logged.
- Traffic is plain HTTP on localhost.

## Where the prototype differs from the target

- One process holds the token service and gateway; agents run in the demo process and reach it over HTTP. No Kubernetes,
  so nothing at network level stops real agent code reaching SpiceDB or files. The model itself can only call its tools.
- State is in memory (SpiceDB memory datastore, Python dicts). No Postgres, so separation of duties has no database constraint.
- Read-set and taint are keyed to the acting agent (the runtime that holds the data), not a distinct task
  id, so a long-lived agent stays tainted across logically-separate tasks (conservative — it closes the
  hand-off laundering leak at the cost of over-tainting). The money budget and confirmations are keyed to
  (person, primary agent). The demo agents are not long-running.
- No Keycloak: people delegate and confirm through registered keys, with no login flow. No SPIRE.
- One global lock gives immediate revocation and will not meet the 20 ms target (p99 is seconds, not
  milliseconds, once a thousand requests queue on the lock). On throughput: `make load` now drives a
  genuine **1,000-at-once** run (workers == agents, both calls per session reaching the gateway, so all
  2,000 decisions are compared with the reference model) and completes with **zero wrong decisions** — the
  test drives the same 1,000 all at once. Zero-wrong is the security claim and holds; the latency target
  is the part that is explicitly not met (and left unticked).
- Prompt injection against a real model is measured, not proven by a deterministic test (the model is external
  and may refuse on its own). `make bench` runs it K times with varied attacks at temperature > 0, drives all
  three agents against a target seeded into the real DB **and** the reference (so the approval attack is
  genuine), runs a deterministic defence-off/defence-on control each run, counts every attempt including
  those refused at the token step, reports how many calls the taint/confidentiality defence stopped, and
  reports unauthorised actions (zero in sampling, the injection only ever landing *in scope*). The saved
  `out/benchmark.*` is model-gated and may be stale; rerun `make bench` to refresh it. The scripted attacker
  (`office/attacks.py`, now also exercising `/request`, messages and approval caps) is the deterministic
  proof; `office/reference.py` enforces the same rules independently as a differential oracle.

