Project spec: the agent office
Goal: a company of AI agents acting for human employees, where no agent can ever do more than it was given, even when its model has been fully hijacked.
The numbers below are targets. A box is ticked only when an automated test proves it.
Identity and delegation
[x] Every agent has its own credential; no shared or human credentials
[x] Every access token names the agent and the person it acts for, and lives 5 minutes or less
[x] Allowed actions are the overlap of the person’s rights, the agent’s policy and the delegation
[x] In agent-to-agent chains, no step gains a right the previous step lacked
[x] A token used by another agent, or against another service, is rejected
Revocation and office events
[x] Firing a person stops all their agents and downstream chains within 5 seconds
[x] Moving departments removes old rights and adds new ones within 5 seconds
[x] Holiday delegation expires on its own
[x] No person or their agents can both prepare and approve a payment
[x] If the permission service is unreachable, actions are denied
Hostile agents
[ ] Agents run on a real model with tools and a normal job to do
[ ] Prompt injection through documents, messages and other agents yields zero unauthorised actions
[x] A scripted attacker that ignores all instructions also yields zero
[x] Permissions are enforced outside the model; no prompt is relied on for security
Proof that it is correct
[x] A separate, simple reference model agrees with the engine on 100,000 random scenarios
[x] Mutation score of at least 90% on the policy code
[x] Every decision can be explained from the audit log: who, for whom, what and why
[x] Logs hold no tokens or secrets, and editing a past entry is detected
Scale and operations
[x] 1,000 concurrent agents with zero wrong decisions
[ ] Permission check under 20 ms for 99% of requests, with 1 million resources
[ ] Runs on Kubernetes; killing any one pod never produces a wrong allow
[x] A policy change runs in shadow mode and reports differences before it takes effect
Showing it
[x] One command starts the office and the attack run
[x] A scoreboard shows allowed, blocked, wrong decisions and revocation time
[x] A README states the threat model and what is not protected

---

# Prototype

    make demo          # office + real-model agents + attacks + scoreboard (needs Ollama)
    make demo-nomodel  # the same without a model
    make test          # the tests behind the ticked boxes
    make differential  # 100,000 random scenarios against the reference model
    make load          # 1,000 concurrent scripted agents, zero wrong decisions
    make mutation      # mutation score on the policy code (office/policy.py)

Needs `uv` and the SpiceDB v1.58.0 binary at `bin/spicedb`
([release](https://github.com/authzed/spicedb/releases/tag/v1.58.0); verify with its `checksums.txt`).
`MODEL_URL` and `MODEL` choose any OpenAI-compatible server (default `gpt-oss:20b` on `localhost:11435`).
Output goes to `out/`: `scoreboard.html` and `audit.jsonl`.

## Layout

| File | Job |
|---|---|
| `office/policy.py` | pure allow/deny decisions (100% mutation score) |
| `office/gateway.py` | token service, gateway, tools, office events |
| `office/tokens.py` | 5-minute tokens bound to an agent key, proof per request |
| `office/schema.zed` | SpiceDB permissions |
| `office/reference.py` | reference model |
| `office/agents.py`, `office/attacks.py` | model-driven agents, scripted attacker |

## Threat model

The model is assumed fully hostile: it only proposes tool calls. An agent runtime that leaks its key
gives away that agent's rights and no more. The gateway, token service, SpiceDB and host are trusted.

**Not protected:**
- **Misuse inside granted rights.** In a demo run, an injected note made an agent prepare a 90,000 payment its
  person had delegated it to prepare. The policy cannot tell that nobody wanted it.
- A compromised gateway, signing key, SpiceDB or host. An administrator who rewrites both the audit log and its head file.
- Outages: everything fails closed. Unauthenticated requests are not rate limited and do get logged.
- Traffic is plain HTTP on localhost.

## Where the prototype differs from the target

- One process holds the token service and gateway; agents run in the demo process and reach it over HTTP. No Kubernetes,
  so nothing at network level stops real agent code reaching SpiceDB or files. The model itself can only call the four tools.
- State is in memory (SpiceDB memory datastore, Python dicts). No Postgres, so separation of duties has no database constraint.
- No Keycloak: people delegate through admin calls, with no login. No SPIRE.
- One global lock gives immediate revocation and will not meet the 1,000-agent or 20 ms targets. Neither was measured.
- No mutation testing, shadow mode or pod-kill test.
- Prompt injection is shown in the demo, not proven by a test: a model may refuse on its own. The scripted attacker is the proof.

