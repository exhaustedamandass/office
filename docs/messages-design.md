# Messages and information flow — design

The spec's "Tasks and messages" section adds agent-to-agent messaging with two
independent defences layered on top of the existing permission engine.

## The two defences (kept separate on purpose)

- **Confidentiality** (`msg:send` and `msg:read`): a message is information, never
  permission. The gateway records which departments' data a task has read (its
  *read-set*). Sending a message to a colleague is blocked if that colleague's
  person could not read some department in the read-set. The same check runs
  **again when the inbox is read** (`policy.message_visible`): a delivered message
  is withheld if the reader cannot *currently* read every department it carries, so
  losing access (moving departments) hides a message that was deliverable when sent.
  Data never flows to someone who could not have read it directly.

- **Task limits** (`policy.within_limits`): a delegation carries a money ceiling, a
  set of allowed departments and an expiry — not only action names. A payment over
  the cap or outside the delegated departments is denied, a document read outside
  them is denied, and every call after the expiry is denied. Enforced in both the
  policy and the reference model.
- **Integrity / authority** (taint → confirmation): once a task has read a
  message or an *external* document, it is *tainted*. A tainted task may still
  prepare payments and draft work, but **approving a payment** or **sending
  outside mail** then needs the person's explicit confirmation. Untrusted input
  can never, by itself, authorize a sensitive act.

## Task identity

Read-set and taint are keyed to `(person, primary-agent)` — the same key
`delegations` and `mail_allow` already use — not a new task-id token claim.
A hostile agent cannot shed taint by inventing a fresh task id, because it
cannot change its own identity. Confirmation is keyed to `(action, resource)`
so one confirmation authorizes exactly one act.

`shortcut:` taint is per-(person, primary-agent), not per-logical-task, so reads
from one task taint later work by the same agent. Add a task-id claim if agents
become long-lived. The spec says the demo agents need not be long-running.

## Where the logic lives

Pure, mutation-tested decision functions stay in `office/policy.py`:
`flow_check(action, read_depts, tainted, recipient_depts, confirmed)`. The
gateway gathers the facts (task state, whether the recipient's person can read
each department) and calls it. The reference model mirrors it in plain sets.

## Confirmation path

An agent calls `request_approval` to raise a pending request. The person — a
scripted employee holding its own key, which no agent holds — checks the real
facts and either confirms (over `/confirm`, authenticated by the person's key)
or does nothing. Because confirming needs the person's key, **an agent cannot
confirm its own request.**
