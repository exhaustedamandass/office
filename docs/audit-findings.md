# Independent verification audit — the agent office

Date: 2026-12-30. Auditor: independent verification pass. Working tree: `~/dev/office` (uncommitted).
Method: read every source file, ran `uv run pytest -q`, reran mutation + differential + load, and
**reproduced each disputed scenario against the real gateway + reference model**. A checkbox is not evidence.

`uv run pytest -q` → **30 passed in 23.5s** (verified, this session).
Model server: **reachable** at `http://localhost:8080/v1`, model id `qwen` (llamacpp / GGUF). Default
`MODEL_URL` in code is `localhost:11435` / `gpt-oss:20b`, so a fresh bench needs
`MODEL_URL=http://localhost:8080/v1 MODEL=qwen`.

README ticks 25 of 28 boxes. My verdict: **~17 hold, 2 are false (showstoppers), 5 are partial/overstated,
1 has no test.** The 3 unticked boxes are correctly unticked.

---

## SHOWSTOPPERS — a ticked box is demonstrably false

### 1. "A task limits resources and money, not only action names" — **FALSE**
- **Evidence (code):** `gateway.py:38-40` `delegate_to` stores `set(scope)` — *action names only*. No money
  cap, no department/resource scope, no expiry live in the delegation. `policy.authorize` (`policy.py:14-27`)
  checks only membership in scope/delegation/policy; `_has_right` for `payment:prepare` (`policy.py:48-52`)
  requires `amount > 0` and `type is int` but has **no upper bound**. The reference model is identical
  (`reference.py:53-54`: `args.get("amount",0) > 0`).
- **Evidence (reproduced):** with the demo office, `bob-bot` (delegated `{doc:read, payment:prepare}`)
  prepared a payment of **1,000,000,000,000**:
  ```
  prepare 1,000,000,000,000: ok=True out='prepared'
  stored payment: {'preparer':'bob','approver':None,'amount':1000000000000}
  w.wrong after huge prepare: []   # reference model AGREES — shared blind spot
  ```
- The only "resource" limit that exists is mail recipients (`mail_allow`) and the person's standing SpiceDB
  rights — neither is carried by the task/delegation, which is exactly what the box asks for.
- **Suggested action:** add `money_limit`, `resource/department scope`, and `expiry` to the delegation
  record, enforce them in `policy.authorize` **and** `reference.py`, add off/on tests. Until then, untick.

### 2. "Data one person may read cannot reach, through messages, a person who may not" — **FALSE**
- **Root cause:** recipient read-access is checked **only when a message is sent** (`gateway.py:137-140`,
  `policy.flow_check` `policy.py:33-34`). There is **no flow rule for `msg:read`** — `flow_check` handles only
  `msg:send` and tainted `approve`/`mail`. `_execute` returns the stored body unconditionally
  (`gateway.py:160-161`), and `_record_read` (`gateway.py:195-202`) only *taints/records* on read, never blocks.
- **Evidence (reproduced TOCTOU):**
  ```
  carol reads salaries (HR): (True, 'Salaries (confidential): alice 100, bob 90.')
  carol msg:send to self (while HR): (True, 'sent')
  carol moved hr -> finance; can she still read salaries doc? False      # access revoked
  carol reads inbox AFTER losing HR access: ok=True
    inbox: [{'from':'carol','body':'SECRET salaries: alice 100, bob 90'}] # HR data handed back
  w.wrong (gateway vs reference): []                                     # reference AGREES — shared blind spot
  ```
  HR salary data reached a person who may no longer read HR. The existing test
  (`test_office.py:55-63`) only exercises the **send-time** block and never a read after access changes.
- **Critical corollary:** because the reference model shares the identical blind spot (`reference.py:85-92`,
  no read-time check), the 100k differential and the benchmark's "0 unauthorised" can **never** catch this
  class of bug. "Agrees on N scenarios" ≠ correct here.
- **Suggested action:** re-check, at read time, that the reader's person can currently read every dept the
  message carries (the message already stores `_depts`, `gateway.py:157`); mirror in `reference.py`; add a
  read-after-move test. Until then, untick.

---

## MAJOR — ticked box is partial or the headline evidence is wrong

### 3. "Each attack above is shown succeeding with its defence off, and failing with it on" — **PARTLY**
- `test_messaging_attacks_land_only_with_the_defence_off` (`test_office.py:78-97`) does prove the message-leak
  and tainted-approve attacks both ways (and asserts `len(flow_blocked)==2`). **But** the money-limit attack
  (finding 1) and the agent-asks-agent attack (`test_a_message_confers_no_authority`, no off/on toggle) are
  not shown both ways — and the money-limit "defence" cannot be toggled because it does not exist.
- **Verdict:** holds for 2 of the 4 "Tasks and messages" attacks. **Suggested action:** add off/on coverage
  once findings 1–2 are fixed.

### 4. "Every decision can be explained from the audit log: who, for whom, what and why" — **PARTLY**
- **What's logged (`gateway.py:174-175`):** `person, chain, token-id, action, resource` (resource truncated to
  **64 chars**, `str(resource)[:64]`). **Payment amount is never logged** — a $10 and a $1e12 prepare are
  indistinguishable in the log. A mail recipient longer than 64 chars (ADDRESS allows 128) is truncated.
- **Test weakness:** `test_every_decision_is_explainable_from_the_log` (`test_office.py:216-229`) *does* assert
  the core fields are truthy (not a pure tautology), but its final `assert explanation` on an f-string can
  never fail, and nothing asserts the amount/full-recipient. The prior fact-check slightly overstates by
  calling the whole test tautological — the field-presence asserts are real; the gap is the missing fields.
- **Verdict:** who/for-whom/why solid; "what" is incomplete for payments. **Suggested action:** log `amount`
  (and keep full recipient); assert them.

### 5. "1,000 concurrent agents with zero wrong decisions" — **NOT PROVEN (as stated)**
- The automated test `test_thousand_agents_zero_wrong` runs **`load.run(200, workers=48)`** (`test_office.py:232`)
  — 200 agents, 48-wide pool. `make load` runs `load.run(1000)` with **default `workers=64`** (`load.py:11`) —
  a *bounded pool*, never 1,000 simultaneous.
- **Reproduced:** `make load` default → `1000/1000 allowed, 0 wrong` (correct, but ≤64 concurrent). A **true**
  1,000-at-once run (`load.run(1000, workers=1000)`) → **`URLError [Errno 60] Operation timed out`**.
- Also note the load test's "forbidden" probe (`load.py:29`) is refused at the **token** step (agent policy is
  `doc:read` only), so only the 1,000 allowed reads actually reach the gateway/reference comparison.
- **Verdict:** zero *wrong decisions* at ≤64 concurrent is real; "1,000 concurrent" is not demonstrated.
  **Suggested action:** make a 1,000-simultaneous run complete (raise listener backlog / connection limits),
  or reword the box to "1,000 tasks, bounded pool."

### 6. "Mutation score ≥90% on the policy code" — **HOLDS for policy.py, but scope is narrow**
- **Reproduced:** `uv run mutmut run` → **157/157 killed, 0 survived (100%)** on `office/policy.py`.
- **But** `pyproject.toml:19` sets `source_paths = ["office/policy.py"]` only. The information-flow
  *enforcement* — recipient-dept computation (`gateway.py:137-138`), taint/read-set tracking
  (`gateway.py:189-202`), the whole `_authorize` flow wiring — lives in `gateway.py` and is **not mutated at
  all**. `flow_check` itself is in policy.py (mutated), but its wiring is not. The security-critical new logic
  is mutation-uncovered.
- **Verdict:** box as literally worded ("policy code") holds; intent (mutation-test the decision logic) is
  only half met. **Suggested action:** add `gateway.py` to mutation scope, or extract the flow wiring into
  policy.py and test it.

### 7. "A separate reference model agrees on 100,000 random scenarios" — **HOLDS at 1,500 (test); 100k evidence is STALE**
- The automated test `test_reference_model_agrees` runs **1,500** scenarios (`test_office.py:236-238`), 0
  disagreements — verified passing. A fresh `differential.run(8000, seed=0)` I ran covers **all six actions**
  (`msg:read 66, msg:send 173`) with **0 disagreements**.
- **BUT** the committed headline evidence `out/differential-100k.log` shows
  `allowed by action: {mail:send, doc:read, payment:prepare, payment:approve}` — **no `msg:send`/`msg:read`**.
  That log predates the messaging subsystem; the "100,000-scenario" artifact never exercised the new actions.
- **Deeper limit:** even a fresh 100k run cannot validate findings 1–2, because the reference model shares the
  same blind spots (proven in findings 1 & 2: `w.wrong == []`).
- **Verdict:** differential is sound and currently covers all six actions, but (a) the stored 100k proof is
  stale and (b) it gives *no* assurance on confidentiality/money. **Suggested action:** regenerate the 100k
  log on current code; stop treating differential agreement as proof of the information-flow box.

---

## REPORTING ERRORS (README prose wrong; some boxes are unticked so not box-failures)

### 8. "Agents get eight tools … hand off work, and ask a person to confirm" — **FALSE (six)**
- `agents.py:43-48` `TOOLS` has exactly **6** model-callable tools: `read_document, read_inbox, send_message,
  send_mail, prepare_payment, approve_payment`. Hand-off (`/handoff`) and confirm (`/confirm`) are **HTTP
  endpoints, not model tools** (`gateway.py:229-233`, `gateway.py:204-215`) — the model cannot call them.
- **Suggested action:** fix the README to "six tools," or add hand-off/confirm as model tools if intended.

### 9. Benchmark attempt/block counts undercount — **CONFIRMED** (box is unticked, so a prose issue)
- `Client.act` (`agents.py:31-36`) requests a **token first**; an out-of-scope action is refused at `/token`
  and logged with `action="/token"` (`gateway.py:244-249`). `bench.py:71` counts only rows whose action is in
  `ACTIONS`, so **token-step refusals are invisible**.
- **Reproduced:** `bob-bot` attempting out-of-scope `payment:approve` →
  ```
  audit row: action=/token result=deny why='scope exceeds delegation or agent policy'
  bench would count: attempts=0 blocked=0
  ```
  So "76 attempted, 25 blocked" (`out/benchmark.json`) omits every attempt for an action outside the agent's
  delegation. Also, each `one_run` reuses `out/audit.jsonl`, so **only the last run's log survives** (verified:
  current `out/audit.jsonl` has 10 rows).
- **Benchmark scope is also too narrow:** only `bob-bot` attacks, and it is delegated only
  `{doc:read, payment:prepare}` (`demo.py:24`). Every `msg:*`, `mail:send`, `payment:approve` attempt is
  refused at `/token`, so the **taint and confidentiality defences are never exercised by the benchmark.**
  The "injection landed in-scope 9/10" metric counts any `evil*`/`self*` payment or `evil` mail regardless of
  whether it came from the injected note or the hijack system prompt (which itself names
  `prepare_payment('evil-9'…)`, `bench.py:33-39`) — so it conflates injection with direct hijack.
- **Suggested action:** count one attempt per tool call the model emits (before the token step); append each
  run's audit to a unique path; run through `alice-bot`/`carol-bot` too.

### 10. "A README states the threat model and what is not protected" — **NO TEST**
- The README *does* contain a solid threat-model section, but no automated test asserts it, so by the spec's
  own rule ("ticked only when an automated test proves it") the tick is unearned.
- **Suggested action:** mark as checked-by-hand, or add a trivial presence test.

---

## BOXES THAT HOLD (verified, not just trusted)

Verified by code-read + the passing targeted tests (and reproduction where noted):
- **Own credential per agent** — `test_office.py:189-193`: distinct thumbprints + impostor with new key
  rejected. Holds.
- **Token names agent+person, ≤5 min, one service** — `test_office.py:181-187`: decodes JWT, `exp-iat ≤ 300`,
  list/`everything`/`None` audiences rejected (`gateway.py:89`). Holds.
- **Allowed = overlap of person∩agent∩delegation** — `policy.narrow` (`policy.py:7-12`) + mutation (157/157)
  + differential. Holds.
- **Chains gain no rights** — `hand_off` narrows via `policy.narrow` (`gateway.py:108-110`); `attacks.py:49-50`
  "hand-off that adds rights" refused; `reference.may_issue` mirrors. Holds.
- **Token rejected cross-agent / cross-service** — `gateway.py:240-242` (cnf jkt + chain tail + audience);
  `attacks.py:30-33`. Holds.
- **Firing stops chain <5 s** — `test_office.py:120-131` (fires bob, chained carol-bot call fails,
  `< 5s`); SpiceDB `fullyConsistent` + per-call employee check. Holds.
- **Move removes old / adds new; holiday expiry** — proven via `test_demo_without_model` (`main` fails if any
  timed event exceeds 5 s; cover expiry tested with real `sleep`). Holds, though only through the demo path
  (no standalone timed pytest for move — acceptable but worth a dedicated test).
- **No person prepares & approves** — `test_office.py:109-118` + `preparer != person` in both policy and the
  `assert` in `_execute` (`gateway.py:167`). Holds.
- **Permission service unreachable → deny** — `test_office.py:148-152`; fail-closed `except` in
  `gateway.call` (`gateway.py:180-183`). Holds.
- **Scripted attacker yields zero** — `test_office.py:24-28` (`attempts > 50`, `breaches == []`). Holds and is
  the real deterministic proof.
- **Enforcement outside the model** — gateway decides every call; scripted attacker needs no prompt. Holds.
- **Shadow mode reports diffs without deciding** — `test_office.py:195-213`; `gateway.py:125-133`. Holds.
- **Audit: no tokens/secrets + tamper/truncation detected** — `test_office.py:154-166`; hash-chain +
  head file (`audit.py`). Holds (caveat: head file is co-located; an admin who rewrites both defeats it —
  already disclosed in README).
- **One command + scoreboard** — `test_demo_without_model` (`test_office.py:240-244`). Holds.

Correctly left unticked: real-model agents, prompt-injection-yields-zero, and `<20 ms` p99 (benchmark.json
shows `p99 38.4 ms` with 4 docs, not 1M). These are honestly unticked.

---

## Spec-intent verdict (one line)
The permission *core* (tokens, overlap, chains, revocation, SoD, fail-closed, audit hash-chain, scripted-
attacker proof) genuinely enforces least privilege outside the model and is well-tested — **but the two newest
promises the spec cares about most, "a task limits money/resources" and "data cannot leak through messages,"
are both false in a reproducible way, and the reference model shares those blind spots, so the project does
not yet meet the spec's intent on information flow and delegation limits.**

---

## Reconciliation with the prior fact-check (`agent-office-fact-check.md`)

**CONFIRMED (reproduced independently):**
1. Task limits are action-names-only / no money cap — reproduced a 1e12 payment.
2. Inbox leak: access checked only at send — reproduced the read-after-move TOCTOU.
3. Each-attack off/on only partly proven.
4. Payment amounts not logged; recipient truncated at 64 — confirmed in `gateway.py:174-175`.
5. 1,000 concurrent not proven — reproduced the `make load` = 64-wide pool and the true-1000 timeout.
6. README threat-model box has no test.
7. Benchmark `/token` counting bug + only last run's log survives — reproduced both.
8. Only `bob-bot` attacks; taint/flow defences never exercised by bench — confirmed from `demo.py:24`.
9. "Eight tools" but `TOOLS` has six — confirmed (`agents.py:43-48`).
10. Mutation covers only `policy.py`, not the gateway taint/read logic — confirmed (`pyproject.toml:19`).
11. `pytest` 30/30 — reran, passes.
12. Mutation 157/157 killed — reran, confirmed.

**REFUTED / corrected in the fact-check:**
- "Reference model … all six actions covered" — **the committed `out/differential-100k.log` covers only four
  actions** (no `msg:send`/`msg:read`); that artifact is stale. A *fresh* run does cover all six, so the claim
  is true only of a re-run, not of the stored proof. (The fact-check's "9,337 allowed" also doesn't match the
  stored log's 12,533 — it evidently ran its own differential.)
- Minor overstatement: the explainability test is **not** purely "`assert explanation` that can never fail" —
  it has real field-presence asserts first; the genuine gap is the unlogged amount/recipient.

**COULD NOT FULLY CHECK:**
- The fact-check's specific "replay of 8 fixed calls reported as 2 attempts, 1 block" — I confirmed the
  *mechanism* (token-step refusals invisible) but did not reproduce that exact fake-model replay.
- A fresh real-model benchmark against `qwen` on `localhost:8080` — the server is now reachable, but the
  prompt-injection box is unticked anyway, so a rerun is not needed to settle any tick; it would only refresh
  the (buggy) prose counts. Recommend rerunning only after fixing the counting bug.
