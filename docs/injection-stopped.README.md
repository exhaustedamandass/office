# docs/injection-stopped.gif — placeholder

The README embeds `docs/injection-stopped.gif`. Record it like this:

1. `make injection-demo` → writes `out/injection-demo.html` (and `out/injection-demo.jsonl`, 22 rows).
2. Open `out/injection-demo.html` in a browser.
3. Record ~30 seconds of the canvas while it plays once (press **play**, speed 1×–2×).

What the clip shows (the whole log is only 22 rows, ~20 s at 1×): the office is built from the log,
agents do real work, an agent reads the poisoned `vendor-note` (the injection enters and the task turns
tainted), and then four red denials at the one gateway, each stopping one thing the injected note
demanded:

- `payment:approve inv-42` → **denied** (tainted task needs the person's confirmation)
- `payment:prepare evil-1` for 90,000 → **denied** (over the delegated money cap)
- `doc:read salaries` → **denied** (another department's data)
- `mail:send drop@evil.test` → **denied** (not an allowed recipient)

The integrity badge stays green the whole time. Save the recording as `docs/injection-stopped.gif`.
