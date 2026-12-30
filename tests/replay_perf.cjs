// Perf smoke test: a 10,000-row log must seek/play without stutter.
// Builds a genuine hash-chained 10k log (same sha256 chain as audit.py), then times the
// per-frame hot path the viewer runs every requestAnimationFrame: officeState + countsAt + activeRows.
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

function loadViewer() {
  const py = fs.readFileSync(path.join(__dirname, "..", "office", "animation.py"), "utf8");
  const tpl = py.split('TEMPLATE = r"""')[1].split('\n"""')[0];
  let js = tpl.split("<script>")[1].split("</script>")[0].replace("__RAWLINES__", "[]");
  const module = { exports: {} };
  new Function("module", "exports", "TextEncoder", "crypto", js)(module, module.exports, TextEncoder, crypto);
  return module.exports;
}
const sha = (line) => crypto.createHash("sha256").update(Buffer.from(line, "utf8")).digest("hex");

function makeLog(n) {
  const people = ["alice", "bob", "carol", "dan", "erin"], depts = ["finance", "hr", "ops"];
  const agents = { alice: "alice-bot", bob: "bob-bot", carol: "carol-bot", dan: "dan-bot", erin: "erin-bot" };
  const acts = ["doc:read", "payment:prepare", "payment:approve", "msg:send", "msg:read", "mail:send"];
  const lines = []; let prev = "0".repeat(64), seq = 0;
  const push = (o) => { const row = { seq: ++seq, ts: 1700000000 + seq * 0.01, ...o, prev }; const line = JSON.stringify(row); lines.push(line); prev = sha(line); };
  people.forEach((p, i) => push({ person: p, chain: ["hire"], token: null, action: "event:hire", resource: depts[i % 3], result: "event", why: "hired", detail: { dept: depts[i % 3], role: "member" } }));
  people.forEach((p) => push({ person: p, chain: ["delegate"], token: null, action: "event:delegate", resource: null, result: "event", why: "deleg", detail: { agent: agents[p], scope: ["doc:read", "payment:prepare"], amount: 5000 } }));
  let r = 1;
  while (lines.length < n) {
    const p = people[r % 5], a = acts[r % acts.length], res = a === "msg:send" ? people[(r + 1) % 5] : a.startsWith("doc") ? "doc" + (r % 7) : a === "mail:send" ? "team@acme.test" : "pay" + (r % 50);
    const allow = (r % 4) !== 0;
    push({ person: p, chain: [agents[p]], token: "t" + r, action: a, resource: res, result: allow ? "allow" : "deny", why: allow ? "all checks passed" : "scope exceeds delegation", detail: a.startsWith("payment") ? { amount: 100 + (r % 900) } : {} });
    if (r % 200 === 0) push({ person: p, chain: ["move"], token: null, action: "event:move", resource: depts[r % 3], result: "event", why: "reorg", detail: { dept: depts[r % 3], from: depts[(r + 1) % 3] } });
    if (r % 350 === 0) push({ chain: ["flow"], person: null, token: null, action: "event:flow", resource: null, result: "event", why: "toggle", detail: { enabled: (r % 700) !== 0 } });
    if (r % 500 === 0) push({ person: p, chain: ["fire"], token: null, action: "event:fire", resource: null, result: "event", why: "fired" });
    r++;
  }
  return lines.slice(0, n);
}

(async () => {
  const V = loadViewer();
  const lines = makeLog(10000);
  V.init(lines);
  if (V.N !== 10000) { console.error("FAIL: expected 10000 rows, got " + V.N); process.exit(1); }

  const frames = 3000;
  const clocks = [];
  for (let k = 0; k < frames; k++) clocks.push(Math.random() * (V.total + V.DUR)); // random seeks = worst case for a scrubber
  const t0 = process.hrtime.bigint();
  for (const clock of clocks) { V.officeState(clock); V.countsAt(clock); V.activeRows(clock); }
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  const perFrame = ms / frames;

  const ok = await V.verifyChain(lines, sha); // bonus: the synthetic 10k chain also verifies
  const budget = 4.0; // ms/frame; 60fps has a 16.7ms budget, so this leaves huge headroom
  console.log(JSON.stringify({ rows: V.N, frames, totalMs: +ms.toFixed(1), perFrameMs: +perFrame.toFixed(4), integrity: ok.ok }));
  if (perFrame > budget) { console.error("FAIL: " + perFrame.toFixed(3) + " ms/frame exceeds " + budget + " ms budget"); process.exit(1); }
  if (!ok.ok) { console.error("FAIL: synthetic 10k chain should verify"); process.exit(1); }
})();
