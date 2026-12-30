// Headless checks of the shipped viewer JS (office/animation.py TEMPLATE).
// Proves the spec's "done when" items that live in the browser code, without a browser.
// Usage: node tests/replay_check.cjs path/to/audit.jsonl
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

function loadViewer() {
  const py = fs.readFileSync(path.join(__dirname, "..", "office", "animation.py"), "utf8");
  const tpl = py.split('TEMPLATE = r"""')[1].split('\n"""')[0];
  let js = tpl.split("<script>")[1].split("</script>")[0];
  js = js.replace("__RAWLINES__", "[]"); // EMBEDDED unused in headless mode
  const module = { exports: {} };
  // document / requestAnimationFrame are left undefined; the template guards every use with typeof.
  new Function("module", "exports", "TextEncoder", "crypto", js)(module, module.exports, TextEncoder, crypto);
  return module.exports;
}

const shaNode = (line) => crypto.createHash("sha256").update(Buffer.from(line, "utf8")).digest("hex");
const V = loadViewer();
const ACTIONS = new Set(["doc:read", "mail:send", "payment:prepare", "payment:approve", "msg:send", "msg:read"]);

// ---- independent naive reference for persistent state (O(N) fold) ----
function naiveState(rows, clock) {
  const s = { zone: {}, present: {}, cover: {}, wait: {}, pile: {}, flowOn: true };
  const startT = (i) => i * V.SLOT, DUR = V.DUR;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i], a = r.action, d = (r.detail && typeof r.detail === "object") ? r.detail : {};
    const et = a === "event:approval_request" ? startT(i) : a === "/confirm" ? startT(i) + DUR * 0.5 : startT(i) + DUR;
    if (et > clock) continue;
    if (a === "event:hire") { s.present[r.person] = 1; if (d.dept) s.zone[r.person] = String(d.dept); }
    else if (a === "event:fire") delete s.present[r.person];
    else if (a === "event:move") { if (d.dept) s.zone[r.person] = String(d.dept); }
    else if (a === "event:cover") s.cover[r.person] = d.until || 1;
    else if (a === "event:flow") s.flowOn = d.enabled !== false;
    else if (a === "event:approval_request") s.wait[(r.person || "") + "|" + String(r.resource)] = 1;
    else if (a === "/confirm" && r.result === "allow") delete s.wait[(r.person || "") + "|" + String(r.resource)];
    else if (a === "event:mail") { const k = (r.person && s.present[r.person]) ? "desk:" + r.person : "inbox"; s.pile[k] = (s.pile[k] || 0) + 1; }
    else if (a === "event:invoice") s.pile.inbox = (s.pile.inbox || 0) + 1;
  }
  return s;
}
const canon = (o) => JSON.stringify(o, Object.keys(o).sort());
function stateEq(a, b) { return canon(a.zone) === canon(b.zone) && canon(a.present) === canon(b.present) &&
  canon(a.cover) === canon(b.cover) && canon(a.wait) === canon(b.wait) && canon(a.pile) === canon(b.pile) && a.flowOn === b.flowOn; }

function fail(msg) { console.error("FAIL: " + msg); process.exit(1); }

(async () => {
  const src = process.argv[2];
  const lines = fs.readFileSync(src, "utf8").split("\n").filter((x) => x.trim());
  const rows = lines.map((l) => JSON.parse(l));
  V.init(lines);

  // 1) every log row appears exactly once, in order
  const seqs = V.seqList();
  if (seqs.length !== lines.length) fail("schedule length != row count");
  for (let i = 0; i < seqs.length; i++) if (seqs[i] !== i + 1) fail("seq out of order at index " + i + ": " + seqs[i]);

  // 2) allowed/blocked counts at the end equal a plain Python-style count over the same log
  const expAllow = rows.filter((r) => ACTIONS.has(r.action) && r.result === "allow").length;
  const expDeny = rows.filter((r) => ACTIONS.has(r.action) && r.result === "deny").length;
  const c = V.countsAt(V.total + 1);
  if (c.allowed !== expAllow) fail("allowed " + c.allowed + " != " + expAllow);
  if (c.blocked !== expDeny) fail("blocked " + c.blocked + " != " + expDeny);

  // 3) scrubbing == playing: snapshot/bounded-replay must equal the naive O(N) fold at every sampled clock
  const samples = 60;
  for (let k = 0; k <= samples; k++) {
    const clock = (V.total + V.DUR) * (k / samples);
    if (!stateEq(V.officeState(clock), naiveState(rows, clock))) fail("state mismatch (seek != play) at clock " + clock.toFixed(2));
  }
  // and that going backward gives the same scene as arriving forward
  for (const clock of [V.total * 0.73, V.total * 0.21, V.total * 0.73]) {
    if (!stateEq(V.officeState(clock), naiveState(rows, clock))) fail("backward-seek mismatch at " + clock.toFixed(2));
  }

  // 4) integrity: real log verifies; editing one row breaks it
  const ok = await V.verifyChain(lines, shaNode);
  if (!ok.ok) fail("real log should verify, got brokenAt=" + ok.brokenAt);
  const tampered = lines.slice();
  const mid = Math.floor(tampered.length / 2);
  // every row carries `"result": "<value>"` (note audit.py's space after the colon); flip one byte of it
  const before = tampered[mid];
  tampered[mid] = before.replace('"result": "', '"result": "x');
  if (tampered[mid] === before) fail("could not tamper a row (no result field?)");
  const bad = await V.verifyChain(tampered, shaNode);
  if (bad.ok) fail("tampered log must NOT verify");

  // and our JS hashing matches Python's sha256(json.dumps(row, sort_keys=True)) byte-for-byte:
  // we hash the exact raw line, so a round-trip of the first line must chain to row 2's prev.
  if (rows.length >= 2 && shaNode(lines[0]) !== rows[1].prev) fail("JS line hash does not match the stored prev of row 2");

  console.log(JSON.stringify({ n: lines.length, allowed: c.allowed, blocked: c.blocked, events: c.events, integrity: ok.ok }));
})();
