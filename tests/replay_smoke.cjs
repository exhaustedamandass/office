// Headless draw smoke: mount a mock canvas/DOM and PLAY a whole log through the viewer's real
// draw path (drawScene/drawActive/drawTimeline/refreshHUD) to catch any runtime error in rendering.
// Usage: node tests/replay_smoke.cjs path/to/log.jsonl
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ctx = new Proxy({ font: "", fillStyle: "", globalAlpha: 1 }, {
  get: (t, k) => (k in t ? t[k] : () => {}), set: (t, k, v) => { t[k] = v; return true; },
});
function el() {
  const node = {
    textContent: "", className: "", value: "0", id: "", width: 640, height: 18, style: {}, files: [],
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    getContext: () => ctx, getBoundingClientRect: () => ({ left: 0, width: 640 }), appendChild() {},
    set onclick(f) { this._click = f; }, get onclick() { return this._click; },
    set oninput(f) { this._input = f; }, get oninput() { return this._input; },
    set onchange(f) { this._change = f; }, get onchange() { return this._change; },
  };
  return node;
}
const els = {};
const document = { getElementById: (id) => (els[id] = els[id] || el()), createElement: () => el() };
let pending = null;
const requestAnimationFrame = (cb) => { pending = cb; };

function loadAndRun(lines) {
  const py = fs.readFileSync(path.join(__dirname, "..", "office", "animation.py"), "utf8");
  const tpl = py.split('TEMPLATE = r"""')[1].split('\n"""')[0];
  const js = tpl.split("<script>")[1].split("</script>")[0].replace("__RAWLINES__", JSON.stringify(lines));
  const module = { exports: {} };
  new Function("module", "document", "requestAnimationFrame", "crypto", "TextEncoder", "FileReader", js)(
    module, document, requestAnimationFrame, crypto, TextEncoder, class {});
  // the script registered load(EMBEDDED) + requestAnimationFrame(loop). Start playing and tick through.
  const play = els["play"]; if (play && play._click) play._click();     // play
  const total = module.exports.total;
  let ts = 0;
  for (let i = 0; i < 400 && pending; i++) {                            // advance ~ one row per tick, past the end
    const cb = pending; pending = null; ts += 900; cb(ts);
    if (ts / 1000 > total + 5) break;
  }
  // also click the timeline and a couple of seeks to exercise selectRow + inspector rendering
  const tl = els["tl"]; if (tl && tl._click) tl._click({ clientX: 120 });
  const sc = els["scrub"]; if (sc && sc._input) { sc._input({ target: { value: 3000 } }); if (pending) { const cb = pending; pending = null; cb(ts += 16); } }
  return module.exports;
}

(async () => {
  const src = process.argv[2];
  const lines = fs.readFileSync(src, "utf8").split("\n").filter((x) => x.trim());
  let V;
  try { V = loadAndRun(lines); }
  catch (e) { console.error("FAIL: draw path threw: " + (e && e.stack || e)); process.exit(1); }
  await new Promise((r) => setTimeout(r, 50));                 // let the async SHA-256 badge resolve
  const badge = (els["badge"] && els["badge"].textContent) || "";
  if (!/verifies/.test(badge)) { console.error("FAIL: integrity badge did not turn green: " + badge); process.exit(1); }
  console.log(JSON.stringify({ ok: true, rows: V.N, badge }));
})();
