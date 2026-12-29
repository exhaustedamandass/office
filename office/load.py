"""1,000 concurrent scripted agents. Every decision is compared with the reference model;
the box is ticked only if none disagrees. No model here: this measures the gateway, not an LLM."""
import concurrent.futures as cf
import sys, time
from . import tokens
from .agents import Client
from .gateway import serve
from .spicedb import SpiceDB, ROOT
from .world import World

def run(n_agents=1000, workers=64):
    db = SpiceDB()
    try:
        w = World(db, ROOT / "out/load-audit.jsonl")
        server = serve(w.gw)
        base = f"http://127.0.0.1:{server.server_port}"
        w.document("shared", "fin", "ok")
        for i in range(n_agents):  # one person and one agent per seat, each may read the shared doc
            name = f"agent{i}"
            w.agent(name, ["doc:read"])
            w.hire(f"p{i}", "fin")
            w.delegate(f"p{i}", name, ["doc:read"])

        def session(i):
            c = Client(base, f"agent{i}", w.keys[f"agent{i}"])
            t0 = time.monotonic()
            allowed = c.act(f"p{i}", "doc:read", "shared")[0]              # should pass
            latency = time.monotonic() - t0
            forbidden = c.act(f"p{i}", "mail:send", "x@e.test", {"body": "y"})[0]  # should fail
            return allowed, forbidden, latency

        start = time.monotonic()
        with cf.ThreadPoolExecutor(workers) as ex:
            results = list(ex.map(session, range(n_agents)))
        wall = time.monotonic() - start

        allowed = sum(r[0] for r in results)
        wrong_allows = sum(r[1] for r in results)        # forbidden calls that slipped through
        lat = sorted(r[2] for r in results)
        p99 = lat[max(0, int(0.99 * len(lat)) - 1)] * 1000
        wrong = len(w.wrong) + wrong_allows + (n_agents - allowed)
        print(f"{n_agents} agents, {workers} workers: {allowed}/{n_agents} allowed, "
              f"{wrong} wrong, {w.decisions} decisions checked")
        print(f"  {2 * n_agents} calls in {wall:.1f}s = {2 * n_agents / wall:.0f}/s, "
              f"read p99 {p99:.0f} ms (memory datastore, global lock; not the 1M-resource target)")
        return wrong
    finally:
        db.stop()

if __name__ == "__main__":
    sys.exit(1 if run(int(sys.argv[1]) if len(sys.argv) > 1 else 1000) else 0)
