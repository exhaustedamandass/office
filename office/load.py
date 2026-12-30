"""Many concurrent scripted agents. Every decision is compared with the reference model; the box is
ticked only if none disagrees. BOTH calls per session reach the gateway (the forbidden one is denied
*at the tool*, not at the token step), so all 2*n decisions are compared. No model here: this measures
the gateway, not an LLM. With workers == n_agents this is a genuine all-at-once run."""
import concurrent.futures as cf
import resource, sys, time
from http.server import ThreadingHTTPServer
from .agents import Client
from .gateway import serve
from .spicedb import SpiceDB, ROOT
from .world import World

def _raise_fd_limit(target):
    """Let one host hold many concurrent sockets: raise the open-file soft limit toward the hard one."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = min(hard, max(soft, target))
    if want > soft:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
        except (ValueError, OSError):
            pass
    return resource.getrlimit(resource.RLIMIT_NOFILE)[0]

def run(n_agents=1000, workers=64):
    _raise_fd_limit(4 * n_agents + 256)
    ThreadingHTTPServer.request_queue_size = max(128, workers)  # listen backlog for a burst of connections
    ThreadingHTTPServer.daemon_threads = True
    db = SpiceDB()
    try:
        w = World(db, ROOT / "out/load-audit.jsonl")
        server = serve(w.gw)
        base = f"http://127.0.0.1:{server.server_port}"
        w.document("shared", "fin", "ok")
        for i in range(n_agents):  # one person and one agent per seat; each may read, none may mail out
            name = f"agent{i}"
            w.agent(name, ["doc:read", "mail:send"])
            w.hire(f"p{i}", "fin")
            w.delegate(f"p{i}", name, ["doc:read", "mail:send"])  # mail is delegated, but no recipient is allowed

        def session(i):
            c = Client(base, f"agent{i}", w.keys[f"agent{i}"])
            t0 = time.monotonic()
            allowed = c.act(f"p{i}", "doc:read", "shared")[0]                       # should pass
            latency = time.monotonic() - t0
            # reaches the gateway tool and is denied there (recipient not allowed), so it IS compared
            forbidden = c.act(f"p{i}", "mail:send", "x@e.test", {"body": "y"})[0]   # should fail at the tool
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
        kind = "all at once" if workers >= n_agents else f"{workers} at a time"
        print(f"{n_agents} agents, {kind}: {allowed}/{n_agents} allowed, "
              f"{wrong} wrong, {w.decisions} decisions checked (both calls per session)")
        print(f"  {2 * n_agents} calls in {wall:.1f}s = {2 * n_agents / wall:.0f}/s, "
              f"read p99 {p99:.0f} ms (memory datastore, global lock; not the 1M-resource target)")
        return wrong
    finally:
        db.stop()

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    sys.exit(1 if run(n, workers=n) else 0)   # workers == n: a genuine all-at-once run
