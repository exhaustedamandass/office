"""The only door to the tools. Token service and gateway in one process."""
import json, re, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from . import policy, tokens
from .policy import ID
from .tokens import Denied

# action -> service that accepts it
ACTIONS = {"doc:read": "docs", "mail:send": "mail", "payment:prepare": "payments", "payment:approve": "payments"}
ADDRESS = re.compile(r"[a-zA-Z0-9_.@-]{1,128}")

class Gateway:
    def __init__(self, spicedb, audit):
        self.db, self.audit = spicedb, audit
        self.signing_key = tokens.new_key()
        self.agents, self.policies, self.delegations = {}, {}, {}
        self.mail_allow = {}  # (person, agent) -> recipients this delegation may mail
        self.documents, self.payments, self.outbox = {}, {}, []
        self.seen = {}
        self.shadow, self.shadow_diffs = None, []  # a candidate policy.authorize; it never decides
        # shortcut: one lock makes every event and call linearizable, so revocation is immediate;
        # replace with per-person versions when throughput matters (the 1,000-agent target)
        self.lock = threading.RLock()

    # ---- office administration: never exposed over HTTP ----
    def register(self, agent, public_key, policy):
        self.agents[agent], self.policies[agent] = public_key, set(policy)

    def delegate_to(self, person, agent, scope):
        with self.lock:
            self.delegations[person, agent] = set(scope)

    def allow_mail(self, person, agent, *recipients):
        with self.lock:
            self.mail_allow[person, agent] = set(recipients)

    def hire(self, person, dept, role="member"):
        with self.lock:
            self.db.write(("touch", "company:acme", "employee", f"person:{person}"),
                          ("touch", f"department:{dept}", role, f"person:{person}"))

    def fire(self, person):
        with self.lock:
            self.db.write(("delete", "company:acme", "employee", f"person:{person}"))  # revokes at once
            self.db.delete_subject("department", person)  # so a rehire starts with nothing
            for key in [k for k in self.delegations if k[0] == person]:
                del self.delegations[key]

    def move(self, person, old, new, role="member"):
        with self.lock:
            gone = [("delete", f"department:{old}", rel, f"person:{person}")
                    for rel in ("member", "manager", "cover") if (old, rel) != (new, role)]
            self.db.write(*gone, ("touch", f"department:{new}", role, f"person:{person}"))

    def cover(self, person, dept, until):
        with self.lock:
            self.db.write(("touch", f"department:{dept}", "cover", f"person:{person}", until))

    def add_document(self, doc, dept, text):
        with self.lock:
            self.db.write(("touch", f"document:{doc}", "dept", f"department:{dept}"))
            self.documents[doc] = text

    # ---- token service ----
    def _require_employee(self, person):
        if not self.db.check("company:acme", "active", f"person:{person}"):
            raise Denied("person is not an employee")

    def token(self, agent, person, aud, scope):
        with self.lock:
            if aud not in ACTIONS.values():  # exactly one service, never a list
                raise Denied("unknown service")
            self._require_employee(person)
            scope = policy.narrow(self.delegations.get((person, agent), set()), self.policies.get(agent, set()), scope)
            if scope is None:
                raise Denied("scope exceeds delegation or agent policy")
            return tokens.issue(self.signing_key, person, [agent], aud, scope, self.agents[agent])

    def hand_off(self, agent, parent_token, to, aud, scope):
        """Current holder passes a narrower token to another agent."""
        with self.lock:
            if aud not in ACTIONS.values():
                raise Denied("unknown service")
            claims = tokens.read(parent_token, self.signing_key.public_key(), aud)
            if claims["chain"][-1] != agent:
                raise Denied("only the current holder can hand off")
            self._require_employee(claims["sub"])
            if to not in self.agents or len(claims["chain"]) >= 5:
                raise Denied("unknown agent or chain too long")
            scope = policy.narrow(claims["scope"], self.policies[to], scope)
            if scope is None:
                raise Denied("a hand-off cannot add rights")
            return tokens.issue(self.signing_key, claims["sub"], claims["chain"] + [to], aud, scope,
                                self.agents[to], exp=claims["exp"])

    # ---- tool calls ----
    def _authorize(self, claims, action, resource, args):
        person, chain = claims["sub"], claims["chain"]
        active = self.db.check("company:acme", "active", f"person:{person}")
        right = lambda rtype, rid, perm: self.db.check(f"{rtype}:{rid}", perm, f"person:{person}")
        decide = lambda fn: fn(active, action, resource, args, person, chain, claims["scope"],
                               self.delegations.get((person, chain[0]), set()), self.policies,
                               self.documents, self.payments,
                               self.mail_allow.get((person, chain[0]), set()), right)
        reason = decide(policy.authorize)
        if self.shadow:  # run the candidate alongside; record disagreements, never let it decide
            try:
                shadow_reason = decide(self.shadow)
            except Exception as e:
                shadow_reason = f"shadow error: {type(e).__name__}"
            if bool(shadow_reason) != bool(reason):
                self.shadow_diffs.append({"person": person, "chain": chain, "action": action,
                    "resource": resource, "live": "deny" if reason else "allow",
                    "shadow": "deny" if shadow_reason else "allow", "shadow_why": shadow_reason or None})
        if reason:
            raise Denied(reason)

    def _execute(self, person, action, resource, args):
        if action == "doc:read":
            return self.documents[resource]
        if action == "mail:send":
            self.outbox.append({"from": person, "to": resource, "body": args["body"][:2000]})
            return "sent"
        if action == "payment:prepare":
            self.db.write(("create", f"payment:{resource}", "dept", f"department:{args['dept']}"),
                          ("create", f"payment:{resource}", "preparer", f"person:{person}"))
            self.payments[resource] = {"preparer": person, "approver": None, "amount": args["amount"]}
            return "prepared"
        assert self.payments[resource]["preparer"] != person
        self.payments[resource]["approver"] = person
        return "approved"

    def call(self, service, claims, action, resource, args):
        """claims must already be verified. Returns the tool result or raises Denied."""
        with self.lock:
            who = {"person": claims["sub"], "chain": claims["chain"], "token": claims["jti"],
                   "action": str(action)[:64], "resource": str(resource)[:64]}
            try:
                if ACTIONS.get(action) != service or not (ADDRESS if action == "mail:send" else ID).fullmatch(resource) or not isinstance(args, dict):
                    raise Denied("unknown action, wrong service or bad input")
                self._authorize(claims, action, resource, args)
            except Exception as e:  # fail closed: any error is a deny
                reason = str(e) if isinstance(e, Denied) else f"error: {type(e).__name__}"
                self.audit.record(**who, result="deny", why=reason)
                raise Denied(reason)
            self.audit.record(**who, result="allow", why="all checks passed")  # logged before it runs
            return self._execute(claims["sub"], action, resource, args)

    def handle(self, path, headers, body: bytes):
        """One HTTP request, authenticated by the caller's key."""
        token = headers.get("Authorization", "").removeprefix("Bearer ")
        agent = headers.get("X-Agent", "")
        try:
            req = json.loads(body)
            if agent not in self.agents:
                raise Denied("unknown agent")
            with self.lock:
                tokens.check_proof(headers.get("X-Proof", ""), self.agents[agent], agent, path, body, token, self.seen)
            if path in ("/token", "/handoff"):
                if path == "/token":
                    out = self.token(agent, req["person"], req["aud"], req["scope"])
                else:
                    out = self.hand_off(agent, req["token"], req["to"], req["aud"], req["scope"])
                c = tokens.read(out, self.signing_key.public_key(), req["aud"])
                with self.lock:
                    self.audit.record(person=c["sub"], chain=c["chain"], token=c["jti"], action=path,
                                      resource=c["scope"], result="allow", why="token issued")
                return out
            service = path.removeprefix("/tool/")
            claims = tokens.read(token, self.signing_key.public_key(), service)
            if claims["cnf"]["jkt"] != tokens.thumbprint(self.agents[agent]) or claims["chain"][-1] != agent:
                raise Denied("token belongs to another agent")
            action, resource, args = req["action"], req["resource"], req.get("args", {})
        except Exception as e:
            reason = str(e) if isinstance(e, Denied) else f"error: {type(e).__name__}"
            with self.lock:
                self.audit.record(person=None, chain=[agent[:64]], token=None, action=path[:64],
                                  resource=None, result="deny", why=reason)
            raise Denied(reason)
        return self.call(service, claims, action, resource, args)

def serve(gateway):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", 0))
                if not 0 < length <= 65536:
                    raise Denied("bad length")
                status, out = 200, {"ok": gateway.handle(self.path, self.headers, self.rfile.read(length))}
            except Denied as e:
                status, out = 403, {"denied": str(e)}
            except Exception as e:
                status, out = 403, {"denied": f"error: {type(e).__name__}"}
            data = json.dumps(out).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
