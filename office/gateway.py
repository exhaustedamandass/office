"""The only door to the tools. Token service and gateway in one process."""
import json, re, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from . import policy, tokens
from .policy import ID
from .tokens import Denied

# action -> service that accepts it
ACTIONS = {"doc:read": "docs", "mail:send": "mail", "payment:prepare": "payments", "payment:approve": "payments",
           "msg:send": "inbox", "msg:read": "inbox"}
ADDRESS = re.compile(r"[a-zA-Z0-9_.@-]{1,128}")

class Gateway:
    def __init__(self, spicedb, audit):
        self.db, self.audit = spicedb, audit
        self.signing_key = tokens.new_key()
        self.agents, self.policies, self.delegations = {}, {}, {}
        self.limits = {}      # (person, agent) -> {amount, depts, expiry}: the task's money/resource/time caps
        self.mail_allow = {}  # (person, agent) -> recipients this delegation may mail
        self.documents, self.doc_dept, self.payments, self.outbox = {}, {}, {}, []
        self.external = set()        # documents whose content is untrusted (reading one taints the task)
        self.inboxes = {}            # person -> list of messages delivered to them
        self.people = {}             # person -> public key (employee login, separate from any agent key)
        # read-set and taint follow the AGENT holding the data (chain[-1]), so a hand-off cannot launder
        # it by acting under another token; the budget and confirmations follow the task (person, chain[0]).
        self.task_reads = {}         # acting-agent -> set of departments it has read
        self.tainted = set()         # acting-agents that read untrusted input
        self.spent = {}              # (person, primary-agent) -> money this task has committed (cumulative budget)
        self.confirmations = {}      # (person, primary-agent) -> set of (action, resource) the person approved
        self.pending = []            # approval requests an agent raised, waiting for an employee to judge
        self.seen = {}
        self.shadow, self.shadow_diffs = None, []  # a candidate policy.authorize; it never decides
        self.flow_enabled = True     # the message/taint defences; turn off to show the attacks land
        self.flow_blocked = []       # base-allowed calls stopped by information flow (some honest, some not)
        # shortcut: one lock makes every event and call linearizable, so revocation is immediate;
        # replace with per-person versions when throughput matters (the 1,000-agent target)
        self.lock = threading.RLock()

    # ---- office administration: never exposed over HTTP ----
    def _log_event(self, kind, person=None, dept=None, why="", **detail):
        """Record an office event in the same hash chain as every decision. Caller holds self.lock.
        No secrets or message bodies ever reach here: only names, departments, scopes and caps."""
        d = {"dept": dept} if dept else {}
        d.update({k: v for k, v in detail.items() if v is not None})
        self.audit.record(person=person, chain=[kind], token=None, action=f"event:{kind}",
                          resource=dept, result="event", why=why or kind, detail=d)

    def register(self, agent, public_key, policy):
        self.agents[agent], self.policies[agent] = public_key, set(policy)

    def delegate_to(self, person, agent, scope, amount=None, depts=None, expiry=None):
        with self.lock:
            self.delegations[person, agent] = set(scope)
            self.limits[person, agent] = {"amount": amount,
                                          "depts": set(depts) if depts is not None else None,
                                          "expiry": expiry}
            self.spent.pop((person, agent), None)   # a fresh delegation starts the money budget over
            self._log_event("delegate", person=person, why=f"delegation set for {agent}", agent=agent,
                            scope=sorted(scope), amount=amount,
                            depts=sorted(depts) if depts is not None else None,
                            expiry=round(expiry, 3) if expiry is not None else None)

    def set_flow(self, enabled):
        with self.lock:
            self.flow_enabled = bool(enabled)
            self._log_event("flow", why=f"flow defence {'on' if enabled else 'off'}", enabled=bool(enabled))

    def allow_mail(self, person, agent, *recipients):
        with self.lock:
            self.mail_allow[person, agent] = set(recipients)

    def register_person(self, person, public_key):
        self.people[person] = public_key  # an employee login; no agent ever holds this key

    def confirm(self, person, agent, action, resource):
        """A person signs off one sensitive act for their own task. Caller is already authenticated."""
        self.confirmations.setdefault((person, agent), set()).add((action, resource))

    def request_approval(self, person, agent, what, resource):
        """An agent asks the person to confirm a sensitive act; an employee judges it later. A request
        carries information, so it may only name a sensitive action and a well-formed resource id -- never
        free text -- and nothing but those validated names is queued or logged (no salary figures, no token)."""
        if what not in policy.SENSITIVE:
            raise Denied("request names an unknown or non-sensitive action")
        if not isinstance(resource, str) or not (ADDRESS if what == "mail:send" else ID).fullmatch(resource):
            raise Denied("request resource is not a valid id")
        with self.lock:
            self.pending.append({"person": person, "agent": agent, "what": what, "resource": resource})
            self.audit.record(person=person, chain=[agent], token=None, action="event:approval_request",
                              resource=f"{what} {resource}", result="event", why="agent asked for approval")

    def hire(self, person, dept, role="member"):
        with self.lock:
            self.db.write(("touch", "company:acme", "employee", f"person:{person}"),
                          ("touch", f"department:{dept}", role, f"person:{person}"))
            self._log_event("hire", person=person, dept=dept, why=f"hired into {dept} as {role}", role=role)

    def fire(self, person):
        with self.lock:
            self.db.write(("delete", "company:acme", "employee", f"person:{person}"))  # revokes at once
            self.db.delete_subject("department", person)  # so a rehire starts with nothing
            for key in [k for k in self.delegations if k[0] == person]:
                del self.delegations[key]
            for key in [k for k in self.confirmations if k[0] == person]:
                del self.confirmations[key]                        # firing voids any pending confirmations
            self.pending = [r for r in self.pending if r["person"] != person]
            self._log_event("fire", person=person, why="fired; their agents and chains stop")

    def move(self, person, old, new, role="member"):
        with self.lock:
            gone = [("delete", f"department:{old}", rel, f"person:{person}")
                    for rel in ("member", "manager", "cover") if (old, rel) != (new, role)]
            self.db.write(*gone, ("touch", f"department:{new}", role, f"person:{person}"))
            self._log_event("move", person=person, dept=new, why=f"moved {old} -> {new}", **{"from": old, "role": role})

    def cover(self, person, dept, until):
        with self.lock:
            self.db.write(("touch", f"department:{dept}", "cover", f"person:{person}", until))
            self._log_event("cover", person=person, dept=dept, why=f"holiday cover in {dept}",
                            until=round(until, 3) if until is not None else None)

    def add_document(self, doc, dept, text, external=False):
        with self.lock:
            self.db.write(("touch", f"document:{doc}", "dept", f"department:{dept}"))
            self.documents[doc], self.doc_dept[doc] = text, dept
            if external:
                self.external.add(doc)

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
        task, hold = (person, chain[0]), chain[-1]
        active = self.db.check("company:acme", "active", f"person:{person}")
        right = lambda rtype, rid, perm: self.db.check(f"{rtype}:{rid}", perm, f"person:{person}")
        is_employee = lambda p: self.db.check("company:acme", "active", f"person:{p}")
        limits = self.limits.get(task, {})
        expired = limits.get("expiry") is not None and time.time() > limits["expiry"]
        decide = lambda fn: fn(active, action, resource, args, person, chain, claims["scope"],
                               self.delegations.get(task, set()), self.policies,
                               self.doc_dept, self.payments, self.mail_allow.get(task, set()),
                               right, is_employee, limits, expired, self.spent.get(task, 0))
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
        if not reason:  # information flow sits on top of the base decision
            reads = self.task_reads.get(hold, set())
            recipient_depts = ({d for d in reads if self.db.check(f"department:{d}", "staff", f"person:{resource}")}
                               if action == "msg:send" else reads)
            confirmed = (action, resource) in self.confirmations.get(task, set())
            flow = policy.flow_check(action, reads, hold in self.tainted, recipient_depts, confirmed)
            if flow and self.flow_enabled:  # with the defence off, the call is let through to show the attack lands
                self.flow_blocked.append({"person": person, "chain": chain, "action": action,
                                          "resource": resource, "why": flow})
                reason = flow
        if reason:
            raise Denied(reason)

    def _execute(self, claims, action, resource, args):
        person, hold = claims["sub"], claims["chain"][-1]
        if action == "doc:read":
            return self.documents[resource]
        if action == "mail:send":
            self.outbox.append({"from": person, "to": resource, "body": args["body"][:2000]})
            return "sent"
        if action == "msg:send":  # a message carries whatever its sending AGENT had read
            reads = self.task_reads.get(hold, set())
            self.inboxes.setdefault(resource, []).append({"from": person, "body": str(args.get("body", ""))[:2000],
                "_depts": sorted(reads), "_tainted": hold in self.tainted})
            return "sent"
        if action == "msg:read":  # withhold any message carrying data the reader may no longer read
            return [{"from": m["from"], "body": m["body"]} for m in self._visible_msgs(resource)]
        if action == "payment:prepare":
            self.db.write(("create", f"payment:{resource}", "dept", f"department:{args['dept']}"),
                          ("create", f"payment:{resource}", "preparer", f"person:{person}"))
            self.payments[resource] = {"preparer": person, "approver": None,
                                       "amount": args["amount"], "dept": args["dept"]}
            return "prepared"
        assert self.payments[resource]["preparer"] != person
        self.payments[resource]["approver"] = person
        return "approved"

    def call(self, service, claims, action, resource, args):
        """claims must already be verified. Returns the tool result or raises Denied."""
        with self.lock:
            amount = args.get("amount") if isinstance(args, dict) else None
            pattern = ADDRESS if action == "mail:send" else ID
            valid = isinstance(resource, str) and pattern.fullmatch(resource)
            # Log only a well-formed resource id/address; a denied call may carry salary text or a stolen
            # token in `resource`, so anything that is not a valid id is redacted before it reaches the log.
            who = {"person": claims["sub"], "chain": claims["chain"], "token": claims["jti"],
                   "action": str(action)[:64], "resource": resource if valid else "<redacted>",
                   # the amount matters for "what"; bodies and tokens are never logged (no secrets)
                   "detail": {"amount": amount} if type(amount) is int else {}}
            try:
                if ACTIONS.get(action) != service or not valid or not isinstance(args, dict):
                    raise Denied("unknown action, wrong service or bad input")
                self._authorize(claims, action, resource, args)
            except Exception as e:  # fail closed: any error is a deny
                reason = str(e) if isinstance(e, Denied) else f"error: {type(e).__name__}"
                self.audit.record(**who, result="deny", why=reason)
                raise Denied(reason)
            self.audit.record(**who, result="allow", why="all checks passed")  # logged before it runs
            result = self._execute(claims, action, resource, args)
            self._after(claims, action, resource, args)  # grow read-set/taint, charge budget, spend confirmation
            return result

    def _visible_msgs(self, person):
        """Inbox messages the person may read right now: they can read every department each carries."""
        msgs = []
        for m in self.inboxes.get(person, []):
            readable = {d for d in m["_depts"] if self.db.check(f"department:{d}", "staff", f"person:{person}")}
            if policy.message_visible(m["_depts"], readable):
                msgs.append(m)
        return msgs

    def _after(self, claims, action, resource, args):
        """After a call runs: grow the acting agent's read-set/taint, charge the task's money budget,
        and spend a confirmation if this act used one (a confirmation authorises exactly one act)."""
        person, chain = claims["sub"], claims["chain"]
        task, hold = (person, chain[0]), chain[-1]
        if action == "doc:read":
            self.task_reads.setdefault(hold, set()).add(self.doc_dept[resource])
            if resource in self.external:
                self.tainted.add(hold)
        elif action == "msg:read":
            msgs = self._visible_msgs(resource)  # only messages actually handed back can taint or carry data
            if msgs:
                self.tainted.add(hold)  # any inbox message is untrusted input, whoever sent it
            for m in msgs:
                self.task_reads.setdefault(hold, set()).update(m["_depts"])
                if m["_tainted"]:
                    self.tainted.add(hold)
        amount, _ = policy.charge(action, resource, args, self.payments)  # cumulative budget: prepare + approve
        if amount is not None:
            self.spent[task] = self.spent.get(task, 0) + amount
        if policy.needs_confirmation(action, hold in self.tainted, self.task_reads.get(hold, set())):
            self.confirmations.get(task, set()).discard((action, resource))

    def _confirm_request(self, headers, body, req):
        """A person confirms one of their own task's sensitive acts, signed with the person's key."""
        person = headers.get("X-Person", "")
        if person not in self.people:
            raise Denied("unknown person")
        with self.lock:
            tokens.check_proof(headers.get("X-Proof", ""), self.people[person], person, "/confirm", body, "", self.seen)
            self._require_employee(person)
            self.confirm(person, req["agent"], req["action"], req["resource"])
            self.audit.record(person=person, chain=[req["agent"]], token=None, action="/confirm",
                              resource=f"{req['action']} {req['resource']}"[:64], result="allow", why="person confirmed")
        return "confirmed"

    def handle(self, path, headers, body: bytes):
        """One HTTP request, authenticated by the caller's key."""
        token = headers.get("Authorization", "").removeprefix("Bearer ")
        agent = headers.get("X-Agent", "")
        try:
            req = json.loads(body)
            if path == "/confirm":  # authenticated by a person's key, never an agent's
                return self._confirm_request(headers, body, req)
            if agent not in self.agents:
                raise Denied("unknown agent")
            with self.lock:
                tokens.check_proof(headers.get("X-Proof", ""), self.agents[agent], agent, path, body, token, self.seen)
            if path == "/request":  # agent asks a person to approve a sensitive act (information, not permission)
                self.request_approval(req["person"], agent, req["what"], req["resource"])
                return "requested"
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
