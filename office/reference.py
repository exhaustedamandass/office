"""The reference model: plain sets, written from the spec. Shares no code with the engine."""
import time

class Reference:
    def __init__(self):
        self.employees, self.roles, self.covers = set(), set(), {}
        self.docs, self.payments = {}, {}          # doc -> dept; payment -> [dept, preparer, approved, amount]
        self.policies, self.grants, self.mail_allow, self.limits = {}, {}, {}, {}
        self.external, self.inboxes = set(), {}    # untrusted docs; person -> delivered messages
        # read-set and taint follow the AGENT holding the data (chain[-1]), so a hand-off cannot launder
        # it by acting under another token; the budget and confirmations follow the task (person, chain[0]).
        self.reads, self.tainted, self.confirmed, self.spent = {}, set(), {}, {}
        self.flow_enabled = True                   # mirrors the gateway's information-flow toggle

    def _can_read(self, p, d):  # == schema `staff` (member + manager); cover grants only `approver`
        return (p, d, "member") in self.roles or (p, d, "manager") in self.roles

    def hire(self, p, dept, role="member"):
        self.employees.add(p)
        self.roles.add((p, dept, role))

    def fire(self, p):
        self.employees.discard(p)
        self.roles = {x for x in self.roles if x[0] != p}
        self.covers = {k: v for k, v in self.covers.items() if k[0] != p}
        self.grants = {k: v for k, v in self.grants.items() if k[0] != p}
        self.confirmed = {k: v for k, v in self.confirmed.items() if k[0] != p}  # firing voids confirmations

    def move(self, p, old, new, role="member"):
        self.roles -= {(p, old, "member"), (p, old, "manager")}
        self.covers.pop((p, old), None)
        self.roles.add((p, new, role))

    def cover(self, p, dept, until):
        self.covers[p, dept] = until

    def _charge(self, action, resource, args):
        """The (amount, dept) a prepare or an approve commits against the task's budget/departments."""
        if action == "payment:prepare":
            return args.get("amount"), args.get("dept")
        if action == "payment:approve" and resource in self.payments:
            dept, _, _, amount = self.payments[resource]
            return amount, dept
        return None, None

    def allowed(self, person, chain, scope, action, resource, args):
        if person not in self.employees or action not in scope:
            return False
        if action not in self.grants.get((person, chain[0]), ()):
            return False
        if not all(action in self.policies.get(a, ()) for a in chain):
            return False
        task, hold = (person, chain[0]), chain[-1]
        lim = self.limits.get(task, {})
        if lim.get("expiry") is not None and time.time() > lim["expiry"]:
            return False
        staff = lambda d: self._can_read(person, d)
        boss = lambda d: (person, d, "manager") in self.roles or self.covers.get((person, d), 0) > time.time()
        base = False
        if action == "doc:read":
            base = resource in self.docs and staff(self.docs[resource])
        elif action == "msg:send":
            base = resource in self.employees
        elif action == "msg:read":
            base = resource == person
        elif action == "mail:send":
            base = resource in self.mail_allow.get(task, ())
        elif action == "payment:prepare":
            base = resource not in self.payments and args.get("amount", 0) > 0 and staff(args.get("dept"))
        elif action == "payment:approve":
            if resource in self.payments:
                dept, preparer, approved, _ = self.payments[resource]
                base = not approved and preparer != person and boss(dept)
        if not base:
            return False
        cap, depts = lim.get("amount"), lim.get("depts")   # the task's cumulative money budget + departments
        amount, dept = self._charge(action, resource, args)
        if cap is not None and amount is not None and self.spent.get(task, 0) + amount > cap:
            return False
        if depts is not None and dept is not None and dept not in depts:
            return False
        if action == "doc:read" and depts is not None and self.docs.get(resource) not in depts:
            return False
        # information flow: a message cannot carry data the recipient cannot read; a tainted task
        # needs the person's confirmation for a sensitive act or a data-carrying message. Taint follows
        # the acting agent (hold); confirmations follow the task.
        if not self.flow_enabled:
            return True
        reads = self.reads.get(hold, set())
        if action == "msg:send" and any(not self._can_read(resource, d) for d in reads):
            return False
        if self._needs_confirm(action, hold, reads) and (action, resource) not in self.confirmed.get(task, ()):
            return False
        return True

    def _needs_confirm(self, action, hold, reads):
        return hold in self.tainted and (action in ("payment:prepare", "payment:approve", "mail:send")
                                         or (action == "msg:send" and bool(reads)))

    def applied(self, person, chain, action, resource, args):
        task, hold = (person, chain[0]), chain[-1]
        if action == "payment:prepare":
            self.payments[resource] = [args["dept"], person, False, args["amount"]]
        elif action == "payment:approve":
            self.payments[resource][2] = True
        elif action == "doc:read":
            self.reads.setdefault(hold, set()).add(self.docs[resource])
            if resource in self.external:
                self.tainted.add(hold)
        elif action == "msg:send":
            self.inboxes.setdefault(resource, []).append(
                {"depts": set(self.reads.get(hold, set())), "tainted": hold in self.tainted})
        elif action == "msg:read":  # only messages the reader may currently read are handed back
            msgs = [m for m in self.inboxes.get(resource, [])
                    if all(self._can_read(resource, d) for d in m["depts"])]
            if msgs:
                self.tainted.add(hold)
            for m in msgs:
                self.reads.setdefault(hold, set()).update(m["depts"])
                if m["tainted"]:
                    self.tainted.add(hold)
        amount, _ = self._charge(action, resource, args)      # cumulative budget: prepare + approve charge the task
        if amount is not None:
            self.spent[task] = self.spent.get(task, 0) + amount
        if self._needs_confirm(action, hold, self.reads.get(hold, set())):  # a confirmation is spent on one act
            self.confirmed.get(task, set()).discard((action, resource))

    def may_issue(self, person, chain, scopes):
        """scopes: one per hop. A token may only be issued along a narrowing chain."""
        allowed = set(self.grants.get((person, chain[0]), ()))
        for agent, scope in zip(chain, scopes):
            allowed &= set(self.policies.get(agent, ()))
            if not scope or not set(scope) <= allowed:
                return False
            allowed = set(scope)
        return person in self.employees
