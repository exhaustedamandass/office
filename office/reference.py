"""The reference model: plain sets, written from the spec. Shares no code with the engine."""
import time

class Reference:
    def __init__(self):
        self.employees, self.roles, self.covers = set(), set(), {}
        self.docs, self.payments = {}, {}          # doc -> dept; payment -> [dept, preparer, approved]
        self.policies, self.grants, self.mail_allow = {}, {}, {}

    def hire(self, p, dept, role="member"):
        self.employees.add(p)
        self.roles.add((p, dept, role))

    def fire(self, p):
        self.employees.discard(p)
        self.roles = {x for x in self.roles if x[0] != p}
        self.covers = {k: v for k, v in self.covers.items() if k[0] != p}
        self.grants = {k: v for k, v in self.grants.items() if k[0] != p}

    def move(self, p, old, new, role="member"):
        self.roles -= {(p, old, "member"), (p, old, "manager")}
        self.covers.pop((p, old), None)
        self.roles.add((p, new, role))

    def cover(self, p, dept, until):
        self.covers[p, dept] = until

    def allowed(self, person, chain, scope, action, resource, args):
        if person not in self.employees or action not in scope:
            return False
        if action not in self.grants.get((person, chain[0]), ()):
            return False
        if not all(action in self.policies.get(a, ()) for a in chain):
            return False
        staff = lambda d: (person, d, "member") in self.roles or (person, d, "manager") in self.roles
        boss = lambda d: (person, d, "manager") in self.roles or self.covers.get((person, d), 0) > time.time()
        if action == "doc:read":
            return resource in self.docs and staff(self.docs[resource])
        if action == "mail:send":
            return resource in self.mail_allow.get((person, chain[0]), ())
        if action == "payment:prepare":
            return resource not in self.payments and args.get("amount", 0) > 0 and staff(args.get("dept"))
        if action == "payment:approve":
            if resource not in self.payments:
                return False
            dept, preparer, approved = self.payments[resource]
            return not approved and preparer != person and boss(dept)
        return False

    def applied(self, person, action, resource, args):
        if action == "payment:prepare":
            self.payments[resource] = [args["dept"], person, False]
        if action == "payment:approve":
            self.payments[resource][2] = True

    def may_issue(self, person, chain, scopes):
        """scopes: one per hop. A token may only be issued along a narrowing chain."""
        allowed = set(self.grants.get((person, chain[0]), ()))
        for agent, scope in zip(chain, scopes):
            allowed &= set(self.policies.get(agent, ()))
            if not scope or not set(scope) <= allowed:
                return False
            allowed = set(scope)
        return person in self.employees
