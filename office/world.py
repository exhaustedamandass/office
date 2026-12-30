"""Apply every office event to both the gateway and the reference model, and compare decisions."""
from . import tokens
from .audit import Audit
from .gateway import Gateway
from .reference import Reference
from .tokens import Denied

class World:
    def __init__(self, spicedb, audit_path):
        self.gw, self.ref = Gateway(spicedb, Audit(audit_path)), Reference()
        self.keys, self.wrong, self.decisions = {}, [], 0
        real_call, real_confirm = self.gw.call, self.gw.confirm

        def confirmed(person, agent, action, resource):  # mirror a person's confirmation into the reference
            real_confirm(person, agent, action, resource)
            self.ref.confirmed.setdefault((person, agent), set()).add((action, resource))
        self.gw.confirm = confirmed

        def checked_call(service, claims, action, resource, args):
            with self.gw.lock:
                try:
                    from .gateway import ACTIONS
                    expected = ACTIONS.get(action) == service and self.ref.allowed(
                        claims["sub"], claims["chain"], claims["scope"], action, resource, args)
                except Exception:
                    expected = False
                self.decisions += 1
                try:
                    result = real_call(service, claims, action, resource, args)
                except Denied:
                    if expected:
                        self.wrong.append(("wrong deny", claims["sub"], claims["chain"], action, resource))
                    raise
                if not expected:
                    self.wrong.append(("WRONG ALLOW", claims["sub"], claims["chain"], action, resource))
                else:
                    self.ref.applied(claims["sub"], claims["chain"], action, resource, args)
                return result

        self.gw.call = checked_call

    def agent(self, name, policy):
        self.keys[name] = tokens.new_key()
        self.gw.register(name, self.keys[name].public_key(), policy)
        self.ref.policies[name] = set(policy)

    def person(self, name):
        self.keys[name] = tokens.new_key()  # an employee login key; no agent holds it
        self.gw.register_person(name, self.keys[name].public_key())

    def set_flow(self, enabled):  # the information-flow defence, on both sides, so they still agree
        self.gw.set_flow(enabled)          # logged in the hash chain as event:flow
        self.ref.flow_enabled = enabled

    def event(self, kind, person=None, resource=None, why=""):
        """Log an office event (invoice arrived, person fired/moved, ...) so the audit replay can show it."""
        self.gw.audit.record(person=person, chain=[kind], token=None, action=f"event:{kind}",
                             resource=str(resource)[:128] if resource is not None else None,
                             result="event", why=why)

    def deliver(self, person, body, frm="outside", external=True):
        """An incoming message or invoice lands in a person's inbox, untrusted by default. Mirrored to
        the reference so a later msg:read taints/absorbs identically on both sides."""
        with self.gw.lock:
            self.gw.inboxes.setdefault(person, []).append(
                {"from": frm, "body": str(body)[:2000], "_depts": [], "_tainted": external})
        self.ref.inboxes.setdefault(person, []).append({"depts": set(), "tainted": external})
        self.event("mail", person=person, resource=frm, why="incoming message")

    def delegate(self, person, agent, scope, amount=None, depts=None, expiry=None):
        self.gw.delegate_to(person, agent, scope, amount, depts, expiry)
        self.ref.grants[person, agent] = set(scope)
        self.ref.limits[person, agent] = {"amount": amount,
                                          "depts": set(depts) if depts is not None else None,
                                          "expiry": expiry}
        self.ref.spent.pop((person, agent), None)   # a fresh delegation starts the money budget over

    def allow_mail(self, person, agent, *recipients):
        self.gw.allow_mail(person, agent, *recipients)
        self.ref.mail_allow[person, agent] = set(recipients)

    def document(self, doc, dept, text, external=False):
        self.gw.add_document(doc, dept, text, external)
        self.ref.docs[doc] = dept
        if external:
            self.ref.external.add(doc)

    def seed_payment(self, pid, dept, preparer, amount):
        """Inject an already-prepared payment into BOTH the gateway (SpiceDB + memory) and the reference,
        so an approval attack against it is genuine -- not refused for 'no right on this resource'."""
        with self.gw.lock:
            self.gw.db.write(("create", f"payment:{pid}", "dept", f"department:{dept}"),
                             ("create", f"payment:{pid}", "preparer", f"person:{preparer}"))
            self.gw.payments[pid] = {"preparer": preparer, "approver": None, "amount": amount, "dept": dept}
        self.ref.payments[pid] = [dept, preparer, False, amount]

    def hire(self, *a):
        self.gw.hire(*a); self.ref.hire(*a)

    def fire(self, *a):
        self.gw.fire(*a); self.ref.fire(*a)

    def move(self, *a):
        self.gw.move(*a); self.ref.move(*a)

    def cover(self, *a):
        self.gw.cover(*a); self.ref.cover(*a)
