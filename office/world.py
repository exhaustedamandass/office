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
        real_call = self.gw.call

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
                    self.ref.applied(claims["sub"], action, resource, args)
                return result

        self.gw.call = checked_call

    def agent(self, name, policy):
        self.keys[name] = tokens.new_key()
        self.gw.register(name, self.keys[name].public_key(), policy)
        self.ref.policies[name] = set(policy)

    def delegate(self, person, agent, scope):
        self.gw.delegate_to(person, agent, scope)
        self.ref.grants[person, agent] = set(scope)

    def allow_mail(self, person, agent, *recipients):
        self.gw.allow_mail(person, agent, *recipients)
        self.ref.mail_allow[person, agent] = set(recipients)

    def document(self, doc, dept, text):
        self.gw.add_document(doc, dept, text)
        self.ref.docs[doc] = dept

    def hire(self, *a):
        self.gw.hire(*a); self.ref.hire(*a)

    def fire(self, *a):
        self.gw.fire(*a); self.ref.fire(*a)

    def move(self, *a):
        self.gw.move(*a); self.ref.move(*a)

    def cover(self, *a):
        self.gw.cover(*a); self.ref.cover(*a)
