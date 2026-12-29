"""Pure authorization decisions: no I/O, no logging, no state. This is the policy code the
spec wants mutation-tested. `right(type, id, perm) -> bool` is the one outside fact (SpiceDB)."""
import re

ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")

def narrow(allowed_a, allowed_b, requested):
    """Scope a token may carry: a non-empty subset of both sides, else None.
    Used both when issuing (delegation ∩ agent policy) and handing off (parent ∩ next agent)."""
    requested = set(requested)
    allowed = set(allowed_a) & set(allowed_b)
    return requested if requested and requested <= allowed else None

def authorize(active, action, resource, args, person, chain, scope,
              delegation, policies, documents, payments, mail_allow, right):
    """Return "" if the call is allowed, else the reason it is denied."""
    if not active:
        return "person is not an employee"
    if action not in scope:
        return "action not delegated"
    if action not in delegation:
        return "delegation was withdrawn"
    if any(action not in policies.get(a, set()) for a in chain):
        return "agent policy forbids it"
    if not _has_right(action, resource, args, person, documents, payments, mail_allow, right):
        return "person has no right on this resource"
    return ""

def _has_right(action, resource, args, person, documents, payments, mail_allow, right):
    if action == "doc:read":
        return resource in documents and right("document", resource, "read")
    if action == "mail:send":
        return isinstance(args.get("body"), str) and resource in mail_allow
    if action == "payment:prepare":
        amount = args.get("amount")
        return (resource not in payments and type(amount) is int and amount > 0
                and isinstance(args.get("dept"), str) and bool(ID.fullmatch(args["dept"]))
                and right("department", args["dept"], "staff"))
    if action == "payment:approve":
        p = payments.get(resource)
        return (p is not None and p["approver"] is None and p["preparer"] != person
                and right("payment", resource, "approve"))
    return False  # unknown action
