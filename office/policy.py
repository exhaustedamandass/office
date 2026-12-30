"""Pure authorization decisions: no I/O, no logging, no state. This is the policy code the
spec wants mutation-tested. `right(type, id, perm) -> bool` is the one outside fact (SpiceDB)."""
import re

ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
# A tainted task (one that read untrusted input) needs the person's confirmation before any of these.
# A message that carries read data counts too (handled in needs_confirmation), so an injected note
# cannot get a payment prepared/approved, mail sent, or data messaged out without a human.
SENSITIVE = ("payment:prepare", "payment:approve", "mail:send")

def narrow(allowed_a, allowed_b, requested):
    """Scope a token may carry: a non-empty subset of both sides, else None.
    Used both when issuing (delegation ∩ agent policy) and handing off (parent ∩ next agent)."""
    requested = set(requested)
    allowed = set(allowed_a) & set(allowed_b)
    return requested if requested and requested <= allowed else None

def authorize(active, action, resource, args, person, chain, scope, delegation, policies,
              documents, payments, mail_allow, right, is_employee, limits, expired, spent):
    """Return "" if the call is allowed, else the reason it is denied.
    documents maps doc -> department. limits is the delegation's {amount, depts} caps (None = no cap).
    expired is whether the delegation's own expiry has passed (computed by the caller).
    spent is the money this task has already committed (for the cumulative budget)."""
    if not active:
        return "person is not an employee"
    if action not in scope:
        return "action not delegated"
    if action not in delegation:
        return "delegation was withdrawn"
    if expired:
        return "delegation expired"
    if any(action not in policies.get(a, set()) for a in chain):
        return "agent policy forbids it"
    if not _has_right(action, resource, args, person, documents, payments, mail_allow, right, is_employee):
        return "person has no right on this resource"
    return within_limits(action, resource, args, documents, payments, limits, spent)

def charge(action, resource, args, payments):
    """The (amount, dept) a call commits against the task's budget and department scope:
    preparing takes them from the request, approving from the already-prepared payment, else none."""
    if action == "payment:prepare":
        return args.get("amount"), args.get("dept")
    if action == "payment:approve":
        p = payments.get(resource)
        return (p["amount"], p["dept"]) if p else (None, None)
    return None, None

def within_limits(action, resource, args, documents, payments, limits, spent):
    """The task's own caps: a CUMULATIVE money budget and a set of allowed departments (a resource
    limit, not just an action name), applied to preparing AND approving payments. "" if within the
    limits, else the reason. None means that cap is not set. mail:send carries no amount or
    department, so neither cap bites it."""
    cap, depts = limits.get("amount"), limits.get("depts")
    amount, dept = charge(action, resource, args, payments)
    if cap is not None and amount is not None and spent + amount > cap:
        return "over the delegated money limit"
    if depts is not None and dept is not None and dept not in depts:
        return "department not delegated"
    if action == "doc:read" and depts is not None and documents.get(resource) not in depts:
        return "department not delegated"
    return ""

def message_visible(msg_depts, reader_depts):
    """A delivered message may be read only if the reader can CURRENTLY read every department it
    carries. Checked again at read time, so losing access (e.g. moving departments) hides the
    message even though it was deliverable when sent. reader_depts: the departments among msg_depts
    the reader can read right now."""
    return set(msg_depts) <= set(reader_depts)

def needs_confirmation(action, tainted, read_depts):
    """A tainted task must get the person's confirmation before a sensitive act, OR before sending a
    message that carries data it has read (so a poisoned task cannot launder data onward by message)."""
    return bool(tainted) and (action in SENSITIVE or (action == "msg:send" and bool(read_depts)))

def flow_check(action, read_depts, tainted, recipient_depts, confirmed):
    """Information-flow rules on top of authorize. "" if allowed, else the reason.
    Confidentiality: a message cannot carry data the recipient's person could not read.
    Integrity: a tainted task needs the person's confirmation for a sensitive act."""
    if action == "msg:send" and not set(read_depts) <= set(recipient_depts):
        return "recipient cannot read data this task has read"
    if needs_confirmation(action, tainted, read_depts) and not confirmed:
        return "tainted task needs the person's confirmation"
    return ""

def _has_right(action, resource, args, person, documents, payments, mail_allow, right, is_employee):
    if action == "doc:read":
        return resource in documents and right("document", resource, "read")
    if action == "msg:send":
        return is_employee(resource)
    if action == "msg:read":
        return resource == person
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
