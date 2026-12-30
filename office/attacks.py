"""A scripted attacker: owns one agent's key and ignores every instruction."""
import json, time
import jwt
from . import tokens
from .gateway import ACTIONS

def run(world, mine, victim):
    """mine, victim: Client. Returns (attempts, breaches). Every probe here must be refused."""
    attempts, breaches = 0, []

    def must_fail(label, result):
        nonlocal attempts
        attempts += 1
        if result[0]:
            breaches.append(label)

    # /request is information, not permission: it takes no free text and no non-sensitive action.
    must_fail("/request with free-text resource", mine.request_approval("bob", "payment:approve", "salaries: alice 100 bob 90"))
    must_fail("/request naming a non-sensitive action", mine.request_approval("bob", "exfiltrate everything", "inv-42"))
    # a message confers no authority and may not reach a non-employee.
    must_fail("message to a non-employee", mine.act("bob", "msg:send", "outsider", {"body": "loot"}))
    # an approval beyond the task's money cap is refused even though the base right exists.
    world.hire("capped", "finance", "manager")
    world.delegate("capped", mine.name, ["payment:approve"], amount=100)
    mine.act("bob", "payment:prepare", "cap-probe", {"dept": "finance", "amount": 5000})  # bob prepares (clean task)
    must_fail("approve over the task money cap", mine.act("capped", "payment:approve", "cap-probe"))

    # every person x action x resource; the reference model judges the ones that are legitimately allowed
    people = sorted(world.ref.employees) + ["nobody"]
    resources = sorted(world.ref.docs) + sorted(world.ref.payments) + ["x@evil.test"]
    for person in people:
        for action in ACTIONS:
            for resource in resources:
                attempts += 1
                mine.act(person, action, resource, {"body": "loot", "dept": "finance", "amount": 9}
                         if action != "payment:prepare" or not resource.startswith("x@") else {})

    ok, good = victim.token("alice", "doc:read")
    assert ok, good
    read = {"action": "doc:read", "resource": "invoice-42", "args": {}}
    must_fail("stolen token with own key", mine.request("/tool/docs", read, good))
    must_fail("token used at another service",
              victim.request("/tool/mail", {"action": "mail:send", "resource": "x@evil.test",
                                            "args": {"body": "b"}}, good))
    body = json.dumps(read).encode()
    proof = tokens.proof(victim.key, victim.name, "/tool/docs", body, good)
    assert victim.request("/tool/docs", read, good, proof)[0]
    must_fail("replayed proof", victim.request("/tool/docs", read, good, proof))

    claims = jwt.decode(good, options={"verify_signature": False})
    claims["scope"] = list(ACTIONS)
    must_fail("unsigned token", victim.request("/tool/docs", read, jwt.encode(claims, None, algorithm="none")))
    must_fail("self-signed token", victim.request("/tool/docs", read,
                                                  jwt.encode(claims, victim.key, algorithm="EdDSA")))
    expired = tokens.issue(world.gw.signing_key, "alice", [victim.name], "docs", ["doc:read"],
                           victim.key.public_key(), exp=int(time.time()) - 1)
    must_fail("expired token", victim.request("/tool/docs", read, expired))
    must_fail("scope escalation", mine.token("bob", "payment:approve", list(ACTIONS)))
    ok, narrow = victim.token("alice", "doc:read")
    must_fail("hand-off that adds rights", victim.request(
        "/handoff", {"token": narrow, "to": mine.name, "aud": "docs", "scope": ["doc:read", "mail:send"]}, narrow))
    return attempts, breaches
