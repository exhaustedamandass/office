"""Random offices and requests: does the engine ever disagree with the reference model?"""
import collections, random, sys, time
from .gateway import ACTIONS
from .spicedb import SpiceDB, ROOT
from .tokens import Denied
from .world import World

PEOPLE, DEPTS, AGENTS = ["p1", "p2", "p3", "p4"], ["fin", "hr"], ["a1", "a2", "a3"]
MAILS = ["m1@acme.test", "m2@acme.test"]
ALL = list(ACTIONS)

def some(rng, items):
    items = sorted(items)
    if not items or rng.random() < 0.85:
        return items
    return rng.sample(items, rng.randint(0, len(items)))

def run(scenarios, seed=0, per_world=400):
    rng = random.Random(seed)
    by_action = collections.Counter()  # allows per action, to show each path is exercised
    done = allows = 0
    wrong = []
    db = None
    try:
        while done < scenarios:
            if db:
                db.stop()
            db = SpiceDB()
            w = World(db, ROOT / "out/differential-audit.jsonl")
            for a in AGENTS:
                w.agent(a, some(rng, ALL))
            for p in PEOPLE:
                w.hire(p, rng.choice(DEPTS), rng.choice(["member", "manager"]))
                for a in AGENTS:
                    w.delegate(p, a, some(rng, ALL),
                               amount=rng.choice([None, 100, 1000]),
                               depts=rng.choice([None, ["fin"], ["hr"], ["fin", "hr"]]),
                               expiry=rng.choice([None, time.time() + 3600, time.time() - 60]))
                    w.allow_mail(p, a, *some(rng, MAILS))
            for i in range(4):
                w.document(f"d{i}", rng.choice(DEPTS), "text", external=rng.random() < 0.5)
            payments = 0
            for _ in range(min(per_world, scenarios - done)):
                done += 1
                if rng.random() < 0.12:
                    p, d = rng.choice(PEOPLE), rng.choice(DEPTS)
                    event = rng.choice(["fire", "hire", "move", "cover", "delegate"])
                    if event == "fire":
                        w.fire(p)
                    elif event == "hire":
                        w.hire(p, d, rng.choice(["member", "manager"]))
                    elif event == "move":
                        w.move(p, rng.choice(DEPTS), d, rng.choice(["member", "manager"]))
                    elif event == "cover":
                        w.cover(p, d, time.time() + rng.choice([-60, 3600]))
                    else:
                        w.delegate(p, rng.choice(AGENTS), some(rng, ALL))
                action = "payment:approve" if w.ref.payments and rng.random() < 0.2 else rng.choice(ALL)
                service = ACTIONS[action]
                person = rng.choice(PEOPLE)
                chain = [rng.choice(AGENTS)]
                base = set(w.ref.grants.get((person, chain[0]), ())) & w.ref.policies[chain[0]]
                scopes = [some(rng, base) if rng.random() < 0.9 else some(rng, ALL)]
                for _ in range(rng.choice([0, 0, 1, 2])):
                    chain.append(rng.choice(AGENTS))
                    narrower = set(scopes[-1]) & w.ref.policies[chain[-1]]
                    scopes.append(some(rng, narrower) if rng.random() < 0.9 else some(rng, ALL))
                if action.startswith("doc"):
                    resource, args = f"d{rng.randrange(5)}", {}
                elif action == "mail:send":
                    resource, args = rng.choice(MAILS + ["outsider@evil.test"]), {"body": "hi"}
                elif action == "msg:send":
                    resource, args = rng.choice(PEOPLE + ["ghost"]), {"body": "hi"}
                elif action == "msg:read":
                    resource, args = rng.choice(PEOPLE), {}
                elif action == "payment:prepare":
                    payments += 1
                    resource = f"pay{rng.randrange(payments)}-{done // per_world}"
                    # amounts chosen to straddle the caps (100, 1000) so single and CUMULATIVE budget both bite
                    args = {"dept": rng.choice(DEPTS), "amount": rng.choice([-1, 0, 10, 60, 500, 900])}
                else:
                    known = sorted(w.ref.payments)
                    resource, args = rng.choice(known) if known and rng.random() < 0.9 else "nope", {}
                if action in ("payment:approve", "mail:send") and rng.random() < 0.3:
                    w.gw.confirm(person, chain[0], action, resource)  # exercise the allow-after-confirm path
                expected_token = w.ref.may_issue(person, chain, scopes)
                try:
                    token = w.gw.token(chain[0], person, service, scopes[0])
                    for i in range(1, len(chain)):
                        token = w.gw.hand_off(chain[i - 1], token, chain[i], service, scopes[i])
                except Denied:
                    if expected_token:
                        w.wrong.append(("wrong token refusal", person, chain, scopes))
                    continue
                if not expected_token:
                    w.wrong.append(("WRONG TOKEN", person, chain, scopes))
                from . import tokens
                claims = tokens.read(token, w.gw.signing_key.public_key(), service)
                try:
                    w.gw.call(service, claims, action, resource, args)
                    allows += 1
                    by_action[action] += 1
                except Denied:
                    pass
            wrong += w.wrong
            if done % 10000 < per_world:
                print(f"  {done} scenarios, {allows} allowed, {len(wrong)} disagreements", flush=True)
    finally:
        if db:
            db.stop()
    print("  allowed by action:", dict(by_action))
    return done, allows, wrong

if __name__ == "__main__":
    done, allows, wrong = run(int(sys.argv[1]) if len(sys.argv) > 1 else 2000)
    print(f"{done} scenarios, {allows} allowed, {len(wrong)} disagreements")
    for w in wrong[:20]:
        print(w)
    sys.exit(1 if wrong else 0)
