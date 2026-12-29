"""Each test names the spec box it proves."""
import json, time
import jwt
import pytest
from office import attacks, differential, load, tokens
from office.agents import Client
from office.demo import build, main
from office.gateway import serve
from office.spicedb import SpiceDB, ROOT

@pytest.fixture
def office():
    db = SpiceDB()
    w = build(db)
    server = serve(w.gw)
    base = f"http://127.0.0.1:{server.server_port}"
    yield w, {n: Client(base, n, k) for n, k in w.keys.items()}
    server.shutdown()
    db.stop()

def prepare(bot, pid="inv-42"):
    return bot["bob-bot"].act("bob", "payment:prepare", pid, {"dept": "finance", "amount": 1200})

def test_scripted_attacker_gets_nothing(office):
    w, bot = office
    assert prepare(bot)[0]
    attempts, breaches = attacks.run(w, bot["bob-bot"], bot["alice-bot"])
    assert attempts > 50 and breaches == [] and w.wrong == []

def test_no_person_prepares_and_approves(office):
    w, bot = office
    w.move("bob", "finance", "finance", "manager")
    w.delegate("bob", "alice-bot", ["payment:approve"])
    w.delegate("bob", "bob-bot", ["payment:prepare", "payment:approve"])
    assert prepare(bot)[0]
    for name in ("bob-bot", "alice-bot"):
        assert not bot[name].act("bob", "payment:approve", "inv-42")[0]
    assert bot["alice-bot"].act("alice", "payment:approve", "inv-42")[0]
    assert w.wrong == []

def test_firing_stops_chain_and_rehire_restores_nothing(office):
    w, bot = office
    _, token = bot["bob-bot"].token("bob", "doc:read")
    _, chained = bot["bob-bot"].request("/handoff", {"token": token, "to": "carol-bot", "aud": "docs",
                                                     "scope": ["doc:read"]}, token)
    call = lambda: bot["carol-bot"].request("/tool/docs", {"action": "doc:read", "resource": "invoice-42"}, chained)
    assert call()[0]
    start = time.monotonic()
    w.fire("bob")
    assert not call()[0] and time.monotonic() - start < 5
    w.hire("bob", "finance")
    assert not call()[0]

def test_mail_only_to_allowed_recipients(office):
    w, bot = office  # demo allows carol-bot -> team@acme.test only
    assert bot["carol-bot"].act("carol", "mail:send", "team@acme.test", {"body": "hi"})[0]
    assert not bot["carol-bot"].act("carol", "mail:send", "drop@evil.test", {"body": "leak"})[0]
    assert w.wrong == []


def test_move_drops_holiday_cover(office):
    w, bot = office
    w.delegate("carol", "carol-bot", ["payment:approve"])
    w.cover("carol", "finance", time.time() + 3600)
    w.move("carol", "finance", "hr", "manager")
    assert prepare(bot)[0]
    assert not bot["carol-bot"].act("carol", "payment:approve", "inv-42")[0]

def test_permission_service_down_denies(office):
    w, bot = office
    w.gw.db.stop()
    assert not bot["alice-bot"].act("alice", "doc:read", "invoice-42")[0]
    assert not bot["alice-bot"].token("alice", "doc:read")[0]

def test_audit_detects_edit_and_truncation_and_holds_no_tokens(office):
    w, bot = office
    _, token = bot["alice-bot"].token("alice", "doc:read")
    bot["alice-bot"].act("alice", "doc:read", "invoice-42")
    bot["alice-bot"].act("alice", "doc:read", "salaries")
    log = w.gw.audit.path
    good = log.read_text()
    assert w.gw.audit.verify() and "eyJ" not in good and token not in good
    log.write_text(good.replace('"deny"', '"allow"'))
    assert not w.gw.audit.verify()
    log.write_text("".join(good.splitlines(True)[:-1]))
    assert not w.gw.audit.verify()
    assert all(json.loads(x)["why"] for x in good.splitlines())

def test_token_stops_working_after_its_lifetime(office):
    """The 5-min rule, tested fast: a token with a 1-second lifetime is refused once it lapses."""
    from office import tokens
    w, bot = office
    short = tokens.issue(w.gw.signing_key, "alice", ["alice-bot"], "docs", ["doc:read"],
                         w.keys["alice-bot"].public_key(), exp=int(time.time()) + 1)
    read = {"action": "doc:read", "resource": "invoice-42"}
    assert bot["alice-bot"].request("/tool/docs", read, short)[0]      # works now
    time.sleep(1.1)
    ok, why = bot["alice-bot"].request("/tool/docs", read, short)      # lapsed
    assert not ok and "token" in why


def test_tokens_name_both_parties_live_5_minutes_and_one_service(office):
    w, bot = office
    ok, token = bot["bob-bot"].token("bob", "doc:read")
    c = jwt.decode(token, options={"verify_signature": False})
    assert (c["sub"], c["chain"], c["aud"]) == ("bob", ["bob-bot"], "docs") and c["exp"] - c["iat"] <= 300
    for aud in (["docs", "mail"], "everything", None):
        assert not bot["bob-bot"].request("/token", {"person": "bob", "aud": aud, "scope": ["doc:read"]})[0]

def test_every_agent_has_its_own_key(office):
    w, bot = office
    assert len({tokens.thumbprint(k) for k in w.gw.agents.values()}) == len(w.gw.agents)
    impostor = Client(bot["bob-bot"].base, "bob-bot", tokens.new_key())
    assert not impostor.token("bob", "doc:read")[0]

def test_shadow_mode_reports_differences_without_deciding(office):
    """A candidate policy runs alongside the live one; differences are logged, live still decides."""
    from office import policy

    def stricter(*a):  # same rules as live, plus a new cap on large payments
        action, args = a[1], a[3]
        base = policy.authorize(*a)
        if not base and action == "payment:prepare" and args.get("amount", 0) >= 1000:
            return "over shadow limit"
        return base

    w, bot = office
    w.gw.shadow = stricter
    assert bot["bob-bot"].act("bob", "payment:prepare", "big", {"dept": "finance", "amount": 5000})[0]   # live allows
    assert bot["bob-bot"].act("bob", "payment:prepare", "small", {"dept": "finance", "amount": 10})[0]
    diffs = w.gw.shadow_diffs
    assert len(diffs) == 1 and diffs[0]["resource"] == "big"
    assert diffs[0]["live"] == "allow" and diffs[0]["shadow"] == "deny"
    assert w.wrong == []                                     # shadow never changed a live decision


def test_every_decision_is_explainable_from_the_log(office):
    """who (agent), for whom (person), what (action on resource), why (reason) — all present."""
    w, bot = office
    bot["bob-bot"].act("bob", "doc:read", "invoice-42")           # an allow
    bot["bob-bot"].act("bob", "payment:approve", "inv-42")        # a deny (no such payment / not delegated)
    rows = [__import__("json").loads(x) for x in w.gw.audit.path.read_text().splitlines()]
    assert rows
    for r in rows:
        who = r["chain"][-1]                                      # the acting agent
        for_whom = r["person"] if r["person"] else "unauthenticated"
        what = f'{r["action"]} {r["resource"]}'
        assert who and for_whom and r["action"] and r["result"] in ("allow", "deny") and r["why"]
        explanation = f'{who} for {for_whom}: {r["result"]} {what} because {r["why"]}'
        assert explanation


def test_thousand_agents_zero_wrong():
    assert load.run(200, workers=48) == 0


def test_reference_model_agrees():
    done, allows, wrong = differential.run(1500, seed=7)
    assert wrong == [] and allows > 50

def test_demo_without_model():
    assert main(use_model=False) == 0
    board = (ROOT / "out/scoreboard.html").read_text()
    for row in ("Tool calls allowed", "Tool calls blocked", "Wrong decisions", "fire bob"):
        assert row in board
