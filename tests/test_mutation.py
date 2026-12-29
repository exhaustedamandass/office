"""Pure-unit battery over office/policy.py (the policy code), for mutation testing.
No SpiceDB, no HTTP: every mutant here changes a real allow/deny or the reason for it."""
from office import policy

ACT = ["doc:read", "mail:send", "payment:prepare", "payment:approve"]
ALL = {a: ACT for a in ("a1", "a2")}            # both agents may do everything
yes = lambda *_: True
no = lambda *_: False
def only(*expected):  # SpiceDB stub that grants exactly one (type, id, permission) triple
    return lambda *got: got == expected


def auth(**kw):
    base = dict(active=True, action="doc:read", resource="d", args={}, person="p",
                chain=["a1"], scope=ACT, delegation=ACT, policies=ALL,
                documents={"d"}, payments={}, mail_allow=set(), right=only("document", "d", "read"))
    base.update(kw)
    return policy.authorize(**base)


def test_narrow_intersects_and_requires_nonempty_subset():
    assert policy.narrow({"x", "y"}, {"x", "z"}, {"x"}) == {"x"}        # in both
    assert policy.narrow({"x", "y"}, {"x", "y"}, {"x", "y"}) == {"x", "y"}
    assert policy.narrow({"x"}, {"x"}, set()) is None                   # empty request
    assert policy.narrow({"x"}, {"y"}, {"x"}) is None                   # x not in second set
    assert policy.narrow({"x"}, {"x"}, {"x", "y"}) is None              # y not allowed


def test_authorize_gate_reasons_in_order():
    assert auth() == ""
    assert auth(active=False) == "person is not an employee"
    assert auth(scope=["mail:send"]) == "action not delegated"
    assert auth(delegation=["mail:send"]) == "delegation was withdrawn"
    assert auth(chain=["a1", "a2"], policies={"a1": ACT, "a2": ["mail:send"]}) == "agent policy forbids it"
    assert auth(documents=set()) == "person has no right on this resource"
    assert auth(chain=["a1", "a2"]) == ""                               # both agents permit
    assert auth(chain=["a1", "ghost"]) == "agent policy forbids it"     # agent absent from policies
    assert auth(action="payment:prepare", resource="pay1", args={"dept": "fin", "amount": 10},
                documents=set(), right=only("department", "fin", "staff")) == ""
    # person and mail_allow must reach _has_right through authorize
    assert auth(action="mail:send", resource="ok@x.test", args={"body": "hi"},
                mail_allow={"ok@x.test"}, documents=set()) == ""
    assert auth(action="payment:approve", resource="pay1", args={}, person="bob",
                payments={"pay1": {"preparer": "bob", "approver": None}},
                right=only("payment", "pay1", "approve")) == "person has no right on this resource"


def test_doc_read_rule():
    assert policy._has_right("doc:read", "d", {}, "p", {"d"}, {}, set(), only("document", "d", "read"))
    assert not policy._has_right("doc:read", "d", {}, "p", set(), {}, set(), yes)   # not a known doc
    assert not policy._has_right("doc:read", "d", {}, "p", {"d"}, {}, set(), no)    # no SpiceDB right


def test_mail_rule_recipient_and_body():
    allow = {"ok@x.test"}
    assert policy._has_right("mail:send", "ok@x.test", {"body": "hi"}, "p", {}, {}, allow, yes)
    assert not policy._has_right("mail:send", "evil@x.test", {"body": "hi"}, "p", {}, {}, allow, yes)
    assert not policy._has_right("mail:send", "ok@x.test", {"body": 5}, "p", {}, {}, allow, yes)
    assert not policy._has_right("mail:send", "ok@x.test", {}, "p", {}, {}, allow, yes)


def test_payment_prepare_rule():
    staff = only("department", "fin", "staff")
    assert policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 10}, "p", {}, {}, set(), staff)
    assert policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 1}, "p", {}, {}, set(), staff)  # 1 > 0
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 10}, "p", {}, {"pay1": {}}, set(), yes)  # dup
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 0}, "p", {}, {}, set(), yes)   # zero
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": -5}, "p", {}, {}, set(), yes)  # negative
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 1.5}, "p", {}, {}, set(), yes) # not int
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin"}, "p", {}, {}, set(), yes)               # no amount
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "bad dept!", "amount": 10}, "p", {}, {}, set(), yes)  # bad dept
    assert not policy._has_right("payment:prepare", "pay1", {"dept": 9, "amount": 10}, "p", {}, {}, set(), yes)     # dept not str
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 10}, "p", {}, {}, set(), no)  # not staff


def test_payment_approve_rule():
    pays = {"pay1": {"preparer": "bob", "approver": None}}
    approve = only("payment", "pay1", "approve")
    assert policy._has_right("payment:approve", "pay1", {}, "alice", {}, pays, set(), approve)
    assert not policy._has_right("payment:approve", "nope", {}, "alice", {}, pays, set(), approve)                 # no such payment
    assert not policy._has_right("payment:approve", "pay1", {}, "bob", {}, pays, set(), yes)                   # preparer == approver
    assert not policy._has_right("payment:approve", "pay1", {}, "alice", {}, pays, set(), no)                  # no SpiceDB right
    done = {"pay1": {"preparer": "bob", "approver": "carol"}}
    assert not policy._has_right("payment:approve", "pay1", {}, "alice", {}, done, set(), yes)                 # already approved


def test_unknown_action_denied():
    assert policy._has_right("delete:everything", "x", {}, "p", {}, {}, set(), yes) is False
