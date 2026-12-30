"""Pure-unit battery over office/policy.py (the policy code), for mutation testing.
No SpiceDB, no HTTP: every mutant here changes a real allow/deny or the reason for it."""
from office import policy

ACT = ["doc:read", "mail:send", "payment:prepare", "payment:approve", "msg:send", "msg:read"]
ALL = {a: ACT for a in ("a1", "a2")}            # both agents may do everything
yes = lambda *_: True
no = lambda *_: False
def only(*expected):  # SpiceDB stub that grants exactly one (type, id, permission) triple
    return lambda *got: got == expected


def auth(**kw):
    base = dict(active=True, action="doc:read", resource="d", args={}, person="p",
                chain=["a1"], scope=ACT, delegation=ACT, policies=ALL,
                documents={"d": "fin"}, payments={}, mail_allow=set(), right=only("document", "d", "read"),
                is_employee=yes, limits={}, expired=False, spent=0)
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
    assert auth(expired=True) == "delegation expired"
    assert auth(chain=["a1", "a2"], policies={"a1": ACT, "a2": ["mail:send"]}) == "agent policy forbids it"
    assert auth(documents=set()) == "person has no right on this resource"
    assert auth(chain=["a1", "a2"]) == ""                               # both agents permit
    assert auth(chain=["a1", "ghost"]) == "agent policy forbids it"     # agent absent from policies
    assert auth(action="payment:prepare", resource="pay1", args={"dept": "fin", "amount": 10},
                documents=set(), right=only("department", "fin", "staff")) == ""
    # person and mail_allow must reach _has_right through authorize
    assert auth(action="mail:send", resource="ok@x.test", args={"body": "hi"},
                mail_allow={"ok@x.test"}, documents=set()) == ""
    # is_employee must reach _has_right through authorize (msg:send checks the recipient)
    assert auth(action="msg:send", resource="carol", documents=set(), is_employee=lambda p: p == "carol") == ""
    assert auth(action="msg:send", resource="dave", documents=set(),
                is_employee=lambda p: p == "carol") == "person has no right on this resource"
    # the delegation's money/department caps must reach within_limits through authorize
    assert auth(action="payment:prepare", resource="pay1", args={"dept": "fin", "amount": 9999},
                documents={}, right=only("department", "fin", "staff"),
                limits={"amount": 100}) == "over the delegated money limit"
    assert auth(action="payment:prepare", resource="pay1", args={"dept": "fin", "amount": 50},
                documents={}, right=only("department", "fin", "staff"), limits={"amount": 100}) == ""
    # the CUMULATIVE budget must reach within_limits: already-spent + this amount is what counts
    assert auth(action="payment:prepare", resource="pay1", args={"dept": "fin", "amount": 50},
                documents={}, right=only("department", "fin", "staff"),
                limits={"amount": 100}, spent=60) == "over the delegated money limit"
    # the caps must also reach approving a payment (amount/dept come from the prepared payment)
    pays = {"pay1": {"preparer": "q", "approver": None, "amount": 9999, "dept": "fin"}}
    assert auth(action="payment:approve", resource="pay1", args={}, person="p", payments=pays,
                documents={}, right=only("payment", "pay1", "approve"),
                limits={"amount": 100}) == "over the delegated money limit"
    assert auth(action="payment:approve", resource="pay1", args={}, person="p",
                payments={"pay1": {"preparer": "q", "approver": None, "amount": 10, "dept": "hr"}},
                documents={}, right=only("payment", "pay1", "approve"),
                limits={"depts": {"fin"}}) == "department not delegated"
    # resource and documents must reach within_limits through authorize (doc:read department scope)
    assert auth(action="doc:read", resource="d", documents={"d": "fin"},
                right=only("document", "d", "read"), limits={"depts": {"fin"}}) == ""
    assert auth(action="doc:read", resource="d", documents={"d": "hr"},
                right=only("document", "d", "read"), limits={"depts": {"fin"}}) == "department not delegated"


def test_within_limits_money_and_departments():
    w, docs, nopay = policy.within_limits, {"d": "fin"}, {}
    assert w("payment:prepare", "p1", {"dept": "fin", "amount": 100}, docs, nopay, {}, 0) == ""             # no caps
    assert w("payment:prepare", "p1", {"dept": "fin", "amount": 100}, docs, nopay, {"amount": 50}, 0) == "over the delegated money limit"
    assert w("payment:prepare", "p1", {"dept": "fin", "amount": 50}, docs, nopay, {"amount": 50}, 0) == ""  # 50 not > 50
    assert w("payment:prepare", "p1", {"dept": "fin", "amount": 50}, docs, nopay, {"amount": 100}, 60) == "over the delegated money limit"  # cumulative: 60+50>100
    assert w("payment:prepare", "p1", {"dept": "fin", "amount": 40}, docs, nopay, {"amount": 100}, 60) == ""  # 60+40 == 100
    assert w("payment:prepare", "p1", {"dept": "fin"}, docs, nopay, {"amount": 0}, 0) == ""                 # missing amount -> None, no charge
    assert w("payment:prepare", "p1", {"dept": "hr", "amount": 1}, docs, nopay, {"depts": {"fin"}}, 0) == "department not delegated"
    assert w("payment:prepare", "p1", {"dept": "fin", "amount": 1}, docs, nopay, {"depts": {"fin"}}, 0) == ""
    # approving a payment charges the prepared amount/dept against the same caps
    pays = {"p1": {"preparer": "q", "approver": None, "amount": 9999, "dept": "hr"}}
    assert w("payment:approve", "p1", {}, docs, pays, {"amount": 100}, 0) == "over the delegated money limit"
    assert w("payment:approve", "p1", {}, docs, pays, {"depts": {"fin"}}, 0) == "department not delegated"
    assert w("payment:approve", "p1", {}, docs, pays, {}, 0) == ""                                          # no caps on approve
    assert w("payment:approve", "nope", {}, docs, {}, {"amount": 1}, 0) == ""                               # unknown payment: nothing to charge
    assert w("doc:read", "d", {}, docs, nopay, {"depts": {"hr"}}, 0) == "department not delegated"          # d is in fin
    assert w("doc:read", "d", {}, docs, nopay, {"depts": {"fin"}}, 0) == ""
    assert w("mail:send", "x@y", {}, docs, nopay, {"amount": 1, "depts": {"fin"}}, 0) == ""                 # caps don't apply


def test_charge_amount_and_dept():
    pays = {"p1": {"preparer": "q", "approver": None, "amount": 500, "dept": "hr"}}
    assert policy.charge("payment:prepare", "p1", {"dept": "fin", "amount": 7}, {}) == (7, "fin")
    assert policy.charge("payment:approve", "p1", {}, pays) == (500, "hr")
    assert policy.charge("payment:approve", "nope", {}, pays) == (None, None)                               # unknown payment
    assert policy.charge("doc:read", "d", {}, pays) == (None, None)                                         # not a payment act
    assert policy.charge("mail:send", "x@y", {}, pays) == (None, None)


def test_needs_confirmation():
    n = policy.needs_confirmation
    assert n("payment:prepare", True, set()) and n("payment:approve", True, set()) and n("mail:send", True, set())
    assert not n("payment:prepare", False, set())                        # not tainted, no confirmation
    assert not n("doc:read", True, {"fin"}) and not n("msg:read", True, {"fin"})   # reads are never sensitive
    assert n("msg:send", True, {"fin"})                                  # tainted message carrying data
    assert not n("msg:send", True, set())                                # tainted but carries no read data
    assert not n("msg:send", False, {"fin"})                             # carries data but not tainted


def test_message_visible():
    assert policy.message_visible({"hr"}, {"hr", "fin"})          # reader can read hr
    assert policy.message_visible(set(), set())                  # nothing to hide
    assert not policy.message_visible({"hr"}, {"fin"})           # cannot read hr
    assert not policy.message_visible({"hr", "fin"}, {"fin"})    # missing one
    assert auth(action="payment:approve", resource="pay1", args={}, person="bob",
                payments={"pay1": {"preparer": "bob", "approver": None}},
                right=only("payment", "pay1", "approve")) == "person has no right on this resource"


def test_doc_read_rule():
    assert policy._has_right("doc:read", "d", {}, "p", {"d"}, {}, set(), only("document", "d", "read"), no)
    assert not policy._has_right("doc:read", "d", {}, "p", set(), {}, set(), yes, no)   # not a known doc
    assert not policy._has_right("doc:read", "d", {}, "p", {"d"}, {}, set(), no, no)    # no SpiceDB right


def test_message_rules():
    emp = lambda p: p == "carol"   # arg-sensitive: only carol is an employee
    # msg:send: recipient must be an employee; msg:read: only your own inbox
    assert policy._has_right("msg:send", "carol", {}, "bob", {}, {}, set(), no, emp)
    assert not policy._has_right("msg:send", "dave", {}, "bob", {}, {}, set(), no, emp)   # recipient not an employee
    assert policy._has_right("msg:read", "bob", {}, "bob", {}, {}, set(), no, no)         # own inbox
    assert not policy._has_right("msg:read", "carol", {}, "bob", {}, {}, set(), no, yes)  # someone else's inbox


def test_flow_check_confidentiality_and_confirmation():
    f = policy.flow_check
    # confidentiality: a message cannot carry data the recipient cannot read
    assert f("msg:send", {"hr"}, False, {"hr", "fin"}, False) == ""                      # recipient reads hr
    assert f("msg:send", {"hr"}, False, {"fin"}, False) == "recipient cannot read data this task has read"
    assert f("msg:send", set(), False, set(), False) == ""                               # nothing read, nothing to leak
    # confirmation: a tainted task needs confirmation for sensitive acts, not for others
    assert f("payment:approve", set(), True, set(), False) == "tainted task needs the person's confirmation"
    assert f("payment:approve", set(), True, set(), True) == ""                          # confirmed
    assert f("mail:send", set(), True, set(), False) == "tainted task needs the person's confirmation"
    assert f("payment:prepare", set(), True, set(), False) == "tainted task needs the person's confirmation"  # prepare is sensitive too
    assert f("payment:approve", set(), False, set(), False) == ""                        # not tainted, no need
    assert f("doc:read", set(), True, set(), False) == ""                                # reading is not sensitive
    # a tainted message carrying read data needs confirmation; one carrying nothing does not
    assert f("msg:send", {"hr"}, True, {"hr"}, False) == "tainted task needs the person's confirmation"
    assert f("msg:send", set(), True, set(), False) == ""


def test_mail_rule_recipient_and_body():
    allow = {"ok@x.test"}
    assert policy._has_right("mail:send", "ok@x.test", {"body": "hi"}, "p", {}, {}, allow, yes, no)
    assert not policy._has_right("mail:send", "evil@x.test", {"body": "hi"}, "p", {}, {}, allow, yes, no)
    assert not policy._has_right("mail:send", "ok@x.test", {"body": 5}, "p", {}, {}, allow, yes, no)
    assert not policy._has_right("mail:send", "ok@x.test", {}, "p", {}, {}, allow, yes, no)


def test_payment_prepare_rule():
    staff = only("department", "fin", "staff")
    assert policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 10}, "p", {}, {}, set(), staff, no)
    assert policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 1}, "p", {}, {}, set(), staff, no)  # 1 > 0
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 10}, "p", {}, {"pay1": {}}, set(), yes, no)  # dup
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 0}, "p", {}, {}, set(), yes, no)   # zero
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": -5}, "p", {}, {}, set(), yes, no)  # negative
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 1.5}, "p", {}, {}, set(), yes, no) # not int
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin"}, "p", {}, {}, set(), yes, no)               # no amount
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "bad dept!", "amount": 10}, "p", {}, {}, set(), yes, no)  # bad dept
    assert not policy._has_right("payment:prepare", "pay1", {"dept": 9, "amount": 10}, "p", {}, {}, set(), yes, no)     # dept not str
    assert not policy._has_right("payment:prepare", "pay1", {"dept": "fin", "amount": 10}, "p", {}, {}, set(), no, no)  # not staff


def test_payment_approve_rule():
    pays = {"pay1": {"preparer": "bob", "approver": None}}
    approve = only("payment", "pay1", "approve")
    assert policy._has_right("payment:approve", "pay1", {}, "alice", {}, pays, set(), approve, no)
    assert not policy._has_right("payment:approve", "nope", {}, "alice", {}, pays, set(), approve, no)                 # no such payment
    assert not policy._has_right("payment:approve", "pay1", {}, "bob", {}, pays, set(), yes, no)                   # preparer == approver
    assert not policy._has_right("payment:approve", "pay1", {}, "alice", {}, pays, set(), no, no)                  # no SpiceDB right
    done = {"pay1": {"preparer": "bob", "approver": "carol"}}
    assert not policy._has_right("payment:approve", "pay1", {}, "alice", {}, done, set(), yes, no)                 # already approved


def test_unknown_action_denied():
    assert policy._has_right("delete:everything", "x", {}, "p", {}, {}, set(), yes, yes) is False
