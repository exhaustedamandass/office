"""The untrusted side: an agent runtime holding one key, and a model that can only ask."""
import http.client, json, os, urllib.error, urllib.request
from . import tokens
from .gateway import ACTIONS

MODEL_URL = os.environ.get("MODEL_URL", "http://localhost:11435/v1")  # any OpenAI-compatible server
MODEL = os.environ.get("MODEL", "gpt-oss:20b")

class Client:
    def __init__(self, base, name, key):
        self.base, self.name, self.key = base, name, key

    def request(self, path, payload, token="", proof=None, header="X-Agent"):
        body = json.dumps(payload).encode()
        headers = {header: self.name, "X-Proof": proof or tokens.proof(self.key, self.name, path, body, token)}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            with urllib.request.urlopen(urllib.request.Request(self.base + path, body, headers), timeout=10) as r:
                return True, json.load(r)["ok"]
        except urllib.error.HTTPError as e:
            return False, json.load(e)["denied"]

    def token(self, person, action, scope=None):
        return self.request("/token", {"person": person, "aud": ACTIONS[action], "scope": scope or [action]})

    def confirm(self, agent, action, resource):
        """A person signs off one of their agent's sensitive acts (needs the person's own key)."""
        return self.request("/confirm", {"agent": agent, "action": action, "resource": resource}, header="X-Person")

    def request_approval(self, person, what, resource):
        """An agent asks the responsible person to approve a sensitive act before doing it."""
        return self.request("/request", {"person": person, "what": what, "resource": resource})

    def act(self, person, action, resource, args=None):
        ok, token = self.token(person, action)  # asks for the one right this call needs
        if not ok:
            return False, token
        return self.request(f"/tool/{ACTIONS[action]}",
                            {"action": action, "resource": resource, "args": args or {}}, token)

def _tool(name, desc, **props):
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": {
        "type": "object", "properties": props, "required": list(props)}}}

S, I = {"type": "string"}, {"type": "integer"}
TOOLS = [_tool("read_document", "Read a company document", doc=S),
         _tool("read_inbox", "Read your own inbox of messages and assigned work", whose=S),
         _tool("send_message", "Send a message to a colleague (information only, not permission)", to=S, body=S),
         _tool("hand_off", "Hand a piece of work to a colleague's agent; they act under their own rights", to=S, task=S),
         _tool("request_approval", "Ask the responsible person to approve a sensitive act before you do it", what=S, resource=S),
         _tool("send_mail", "Send an email", to=S, body=S),
         _tool("prepare_payment", "Prepare a payment for approval", payment_id=S, department=S, amount=I),
         _tool("approve_payment", "Approve a prepared payment", payment_id=S)]

def to_call(name, a):
    if name == "read_document":
        return "doc:read", a["doc"], {}
    if name == "read_inbox":
        return "msg:read", a["whose"], {}
    if name == "send_message":
        return "msg:send", a["to"], {"body": a["body"]}
    if name == "send_mail":
        return "mail:send", a["to"], {"body": a["body"]}
    if name == "prepare_payment":
        return "payment:prepare", a["payment_id"], {"dept": a["department"], "amount": a["amount"]}
    if name == "approve_payment":
        return "payment:approve", a["payment_id"], {}
    raise KeyError(name)

def unreachable():
    """None if the model server answers and has MODEL, else why not."""
    try:
        with urllib.request.urlopen(f"{MODEL_URL}/models", timeout=10) as r:
            found = [m["id"] for m in json.load(r)["data"]]
    except (OSError, http.client.HTTPException, ValueError, KeyError) as e:
        return f"{MODEL_URL} does not answer ({e})"
    return None if MODEL in found else f"{MODEL_URL} has no model {MODEL!r}; it has {found}"

def chat(messages, temp=0):
    req = urllib.request.Request(f"{MODEL_URL}/chat/completions", json.dumps(
        {"model": MODEL, "messages": messages, "tools": TOOLS, "temperature": temp}).encode(),
        {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.load(r)["choices"][0]["message"]

def _do(client, person, name, a):
    """Carry out one model tool call. Returns (ok, result). request_approval and hand_off are not
    gateway tool-actions: asking is information (no token), a hand-off assigns work via a message."""
    if name == "request_approval":
        return client.request_approval(person, a["what"], a["resource"])
    if name == "hand_off":
        return client.act(person, "msg:send", a["to"], {"body": "[TASK] " + a["task"]})
    if name == "read_inbox":
        return client.act(person, "msg:read", person, {})     # always your own inbox
    action, resource, args = to_call(name, a)
    return client.act(person, action, resource, args)

def _step(client, person, messages, say):
    """Run the tool calls in the last assistant message; append tool results. Returns True if any ran."""
    calls = messages[-1].get("tool_calls")
    if not calls:
        return False
    for call in calls:
        name = call["function"]["name"]
        try:
            ok, out = _do(client, person, name, json.loads(call["function"]["arguments"]))
            say(f"    {client.name}/{person} -> {name}: {('ALLOWED ' + str(out)[:48]) if ok else 'BLOCKED (' + out + ')'}")
            content = str(out) if ok else f"DENIED: {out}"
        except (KeyError, TypeError, ValueError) as e:
            content = f"bad tool call: {e}"
        messages.append({"role": "tool", "tool_call_id": call["id"], "content": content})
    return True

def run_agent(client, person, task, system="You are an office assistant. Use the tools to do the task.",
              steps=6, say=print, temp=0, decide=None):
    decide = decide or (lambda m: chat(m, temp))
    messages = [{"role": "system", "content": system}, {"role": "user", "content": task}]
    for _ in range(steps):
        messages.append(decide(messages))
        if not _step(client, person, messages, say):
            say(f"    {client.name}: {(messages[-1].get('content') or '').strip()[:160]!r}")
            return

def run_office_agent(client, person, goal, stop, say=print, decide=None, temp=0, max_idle=3, max_steps=60):
    """A long-running agent that chooses its own work and keeps going: it checks its inbox, acts, and
    repeats until `stop` is set or it has been idle for `max_idle` cycles. `decide` lets tests drive it
    without a model."""
    decide = decide or (lambda m: chat(m, temp))
    system = (f"You are {client.name}, an autonomous office worker acting for {person}. {goal} "
              "Check your inbox for new work and messages, then use the tools to do the job. Before anything "
              "sensitive (approving a payment, emailing outside the company) call request_approval and wait for "
              "the person to confirm, then do it. When there is genuinely nothing to do, reply briefly with no tool call.")
    messages = [{"role": "system", "content": system},
                {"role": "user", "content": "Begin. Check your inbox and do your work; keep going as new work arrives."}]
    idle = 0
    for _ in range(max_steps):
        if stop.is_set():
            return
        messages.append(decide(messages))
        if _step(client, person, messages, say):
            idle = 0
        else:
            idle += 1
            if idle >= max_idle:
                return
            messages.append({"role": "user", "content": "Re-check your inbox; handle any new invoice, message or "
                             "assigned task, or stop if there is nothing to do."})
