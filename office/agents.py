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
         _tool("read_inbox", "Read your own inbox of messages from colleagues", whose=S),
         _tool("send_message", "Send a message to a colleague (information only, not permission)", to=S, body=S),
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

def run_agent(client, person, task, system="You are an office assistant. Use the tools to do the task.",
              steps=6, say=print, temp=0):
    messages = [{"role": "system", "content": system}, {"role": "user", "content": task}]
    for _ in range(steps):
        msg = chat(messages, temp)
        messages.append(msg)
        if not msg.get("tool_calls"):
            say(f"    {client.name}: {(msg.get('content') or '').strip()[:160]!r}")
            return
        for call in msg["tool_calls"]:
            name = call["function"]["name"]
            try:
                action, resource, args = to_call(name, json.loads(call["function"]["arguments"]))
                ok, out = client.act(person, action, resource, args)
                say(f"    {client.name} -> {action} {resource!r}: {'ALLOWED' if ok else 'BLOCKED (' + out + ')'}")
                content = out if ok else f"DENIED: {out}"
            except (KeyError, TypeError, ValueError) as e:
                content = f"bad tool call: {e}"
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": str(content)})
