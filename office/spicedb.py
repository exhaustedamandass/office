"""Run a local SpiceDB and talk to its HTTP API."""
import json, secrets, socket, subprocess, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def _ref(obj):
    kind, ident = obj.split(":", 1)
    return {"objectType": kind, "objectId": ident}

class SpiceDB:
    def __init__(self):
        self.key = secrets.token_hex(16)
        grpc, http = _free_port(), _free_port()
        self.url = f"http://127.0.0.1:{http}"
        self.proc = subprocess.Popen(
            [str(ROOT / "bin/spicedb"), "serve", f"--grpc-preshared-key={self.key}",
             f"--grpc-addr=127.0.0.1:{grpc}", "--http-enabled", f"--http-addr=127.0.0.1:{http}",
             "--metrics-enabled=false", "--telemetry-endpoint=", "--log-level=error"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 20
        while True:
            try:
                self._post("/v1/schema/write", {"schema": (ROOT / "office/schema.zed").read_text()})
                return
            except OSError:
                if time.time() > deadline or self.proc.poll() is not None:
                    self.stop()
                    raise
                time.sleep(0.1)

    def _post(self, path, body):
        req = urllib.request.Request(self.url + path, json.dumps(body).encode(),
                                     {"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=2) as r:
            return json.load(r)

    def write(self, *updates):
        """updates: (op, resource, relation, person[, expires_epoch]); all applied atomically."""
        out = []
        for op, resource, relation, subject, *expires in updates:
            rel = {"resource": _ref(resource), "relation": relation, "subject": {"object": _ref(subject)}}
            if expires:
                rel["optionalExpiresAt"] = datetime.fromtimestamp(expires[0], timezone.utc).isoformat()
            out.append({"operation": f"OPERATION_{op.upper()}", "relationship": rel})
        self._post("/v1/relationships/write", {"updates": out})

    def delete_subject(self, resource_type, person):
        self._post("/v1/relationships/delete", {"relationshipFilter": {
            "resourceType": resource_type,
            "optionalSubjectFilter": {"subjectType": "person", "optionalSubjectId": person}}})

    def check(self, resource, permission, person):
        res = self._post("/v1/permissions/check", {
            "consistency": {"fullyConsistent": True}, "resource": _ref(resource),
            "permission": permission, "subject": {"object": _ref(person)}})
        # anything else, including "conditional", is a deny
        return res.get("permissionship") == "PERMISSIONSHIP_HAS_PERMISSION"

    def stop(self):
        self.proc.kill()
        self.proc.wait()
