"""Append-only audit log. Each row hashes the previous one; the head is kept in a second file."""
import hashlib, json, time
from pathlib import Path

class Audit:
    def __init__(self, path):
        self.path, self.head_path = Path(path), Path(f"{path}.head")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("")
        self.seq, self.prev = 0, "0" * 64
        self.head_path.write_text(f"0 {self.prev}")

    def record(self, **entry):
        row = {"seq": self.seq + 1, "ts": round(time.time(), 3), **entry, "prev": self.prev}
        line = json.dumps(row, sort_keys=True)
        with self.path.open("a") as f:
            f.write(line + "\n")
        self.seq, self.prev = row["seq"], hashlib.sha256(line.encode()).hexdigest()
        self.head_path.write_text(f"{self.seq} {self.prev}")

    def verify(self):
        prev, seq = "0" * 64, 0
        for line in self.path.read_text().splitlines():
            try:
                row = json.loads(line)
                if row["prev"] != prev or row["seq"] != seq + 1:
                    return False
            except (ValueError, KeyError):
                return False
            prev, seq = hashlib.sha256(line.encode()).hexdigest(), seq + 1
        # shortcut: head file sits next to the log; ship it off-host before trusting it against an admin
        return self.head_path.read_text() == f"{seq} {prev}"
