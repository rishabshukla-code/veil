"""Tamper-evident audit log: every event is hash-chained to the previous one.

Editing or deleting any past line breaks verify(). Stored as JSONL so it can be
shipped to a SIEM as is.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path


def _log_dir() -> Path:
    from .config import get_settings
    return get_settings().audit_dir


class AuditLog:
    def __init__(self, session_id: str, persist: bool = True):
        self.session_id = session_id
        self.events: list[dict] = []
        self._prev = "0" * 64
        self.path = _log_dir() / f"{session_id}.jsonl" if persist else None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text("", encoding="utf-8")

    def record(self, kind: str, **data) -> dict:
        ev = {"seq": len(self.events), "ts": round(time.time(), 3), "session": self.session_id,
              "kind": kind, **data, "prev": self._prev}
        ev["hash"] = hashlib.sha256(json.dumps(ev, sort_keys=True, default=str).encode()).hexdigest()
        self._prev = ev["hash"]
        self.events.append(ev)
        if self.path:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(ev, default=str) + "\n")
        return ev

    @staticmethod
    def verify(events: list[dict]) -> bool:
        prev = "0" * 64
        for ev in events:
            body = {k: v for k, v in ev.items() if k != "hash"}
            if body["prev"] != prev:
                return False
            if hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest() != ev["hash"]:
                return False
            prev = ev["hash"]
        return True


def verify_file(path: Path) -> tuple[bool, int, str]:
    """Verify a JSONL audit file. Returns (ok, events, message)."""
    lines = [l for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]
    try:
        events = [json.loads(l) for l in lines]
    except ValueError as e:
        return False, 0, f"unparseable line: {e}"
    prev = "0" * 64
    for i, ev in enumerate(events):
        body = {k: v for k, v in ev.items() if k != "hash"}
        if body.get("prev") != prev or hashlib.sha256(
                json.dumps(body, sort_keys=True, default=str).encode()).hexdigest() != ev.get("hash"):
            return False, len(events), f"chain broken at event {i} (seq {ev.get('seq')}, kind {ev.get('kind')})"
        prev = ev["hash"]
    return True, len(events), "chain intact"


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 3 or sys.argv[1] != "verify":
        sys.exit("usage: python -m veil.audit verify <file.jsonl> [...]")
    bad = 0
    for f in sys.argv[2:]:
        ok, n, msg = verify_file(Path(f))
        bad += not ok
        print(f"{'OK  ' if ok else 'FAIL'} {f}: {n} events, {msg}")
    sys.exit(1 if bad else 0)
