"""PII detection + reversible tokenization (the "vault").

The model never sees raw sensitive values: they are swapped for stable tokens
like <EMAIL_1>. Only the gateway can turn a token back into the real value, and
only when policy allows it for a specific tool + destination.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

# Ordered: more specific patterns first so they win overlaps.
PATTERNS: list[tuple[str, re.Pattern]] = [
    ("API_KEY", re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|ant)?[-_]?[A-Za-z0-9]{16,}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE", re.compile(r"(?:\+?1[ .-]?)?\(?\b\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b")),
    ("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    # Dates count as birth dates only with context, so business dates stay readable.
    ("DOB", re.compile(r"(?i)(?<=dob: )\d{4}-\d{2}-\d{2}|(?<=dob )\d{4}-\d{2}-\d{2}|(?<=born )\d{4}-\d{2}-\d{2}")),
]

# Structured fields are classified by key name, whatever the value looks like.
SENSITIVE_KEYS = {"email": "EMAIL", "phone": "PHONE", "ssn": "SSN", "tax_id": "SSN", "card": "CARD",
                  "card_number": "CARD", "dob": "DOB", "date_of_birth": "DOB", "api_key": "API_KEY"}

TOKEN_RE = re.compile(r"<([A-Z_]+)_(\d+)>")

# Data classes considered sensitive enough that they are never detokenized
# to anything outside the trust boundary, whatever the policy says.
NEVER_EGRESS = {"SSN", "CARD", "API_KEY"}


def _luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(nums) <= 16:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass
class Finding:
    kind: str
    value: str
    start: int
    end: int


def detect(text: str) -> list[Finding]:
    """Return non-overlapping PII findings in text."""
    found: list[Finding] = []
    taken: list[tuple[int, int]] = []
    for kind, pat in PATTERNS:
        for m in pat.finditer(text):
            s, e = m.span()
            if any(s < te and e > ts for ts, te in taken):
                continue
            if kind == "CARD" and not _luhn_ok(m.group()):
                continue
            if kind == "IP" and not all(0 <= int(p) <= 255 for p in m.group().split(".")):
                continue
            found.append(Finding(kind, m.group(), s, e))
            taken.append((s, e))
    return sorted(found, key=lambda f: f.start)


@dataclass
class Vault:
    """Per-session token <-> value store. Lives only inside the gateway."""
    _by_value: dict[str, str] = field(default_factory=dict)
    _by_token: dict[str, tuple[str, str]] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=dict)

    def tokenize_value(self, kind: str, value: str) -> str:
        if value in self._by_value:
            return self._by_value[value]
        n = self._counters.get(kind, 0) + 1
        self._counters[kind] = n
        tok = f"<{kind}_{n}>"
        self._by_value[value] = tok
        self._by_token[tok] = (kind, value)
        return tok

    def redact(self, text: str) -> tuple[str, list[Finding]]:
        """Redact text. JSON is walked so sensitive fields are caught by key name."""
        try:
            data = json.loads(text)
        except ValueError:
            return self._redact_text(text)
        if not isinstance(data, (dict, list)):
            return self._redact_text(text)
        found: list[Finding] = []

        def walk(o, key=None):
            if isinstance(o, dict):
                return {k: walk(v, k) for k, v in o.items()}
            if isinstance(o, list):
                return [walk(v, key) for v in o]
            if isinstance(o, str):
                kind = SENSITIVE_KEYS.get((key or "").lower())
                if kind:
                    found.append(Finding(kind, o, 0, len(o)))
                    return self.tokenize_value(kind, o)
                red, f = self._redact_text(o)
                found.extend(f)
                return red
            return o

        return json.dumps(walk(data)), found

    def _redact_text(self, text: str) -> tuple[str, list[Finding]]:
        findings = detect(text)
        out, last = [], 0
        for f in findings:
            out.append(text[last:f.start])
            out.append(self.tokenize_value(f.kind, f.value))
            last = f.end
        out.append(text[last:])
        return "".join(out), findings

    def kind_of(self, token: str) -> str | None:
        hit = self._by_token.get(token)
        return hit[0] if hit else None

    def detokenize(self, text: str, allowed_kinds: set[str],
                   value_ok=None) -> tuple[str, list[str], list[str]]:
        """Replace tokens with real values for allowed kinds only.

        value_ok(kind, value) is an optional extra check (e.g. data-owner binding).
        Returns (text, released_kinds, withheld_kinds).
        """
        released, withheld = [], []

        def sub(m: re.Match) -> str:
            tok = m.group(0)
            hit = self._by_token.get(tok)
            if not hit:
                return tok
            kind, value = hit
            if kind in allowed_kinds and kind not in NEVER_EGRESS and (value_ok is None or value_ok(kind, value)):
                released.append(kind)
                return value
            withheld.append(kind)
            return tok

        return TOKEN_RE.sub(sub, text), released, withheld

    def all_values(self) -> set[str]:
        return set(self._by_value)
