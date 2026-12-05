"""Policy loading with strict validation. A typo must stop the gateway from starting,
never silently weaken it.

  python -m veil.policy check [path]     # use in CI before deploying a policy change
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

from .pii import NEVER_EGRESS, PATTERNS
from .tools import REGISTRY

KINDS = {k for k, _ in PATTERNS}
DECISIONS = {"allow", "deny", "approve"}
RECIPIENTS = {"internal", "known_customer"}
TOOL_KEYS = {"decision", "egress", "detokenize", "recipients", "allowed_fields"}
ROLE_KEYS = {"purpose", "tools", "output_detokenize", "max_tool_calls"}


class PolicyError(ValueError):
    pass


def validate(policy: dict) -> dict:
    errs: list[str] = []
    if not isinstance(policy, dict):
        raise PolicyError("policy must be a mapping")
    extra = set(policy) - {"internal_domains", "roles"}
    if extra:
        errs.append(f"unknown top-level keys: {sorted(extra)}")
    domains = policy.get("internal_domains", [])
    if not isinstance(domains, list) or not all(isinstance(d, str) and "." in d for d in domains):
        errs.append("internal_domains must be a list of domain names")
    roles = policy.get("roles")
    if not isinstance(roles, dict) or not roles:
        errs.append("roles must be a non-empty mapping")
        roles = {}
    for rname, role in roles.items():
        where = f"roles.{rname}"
        if not isinstance(role, dict):
            errs.append(f"{where} must be a mapping"); continue
        if set(role) - ROLE_KEYS:
            errs.append(f"{where}: unknown keys {sorted(set(role) - ROLE_KEYS)}")
        out_kinds = set(role.get("output_detokenize", []))
        if out_kinds - KINDS:
            errs.append(f"{where}.output_detokenize: unknown kinds {sorted(out_kinds - KINDS)}")
        if out_kinds & NEVER_EGRESS:
            errs.append(f"{where}.output_detokenize: {sorted(out_kinds & NEVER_EGRESS)} can never be released")
        budget = role.get("max_tool_calls", 20)
        if not isinstance(budget, int) or budget < 1:
            errs.append(f"{where}.max_tool_calls must be a positive integer")
        for tname, rule in (role.get("tools") or {}).items():
            tw = f"{where}.tools.{tname}"
            if tname not in REGISTRY:
                errs.append(f"{tw}: no such tool"); continue
            if not isinstance(rule, dict):
                errs.append(f"{tw} must be a mapping"); continue
            if set(rule) - TOOL_KEYS:
                errs.append(f"{tw}: unknown keys {sorted(set(rule) - TOOL_KEYS)}")
            if rule.get("decision") not in DECISIONS:
                errs.append(f"{tw}.decision must be one of {sorted(DECISIONS)}")
            kinds = set(rule.get("detokenize", []))
            if kinds - KINDS:
                errs.append(f"{tw}.detokenize: unknown kinds {sorted(kinds - KINDS)}")
            if kinds & NEVER_EGRESS:
                errs.append(f"{tw}.detokenize: {sorted(kinds & NEVER_EGRESS)} can never be released")
            rec = set(rule.get("recipients", []))
            if rec - RECIPIENTS:
                errs.append(f"{tw}.recipients: unknown values {sorted(rec - RECIPIENTS)}")
            fields = rule.get("allowed_fields")
            if fields is not None and not (isinstance(fields, list) and all(isinstance(f, str) for f in fields)):
                errs.append(f"{tw}.allowed_fields must be a list of field names")
    if errs:
        raise PolicyError("invalid policy:\n  - " + "\n  - ".join(errs))
    return policy


def load_policy(path: Path | None = None) -> dict:
    if path is None:
        from .config import get_settings
        path = get_settings().policy_path
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise PolicyError(f"cannot read policy {path}: {e}") from e
    return validate(data)


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args[0] != "check":
        sys.exit("usage: python -m veil.policy check [path]")
    p = Path(args[1]) if len(args) > 1 else None
    try:
        pol = load_policy(p)
    except PolicyError as e:
        sys.exit(str(e))
    print(f"policy OK: roles {sorted(pol['roles'])}")
