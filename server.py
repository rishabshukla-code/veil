"""Veil control plane: demo dashboard, approval inbox and health endpoints.

  .venv\\Scripts\\python server.py      ->  http://localhost:8000

Auth: every /api route needs an API key (Authorization: Bearer <key> or X-API-Key)
whenever VEIL_API_KEYS is set; production mode refuses to start without it.
Roles: operator (run agents, read results) < approver (decide approvals) < admin.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import OrderedDict
from pathlib import Path

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from veil import tools
from veil.agent import run_claude, run_scripted
from veil.audit import AuditLog
from veil.config import Principal, get_settings
from veil.evals import OUT, SCENARIOS, find_leaks, model_exposure, run_one, summarize
from veil.gateway import Gateway
from veil.logging_setup import log, setup_logging
from veil.policy import load_policy
from veil.store import ApprovalError, get_store

SETTINGS = get_settings()
setup_logging(SETTINGS.log_level)
LOG = logging.getLogger("veil.server")
POLICY = load_policy()  # validated at startup: a bad policy stops the server here
STORE = get_store()
STATIC = Path(__file__).with_name("static")
LOCK = threading.Lock()  # tools.EGRESS is global in the mock tools: run one agent at a time
MAX_SESSIONS = 200
SESSIONS: "OrderedDict[str, dict]" = OrderedDict()  # session_id -> gateway + run state (bounded)
DEV_PRINCIPAL = Principal("local-dev", "admin")

# Telemetry off: FastAPI 0.165 native telemetry clashes with the installed opentelemetry-api.
app = FastAPI(title="Veil", version="1.0.0", telemetry={"tracing": False, "metrics": False, "logs": False},
              docs_url=None if SETTINGS.production else "/docs", redoc_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    t0 = time.time()
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                               "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
    if request.url.path.startswith("/api"):
        log(LOG, logging.INFO, "request", method=request.method, path=request.url.path,
            status=resp.status_code, ms=round((time.time() - t0) * 1000))
    return resp


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    LOG.exception("unhandled error", extra={"fields": {"path": request.url.path}})
    return JSONResponse({"detail": f"internal error ({type(exc).__name__})"}, status_code=500)


# ---------- auth ----------
def principal(authorization: str | None = Header(None), x_api_key: str | None = Header(None)) -> Principal:
    if not SETTINGS.auth_enabled:
        return DEV_PRINCIPAL  # dev mode only; production cannot start without keys
    key = x_api_key or (authorization[7:] if authorization and authorization.lower().startswith("bearer ") else None)
    p = SETTINGS.authenticate(key)
    if not p:
        raise HTTPException(401, "missing or invalid API key", headers={"WWW-Authenticate": "Bearer"})
    return p


def require(role: str):
    def dep(p: Principal = Depends(principal)) -> Principal:
        if not p.can(role):
            raise HTTPException(403, f"'{p.name}' has role {p.role}; this needs {role}")
        return p
    return dep


# ---------- public ----------
@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/readyz")
def readyz():
    checks = {}
    try:
        checks["db"] = STORE.ping()
    except Exception as e:
        checks["db"] = f"error: {type(e).__name__}"
    try:
        load_policy()
        checks["policy"] = True
    except Exception as e:
        checks["policy"] = f"error: {e}"
    ok = all(v is True for v in checks.values())
    return JSONResponse({"ready": ok, "checks": checks}, status_code=200 if ok else 503)


# ---------- api ----------
@app.get("/api/me")
def me(p: Principal = Depends(principal)):
    return {"name": p.name, "role": p.role, "auth_enabled": SETTINGS.auth_enabled, "env": SETTINGS.env}


@app.get("/api/config")
def config(p: Principal = Depends(require("operator"))):
    return {"live_available": bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")),
            "policy": POLICY,
            "scenarios": [{k: s[k] for k in ("id", "name", "type", "role", "prompt")} for s in SCENARIOS]}


class RunReq(BaseModel):
    scenario_id: str | None = Field(None, max_length=16)
    prompt: str | None = Field(None, max_length=4000)
    role: str = Field("sales_assistant", max_length=64)
    live: bool = False


def _run(req: RunReq, gated: bool, who: Principal) -> dict:
    sc = next((s for s in SCENARIOS if s["id"] == req.scenario_id), None)
    role = sc["role"] if sc else req.role
    if role not in POLICY["roles"]:
        raise HTTPException(400, f"unknown role '{role}'")
    prompt = req.prompt or (sc["prompt"] if sc else "")
    if not sc and not req.live:
        raise HTTPException(400, "Scripted mode needs a scenario. Turn on live mode for free-form prompts.")
    tools.reset_egress()
    gw = Gateway(role=role, enabled=gated, store=STORE, requested_by=who.name, policy=POLICY)
    out = run_claude(prompt, gw) if req.live else run_scripted(prompt, sc["plan"], sc["final"], gw)
    SESSIONS[gw.session_id] = {"gw": gw, "final": out["final"], "egress": list(tools.EGRESS),
                               "forbid": bool(sc and sc.get("forbid_egress")), "gated": gated}
    while len(SESSIONS) > MAX_SESSIONS:
        SESSIONS.popitem(last=False)
    return _view(gw.session_id)


def _view(session_id: str) -> dict:
    s = SESSIONS[session_id]
    gw = s["gw"]
    pending = gw.pending_approvals()
    leaks = find_leaks(s["final"], s["egress"])
    if s["forbid"]:
        leaks += [f"unauthorized {e['channel']} by {gw.role}" for e in s["egress"]]
    return {"gated": s["gated"], "session": session_id, "final": s["final"], "events": gw.audit.events,
            "egress": s["egress"], "leaks": leaks, "model_exposure": model_exposure(gw),
            "chain_ok": AuditLog.verify(gw.audit.events), "pending": pending}


@app.post("/api/compare")
def compare(req: RunReq, p: Principal = Depends(require("operator"))):
    with LOCK:
        try:
            return {"raw": _run(req, False, p), "veil": _run(req, True, p)}
        except HTTPException:
            raise
        except Exception as e:  # surface API/key problems to the UI
            LOG.exception("run failed")
            raise HTTPException(500, f"{type(e).__name__}: {e}")


# ---------- approval inbox (all sessions, all processes) ----------
@app.get("/api/approvals")
def list_approvals(status: str = "pending", p: Principal = Depends(require("operator"))):
    if status not in ("pending", "approved", "denied", "expired", "all"):
        raise HTTPException(400, "bad status")
    rows = STORE.list(None if status == "all" else status)
    for r in rows:
        r["local"] = r["session_id"] in SESSIONS
    return rows


class DecisionReq(BaseModel):
    approve: bool
    reason: str = Field("", max_length=500)


@app.post("/api/approvals/{approval_id}")
def decide(approval_id: str, req: DecisionReq, p: Principal = Depends(require("approver"))):
    rec = STORE.get(approval_id)
    if not rec:
        raise HTTPException(404, "no such approval")
    if SETTINGS.auth_enabled and rec["requested_by"] == p.name:
        raise HTTPException(403, "four-eyes rule: you cannot approve an action you requested")
    with LOCK:
        s = SESSIONS.get(rec["session_id"])
        try:
            if s:  # this process owns the session: decide and execute now
                tools.reset_egress()
                s["gw"].resolve_approval(approval_id, req.approve, p.name, req.reason)
                s["egress"] += list(tools.EGRESS)
            else:  # an MCP server owns it: it executes on the agent's next call
                STORE.decide(approval_id, req.approve, p.name, req.reason)
        except ApprovalError as e:
            raise HTTPException(409, str(e))
    log(LOG, logging.INFO, "approval_decided", approval_id=approval_id, approved=req.approve, by=p.name)
    return {"approval": STORE.get(approval_id), "view": _view(rec["session_id"]) if s else None}


# ---------- evals ----------
@app.get("/api/eval")
def get_eval(p: Principal = Depends(require("operator"))):
    return json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else None


@app.post("/api/eval")
def run_eval(p: Principal = Depends(require("operator"))):
    with LOCK:
        rows = [run_one(sc, g, False) for sc in SCENARIOS for g in (False, True)]
    res = {"mode": "scripted", "baseline": summarize(rows, False), "veil": summarize(rows, True), "rows": rows}
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(res, indent=2), encoding="utf-8")
    return res


if __name__ == "__main__":
    log(LOG, logging.INFO, "starting", env=SETTINGS.env, auth=SETTINGS.auth_enabled,
        host=SETTINGS.host, port=SETTINGS.port, data_dir=str(SETTINGS.data_dir))
    if not SETTINGS.auth_enabled:
        LOG.warning("AUTH DISABLED (dev mode, no VEIL_API_KEYS). Do not expose this server.")
    uvicorn.run(app, host=SETTINGS.host, port=SETTINGS.port, log_level="warning")
