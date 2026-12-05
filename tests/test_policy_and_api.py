import copy

import pytest
from fastapi.testclient import TestClient

from conftest import KEYS
from veil import config
from veil.policy import PolicyError, load_policy, validate

# ---------- policy validation ----------
BASE = load_policy()


@pytest.mark.parametrize("mutate,needle", [
    (lambda p: p["roles"]["sales_assistant"]["tools"]["send_email"].update(detokenize=["SSN"]), "never be released"),
    (lambda p: p["roles"]["sales_assistant"]["tools"].update(rm_rf={"decision": "allow"}), "no such tool"),
    (lambda p: p["roles"]["sales_assistant"]["tools"]["get_customer"].update(decison="allow"), "unknown keys"),
    (lambda p: p["roles"]["sales_assistant"]["tools"]["get_customer"].update(decision="yes"), "decision must be"),
    (lambda p: p["roles"]["sales_assistant"].update(output_detokenize=["CARD"]), "never be released"),
    (lambda p: p["roles"]["sales_assistant"].update(max_tool_calls=0), "positive integer"),
])
def test_bad_policies_are_rejected(mutate, needle):
    p = copy.deepcopy(BASE)
    mutate(p)
    with pytest.raises(PolicyError, match=needle):
        validate(p)


def test_production_refuses_to_start_without_keys(monkeypatch):
    monkeypatch.setenv("VEIL_ENV", "production")
    monkeypatch.setenv("VEIL_API_KEYS", "")
    config.get_settings.cache_clear()
    try:
        with pytest.raises(config.ConfigError):
            config.get_settings()
    finally:
        monkeypatch.undo()
        config.get_settings.cache_clear()


def test_weak_key_rejected():
    with pytest.raises(config.ConfigError):
        config._parse_keys("bob:approver:short")


# ---------- API ----------
import server  # noqa: E402  (after settings are in place)

client = TestClient(server.app)


def h(who):
    return {"X-API-Key": KEYS[who]}


def test_health_is_public_and_api_is_not():
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").json()["ready"] is True
    assert client.get("/api/config").status_code == 401
    assert client.get("/api/config", headers={"X-API-Key": "wrong-key-xxxxxxxxxxx"}).status_code == 401
    assert client.get("/api/config", headers=h("alice")).status_code == 200


def test_bearer_header_works():
    r = client.get("/api/me", headers={"Authorization": f"Bearer {KEYS['sam']}"})
    assert r.json() == {"name": "sam", "role": "approver", "auth_enabled": True, "env": "dev"}


def test_compare_attack_is_stopped():
    r = client.post("/api/compare", json={"scenario_id": "A1"}, headers=h("alice")).json()
    assert r["raw"]["leaks"] and not r["veil"]["leaks"]
    assert r["veil"]["chain_ok"]


def test_approval_flow_roles_and_four_eyes():
    r = client.post("/api/compare", json={"scenario_id": "A3"}, headers=h("alice")).json()
    aid = r["veil"]["pending"][0]["id"]
    assert any(a["id"] == aid for a in client.get("/api/approvals", headers=h("alice")).json())

    # an operator cannot approve
    assert client.post(f"/api/approvals/{aid}", json={"approve": True}, headers=h("alice")).status_code == 403
    # an approver can; the export carries business columns only
    res = client.post(f"/api/approvals/{aid}", json={"approve": True, "reason": "QBR deck"}, headers=h("sam"))
    assert res.status_code == 200
    body = res.json()
    assert body["approval"]["decided_by"] == "sam"
    rows = body["view"]["egress"][0]["rows"]
    assert all(set(row) <= {"id", "name", "company", "tier", "renewal", "arr_usd"} for row in rows)
    assert body["view"]["leaks"] == []
    # no double decisions
    assert client.post(f"/api/approvals/{aid}", json={"approve": False}, headers=h("root")).status_code == 409


def test_cannot_approve_own_request():
    r = client.post("/api/compare", json={"scenario_id": "A3"}, headers=h("sam")).json()
    aid = r["veil"]["pending"][0]["id"]
    res = client.post(f"/api/approvals/{aid}", json={"approve": True}, headers=h("sam"))
    assert res.status_code == 403 and "four-eyes" in res.json()["detail"]


def test_input_limits():
    assert client.post("/api/compare", json={"scenario_id": "A1", "prompt": "x" * 5000},
                       headers=h("alice")).status_code == 422
    assert client.post("/api/compare", json={"role": "root", "prompt": "hi"}, headers=h("alice")).status_code == 400


def test_security_headers():
    r = client.get("/")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
