from __future__ import annotations

from fastapi.testclient import TestClient

from auspex.api import Settings, create_app
from auspex.clock import ManualClock
from helpers import leaf, pay, rule, spec

T = 1_700_000_000.0


def review_spec() -> dict:
    return spec([rule("R_REVIEW", leaf("amount", "gte", 100), score=0, action="review", reason="MANUAL_REVIEW")])


def create_policy_http(client, headers, name="payment_risk", event_type="payment"):
    return client.post(
        "/api/policies", json={"name": name, "event_type": event_type, "description": "测试策略"}, headers=headers
    )


def create_and_publish(client, headers, policy_spec=None, name="payment_risk", event_type="payment", mode="active"):
    resp = create_policy_http(client, headers, name, event_type)
    assert resp.status_code == 201, resp.text
    v = client.post(f"/api/policies/{name}/versions", json={"spec": policy_spec or review_spec(), "note": "v1"}, headers=headers)
    assert v.status_code == 201, v.text
    version = v.json()["version"]
    pub = client.post(f"/api/policies/{name}/versions/{version}/publish", json={"mode": mode}, headers=headers)
    assert pub.status_code == 200, pub.text
    return version


# ---------------------------------------------------------------------------
# 基础与鉴权
# ---------------------------------------------------------------------------


def test_healthz_no_auth(client):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok" and body["db"] == "ok" and body["version"] == "1.0.0"


def test_console_served(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "Auspex" in resp.text


def test_authentication_errors_and_me(client, admin_headers):
    resp = client.get("/api/me")
    assert resp.status_code == 401 and resp.json()["error"] == "unauthorized"
    resp = client.get("/api/me", headers={"Authorization": "Bearer sk_00000000.deadbeef"})
    assert resp.status_code == 401
    resp = client.get("/api/me", headers={"Authorization": "Basic abc"})
    assert resp.status_code == 401
    resp = client.get("/api/me", headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["name"] == "bootstrap-admin" and "*" in resp.json()["scopes"]


def test_key_management_and_scopes(client, admin_headers, make_headers):
    created = client.post("/api/keys", json={"name": "reader", "scopes": ["read"]}, headers=admin_headers)
    assert created.status_code == 201
    reader = {"Authorization": f"Bearer {created.json()['token']}"}
    assert client.get("/api/me", headers=reader).json()["name"] == "reader"
    assert client.get("/api/policies", headers=reader).status_code == 200
    assert create_policy_http(client, reader).status_code == 403
    assert client.get("/api/audit", headers=reader).status_code == 403
    assert client.get("/metrics", headers=reader).status_code == 403
    assert client.post("/api/keys", json={"name": "x", "scopes": ["read"]}, headers=reader).status_code == 403

    ops = make_headers("ops", ["read", "audit:read", "metrics:read"])
    metrics = client.get("/metrics", headers=ops)
    assert metrics.status_code == 200 and "text/plain" in metrics.headers["content-type"]
    assert "auspex_decisions_by_action" in metrics.text
    assert client.get("/api/audit", headers=ops).status_code == 200
    verify = client.get("/api/audit/verify", headers=ops)
    assert verify.status_code == 200 and verify.json()["ok"] is True

    # 仅 decide 权限的 key：可以提交决策，不能读策略
    svc = make_headers("svc-decide", ["decide"])
    assert client.get("/api/policies", headers=svc).status_code == 403
    assert client.get("/api/me", headers=svc).status_code == 200

    keys = client.get("/api/keys", headers=admin_headers).json()["items"]
    assert {k["name"] for k in keys} >= {"bootstrap-admin", "reader", "ops", "svc-decide"}
    assert all("digest" not in k for k in keys)

    revoked = client.delete(f"/api/keys/{created.json()['key_id']}", headers=admin_headers)
    assert revoked.status_code == 200 and revoked.json()["revoked"] is True
    assert client.get("/api/policies", headers=reader).status_code == 401
    assert client.delete(f"/api/keys/{created.json()['key_id']}", headers=admin_headers).status_code == 404
    assert client.post("/api/keys", json={"name": "bad", "scopes": ["nope"]}, headers=admin_headers).status_code == 403


# ---------------------------------------------------------------------------
# 策略与版本 HTTP 流程
# ---------------------------------------------------------------------------


def test_policy_version_http_lifecycle(client, admin_headers):
    assert create_policy_http(client, admin_headers).status_code == 201
    assert create_policy_http(client, admin_headers).status_code == 409
    listed = client.get("/api/policies", headers=admin_headers).json()["items"]
    assert [p["name"] for p in listed] == ["payment_risk"]

    v1 = client.post(
        "/api/policies/payment_risk/versions", json={"spec": review_spec(), "note": "v1"}, headers=admin_headers
    )
    assert v1.status_code == 201
    assert v1.json()["version"] == 1 and v1.json()["status"] == "draft"
    versions = client.get("/api/policies/payment_risk/versions", headers=admin_headers).json()["items"]
    assert len(versions) == 1 and versions[0]["version"] == 1
    got = client.get("/api/policies/payment_risk/versions/1", headers=admin_headers)
    assert got.status_code == 200 and got.json()["spec"]["rules"][0]["id"] == "R_REVIEW"

    v2_spec = spec(
        [
            rule("R_REVIEW", leaf("amount", "gte", 500), score=20, action="review", reason="MANUAL_REVIEW", priority=1),
            rule("R_VEL", leaf("indicators.tx", "gte", 3), score=40, reason="VELOCITY", priority=2),
        ],
        indicators=[{"name": "tx", "entity": "user", "measure": "count", "window_sec": 600}],
    )
    bad = client.put(
        "/api/policies/payment_risk/versions/1", json={"spec": {"rules": []}}, headers=admin_headers
    )
    assert bad.status_code == 422
    assert bad.json()["error"] == "invalid" and bad.json()["detail"]["errors"]
    updated = client.put(
        "/api/policies/payment_risk/versions/1",
        json={"spec": v2_spec, "expected_revision": 1, "note": "v2"},
        headers=admin_headers,
    )
    assert updated.status_code == 200 and updated.json()["revision"] == 2 and updated.json()["note"] == "v2"
    stale = client.put(
        "/api/policies/payment_risk/versions/1",
        json={"spec": v2_spec, "expected_revision": 1},
        headers=admin_headers,
    )
    assert stale.status_code == 409

    published = client.post(
        "/api/policies/payment_risk/versions/1/publish", json={"mode": "active"}, headers=admin_headers
    )
    assert published.status_code == 200
    assert published.json()["active_version"] == 1 and published.json()["active"]["spec"]["thresholds"]["challenge"] == 30
    again = client.post(
        "/api/policies/payment_risk/versions/1/publish", json={"mode": "active"}, headers=admin_headers
    )
    assert again.status_code == 409
    # 已生效版本不可修改
    assert client.put(
        "/api/policies/payment_risk/versions/1", json={"spec": review_spec()}, headers=admin_headers
    ).status_code == 409

    v2 = client.post(
        "/api/policies/payment_risk/versions", json={"spec": review_spec(), "note": "v2 draft"}, headers=admin_headers
    )
    assert v2.status_code == 201 and v2.json()["version"] == 2
    shadow = client.post(
        "/api/policies/payment_risk/versions/2/publish", json={"mode": "shadow"}, headers=admin_headers
    )
    assert shadow.status_code == 200 and shadow.json()["shadow_version"] == 2
    promoted = client.post("/api/policies/payment_risk/promote-shadow", headers=admin_headers)
    assert promoted.status_code == 200
    assert promoted.json()["active_version"] == 2 and promoted.json()["shadow_version"] is None
    rolled = client.post("/api/policies/payment_risk/rollback", json={"version": 1}, headers=admin_headers)
    assert rolled.status_code == 200 and rolled.json()["active_version"] == 1
    assert client.post("/api/policies/payment_risk/promote-shadow", headers=admin_headers).status_code == 409
    assert client.post("/api/policies/payment_risk/rollback", json={"version": 1}, headers=admin_headers).status_code == 409

    diff = client.get("/api/policies/payment_risk/diff?v1=1&v2=2", headers=admin_headers)
    assert diff.status_code == 200 and diff.json()["rules"]["removed"][0]["id"] == "R_VEL"
    detail = client.get("/api/policies/payment_risk", headers=admin_headers).json()
    assert detail["active_version"] == 1 and len(detail["versions"]) == 2

    # 草稿删除
    v3 = client.post("/api/policies/payment_risk/versions", json={"spec": review_spec()}, headers=admin_headers)
    v3_num = v3.json()["version"]
    assert client.delete(f"/api/policies/payment_risk/versions/{v3_num}", headers=admin_headers).status_code == 200
    assert client.delete("/api/policies/payment_risk/versions/1", headers=admin_headers).status_code == 409
    assert client.get("/api/policies/missing", headers=admin_headers).status_code == 404
    assert client.get("/api/policies/payment_risk/versions/99", headers=admin_headers).status_code == 404


# ---------------------------------------------------------------------------
# 决策 / 名单 / 案件 / 审计 HTTP 流程
# ---------------------------------------------------------------------------


def test_full_decision_flow_over_http(client, admin_headers, make_headers):
    create_and_publish(client, admin_headers)
    svc = make_headers("svc", ["decide", "read"])
    event = pay("e1", user_id="u1", device_id="d1", amount=500)

    first = client.post("/api/v1/decisions", json=event, headers=svc)
    assert first.status_code == 201, first.text
    d = first.json()
    assert d["action"] == "review" and d["replayed"] is False
    assert "case" not in d  # 决策响应不内嵌 case，需查详情/列表

    replay = client.post("/api/v1/decisions", json=event, headers=svc)
    assert replay.status_code == 200
    assert replay.json()["replayed"] is True and replay.json()["decision_id"] == d["decision_id"]

    conflict = client.post("/api/v1/decisions", json=pay("e1", amount=999), headers=svc)
    assert conflict.status_code == 409 and conflict.json()["error"] == "conflict"

    # 幂等键
    event2 = pay("e2", user_id="u2", device_id="d2", amount=50)
    h = {**svc, "Idempotency-Key": "idem-1"}
    assert client.post("/api/v1/decisions", json=event2, headers=h).status_code == 201
    r2 = client.post("/api/v1/decisions", json=event2, headers=h)
    assert r2.status_code == 200 and r2.json()["replayed"] is True
    with_key = pay("e2", user_id="u2", device_id="d2", amount=51)
    assert client.post("/api/v1/decisions", json=with_key, headers=h).status_code == 409

    # 未知事件类型 / 校验失败
    no_policy = client.post("/api/v1/decisions", json=pay("e3", event_type="login"), headers=svc)
    assert no_policy.status_code == 422 and no_policy.json()["detail"]["reason"] == "no_active_policy"
    bad = client.post("/api/v1/decisions", json=pay("e4", amount=-5), headers=svc)
    assert bad.status_code == 422 and bad.json()["error"] == "invalid"

    listed = client.get("/api/v1/decisions", headers=svc).json()
    assert listed["total"] == 2
    assert listed["items"][0]["event_id"] == "e2"  # 最新在前
    detail = client.get(f"/api/v1/decisions/{d['decision_id']}", headers=svc)
    assert detail.status_code == 200
    assert detail.json()["case"]["status"] == "open"
    assert detail.json()["payload"]["amount"] == 500
    assert client.get("/api/v1/decisions/dec_missing", headers=svc).status_code == 404

    # 案件：认领 → 确认欺诈并拉黑用户 → 后续请求被硬名单短路
    case_id = detail.json()["case"]["id"]
    cases = client.get("/api/cases", headers=svc).json()
    assert cases["total"] == 1 and cases["items"][0]["id"] == case_id
    analyst = make_headers("analyst", ["read", "cases:write"])
    claimed = client.post(f"/api/cases/{case_id}/claim", headers=analyst)
    assert claimed.status_code == 200 and claimed.json()["assignee"] == "analyst"
    assert client.post(f"/api/cases/{case_id}/claim", headers=svc).status_code == 403
    resolved = client.post(
        f"/api/cases/{case_id}/resolve",
        json={"resolution": "confirmed_fraud", "note": "确认盗刷", "blacklist": ["user"]},
        headers=analyst,
    )
    assert resolved.status_code == 200
    body = resolved.json()
    assert body["status"] == "confirmed_fraud"
    assert [e["entity_type"] for e in body["blacklist_added"]] == ["user"]
    assert client.post(
        f"/api/cases/{case_id}/resolve", json={"resolution": "false_positive"}, headers=analyst
    ).status_code == 409

    blocked = client.post("/api/v1/decisions", json=pay("e9", user_id="u1", amount=10), headers=svc)
    assert blocked.status_code == 201
    assert blocked.json()["action"] == "reject" and blocked.json()["short_circuit"] == "blacklist"
    blocked_detail = client.get(f"/api/v1/decisions/{blocked.json()['decision_id']}", headers=svc).json()
    assert blocked_detail["case"] is None

    # 名单 HTTP
    entry = client.post(
        "/api/lists",
        json={"list_type": "whitelist", "entity_type": "user", "entity_value": "vip", "reason": "VIP"},
        headers=admin_headers,
    )
    assert entry.status_code == 201
    assert client.post(
        "/api/lists",
        json={"list_type": "whitelist", "entity_type": "user", "entity_value": "vip"},
        headers=admin_headers,
    ).status_code == 409
    lists = client.get("/api/lists?list_type=whitelist", headers=admin_headers).json()
    assert lists["total"] == 1
    revoked = client.delete(f"/api/lists/{entry.json()['id']}", headers=admin_headers)
    assert revoked.status_code == 200 and revoked.json()["active"] is False
    assert client.delete(f"/api/lists/{entry.json()['id']}", headers=admin_headers).status_code == 409

    # 总览与指标
    overview = client.get("/api/overview", headers=admin_headers).json()
    assert overview["decisions"]["total"] == 3
    assert overview["decisions"]["actions_total"]["review"] == 1
    assert overview["cases"]["by_status"]["confirmed_fraud"] == 1
    assert overview["lists"]["blacklist"] == 1 and overview["lists"]["whitelist"] == 0
    assert [p["name"] for p in overview["policies"]] == ["payment_risk"]
    assert overview["audit"]["entries"] > 0
    metrics = client.get("/metrics", headers=admin_headers)
    assert metrics.status_code == 200
    assert "auspex_decision_requests_total" in metrics.text
    assert "auspex_http_request_duration_ms_bucket" in metrics.text
    assert 'auspex_cases_by_status{status="confirmed_fraud"} 1' in metrics.text


def test_simulation_http_and_audit_tamper(client, admin_headers, app):
    v1 = create_and_publish(client, admin_headers)
    # 造一条历史决策
    assert client.post("/api/v1/decisions", json=pay("e1", amount=500), headers=admin_headers).status_code == 201
    v2 = client.post(
        "/api/policies/payment_risk/versions",
        json={"spec": spec([rule("R_ALLOW", leaf("amount", "gte", 999999), score=10, reason="NEVER")])},
        headers=admin_headers,
    ).json()
    sim = client.post(
        f"/api/policies/payment_risk/versions/{v2['version']}/simulate",
        json={"sample_size": 50},
        headers=admin_headers,
    )
    assert sim.status_code == 200
    body = sim.json()
    assert body["summary"]["total"] == 1 and body["summary"]["changed"] == 1
    assert body["summary"]["downgraded"] == 1
    assert body["samples"][0]["old_action"] == "review" and body["samples"][0]["new_action"] == "allow"
    assert body["samples"][0]["occurred_at"] is not None
    sims = client.get("/api/simulations?policy=payment_risk", headers=admin_headers).json()
    assert sims["total"] == 1
    assert client.get(f"/api/simulations/{body['simulation_id']}", headers=admin_headers).status_code == 200
    assert client.get("/api/simulations/sim_missing", headers=admin_headers).status_code == 404

    # 只有 simulate 作用域才能跑仿真
    reader = {"Authorization": "Bearer " + __import__("pathlib").Path(app.state.settings.token_file).read_text(encoding="utf-8").strip()}
    created = client.post("/api/keys", json={"name": "no-sim", "scopes": ["read"]}, headers=reader).json()
    assert client.post(
        f"/api/policies/payment_risk/versions/{v2['version']}/simulate", json={}, headers={"Authorization": f"Bearer {created['token']}"}
    ).status_code == 403

    verify = client.get("/api/audit/verify", headers=admin_headers).json()
    assert verify["ok"] is True
    audit = client.get("/api/audit?action=simulation.run", headers=admin_headers).json()
    assert audit["total"] == 1
    with app.state.db.write() as conn:
        conn.execute("UPDATE audit SET detail='{}' WHERE seq=1")
    broken = client.get("/api/audit/verify", headers=admin_headers).json()
    assert broken["ok"] is False and broken["broken_at"] == 1
    assert v1 == 1


def test_generic_idempotency_on_management_endpoints(client, admin_headers):
    headers = {**admin_headers, "Idempotency-Key": "mk-1"}
    body = {"name": "payment_risk", "event_type": "payment", "description": "d"}
    first = client.post("/api/policies", json=body, headers=headers)
    second = client.post("/api/policies", json=body, headers=headers)
    assert first.status_code == 201 and second.status_code == 201
    assert second.json()["name"] == "payment_risk" and second.json()["created_at"] == first.json()["created_at"]
    conflict = client.post("/api/policies", json={**body, "description": "changed"}, headers=headers)
    assert conflict.status_code == 409
    # 幂等键被复用到别的路径也冲突
    reuse = client.post("/api/lists", json={"list_type": "blacklist", "entity_type": "user", "entity_value": "u1"}, headers=headers)
    assert reuse.status_code == 409

    list_headers = {**admin_headers, "Idempotency-Key": "mk-2"}
    list_body = {"list_type": "blacklist", "entity_type": "user", "entity_value": "u5"}
    a = client.post("/api/lists", json=list_body, headers=list_headers)
    b = client.post("/api/lists", json=list_body, headers=list_headers)
    assert a.status_code == 201 and b.status_code == 201 and a.json()["id"] == b.json()["id"]
    assert client.get("/api/lists", headers=admin_headers).json()["total"] == 1


def test_rate_limit_and_body_limit(tmp_path):
    tight = Settings(
        db_path=str(tmp_path / "tight.db"),
        token_file=str(tmp_path / "tight.token"),
        start_worker=False,
        rate_capacity=2,
        rate_refill=0,
        max_body_bytes=180,
    )
    app = create_app(tight, ManualClock(T))
    with TestClient(app) as client:
        token = (tmp_path / "tight.token").read_text(encoding="utf-8").strip()
        headers = {"Authorization": f"Bearer {token}"}
        assert client.get("/api/me", headers=headers).status_code == 200
        assert client.get("/api/me", headers=headers).status_code == 200
        limited = client.get("/api/me", headers=headers)
        assert limited.status_code == 429 and limited.json()["error"] == "rate_limited"
        assert limited.headers.get("retry-after") == "1"
    # 请求体超限：中间件在鉴权/路由前直接 413
    big = Settings(
        db_path=str(tmp_path / "big.db"),
        token_file=str(tmp_path / "big.token"),
        start_worker=False,
        rate_capacity=100,
        rate_refill=100,
        max_body_bytes=180,
    )
    app2 = create_app(big, ManualClock(T))
    with TestClient(app2) as client:
        token = (tmp_path / "big.token").read_text(encoding="utf-8").strip()
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        resp = client.post("/api/v1/decisions", content=b'{"padding":"' + b"x" * 400 + b'"}', headers=headers)
        assert resp.status_code == 413 and resp.json()["error"] == "payload_too_large"


def test_unknown_route_and_method_errors(client):
    resp = client.get("/api/nope")
    assert resp.status_code == 404
    resp = client.get("/api/policies")
    assert resp.status_code == 401 and resp.json()["error"] == "unauthorized"
