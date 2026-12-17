from __future__ import annotations

import json

from fastapi.testclient import TestClient

from auspex import cli, metrics as metrics_mod, security
from auspex.api import Settings, create_app
from auspex.clock import ManualClock
from auspex.db import Database
from auspex.metrics import MetricRegistry
from auspex.seed import seed_demo

T = 1_700_000_000.0


def make_settings(tmp_path) -> Settings:
    return Settings(
        db_path=str(tmp_path / "seeded.db"),
        token_file=str(tmp_path / "admin.token"),
        start_worker=False,
        rate_capacity=100_000,
        rate_refill=100_000,
    )


def test_seed_demo_end_to_end(tmp_path):
    settings = make_settings(tmp_path)
    db = Database(settings.db_path)
    summary = seed_demo(db, T, settings)
    assert summary["seeded"] is True
    assert summary["decisions"] > 300 and summary["risk_events"] == summary["decisions"]
    assert set(summary["decisions_by_action"].keys()) == {"allow", "challenge", "review", "reject"}
    assert summary["decisions_by_action"]["allow"] > 0
    assert summary["decisions_by_action"]["reject"] > 0
    assert summary["cases"]["by_status"]["open"] > 0
    assert summary["cases"]["by_status"]["confirmed_fraud"] == 1
    assert summary["cases"]["by_status"]["false_positive"] == 1
    assert [c["resolution"] for c in summary["resolved_cases"]] == ["confirmed_fraud", "false_positive"]
    assert summary["resolved_cases"][0]["blacklist_added"] == ["device"]
    assert len(summary["simulations"]) == 2
    assert summary["simulations"][0]["policy"] == "payment_risk" and summary["simulations"][0]["changed"] > 0

    # 令牌文件与演示密钥
    token_file = tmp_path / "admin.token"
    assert token_file.exists() and token_file.read_text(encoding="utf-8").strip().startswith("sk_")
    keys = json.loads((tmp_path / "demo_keys.json").read_text(encoding="utf-8"))
    assert set(keys.keys()) == {"risk-service", "analyst", "policy-admin", "ops"}
    assert keys["risk-service"]["scopes"] == ["decide", "read"]

    # 策略版本状态
    policies = {p["name"]: p for p in db.query("SELECT * FROM policies")}
    assert policies["payment_risk"]["active_version"] == 2 and policies["payment_risk"]["shadow_version"] == 3
    assert policies["login_risk"]["active_version"] == 1 and policies["login_risk"]["shadow_version"] is None
    statuses = {r["version"]: r["status"] for r in db.query("SELECT * FROM ruleset_versions WHERE policy='payment_risk'")}
    assert statuses == {1: "archived", 2: "active", 3: "shadow"}
    login_statuses = {r["version"]: r["status"] for r in db.query("SELECT * FROM ruleset_versions WHERE policy='login_risk'")}
    assert login_statuses == {1: "active", 2: "draft"}

    # 影子版本在历史决策里产生了真实分歧
    evaluated = db.scalar("SELECT COUNT(*) FROM decisions WHERE shadow_json IS NOT NULL")
    disagreements = db.scalar(
        "SELECT COUNT(*) FROM decisions WHERE shadow_json IS NOT NULL AND json_extract(shadow_json,'$.would_change')=1"
    )
    assert evaluated > 0 and disagreements > 0
    assert evaluated < summary["decisions"]  # 黑/白名单短路的决策不评估影子

    # 审计链与覆盖项
    assert security.verify_audit_chain(db)["ok"] is True
    actions = {r["action"] for r in db.query("SELECT DISTINCT action FROM audit")}
    assert {"policy.created", "version.published", "list.added", "case.resolved", "simulation.run", "key.created"} <= actions

    # 二次执行直接跳过
    again = seed_demo(db, T + 100, settings)
    assert again["already_seeded"] is True and again["policies"] == 2


def test_seeded_app_console_overview_and_metrics(tmp_path):
    settings = make_settings(tmp_path)
    db = Database(settings.db_path)
    seed_demo(db, T, settings)
    app = create_app(settings, ManualClock(T + 200))
    with TestClient(app) as client:
        token = (tmp_path / "admin.token").read_text(encoding="utf-8").strip()
        headers = {"Authorization": f"Bearer {token}"}
        assert client.get("/healthz").status_code == 200
        assert client.get("/").status_code == 200
        overview = client.get("/api/overview", headers=headers)
        assert overview.status_code == 200
        body = overview.json()
        assert body["decisions"]["total"] == db.scalar("SELECT COUNT(*) FROM decisions")
        assert body["policies"] and body["cases"]["open"] > 0
        assert body["shadow"]["evaluated"] > 0 and body["shadow"]["disagreements"] > 0
        assert body["latency_ms"]["p95"] >= 0
        assert body["lists"]["blacklist"] >= 1
        assert body["simulations"] == 2
        assert client.get("/api/simulations", headers=headers).json()["total"] == 2
        assert client.get("/api/cases?status=open", headers=headers).json()["total"] == body["cases"]["open"]
        assert client.get("/api/policies/payment_risk", headers=headers).json()["active_version"] == 2
        metrics = client.get("/metrics", headers=headers)
        assert metrics.status_code == 200
        text = metrics.text
        assert "auspex_shadow_evaluations" in text and "auspex_policies_with_shadow 1" in text
        assert "auspex_list_entries_active" in text
        assert "auspex_audit_entries" in text
        verify = client.get("/api/audit/verify", headers=headers).json()
        assert verify["ok"] is True
        # 演示密钥可直接调用决策
        svc = {"Authorization": f"Bearer {keys_token(tmp_path, 'risk-service')}"}
        resp = client.post("/api/v1/decisions", json={
            "event_id": "demo-e1", "event_type": "payment",
            "subject": {"user_id": "u_demo", "device_id": "dev_demo", "ip": "198.51.100.200", "card_id": "card_demo"},
            "amount": 680000, "currency": "CNY", "channel": "app",
        }, headers=svc)
        assert resp.status_code == 201, resp.text
        assert resp.json()["action"] in ("challenge", "review", "reject")
        assert resp.json()["shadow"] is not None


def keys_token(tmp_path, name: str) -> str:
    keys = json.loads((tmp_path / "demo_keys.json").read_text(encoding="utf-8"))
    return keys[name]["token"]


def test_cli_seed_and_verify(tmp_path, capsys):
    db_path = str(tmp_path / "cli.db")
    token_file = str(tmp_path / "cli.token")
    assert cli.main(["seed", "--db", db_path, "--token-file", token_file]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["seeded"] is True
    assert cli.main(["verify", "--db", db_path, "--token-file", token_file]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["audit"]["ok"] is True
    assert report["counts"]["policies"] == 2
    assert report["shadow"]["disagreements"] > 0
    # 二次 seed 幂等
    assert cli.main(["seed", "--db", db_path, "--token-file", token_file]) == 0
    again = json.loads(capsys.readouterr().out)
    assert again["already_seeded"] is True


def test_metric_registry_counter_and_histogram():
    reg = MetricRegistry()
    reg.inc("auspex_test_total", {"b": "2", "a": "1"}, 3)
    reg.inc("auspex_test_total", {"a": "1", "b": "2"}, 2)
    reg.observe("auspex_latency_ms", 4)
    reg.observe("auspex_latency_ms", 50)
    reg.observe("auspex_latency_ms", 99999)
    snap = reg.snapshot()
    assert snap[("auspex_test_total", (("a", "1"), ("b", "2")))] == 5
    hist = reg.hist_snapshot()["auspex_latency_ms"]
    assert hist["count"] == 3 and hist["counts"][-1] == 1
    assert hist["counts"][0] == 1  # <= 5 桶
    rows = {r["action"]: int(r["n"]) for r in [{"action": "x", "n": 0}]}
    assert rows == {"x": 0}
    reg.reset()
    assert reg.snapshot() == {} and reg.hist_snapshot() == {}


def test_empty_overview_and_metrics_render(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "empty.db"),
        token_file=str(tmp_path / "empty.token"),
        start_worker=False,
    )
    db = Database(settings.db_path)
    empty = metrics_mod.overview(db, T)
    assert empty["decisions"]["total"] == 0
    assert empty["cases"]["open"] == 0 and empty["lists"]["blacklist"] == 0
    assert empty["latency_ms"] == {"avg": 0.0, "p50": 0.0, "p95": 0.0}
    reg = MetricRegistry()
    text = reg.render(db, T)
    assert "auspex_decisions_by_action" in text
    assert "auspex_shadow_evaluations 0" in text
    # 空库上启动 app 不应崩溃且总览全零
    settings_ok = Settings(
        db_path=str(tmp_path / "empty2.db"),
        token_file=str(tmp_path / "empty2.token"),
        start_worker=False,
    )
    with TestClient(create_app(settings_ok, ManualClock(T))) as client:
        token = (tmp_path / "empty2.token").read_text(encoding="utf-8").strip()
        resp = client.get("/api/overview", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200 and resp.json()["decisions"]["total"] == 0
