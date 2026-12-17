from __future__ import annotations

import pytest

from auspex import engine, policy as policy_mod, replay as replay_mod, security
from auspex.errors import Invalid, NotFound
from helpers import indicator, leaf, pay, rule, setup_policy, spec

T = 1_700_000_000.0


def v1_spec() -> dict:
    return spec([rule("R_BIG", leaf("amount", "gte", 100), score=30, reason="BIG")],
                thresholds={"challenge": 30, "review": 55, "reject": 80})


def v2_spec() -> dict:
    return spec(
        [
            rule("R_BIG", leaf("amount", "gte", 100), score=60, action="review", reason="BIG_REVIEW", priority=10),
            rule("R_VELOCITY", leaf("indicators.user_tx_10m", "gte", 2), score=80, action="reject", reason="VELOCITY_V2", priority=20),
        ],
        thresholds={"challenge": 30, "review": 55, "reject": 80},
        indicators=[indicator("user_tx_10m", "user", "count", 600)],
    )


def seed_history(db):
    setup_policy(db, T - 1000, v1_spec())
    engine.decide(db, T, pay("e1", user_id="u1", device_id="d1", amount=50))
    engine.decide(db, T + 10, pay("e2", user_id="u1", device_id="d1", amount=150))
    engine.decide(db, T + 20, pay("e3", user_id="u2", device_id="d2", amount=500))


def test_simulate_against_history_and_persist(db):
    seed_history(db)
    v2 = policy_mod.create_version(db, T + 100, "tester", "pay_risk", v2_spec(), "v2 draft")
    out = replay_mod.simulate(db, T + 200, "analyst", "pay_risk", v2["version"], 10)
    assert out["simulation_id"].startswith("sim_")
    assert out["policy"] == "pay_risk" and out["version"] == 2 and out["sample_size"] == 3
    summary = out["summary"]
    assert summary["total"] == 3 and summary["changed"] == 2
    assert summary["upgraded"] == 2 and summary["downgraded"] == 0
    assert summary["change_rate"] == round(2 / 3, 4)
    assert summary["by_transition"] == {"challenge->review": 2}
    assert summary["stored_action_counts"] == {"allow": 1, "challenge": 2, "review": 0, "reject": 0}
    assert summary["candidate_action_counts"] == {"allow": 1, "challenge": 0, "review": 2, "reject": 0}
    assert summary["delta_by_action"] == {"allow": 0, "challenge": -2, "review": 2, "reject": 0}
    assert summary["matrix"]["allow"]["allow"] == 1 and summary["matrix"]["challenge"]["review"] == 2
    assert summary["added_reason_codes"][0] == {"code": "BIG_REVIEW", "count": 2}
    assert summary["avg_score_delta"] == 20.0
    assert summary["baseline_versions"] == [1] and summary["candidate_version"] == 2
    assert summary["policy_active_version"] == 1 and summary["policy_shadow_version"] is None
    # 样本按决策顺序（时间）排列，只包含发生变化的决策
    assert [s["event_id"] for s in out["samples"]] == ["e2", "e3"]
    s = out["samples"][0]
    assert s["old_action"] == "challenge" and s["new_action"] == "review"
    assert s["old_score"] == 30 and s["new_score"] == 60
    assert s["would_change"] is True and "BIG_REVIEW" in s["new_reasons"]
    assert s["matched_rule_ids"] == ["R_BIG"]

    # 仿真落库、可列出与查看
    listed = replay_mod.list_simulations(db)
    assert listed["total"] == 1 and listed["items"][0]["simulation_id"] == out["simulation_id"]
    assert "samples" not in listed["items"][0]
    fetched = replay_mod.get_simulation(db, out["simulation_id"])
    assert fetched["samples"] == out["samples"]
    assert replay_mod.list_simulations(db, policy="other")["total"] == 0
    with pytest.raises(NotFound):
        replay_mod.get_simulation(db, "sim_missing")
    # 审计
    audit = security.list_audit(db, limit=5, action="simulation.run")
    assert audit["total"] == 1
    assert audit["items"][0]["detail"]["changed"] == 2
    assert security.verify_audit_chain(db)["ok"] is True


def test_simulate_sample_size_limits_to_recent(db):
    seed_history(db)
    v2 = policy_mod.create_version(db, T + 100, "tester", "pay_risk", v2_spec(), "v2")
    out = replay_mod.simulate(db, T + 200, "analyst", "pay_risk", v2["version"], 2)
    assert out["sample_size"] == 2 and out["summary"]["total"] == 2
    # 取最近两条：e2（challenge→review）、e3（challenge→review）
    assert [s["event_id"] for s in out["samples"]] == ["e2", "e3"]
    out_big = replay_mod.simulate(db, T + 201, "analyst", "pay_risk", v2["version"], 1000)
    assert out_big["summary"]["total"] == 3


def test_simulation_on_empty_history(db):
    setup_policy(db, T - 1000, v1_spec())
    out = replay_mod.simulate(db, T, "analyst", "pay_risk", 1, 50)
    assert out["sample_size"] == 0
    assert out["summary"]["total"] == 0 and out["summary"]["changed"] == 0
    assert out["summary"]["change_rate"] == 0.0 and out["summary"]["avg_score_delta"] == 0.0
    assert out["summary"]["by_transition"] == {} and out["samples"] == []


def test_simulation_validates_inputs(db):
    setup_policy(db, T - 1000, v1_spec())
    for bad in (0, -1, 1001, True, 1.5, "10"):
        with pytest.raises(Invalid):
            replay_mod.simulate(db, T, "analyst", "pay_risk", 1, bad)
    with pytest.raises(NotFound):
        replay_mod.simulate(db, T, "analyst", "missing", 1, 10)
    with pytest.raises(NotFound):
        replay_mod.simulate(db, T, "analyst", "pay_risk", 99, 10)


def test_lists_are_evaluated_as_of_event_time(db):
    from auspex import lists as lists_mod

    setup_policy(db, T - 1000, v1_spec())
    # 历史事件发生时 d_bad 尚未被拉黑
    engine.decide(db, T, pay("e1", user_id="u1", device_id="d_bad", amount=50))
    engine.decide(db, T + 10, pay("e2", user_id="u1", device_id="d_bad", amount=150))
    # 历史之后才加入黑名单
    lists_mod.add_entry(db, T + 100, "ops", {"list_type": "blacklist", "entity_type": "device", "entity_value": "d_bad"})
    out = replay_mod.simulate(db, T + 200, "analyst", "pay_risk", 1, 10)
    assert out["summary"]["total"] == 2 and out["summary"]["changed"] == 0
    assert all("BLACKLIST_MATCH" not in s["new_reasons"] for s in out["samples"])
    assert out["samples"] == []
    # 但在当前时间点，新请求会被黑名单短路
    _, live = engine.decide(db, T + 200, pay("e3", user_id="u1", device_id="d_bad", amount=50))
    assert live["short_circuit"] == "blacklist" and live["action"] == "reject"
    # 模拟一条历史时刻就在黑名单里的决策：先拉黑再产生事件
    lists_mod.add_entry(db, T + 300, "ops", {"list_type": "blacklist", "entity_type": "user", "entity_value": "u_black"})
    engine.decide(db, T + 400, pay("e4", user_id="u_black", amount=50))
    out2 = replay_mod.simulate(db, T + 500, "analyst", "pay_risk", 1, 10)
    assert out2["summary"]["total"] == 4 and out2["summary"]["changed"] == 0


def test_cutoff_excludes_self_and_late_inserts(db):
    allow_all = spec([rule("R_NEVER", leaf("amount", "gte", 999999), score=10, reason="NEVER")])
    setup_policy(db, T - 1000, allow_all)
    # d1 在 t=T，d2 在 t=T+100，随后迟到写入 d3（occurred_at=T+50，但在 d2 之后才入库）
    engine.decide(db, T, pay("e1", user_id="u_late", device_id="d1", amount=10, occurred_at=T))
    engine.decide(db, T + 100, pay("e2", user_id="u_late", device_id="d1", amount=10, occurred_at=T + 100))
    engine.decide(db, T + 500, pay("e3", user_id="u_late", device_id="d1", amount=10, occurred_at=T + 50))

    tx_spec = spec(
        [rule("R_TX", leaf("indicators.user_tx", "gte", 2), score=0, action="reject", reason="TX_TWO")],
        indicators=[indicator("user_tx", "user", "count", 600)],
    )
    v2 = policy_mod.create_version(db, T + 600, "tester", "pay_risk", tx_spec, "tx>=2 reject")
    # 任何一条历史事件在决策时都不可能看到 2 条先行事件（d2 当时只看到 d1=1 条；d3 只看到 d1=1 条）
    out = replay_mod.simulate(db, T + 700, "analyst", "pay_risk", v2["version"], 10)
    assert out["summary"]["total"] == 3
    assert out["summary"]["changed"] == 0
    assert out["samples"] == []

    tx_one = spec(
        [rule("R_TX", leaf("indicators.user_tx", "gte", 1), score=0, action="reject", reason="TX_ONE")],
        indicators=[indicator("user_tx", "user", "count", 600)],
    )
    v3 = policy_mod.create_version(db, T + 800, "tester", "pay_risk", tx_one, "tx>=1 reject")
    out2 = replay_mod.simulate(db, T + 900, "analyst", "pay_risk", v3["version"], 10)
    # d1：指标 0（不含自己）→ allow；d2：只看到 d1 → reject；d3：cutoff 排除自己，只看到 d1 → reject
    assert out2["summary"]["total"] == 3 and out2["summary"]["changed"] == 2
    assert [s["event_id"] for s in out2["samples"]] == ["e2", "e3"]
    # d1 没有被自己触发：它的拒绝原因不是 TX_ONE
    for s in out2["samples"]:
        assert "TX_ONE" in s["new_reasons"]


def test_shadow_version_simulation_and_baseline_versions(db):
    setup_policy(db, T - 1000, v1_spec())
    v2 = policy_mod.create_version(db, T, "tester", "pay_risk", v2_spec(), "v2")
    policy_mod.publish_version(db, T + 1, "tester", "pay_risk", v2["version"], "active")
    engine.decide(db, T + 10, pay("e1", user_id="u1", amount=50))
    engine.decide(db, T + 20, pay("e2", user_id="u1", amount=150))
    out = replay_mod.simulate(db, T + 30, "analyst", "pay_risk", 1, 10)
    assert out["summary"]["baseline_versions"] == [2]
    assert out["summary"]["policy_active_version"] == 2
    assert out["summary"]["total"] == 2
