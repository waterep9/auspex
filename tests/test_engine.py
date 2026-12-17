from __future__ import annotations

import threading

import pytest

from auspex import engine, lists as lists_mod, policy as policy_mod
from auspex.errors import Conflict, Invalid, NotFound
from helpers import indicator, leaf, pay, rule, setup_policy, spec

T = 1_700_000_000.0


def base_spec() -> dict:
    return spec(
        [
            rule("R_AMOUNT", leaf("amount", "gte", 500000), score=25, reason="LARGE_AMOUNT", priority=10),
            rule("R_VELOCITY", leaf("indicators.user_tx_10m", "gte", 2), score=35, reason="VELOCITY", priority=20),
            rule(
                "R_NEW_DEVICE",
                {"all": [leaf("signals.new_device", "eq", True), leaf("amount", "gte", 100000)]},
                score=10,
                action="challenge",
                reason="NEW_DEVICE_HIGH",
                priority=30,
            ),
            rule("R_GREY", leaf("signals.greylist", "eq", True), score=30, reason="GREYLIST_HIT", priority=40),
        ],
        indicators=[indicator("user_tx_10m", "user", "count", 600)],
    )


def setup(db, policy_spec=None, **kwargs):
    return setup_policy(db, T - 1000, policy_spec or base_spec(), **kwargs)


def test_decide_allow_and_persists_event_and_decision(db):
    setup(db)
    created, decision = engine.decide(db, T, pay("e1", amount=1000))
    assert created is True and decision["replayed"] is False
    assert decision["action"] == "allow" and decision["risk_score"] == 0
    assert decision["reason_codes"] == [] and decision["matched_rules"] == []
    assert decision["policy"] == "pay_risk" and decision["policy_version"] == 1
    assert decision["indicators"] == {"user_tx_10m": 0}
    assert decision["signals"] == {"blacklist": False, "whitelist": False, "greylist": False, "new_device": True}
    assert decision["thresholds"] == {"challenge": 30, "review": 55, "reject": 80}
    assert decision["short_circuit"] is None and decision["shadow"] is None
    assert decision["latency_ms"] >= 0
    assert decision["payload"]["amount"] == 1000
    assert db.scalar("SELECT COUNT(*) FROM risk_events WHERE decision_id=?", (decision["decision_id"],)) == 1
    row = db.one("SELECT * FROM risk_events WHERE decision_id=?", (decision["decision_id"],))
    assert row["user_id"] == "u1" and row["device_id"] == "d1" and row["action"] == "allow"
    detail = engine.get_decision(db, decision["decision_id"])
    assert detail["case"] is None and detail["event_id"] == "e1"


def test_velocity_window_slides_and_excludes_self(db):
    setup(db)
    # 第 1 笔：指标为 0
    _, d1 = engine.decide(db, T, pay("e1", occurred_at=T, amount=100))
    assert d1["indicators"]["user_tx_10m"] == 0 and d1["action"] == "allow"
    # 第 2 笔（60 秒后）：窗口内 1 笔
    _, d2 = engine.decide(db, T + 60, pay("e2", occurred_at=T + 60, amount=100))
    assert d2["indicators"]["user_tx_10m"] == 1 and d2["action"] == "allow"
    # 第 3 笔（120 秒后）：窗口内 2 笔 → 35 分 → challenge
    _, d3 = engine.decide(db, T + 120, pay("e3", occurred_at=T + 120, amount=100))
    assert d3["indicators"]["user_tx_10m"] == 2 and d3["action"] == "challenge"
    assert d3["reason_codes"] == ["VELOCITY", "SCORE_THRESHOLD"]
    # 第 4 笔（700 秒后）：最早一笔滑出 600 秒窗口，只剩 T+120 的一笔
    _, d4 = engine.decide(db, T + 700, pay("e4", occurred_at=T + 700, amount=100))
    assert d4["indicators"]["user_tx_10m"] == 1 and d4["action"] == "allow"


def test_threshold_accumulation_and_score_cap(db):
    s = spec(
        [
            rule("R_A", leaf("amount", "gte", 100), score=20, reason="HIT_100", priority=1),
            rule("R_B", leaf("amount", "gte", 200), score=20, reason="HIT_200", priority=2),
            rule("R_C", leaf("amount", "gte", 300), score=70, reason="HIT_300", priority=3),
        ],
        thresholds={"challenge": 20, "review": 50, "reject": 60},
    )
    setup(db, s)
    _, d1 = engine.decide(db, T, pay("e1", amount=100))
    assert (d1["risk_score"], d1["action"]) == (20, "challenge")
    assert d1["reason_codes"] == ["HIT_100", "SCORE_THRESHOLD"]
    _, d2 = engine.decide(db, T, pay("e2", amount=200))
    assert (d2["risk_score"], d2["action"]) == (40, "challenge")
    _, d3 = engine.decide(db, T, pay("e3", amount=300))
    assert (d3["risk_score"], d3["action"]) == (100, "reject")
    assert d3["threshold_action"] == "reject" and d3["rule_action"] is None
    assert d3["reason_codes"] == ["HIT_100", "HIT_200", "HIT_300", "SCORE_THRESHOLD"]
    assert [m["id"] for m in d3["matched_rules"]] == ["R_A", "R_B", "R_C"]


def test_explicit_rule_action_rejects_even_with_low_score(db):
    s = spec([rule("R_DENY", leaf("amount", "gte", 10), score=0, action="reject", reason="RULE_REJECT")],
             thresholds={"challenge": 30, "review": 55, "reject": 80})
    setup(db, s)
    _, d = engine.decide(db, T, pay("e1", amount=50))
    assert d["action"] == "reject" and d["risk_score"] == 0
    assert d["threshold_action"] == "allow" and d["rule_action"] == "reject"
    assert d["reason_codes"] == ["RULE_REJECT"]


def test_whitelist_short_circuits_and_blacklist_wins(db):
    setup(db)
    lists_mod.add_entry(db, T - 500, "tester", {"list_type": "whitelist", "entity_type": "user", "entity_value": "vip"})
    lists_mod.add_entry(db, T - 500, "tester", {"list_type": "blacklist", "entity_type": "device", "entity_value": "bad_dev"})
    lists_mod.add_entry(db, T - 500, "tester", {"list_type": "greylist", "entity_type": "user", "entity_value": "gray"})

    _, d_vip = engine.decide(db, T, pay("e1", user_id="vip", amount=900000))
    assert d_vip["action"] == "allow" and d_vip["risk_score"] == 0
    assert d_vip["short_circuit"] == "whitelist" and d_vip["reason_codes"] == ["WHITELIST_MATCH"]
    assert d_vip["matched_rules"] == [] and d_vip["indicators"] == {}
    assert d_vip["signals"]["whitelist"] is True and d_vip["signals"]["blacklist"] is False

    _, d_bad = engine.decide(db, T, pay("e2", device_id="bad_dev", amount=900000))
    assert d_bad["action"] == "reject" and d_bad["short_circuit"] == "blacklist"
    assert d_bad["reason_codes"] == ["BLACKLIST_MATCH"]

    # 同时命中黑名单与白名单：黑名单优先（fail-closed）
    _, d_both = engine.decide(db, T, pay("e3", user_id="vip", device_id="bad_dev"))
    assert d_both["action"] == "reject" and d_both["short_circuit"] == "blacklist"
    assert d_both["signals"]["blacklist"] is True and d_both["signals"]["whitelist"] is True

    # 灰名单不走短路，交给规则打分
    _, d_gray = engine.decide(db, T, pay("e4", user_id="gray", amount=1000))
    assert d_gray["action"] == "challenge" and d_gray["short_circuit"] is None
    assert d_gray["signals"]["greylist"] is True
    assert d_gray["reason_codes"] == ["GREYLIST_HIT", "SCORE_THRESHOLD"]
    assert [m["id"] for m in d_gray["matched_rules"]] == ["R_GREY"]
    # 名单短路时仍落库风险事件，供后续指标统计
    assert db.scalar("SELECT COUNT(*) FROM risk_events") == 4


def test_new_device_signal_per_user_and_device(db):
    setup(db)
    _, d1 = engine.decide(db, T, pay("e1", user_id="u1", device_id="d1", amount=100000))
    assert d1["signals"]["new_device"] is True
    assert d1["action"] == "challenge"  # R_NEW_DEVICE 显式 challenge
    assert d1["rule_action"] == "challenge" and d1["threshold_action"] == "allow"
    _, d2 = engine.decide(db, T + 1, pay("e2", user_id="u1", device_id="d1", amount=1000))
    assert d2["signals"]["new_device"] is False and d2["action"] == "allow"
    # 同一设备换一个用户仍是“新设备”
    _, d3 = engine.decide(db, T + 2, pay("e3", user_id="u2", device_id="d1", amount=100000))
    assert d3["signals"]["new_device"] is True and d3["action"] == "challenge"
    # 没有设备号时 new_device 恒为 False
    _, d4 = engine.decide(db, T + 3, pay("e4", user_id="u3", device_id="", amount=100000))
    assert d4["signals"]["new_device"] is False and d4["action"] == "allow"


def test_event_id_idempotent_replay_and_conflict(db):
    setup(db)
    raw = pay("e1", amount=1000)
    created, first = engine.decide(db, T, raw)
    again, second = engine.decide(db, T + 5, pay("e1", amount=1000))
    assert created is True and again is False
    assert second["replayed"] is True and first["replayed"] is False
    assert second["decision_id"] == first["decision_id"]
    assert second["occurred_at"] == first["occurred_at"]
    assert db.scalar("SELECT COUNT(*) FROM decisions") == 1
    assert db.scalar("SELECT COUNT(*) FROM risk_events") == 1
    with pytest.raises(Conflict):
        engine.decide(db, T + 6, pay("e1", amount=2000))
    assert db.scalar("SELECT COUNT(*) FROM decisions") == 1


def test_idempotency_key_semantics(db):
    setup(db)
    raw = pay("e1", amount=1000)
    created, first = engine.decide(db, T, raw, "key-1")
    assert created is True
    replayed, second = engine.decide(db, T + 1, raw, "key-1")
    assert replayed is False and second["replayed"] is True and second["decision_id"] == first["decision_id"]
    # 换一个幂等键重放同一个事件：仍由 event_id 去重
    replayed2, third = engine.decide(db, T + 2, raw, "key-2")
    assert replayed2 is False and third["replayed"] is True
    # 同一幂等键配不同事件体 → 409
    with pytest.raises(Conflict) as exc:
        engine.decide(db, T + 3, pay("e2", amount=1000), "key-1")
    assert exc.value.detail["idempotency_key"] == "key-1"
    # 同键同体但事件 ID 不同也属于异体
    with pytest.raises(Conflict):
        engine.decide(db, T + 4, pay("e1", amount=999), "key-2")
    assert db.scalar("SELECT COUNT(*) FROM decisions") == 1


def test_idempotency_key_isolated_per_body(db):
    setup(db)
    _, d1 = engine.decide(db, T, pay("e1"), "k1")
    _, d2 = engine.decide(db, T, pay("e2"), "k2")
    assert d1["decision_id"] != d2["decision_id"]
    # 同键同体返回各自首次结果
    assert engine.decide(db, T, pay("e1"), "k1")[1]["decision_id"] == d1["decision_id"]
    assert engine.decide(db, T, pay("e2"), "k2")[1]["decision_id"] == d2["decision_id"]


def test_no_active_policy_fails_closed(db):
    policy_mod.create_policy(db, T - 100, "t", "pay_risk", "payment", "")
    policy_mod.create_version(db, T - 99, "t", "pay_risk", base_spec(), "draft")
    with pytest.raises(Invalid) as exc:
        engine.decide(db, T, pay("e1"))
    assert exc.value.detail["reason"] == "no_active_policy"
    setup_policy(db, T - 98, base_spec(), name="login_risk", event_type="login")
    with pytest.raises(Invalid) as exc:
        engine.decide(db, T, pay("e2", event_type="withdrawal"))
    assert exc.value.detail["reason"] == "no_active_policy"
    assert db.scalar("SELECT COUNT(*) FROM decisions") == 0
    assert db.scalar("SELECT COUNT(*) FROM risk_events") == 0


@pytest.mark.parametrize(
    "raw,needle",
    [
        (pay(""), "event_id"),
        (pay("bad id"), "空白字符"),
        (pay("e1", event_type="Payment"), "event_type"),
        (pay("e1", event_type="x"), "event_type"),
        (pay("e1", amount=-1), "amount"),
        (pay("e1", amount=10.5), "amount"),
        (pay("e1", amount=True), "amount"),
        (pay("e1", amount=10**13), "amount"),
        (pay("e1", currency="CN"), "currency"),
        (pay("e1", currency=123), "currency"),
        (pay("e1", channel="x" * 33), "channel"),
        (pay("e1", ip="not-an-ip"), "IP"),
        (pay("e1", occurred_at="yesterday"), "occurred_at"),
        (pay("e1", occurred_at=T - 7 * 86400 - 1), "迟到上限"),
        (pay("e1", occurred_at=T + 61), "超前"),
        (pay("e1", unknown_field=1), "未知字段"),
        (pay("e1", attrs=[1, 2]), "attrs"),
        (pay("e1", attrs={"x": "y" * 3000}), "attrs"),
    ],
)
def test_event_validation_rejects_bad_input(db, raw, needle):
    setup(db)
    with pytest.raises(Invalid) as exc:
        engine.decide(db, T, raw)
    text = exc.value.message + str(exc.value.detail)
    assert needle in text, text
    assert db.scalar("SELECT COUNT(*) FROM decisions") == 0


def test_event_validation_subject_and_shape_errors(db):
    setup(db)
    bad_cases = [
        ("not a dict", "JSON 对象"),
        ({"event_type": "payment"}, "event_id"),
        ({"event_id": "e1"}, "event_type"),
        ({"event_id": "e1", "event_type": "payment"}, "subject"),
        ({"event_id": "e1", "event_type": "payment", "subject": {}}, "user_id"),
        ({"event_id": "e1", "event_type": "payment", "subject": {"user_id": ""}}, "user_id"),
        ({"event_id": "e1", "event_type": "payment", "subject": {"user_id": "u", "email": "x"}}, "未知字段"),
        ({"event_id": "e1", "event_type": "payment", "subject": {"user_id": "u", "device_id": 5}}, "device_id"),
        ({"event_id": "e1", "event_type": "payment", "subject": {"user_id": "u"}, "currency": "12"}, "currency"),
    ]
    for raw, needle in bad_cases:
        with pytest.raises(Invalid) as exc:
            engine.decide(db, T, raw)
        assert needle in exc.value.message + str(exc.value.detail), (raw, exc.value.as_dict())


def test_event_validation_normalization_and_skew_boundaries(db):
    setup(db)
    # 小写货币会被规范化，IPv6 会被压缩；边界内的轻微超前允许
    raw = pay("e1", currency="usd", ip="2001:0db8:0000:0000:0000:0000:0000:0001", occurred_at=T + 30)
    _, d = engine.decide(db, T, raw)
    assert d["currency"] == "USD"
    assert d["subject"]["ip"] == "2001:db8::1"
    assert d["occurred_at"] == T + 30
    # 事件时间可早于当前时间（迟到但在上限内），指标以事件时间为参考
    _, d2 = engine.decide(db, T + 100, pay("e2", occurred_at=T + 10))
    assert d2["occurred_at"] == T + 10
    assert d2["indicators"]["user_tx_10m"] == 0  # T+30 在 T+10 之后，不计入
    # 恰好 60 秒超前仍受理，61 秒拒绝
    _, d3 = engine.decide(db, T + 200, pay("e3", occurred_at=T + 260))
    assert d3["occurred_at"] == T + 260


def test_review_action_opens_case_once(db):
    s = spec([rule("R_REVIEW", leaf("amount", "gte", 100), score=60, action="review", reason="MANUAL_REVIEW")],
             thresholds={"challenge": 30, "review": 55, "reject": 80})
    setup(db, s)
    _, d_review = engine.decide(db, T, pay("e1", amount=200))
    assert d_review["action"] == "review"
    detail = engine.get_decision(db, d_review["decision_id"])
    assert detail["case"] is not None and detail["case"]["status"] == "open"
    case_row = db.one("SELECT * FROM cases WHERE decision_id=?", (d_review["decision_id"],))
    assert case_row is not None and case_row["assignee"] is None
    _, d_allow = engine.decide(db, T, pay("e2", amount=10))
    assert d_allow["action"] == "allow"
    assert engine.get_decision(db, d_allow["decision_id"])["case"] is None
    assert db.scalar("SELECT COUNT(*) FROM cases") == 1


def test_shadow_version_evaluation_does_not_change_decision(db):
    setup(db)
    shadow_spec = spec(
        [
            rule("R_SHADOW_TX", leaf("indicators.user_tx_10m", "gte", 1), score=70, action="reject", reason="SHADOW_TX", priority=1),
            rule("R_FALLBACK", leaf("currency", "eq", "CNY"), score=10, reason="CNY_ONLY", priority=2),
        ],
        indicators=[indicator("user_tx_10m", "user", "count", 600)],
        thresholds={"challenge": 30, "review": 55, "reject": 80},
    )
    v2 = policy_mod.create_version(db, T - 500, "tester", "pay_risk", shadow_spec, "shadow")
    policy_mod.publish_version(db, T - 499, "tester", "pay_risk", v2["version"], "shadow")

    _, d1 = engine.decide(db, T, pay("e1", amount=100))
    # 生效版本只命中不了任何规则（R_VELOCITY 需要 2 笔），影子版本 TX=0 只命中 CNY_ONLY=10 分
    assert d1["action"] == "allow" and d1["risk_score"] == 0
    assert d1["shadow"]["version"] == 2 and d1["shadow"]["action"] == "allow"
    assert d1["shadow"]["risk_score"] == 10 and d1["shadow"]["would_change"] is False
    assert d1["indicators"] == {"user_tx_10m": 0}

    _, d2 = engine.decide(db, T + 10, pay("e2", amount=100))
    assert d2["action"] == "allow"
    assert d2["shadow"]["action"] == "reject" and d2["shadow"]["risk_score"] == 80
    assert d2["shadow"]["would_change"] is True
    assert d2["shadow"]["matched_rule_ids"] == ["R_SHADOW_TX", "R_FALLBACK"]
    stored = db.one("SELECT shadow_json FROM decisions WHERE id=?", (d2["decision_id"],))
    assert '"would_change": true' in stored["shadow_json"]

    listed = engine.list_decisions(db, limit=10)
    item = [i for i in listed["items"] if i["decision_id"] == d2["decision_id"]][0]
    assert item["shadow"] == {"version": 2, "action": "reject", "would_change": True}

    # 白名单短路时影子版本不参与评估
    lists_mod.add_entry(db, T - 100, "tester", {"list_type": "whitelist", "entity_type": "user", "entity_value": "u1"})
    _, d3 = engine.decide(db, T + 20, pay("e3", amount=100))
    assert d3["action"] == "allow" and d3["short_circuit"] == "whitelist" and d3["shadow"] is None


def test_list_decisions_filters_pagination_and_get(db):
    s = spec([
        rule("R_REVIEW", leaf("amount", "gte", 100), score=20, action="review", reason="MANUAL_REVIEW", priority=1),
        rule("R_CHALLENGE", leaf("amount", "gte", 50), score=30, reason="CHALLENGE", priority=2),
    ])
    setup(db, s)
    engine.decide(db, T, pay("e1", amount=10))
    engine.decide(db, T + 1, pay("e2", amount=70))
    engine.decide(db, T + 2, pay("e3", amount=200))
    setup_policy(db, T - 1000, base_spec(), name="login_risk", event_type="login")
    engine.decide(db, T + 3, pay("e4", event_type="login", amount=0, device_id=""))
    assert engine.list_decisions(db)["total"] == 4
    assert engine.list_decisions(db, action="challenge")["total"] == 2
    assert engine.list_decisions(db, action="challenge", event_type="payment")["total"] == 1
    assert engine.list_decisions(db, policy="login_risk")["total"] == 1
    assert engine.list_decisions(db, event_type="payment", action="allow")["total"] == 1
    page = engine.list_decisions(db, limit=2, offset=0)
    assert len(page["items"]) == 2 and page["items"][0]["event_id"] == "e4"  # 最新在前
    page2 = engine.list_decisions(db, limit=2, offset=2)
    assert [i["event_id"] for i in page2["items"]] == ["e2", "e1"]
    review_item = [i for i in engine.list_decisions(db, limit=10)["items"] if i["event_id"] == "e3"][0]
    assert review_item["case_id"] is not None and review_item["case_status"] == "open"
    with pytest.raises(Invalid):
        engine.list_decisions(db, action="deny")
    with pytest.raises(NotFound):
        engine.get_decision(db, "dec_missing")


def test_concurrent_same_event_only_decided_once(db):
    setup(db)
    raw = pay("same", amount=100)
    barrier = threading.Barrier(8)
    results: list[tuple[bool, dict]] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def worker():
        try:
            barrier.wait(timeout=5)
            out = engine.decide(db, T, dict(raw))
            with lock:
                results.append(out)
        except Exception as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=15)
    assert errors == []
    assert len(results) == 8
    created_count = sum(1 for created, _ in results if created)
    assert created_count == 1
    ids = {d["decision_id"] for _, d in results}
    assert len(ids) == 1
    assert db.scalar("SELECT COUNT(*) FROM decisions") == 1
    assert db.scalar("SELECT COUNT(*) FROM risk_events") == 1


def test_concurrent_distinct_events_same_user_see_serial_history(db):
    s = spec([rule("R_VEL", leaf("indicators.user_tx_10m", "gte", 5), score=60, action="review", reason="VELOCITY")],
             indicators=[indicator("user_tx_10m", "user", "count", 600)])
    setup(db, s)
    barrier = threading.Barrier(6)
    actions: list[str] = []
    lock = threading.Lock()

    def worker(idx: int):
        barrier.wait(timeout=5)
        _, d = engine.decide(db, T, pay(f"c{idx}", user_id="u9", device_id="d9", amount=100))
        with lock:
            actions.append(d["action"])

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=15)
    # 6 笔并发：前 5 笔看到的窗口计数为 0..4，第 6 笔看到 5 → 触发 review
    assert actions.count("review") == 1
    assert actions.count("allow") == 5
    rows = db.query("SELECT COUNT(*) AS n FROM risk_events")
    assert rows[0]["n"] == 6
