from __future__ import annotations

import threading

import pytest

from auspex import cases as cases_mod, engine, lists as lists_mod, security
from auspex.errors import Conflict, Invalid, NotFound
from helpers import leaf, pay, rule, setup_policy, spec

T = 1_700_000_000.0


def review_spec() -> dict:
    return spec([rule("R_MANUAL", leaf("amount", "gte", 100), score=0, action="review", reason="MANUAL_REVIEW")])


def setup_case(db, event_id="e1"):
    setup_policy(db, T - 1000, review_spec())
    _, d = engine.decide(db, T, pay(event_id, amount=500))
    assert d["action"] == "review"
    return d, engine.get_decision(db, d["decision_id"])["case"]["id"]


def test_review_decision_creates_case_and_links(db):
    setup_policy(db, T - 1000, review_spec())
    _, d = engine.decide(db, T, pay("e1", amount=500, user_id="u1"))
    case_id = engine.get_decision(db, d["decision_id"])["case"]["id"]
    assert case_id.startswith("cas_")
    listed = cases_mod.list_cases(db)
    assert listed["total"] == 1
    item = listed["items"][0]
    assert item["status"] == "open" and item["assignee"] is None and item["resolution"] is None
    assert item["decision"]["event_id"] == "e1" and item["decision"]["action"] == "review"
    detail = cases_mod.get_case(db, case_id)
    assert detail["decision"]["decision_id"] == d["decision_id"]
    assert detail["decision"]["matched_rules"][0]["id"] == "R_MANUAL"
    assert detail["blacklist_entries"] == []
    with pytest.raises(NotFound):
        cases_mod.get_case(db, "cas_missing")


def test_claim_and_conflict(db):
    _, cid = setup_case(db)
    claimed = cases_mod.claim_case(db, T + 10, "alice", cid)
    assert claimed["assignee"] == "alice" and claimed["claimed_at"] == T + 10
    # 同一审核员重复认领幂等
    again = cases_mod.claim_case(db, T + 20, "alice", cid)
    assert again["assignee"] == "alice" and again["claimed_at"] == T + 10
    with pytest.raises(Conflict) as exc:
        cases_mod.claim_case(db, T + 30, "bob", cid)
    assert exc.value.detail["assignee"] == "alice"
    with pytest.raises(NotFound):
        cases_mod.claim_case(db, T + 30, "alice", "cas_missing")


def test_resolve_requires_owner_and_valid_resolution(db):
    _, cid = setup_case(db)
    cases_mod.claim_case(db, T + 10, "alice", cid)
    with pytest.raises(Conflict):
        cases_mod.resolve_case(db, T + 20, "bob", cid, "false_positive", "不是我的单")
    with pytest.raises(Invalid):
        cases_mod.resolve_case(db, T + 20, "alice", cid, "unknown")
    with pytest.raises(Invalid):
        cases_mod.resolve_case(db, T + 20, "alice", cid, "false_positive", "", ["device"])
    with pytest.raises(Invalid):
        cases_mod.resolve_case(db, T + 20, "alice", cid, "confirmed_fraud", "", ["email"])
    with pytest.raises(Invalid):
        cases_mod.resolve_case(db, T + 20, "alice", cid, "confirmed_fraud", "x" * 1001, None)
    # 上面的失败尝试没有改变状态
    assert cases_mod.get_case(db, cid)["status"] == "open"


def test_resolve_confirmed_fraud_with_blacklist_and_skip_existing(db):
    setup_policy(db, T - 1000, review_spec())
    _, d = engine.decide(db, T, pay("e1", amount=500, user_id="u_bad", device_id="d_bad", ip="198.51.100.9", card_id="c_bad"))
    cid = engine.get_decision(db, d["decision_id"])["case"]["id"]
    # 先手动拉黑 user，验证结案时跳过已有项
    existing = lists_mod.add_entry(db, T + 1, "ops", {"list_type": "blacklist", "entity_type": "user", "entity_value": "u_bad"})
    cases_mod.claim_case(db, T + 10, "alice", cid)
    out = cases_mod.resolve_case(
        db, T + 20, "alice", cid, "confirmed_fraud", "核实为盗刷", ["device", "user", "ip", "card"]
    )
    assert out["status"] == "confirmed_fraud" and out["resolution"] == "confirmed_fraud"
    assert out["resolved_by"] == "alice" and out["resolved_at"] == T + 20 and out["note"] == "核实为盗刷"
    added_types = {e["entity_type"] for e in out["blacklist_added"]}
    assert added_types == {"device", "ip", "card"}
    skipped_types = {s["entity_type"] for s in out["blacklist_skipped"]}
    assert skipped_types == {"user"}
    for entry in out["blacklist_added"]:
        assert entry["source"] == "case" and entry["case_id"] == cid
        assert entry["list_type"] == "blacklist" and cid in entry["reason"]
    assert out["blacklist_skipped"][0]["detail"]["entry_id"] == existing["id"]
    # 案件详情里能看到关联的名单项
    detail = cases_mod.get_case(db, cid)
    assert {e["entity_type"] for e in detail["blacklist_entries"]} == {"device", "ip", "card"}
    # 后续同一设备请求被黑名单短路
    _, d2 = engine.decide(db, T + 30, pay("e2", amount=10, user_id="u_new", device_id="d_bad"))
    assert d2["action"] == "reject" and d2["short_circuit"] == "blacklist"
    # 已结案不可重复结案/认领
    with pytest.raises(Conflict):
        cases_mod.resolve_case(db, T + 40, "alice", cid, "false_positive")
    with pytest.raises(Conflict):
        cases_mod.claim_case(db, T + 40, "alice", cid)
    assert security.verify_audit_chain(db)["ok"] is True


def test_resolve_unassigned_auto_claims(db):
    _, cid = setup_case(db)
    out = cases_mod.resolve_case(db, T + 5, "bob", cid, "false_positive", "误报")
    assert out["status"] == "false_positive" and out["assignee"] == "bob"
    assert out["claimed_at"] == T + 5 and out["resolved_at"] == T + 5
    assert out["blacklist_added"] == []


def test_resolve_blacklist_skips_missing_entity(db):
    setup_policy(db, T - 1000, review_spec())
    _, d = engine.decide(db, T, pay("e1", amount=500, device_id="", card_id=""))
    cid = engine.get_decision(db, d["decision_id"])["case"]["id"]
    out = cases_mod.resolve_case(db, T + 5, "alice", cid, "confirmed_fraud", "", ["device", "card", "user"])
    assert [e["entity_type"] for e in out["blacklist_added"]] == ["user"]
    skipped = {s["entity_type"]: s["reason"] for s in out["blacklist_skipped"]}
    assert skipped["device"] == "决策主体缺少该实体" and skipped["card"] == "决策主体缺少该实体"


def test_list_cases_filters_and_stats(db):
    setup_policy(db, T - 1000, review_spec(), name="pay_risk", event_type="payment")
    setup_policy(db, T - 1000, review_spec(), name="login_risk", event_type="login")
    _, d1 = engine.decide(db, T, pay("e1", amount=500, user_id="u1"))
    _, d2 = engine.decide(db, T + 1, pay("e2", amount=500, user_id="u2"))
    _, d3 = engine.decide(db, T + 2, pay("e3", event_type="login", amount=500, device_id="", user_id="u3"))
    c1 = engine.get_decision(db, d1["decision_id"])["case"]["id"]
    c2 = engine.get_decision(db, d2["decision_id"])["case"]["id"]
    c3 = engine.get_decision(db, d3["decision_id"])["case"]["id"]
    cases_mod.claim_case(db, T + 10, "alice", c1)
    cases_mod.resolve_case(db, T + 11, "alice", c1, "confirmed_fraud", "", [])
    cases_mod.claim_case(db, T + 12, "bob", c2)
    cases_mod.resolve_case(db, T + 13, "bob", c2, "false_positive", "", [])
    stats = cases_mod.case_stats(db)
    assert stats["by_status"] == {"open": 1, "confirmed_fraud": 1, "false_positive": 1}
    assert stats["open"] == 1 and stats["unassigned_open"] == 1
    assert stats["confirmed_fraud_rate"] == 0.5
    assert cases_mod.list_cases(db, status="open")["total"] == 1
    assert cases_mod.list_cases(db, status="open")["items"][0]["id"] == c3
    assert cases_mod.list_cases(db, policy="login_risk")["total"] == 1
    assert cases_mod.list_cases(db, assignee="alice")["total"] == 1
    assert cases_mod.list_cases(db, assignee="unassigned")["total"] == 1
    assert cases_mod.list_cases(db, limit=1)["items"][0]["id"] == c3
    with pytest.raises(Invalid):
        cases_mod.list_cases(db, status="closed")


def test_concurrent_claim_only_one_wins(db):
    _, cid = setup_case(db)
    barrier = threading.Barrier(6)
    winners: list[str] = []
    conflicts: list[str] = []
    lock = threading.Lock()

    def worker(idx: int):
        name = f"analyst_{idx}"
        barrier.wait(timeout=5)
        try:
            out = cases_mod.claim_case(db, T + 10 + idx, name, cid)
            with lock:
                winners.append(out["assignee"])
        except Conflict as exc:
            with lock:
                conflicts.append(str(exc.detail.get("assignee")))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=15)
    assert len(winners) == 1
    assert len(conflicts) == 5
    assert all(c == winners[0] for c in conflicts)
    assert cases_mod.get_case(db, cid)["assignee"] == winners[0]
