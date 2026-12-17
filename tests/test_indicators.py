from __future__ import annotations

import pytest

from auspex import indicators as ind_mod
from helpers import indicator

T = 1_700_000_000.0


def add_event(db, n, *, occurred_at, user="u1", device="d1", ip="198.51.100.1", card="c1",
              amount=100, event_type="payment", action="allow", policy="pay"):
    with db.write() as conn:
        conn.execute(
            "INSERT INTO risk_events(decision_id, policy, event_type, occurred_at, user_id, device_id, ip, "
            "card_id, amount, currency, channel, action) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"dec_{n}", policy, event_type, float(occurred_at), user, device, ip, card, int(amount), "CNY", "app", action),
        )


def test_window_is_left_open_right_closed(db):
    add_event(db, 1, occurred_at=T - 150, amount=10)
    add_event(db, 2, occurred_at=T - 100, amount=20)  # 恰好落在左边界，不计入
    add_event(db, 3, occurred_at=T - 50, amount=30)
    add_event(db, 4, occurred_at=T, amount=40)
    add_event(db, 5, occurred_at=T + 10, amount=50)  # 未来事件不计入
    conn = db.conn()
    spec = indicator("uv", "user", "count", 100)
    assert ind_mod.indicator_value(conn, spec, {"user_id": "u1"}, T) == 2
    assert ind_mod.indicator_value(conn, indicator("uv", "user", "sum", 100), {"user_id": "u1"}, T) == 70
    assert ind_mod.indicator_value(conn, indicator("uv", "user", "max", 100), {"user_id": "u1"}, T) == 40
    assert ind_mod.indicator_value(conn, indicator("uv", "user", "avg", 100), {"user_id": "u1"}, T) == 35.0


def test_all_measures_and_distinct_excludes_empty(db):
    add_event(db, 1, occurred_at=T - 10, device="d1", amount=100)
    add_event(db, 2, occurred_at=T - 5, device="d2", amount=300)
    add_event(db, 3, occurred_at=T - 4, device="", amount=500)
    conn = db.conn()
    subject = {"user_id": "u1"}
    assert ind_mod.indicator_value(conn, indicator("i", "user", "distinct", 60, field="device_id"), subject, T) == 2
    assert ind_mod.indicator_value(conn, indicator("i", "user", "count", 60), subject, T) == 3
    assert ind_mod.indicator_value(conn, indicator("i", "user", "sum", 60), subject, T) == 900
    assert ind_mod.indicator_value(conn, indicator("i", "user", "avg", 60), subject, T) == 300.0
    assert ind_mod.indicator_value(conn, indicator("i", "user", "max", 60), subject, T) == 500


def test_entity_scoping(db):
    add_event(db, 1, occurred_at=T - 10, user="u1", device="d1", ip="1.1.1.1", card="c1")
    add_event(db, 2, occurred_at=T - 9, user="u2", device="d1", ip="1.1.1.1", card="c2")
    add_event(db, 3, occurred_at=T - 8, user="u1", device="d2", ip="2.2.2.2", card="c2")
    conn = db.conn()
    assert ind_mod.indicator_value(conn, indicator("i", "user", "count", 60), {"user_id": "u1"}, T) == 2
    assert ind_mod.indicator_value(conn, indicator("i", "device", "count", 60), {"device_id": "d1"}, T) == 2
    assert ind_mod.indicator_value(conn, indicator("i", "device", "distinct", 60, field="user_id"), {"device_id": "d1"}, T) == 2
    assert ind_mod.indicator_value(conn, indicator("i", "ip", "count", 60), {"ip": "1.1.1.1"}, T) == 2
    assert ind_mod.indicator_value(conn, indicator("i", "card", "distinct", 60, field="device_id"), {"card_id": "c2"}, T) == 2


def test_missing_entity_returns_zero(db):
    add_event(db, 1, occurred_at=T - 10)
    conn = db.conn()
    assert ind_mod.indicator_value(conn, indicator("i", "card", "count", 60), {}, T) == 0
    assert ind_mod.indicator_value(conn, indicator("i", "card", "sum", 60), {"card_id": ""}, T) == 0
    assert ind_mod.indicator_value(conn, indicator("i", "card", "distinct", 60, field="device_id"), {"card_id": ""}, T) == 0


def test_event_type_and_actions_filters(db):
    add_event(db, 1, occurred_at=T - 20, event_type="payment", action="allow")
    add_event(db, 2, occurred_at=T - 15, event_type="payment", action="reject")
    add_event(db, 3, occurred_at=T - 12, event_type="login", action="challenge")
    add_event(db, 4, occurred_at=T - 8, event_type="login", action="review")
    conn = db.conn()
    subj = {"user_id": "u1"}
    only_login = indicator("i", "user", "count", 60, event_type="login")
    assert ind_mod.indicator_value(conn, only_login, subj, T) == 2
    failed = indicator("i", "user", "count", 60, event_type="login", actions=["challenge", "review", "reject"])
    assert ind_mod.indicator_value(conn, failed, subj, T) == 2
    only_reject = indicator("i", "user", "count", 60, actions=["reject"])
    assert ind_mod.indicator_value(conn, only_reject, subj, T) == 1


def test_cutoff_id_excludes_self_and_later_inserts(db):
    add_event(db, 1, occurred_at=T - 30, amount=10)   # id=1 之前
    add_event(db, 2, occurred_at=T - 20, amount=20)   # id=2 之前（作为当前事件）
    add_event(db, 3, occurred_at=T - 25, amount=40)   # id=3 迟到写入，发生时间更早但 id 更大
    add_event(db, 4, occurred_at=T, amount=80)        # id=4 之后写入
    conn = db.conn()
    subj = {"user_id": "u1"}
    # 站在 id=2 的决策时刻：只能看到 id=1（窗口内），看不到自己 id=2，也看不到迟到的 id=3 和之后的 id=4
    assert ind_mod.indicator_value(conn, indicator("i", "user", "count", 60), subj, T - 20, cutoff_id=2) == 1
    assert ind_mod.indicator_value(conn, indicator("i", "user", "sum", 60), subj, T - 20, cutoff_id=2) == 10
    # 站在 id=3 的决策时刻：能看到 id=1 与 id=2（若发生时间 <= as_of），排除自己
    assert ind_mod.indicator_value(conn, indicator("i", "user", "count", 60), subj, T - 25, cutoff_id=3) == 1
    # 不传 cutoff 时按实际库内可见性计算（包括迟到事件）
    assert ind_mod.indicator_value(conn, indicator("i", "user", "count", 60), subj, T - 20) == 3


def test_is_new_device(db):
    conn = db.conn()
    add_event(db, 1, occurred_at=T - 100, user="u1", device="d1")
    assert ind_mod.is_new_device(conn, "u1", "d1", T - 200) is True
    assert ind_mod.is_new_device(conn, "u1", "d1", T - 50) is False
    assert ind_mod.is_new_device(conn, "u2", "d1", T - 50) is True
    assert ind_mod.is_new_device(conn, "u1", "d2", T - 50) is True
    assert ind_mod.is_new_device(conn, "u1", "", T - 50) is False
    assert ind_mod.is_new_device(conn, "", "d1", T - 50) is False
    add_event(db, 2, occurred_at=T - 10, user="u1", device="d9")
    # cutoff=2 时看不到 id=2 自身
    assert ind_mod.is_new_device(conn, "u1", "d9", T - 10, cutoff_id=2) is True
    assert ind_mod.is_new_device(conn, "u1", "d9", T - 10) is False


def test_compute_indicators_batch(db):
    add_event(db, 1, occurred_at=T - 10, device="d1", amount=100)
    add_event(db, 2, occurred_at=T - 9, device="d2", amount=200)
    conn = db.conn()
    out = ind_mod.compute_indicators(
        conn,
        [
            indicator("tx", "user", "count", 60),
            indicator("amt", "user", "sum", 60),
            indicator("devices", "user", "distinct", 60, field="device_id"),
        ],
        {"user_id": "u1"},
        T,
    )
    assert out == {"tx": 2, "amt": 300, "devices": 2}


@pytest.mark.parametrize("measure,field,expected", [("count", None, 0), ("sum", None, 0), ("avg", None, 0.0), ("max", None, 0), ("distinct", "device_id", 0)])
def test_empty_history_returns_zero(db, measure, field, expected):
    conn = db.conn()
    spec = indicator("x", "user", measure, 60, field=field)
    assert ind_mod.indicator_value(conn, spec, {"user_id": "nobody"}, T) == expected
