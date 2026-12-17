from __future__ import annotations

import pytest

from auspex import lists as lists_mod, security
from auspex.errors import Conflict, Invalid, NotFound

T = 1_700_000_000.0


def add(db, now=T, **overrides):
    data = {"list_type": "blacklist", "entity_type": "device", "entity_value": "dev_1", "reason": "test"}
    data.update(overrides)
    return lists_mod.add_entry(db, now, "tester", data)


def test_add_and_serialize_entry(db):
    entry = add(db, reason="批量注册")
    assert entry["list_type"] == "blacklist" and entry["entity_type"] == "device"
    assert entry["entity_value"] == "dev_1" and entry["reason"] == "批量注册"
    assert entry["source"] == "manual" and entry["case_id"] is None
    assert entry["active"] is True and entry["expires_at"] is None and entry["revoked_at"] is None
    listed = lists_mod.list_entries(db, T + 1)
    assert listed["total"] == 1 and listed["items"][0]["id"] == entry["id"]


def test_add_validation(db):
    bad = [
        {"list_type": "denylist"},
        {"entity_type": "email"},
        {"entity_value": ""},
        {"entity_value": "   "},
        {"entity_value": 123},
        {"entity_type": "ip", "entity_value": "not-an-ip"},
        {"reason": "x" * 301},
        {"ttl_seconds": 0},
        {"ttl_seconds": -5},
        {"ttl_seconds": "10"},
        {"expires_at": "tomorrow"},
        {"expires_at": T - 1},
        {"ttl_seconds": 10, "expires_at": T + 100},
    ]
    for overrides in bad:
        with pytest.raises(Invalid):
            add(db, **overrides)
    assert db.scalar("SELECT COUNT(*) FROM list_entries") == 0


def test_ip_normalization_and_duplicate_conflict(db):
    e1 = add(db, entity_type="ip", entity_value="2001:0db8:0000:0000:0000:0000:0000:0001", list_type="blacklist")
    assert e1["entity_value"] == "2001:db8::1"
    # 同一 IP 的不同写法视为同一条，重复添加 409
    with pytest.raises(Conflict) as exc:
        add(db, entity_type="ip", entity_value="2001:db8::1", list_type="blacklist")
    assert exc.value.detail["entry_id"] == e1["id"]
    # 不同类型/不同实体类型/不同实体值互不冲突
    add(db, entity_type="ip", entity_value="2001:db8::1", list_type="whitelist")
    add(db, entity_type="ip", entity_value="2001:db8::2", list_type="blacklist")
    add(db, entity_type="user", entity_value="2001:db8::1", list_type="blacklist")
    assert db.scalar("SELECT COUNT(*) FROM list_entries") == 4


def test_revoke_and_as_of_semantics(db):
    entry = add(db, entity_type="user", entity_value="u1", list_type="blacklist")
    revoked = lists_mod.revoke_entry(db, T + 100, "tester", entry["id"])
    assert revoked["revoked_at"] == T + 100 and revoked["revoked_by"] == "tester" and revoked["active"] is False
    with pytest.raises(Conflict):
        lists_mod.revoke_entry(db, T + 101, "tester", entry["id"])
    with pytest.raises(NotFound):
        lists_mod.revoke_entry(db, T + 101, "tester", "lst_missing")
    # 历史时刻（撤销前、创建后）仍能看到该名单；撤销后不再命中
    conn = db.conn()
    before = lists_mod.match_lists(conn, {"user_id": "u1"}, T + 50)
    assert before["blacklist"] is True and before["matches"]["blacklist"][0]["entity_type"] == "user"
    after = lists_mod.match_lists(conn, {"user_id": "u1"}, T + 100)
    assert after["blacklist"] is False
    # 创建时间之前不命中
    assert lists_mod.match_lists(conn, {"user_id": "u1"}, T - 1)["blacklist"] is False
    assert lists_mod.list_entries(db, T + 200)["total"] == 0
    assert lists_mod.list_entries(db, T + 200, include_inactive=True)["total"] == 1


def test_ttl_expiry_and_re_add(db):
    entry = add(db, entity_type="user", entity_value="u2", ttl_seconds=60)
    assert entry["expires_at"] == T + 60
    conn = db.conn()
    assert lists_mod.match_lists(conn, {"user_id": "u2"}, T + 59)["blacklist"] is True
    assert lists_mod.match_lists(conn, {"user_id": "u2"}, T + 60)["blacklist"] is False
    # 过期后巡检把 revoked_at 写成 expires_at（到期即撤销），不删除行
    assert lists_mod.sweep_expired(db, T + 70) == 1
    row = db.one("SELECT * FROM list_entries WHERE id=?", (entry["id"],))
    assert row["revoked_at"] == T + 60 and row["revoked_by"] == "system:expired"
    assert lists_mod.sweep_expired(db, T + 71) == 0
    fresh = add(db, now=T + 80, entity_type="user", entity_value="u2")
    assert fresh["id"] != entry["id"] and fresh["active"] is True
    # 巡检写入审计
    actions = [r["action"] for r in db.query("SELECT action FROM audit ORDER BY seq")]
    assert "lists.expired" in actions
    assert security.verify_audit_chain(db)["ok"] is True


def test_add_after_expiry_without_sweep_auto_cleans(db):
    old = add(db, entity_type="user", entity_value="u3", ttl_seconds=10)
    fresh = add(db, now=T + 20, entity_type="user", entity_value="u3")
    old_row = db.one("SELECT * FROM list_entries WHERE id=?", (old["id"],))
    assert old_row["revoked_at"] == T + 10 and old_row["revoked_by"] == "system:expired"
    assert fresh["id"] != old["id"]
    assert lists_mod.list_entries(db, T + 21)["total"] == 1
    assert lists_mod.sweep_expired(db, T + 21) == 0


def test_match_lists_multiple_entities_and_types(db):
    lists_mod.add_entry(db, T - 10, "t", {"list_type": "blacklist", "entity_type": "user", "entity_value": "u1"})
    lists_mod.add_entry(db, T - 10, "t", {"list_type": "greylist", "entity_type": "device", "entity_value": "d1"})
    lists_mod.add_entry(db, T - 10, "t", {"list_type": "whitelist", "entity_type": "card", "entity_value": "c1"})
    lists_mod.add_entry(db, T - 10, "t", {"list_type": "blacklist", "entity_type": "ip", "entity_value": "198.51.100.7"})
    hits = lists_mod.match_lists(db.conn(), {"user_id": "u1", "device_id": "d1", "card_id": "c1", "ip": "198.51.100.7"}, T)
    assert hits["blacklist"] and hits["greylist"] and hits["whitelist"]
    assert {m["entity_type"] for m in hits["matches"]["blacklist"]} == {"user", "ip"}
    assert hits["matches"]["greylist"][0]["entry_id"].startswith("lst_")
    # 缺省实体不影响
    none = lists_mod.match_lists(db.conn(), {"user_id": "nobody"}, T)
    assert none["blacklist"] is False and none["whitelist"] is False and none["greylist"] is False
    # 同一主体同时命中白名单和黑名单由引擎决定优先级（黑名单优先）


def test_list_entries_filters_and_counts(db):
    add(db, entity_type="user", entity_value="u1", list_type="blacklist")
    add(db, entity_type="device", entity_value="d2", list_type="greylist")
    expired = add(db, entity_type="user", entity_value="u3", list_type="blacklist", ttl_seconds=10)
    add(db, entity_type="user", entity_value="u4", list_type="whitelist")
    lists_mod.revoke_entry(db, T + 1, "t", add(db, entity_type="ip", entity_value="10.0.0.1", list_type="blacklist")["id"])
    counts = lists_mod.active_list_counts(db, T + 20)
    assert counts == {"blacklist": 1, "whitelist": 1, "greylist": 1}
    assert lists_mod.list_entries(db, T + 20, list_type="blacklist")["total"] == 1
    assert lists_mod.list_entries(db, T + 20, entity_type="user")["total"] == 2
    assert lists_mod.list_entries(db, T + 20, entity_value="u4")["total"] == 1
    assert lists_mod.list_entries(db, T + 20, include_inactive=True)["total"] == 5
    assert lists_mod.list_entries(db, T + 20, list_type="blacklist", include_inactive=True)["total"] == 3
    assert expired["expires_at"] == T + 10
    with pytest.raises(Invalid):
        lists_mod.list_entries(db, T, list_type="nope")
    with pytest.raises(Invalid):
        lists_mod.list_entries(db, T, entity_type="nope")


def test_audit_chain_written_on_add_revoke(db):
    e = add(db, entity_type="user", entity_value="u9")
    lists_mod.revoke_entry(db, T + 5, "tester", e["id"])
    audit = security.list_audit(db, limit=10)
    assert [i["action"] for i in audit["items"]] == ["list.revoked", "list.added"]
    assert audit["items"][1]["detail"]["entity_value"] == "u9"
    assert security.verify_audit_chain(db)["ok"] is True


def test_expires_at_accepted(db):
    e = add(db, entity_type="card", entity_value="c1", expires_at=T + 500)
    assert e["expires_at"] == T + 500 and e["active"] is True
