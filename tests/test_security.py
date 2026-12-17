from __future__ import annotations

import json

import pytest

from auspex import security
from auspex.errors import Conflict, Forbidden, NotFound, Unauthorized

T = 1_700_000_000.0


def test_api_key_lifecycle_and_storage(db):
    created = security.create_api_key(db, T, "svc", ["read", "decide"])
    token = created["token"]
    assert token.startswith("sk_") and "." in token
    prefix, secret = token[3:].split(".", 1)
    assert len(prefix) == 8 and len(secret) > 20
    row = db.one("SELECT * FROM api_keys WHERE id=?", (created["key_id"],))
    assert row["digest"] != token and len(row["digest"]) == 64
    assert token not in row["digest"] and secret not in row["digest"]
    principal = security.resolve_token(db, token)
    assert principal.name == "svc" and principal.key_id == created["key_id"]
    assert principal.has("read") and principal.has("decide") and not principal.has("admin")
    assert not principal.is_admin
    listed = security.list_keys(db)
    assert len(listed) == 1 and listed[0]["prefix"] == prefix and listed[0]["revoked"] is False
    assert "token" not in listed[0] and "digest" not in listed[0]


def test_resolve_token_failures(db):
    created = security.create_api_key(db, T, "svc", ["read"])
    for bad in ("", "garbage", "sk_1234", "sk_1234.5678", created["token"] + "x", "Bearer " + created["token"]):
        with pytest.raises(Unauthorized):
            security.resolve_token(db, bad)
    security.revoke_key(db, T + 1, created["key_id"])
    with pytest.raises(Unauthorized):
        security.resolve_token(db, created["token"])
    with pytest.raises(NotFound):
        security.revoke_key(db, T + 2, created["key_id"])
    with pytest.raises(NotFound):
        security.revoke_key(db, T + 2, "key_missing")


def test_key_duplicate_name_and_scope_validation(db):
    security.create_api_key(db, T, "dup", ["read"])
    with pytest.raises(Conflict):
        security.create_api_key(db, T, "dup", ["decide"])
    for bad_scopes in ([], ["unknown"], ["read", "nope"]):
        with pytest.raises(Forbidden):
            security.create_api_key(db, T, "other", bad_scopes)
    assert security.normalize_scopes(["read", "read", " decide "]) == ["read", "decide"]
    admin = security.Principal("root", "key_x", frozenset({"admin"}), is_admin=True)
    assert admin.has("policies:write", "cases:write") and admin.is_admin
    admin_scoped = security.Principal("root2", "key_w", frozenset({"admin"}))
    assert admin_scoped.has("policies:write")
    wildcard = security.Principal("root", "key_y", frozenset({"*"}))
    assert wildcard.has("anything")
    reader = security.Principal("r", "key_z", frozenset({"read"}))
    assert reader.has("read") and reader.has("read", "decide") and not reader.has("decide", "simulate")
    with pytest.raises(Forbidden):
        security.require(reader, "decide")


def test_token_bucket_capacity_refill_and_reset():
    bucket = security.TokenBucket(capacity=2, refill_per_second=1)
    assert bucket.allow("k", 1, now=0)[0] is True
    assert bucket.allow("k", 1, now=0)[0] is True
    ok, remaining = bucket.allow("k", 1, now=0)
    assert ok is False and remaining < 1
    # 另一个 key 独立
    assert bucket.allow("other", 1, now=0)[0] is True
    # 0.5 秒补 0.5 个令牌仍不够；1 秒后够
    assert bucket.allow("k", 1, now=0.5)[0] is False
    assert bucket.allow("k", 1, now=1.0)[0] is True
    # 容量封顶
    assert bucket.allow("k", 1, now=100)[0] is True
    assert bucket.allow("k", 1, now=100)[0] is True
    assert bucket.allow("k", 1, now=100)[0] is False
    bucket.reset()
    assert bucket.allow("k", 1, now=100)[0] is True


def test_audit_hash_chain_and_tamper_detection(db):
    e1 = security.append_audit(db, T, "alice", "a.one", "thing", "id1", {"x": 1})
    e2 = security.append_audit(db, T + 1, "bob", "b.two", "thing", "id2", {"nested": {"k": "中文"}})
    e3 = security.append_audit(db, T + 2, "bob", "b.two", "thing", "id3", {})
    assert e1["prev_hash"] == "genesis" and e2["prev_hash"] == e1["hash"] and e3["prev_hash"] == e2["hash"]
    report = security.verify_audit_chain(db)
    assert report["ok"] is True and report["checked"] == 3 and report["head"] == e3["hash"]

    listing = security.list_audit(db, limit=2)
    assert listing["total"] == 3 and [i["seq"] for i in listing["items"]] == [3, 2]
    assert listing["items"][1]["detail"]["nested"]["k"] == "中文"
    assert security.list_audit(db, action="b.two")["total"] == 2
    assert security.list_audit(db, object_type="thing", limit=1, offset=1)["items"][0]["seq"] == 2
    assert security.list_audit(db, action="none")["items"] == []

    # 篡改中间记录的 detail → 校验在断点处失败
    with db.write() as conn:
        conn.execute("UPDATE audit SET detail=? WHERE seq=2", (json.dumps({"tampered": True}),))
    broken = security.verify_audit_chain(db)
    assert broken["ok"] is False and broken["broken_at"] == 2 and broken["checked"] == 2


def test_audit_chain_detects_ts_tamper(db):
    security.append_audit(db, T, "a", "act.one", "o", "1", {})
    with db.write() as conn:
        conn.execute("UPDATE audit SET ts=ts+1 WHERE seq=1")
    assert security.verify_audit_chain(db)["ok"] is False


def test_generic_idempotency_store_and_lookup(db):
    assert security.idempotent_lookup(db, "", "POST", "/x", {}) is None
    security.idempotent_store(db, T, "k1", "POST", "/x", 201, {"ok": True}, request_body={"a": 1, "b": 2})
    hit = security.idempotent_lookup(db, "k1", "POST", "/x", {"b": 2, "a": 1})
    assert hit == (201, {"ok": True})
    with pytest.raises(Conflict):
        security.idempotent_lookup(db, "k1", "POST", "/x", {"a": 2})
    with pytest.raises(Conflict):
        security.idempotent_lookup(db, "k1", "PUT", "/x", {"a": 1, "b": 2})
    with pytest.raises(Conflict):
        security.idempotent_lookup(db, "k1", "POST", "/y", {"a": 1, "b": 2})
    assert security.idempotent_lookup(db, "unknown", "POST", "/x", {}) is None
    # 重复 store 不覆盖首次响应
    security.idempotent_store(db, T, "k1", "POST", "/x", 500, {"ok": False}, request_body={"a": 1, "b": 2})
    assert security.idempotent_lookup(db, "k1", "POST", "/x", {"a": 1, "b": 2}) == (201, {"ok": True})


def test_body_fingerprint_is_key_order_insensitive():
    assert security.body_fingerprint({"a": 1, "b": [1, 2]}) == security.body_fingerprint({"b": [1, 2], "a": 1})
    assert security.body_fingerprint({"a": 1}) != security.body_fingerprint({"a": 2})
    assert security.body_fingerprint(None) == security.body_fingerprint({})
