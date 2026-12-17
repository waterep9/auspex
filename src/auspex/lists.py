"""名单管理：黑名单 / 白名单 / 灰名单。

* 生效判定一律带**时间点** `as_of`：`created_at <= as_of` 且未过期、未撤销。
  在线决策传当前时间；回放仿真传历史事件的发生时间，因此"后来才拉黑的设备"
  不会改变历史事件的回放结果。
* 撤销保留记录（`revoked_at`），既是审计需要，也让 `as_of < revoked_at` 的历史时刻
  仍能看到当时有效的名单项。
* TTL 过期不删除行：巡检线程把 `revoked_at` 写成 `expires_at`（等价于到期即撤销），
  既释放部分唯一索引让同一实体可以重新加入，又不破坏 as-of 语义。
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from typing import Any

from .errors import Conflict, Invalid, NotFound
from .ids import list_entry_id
from .rules import ENTITY_TYPES, LIST_TYPES
from .security import append_audit

MAX_VALUE_LEN = 120


def _normalize_value(entity_type: str, raw: Any) -> str:
    if not isinstance(raw, str):
        raise Invalid("entity_value 必须是字符串")
    value = raw.strip()
    if not value:
        raise Invalid("entity_value 不能为空")
    if len(value) > MAX_VALUE_LEN:
        raise Invalid(f"entity_value 不能超过 {MAX_VALUE_LEN} 字符")
    if entity_type == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise Invalid("entity_value 不是合法 IP 地址", value=raw) from exc
    return value


def serialize_entry(row: sqlite3.Row | dict, now: float) -> dict:
    d = dict(row)
    expires_at = d.get("expires_at")
    revoked_at = d.get("revoked_at")
    active = revoked_at is None and (expires_at is None or float(expires_at) > float(now))
    return {
        "id": d["id"],
        "list_type": d["list_type"],
        "entity_type": d["entity_type"],
        "entity_value": d["entity_value"],
        "reason": d["reason"],
        "source": d["source"],
        "case_id": d.get("case_id"),
        "created_by": d["created_by"],
        "created_at": d["created_at"],
        "expires_at": expires_at,
        "revoked_at": revoked_at,
        "revoked_by": d.get("revoked_by"),
        "active": active,
    }


def _expire_overdue(conn: sqlite3.Connection, now: float) -> int:
    cur = conn.execute(
        "UPDATE list_entries SET revoked_at = expires_at, revoked_by = 'system:expired' "
        "WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?",
        (float(now),),
    )
    return int(cur.rowcount or 0)


def add_entry(
    db,
    now: float,
    actor: str,
    data: dict,
    *,
    source: str = "manual",
    case_id: str | None = None,
) -> dict:
    """新增名单项。调用方可在已有写事务中调用（嵌套共享事务）。"""
    list_type = data.get("list_type")
    entity_type = data.get("entity_type")
    if list_type not in LIST_TYPES:
        raise Invalid(f"list_type 必须是 {LIST_TYPES} 之一")
    if entity_type not in ENTITY_TYPES:
        raise Invalid(f"entity_type 必须是 {ENTITY_TYPES} 之一")
    value = _normalize_value(entity_type, data.get("entity_value"))
    reason = data.get("reason") or ""
    if not isinstance(reason, str) or len(reason) > 300:
        raise Invalid("reason 必须是不超过 300 字符的字符串")
    expires_at = data.get("expires_at")
    ttl_seconds = data.get("ttl_seconds")
    if expires_at is not None and ttl_seconds is not None:
        raise Invalid("expires_at 与 ttl_seconds 不能同时指定")
    if ttl_seconds is not None:
        if not isinstance(ttl_seconds, (int, float)) or isinstance(ttl_seconds, bool) or ttl_seconds <= 0:
            raise Invalid("ttl_seconds 必须是正数")
        expires_at = float(now) + float(ttl_seconds)
    elif expires_at is not None:
        if not isinstance(expires_at, (int, float)) or isinstance(expires_at, bool):
            raise Invalid("expires_at 必须是时间戳（秒）")
        expires_at = float(expires_at)
        if expires_at <= float(now):
            raise Invalid("expires_at 必须晚于当前时间")
    entry_id = list_entry_id()
    with db.write() as conn:
        cleaned = _expire_overdue(conn, now)
        if cleaned:
            append_audit(
                db, now, "system:expired", "lists.expired", "list_entry", "*",
                {"count": cleaned, "trigger": "add_entry"},
            )
        existing = conn.execute(
            "SELECT id, expires_at FROM list_entries WHERE list_type=? AND entity_type=? "
            "AND entity_value=? AND revoked_at IS NULL",
            (list_type, entity_type, value),
        ).fetchone()
        if existing is not None:
            raise Conflict(
                "同类型同实体的名单项已存在",
                entry_id=existing["id"],
                list_type=list_type,
                entity_type=entity_type,
                entity_value=value,
            )
        conn.execute(
            "INSERT INTO list_entries(id, list_type, entity_type, entity_value, reason, source, case_id, "
            "created_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                entry_id,
                list_type,
                entity_type,
                value,
                reason,
                source,
                case_id,
                actor,
                float(now),
                expires_at,
            ),
        )
        append_audit(
            db,
            now,
            actor,
            "list.added",
            "list_entry",
            entry_id,
            {
                "list_type": list_type,
                "entity_type": entity_type,
                "entity_value": value,
                "reason": reason,
                "source": source,
                "case_id": case_id,
                "expires_at": expires_at,
            },
        )
        row = conn.execute("SELECT * FROM list_entries WHERE id=?", (entry_id,)).fetchone()
    return serialize_entry(row, now)


def revoke_entry(db, now: float, actor: str, entry_id: str) -> dict:
    with db.write() as conn:
        row = conn.execute("SELECT * FROM list_entries WHERE id=?", (entry_id,)).fetchone()
        if row is None:
            raise NotFound("名单项不存在", entry_id=entry_id)
        if row["revoked_at"] is not None:
            raise Conflict("名单项已撤销或已过期", entry_id=entry_id)
        cur = conn.execute(
            "UPDATE list_entries SET revoked_at=?, revoked_by=? WHERE id=? AND revoked_at IS NULL",
            (float(now), actor, entry_id),
        )
        if cur.rowcount == 0:  # pragma: no cover - 写锁内不会发生
            raise Conflict("名单项已撤销或已过期", entry_id=entry_id)
        append_audit(db, now, actor, "list.revoked", "list_entry", entry_id, {})
        row = conn.execute("SELECT * FROM list_entries WHERE id=?", (entry_id,)).fetchone()
    return serialize_entry(row, now)


def list_entries(
    db,
    now: float,
    *,
    list_type: str | None = None,
    entity_type: str | None = None,
    entity_value: str | None = None,
    include_inactive: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    if list_type is not None and list_type not in LIST_TYPES:
        raise Invalid(f"list_type 必须是 {LIST_TYPES} 之一")
    if entity_type is not None and entity_type not in ENTITY_TYPES:
        raise Invalid(f"entity_type 必须是 {ENTITY_TYPES} 之一")
    where: list[str] = []
    params: list[Any] = []
    if list_type:
        where.append("list_type=?")
        params.append(list_type)
    if entity_type:
        where.append("entity_type=?")
        params.append(entity_type)
    if entity_value is not None:
        where.append("entity_value=?")
        params.append(entity_value.strip())
    if not include_inactive:
        where.append("revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)")
        params.append(float(now))
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = int(db.scalar(f"SELECT COUNT(*) FROM list_entries{clause}", params, default=0))
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    rows = db.query(
        f"SELECT * FROM list_entries{clause} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    return {
        "items": [serialize_entry(r, now) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def match_lists(conn: sqlite3.Connection, subject: dict, as_of: float) -> dict:
    """返回在 `as_of` 时刻命中的名单（含命中凭据，供决策解释）。"""
    t = float(as_of)
    matches: dict[str, list[dict]] = {kind: [] for kind in LIST_TYPES}
    for entity_type, column in (
        ("user", "user_id"),
        ("device", "device_id"),
        ("ip", "ip"),
        ("card", "card_id"),
    ):
        value = str(subject.get(column, "") or "")
        if not value:
            continue
        rows = conn.execute(
            "SELECT id, list_type FROM list_entries WHERE entity_type=? AND entity_value=? "
            "AND created_at <= ? AND (expires_at IS NULL OR expires_at > ?) "
            "AND (revoked_at IS NULL OR revoked_at > ?)",
            (entity_type, value, t, t, t),
        ).fetchall()
        for row in rows:
            matches[row["list_type"]].append(
                {"entity_type": entity_type, "entity_value": value, "entry_id": row["id"]}
            )
    return {
        "blacklist": bool(matches["blacklist"]),
        "whitelist": bool(matches["whitelist"]),
        "greylist": bool(matches["greylist"]),
        "matches": matches,
    }


def sweep_expired(db, now: float) -> int:
    """巡检：把过期名单项标成到期撤销，返回处理数量。"""
    with db.write() as conn:
        count = _expire_overdue(conn, now)
        if count:
            append_audit(db, now, "system:sweeper", "lists.expired", "list_entry", "*", {"count": count})
    return count


def active_list_counts(db, now: float) -> dict[str, int]:
    rows = db.query(
        "SELECT list_type, COUNT(*) AS n FROM list_entries "
        "WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) GROUP BY list_type",
        (float(now),),
    )
    out = {kind: 0 for kind in LIST_TYPES}
    for row in rows:
        out[row["list_type"]] = int(row["n"])
    return out


def dump_matches(matches: dict) -> str:  # pragma: no cover - 调试辅助
    return json.dumps(matches, ensure_ascii=False)
