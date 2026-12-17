"""人工审核案件：由 `review` 决策自动生成，形成「机器判定 → 人工结论 → 名单反馈」闭环。

状态机：

    open --claim--> open(assignee=analyst) --resolve(confirmed_fraud | false_positive)--> closed

* 认领用条件 UPDATE 防并发抢单（同一案件只会有一个审核员成功）；
* 结案时若判定为确认欺诈，可把决策主体中的指定实体（user/device/ip/card）写入黑名单，
  之后同一实体的请求会被硬名单短路——这是风控运营中最常见的反馈动作；
* 结案不可再次结案（需要重新评估时由新的决策产生新案件）。
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from . import engine, lists as lists_mod
from .errors import Conflict, Invalid, NotFound
from .rules import ENTITY_TYPES
from .security import append_audit

CASE_STATUSES = ("open", "confirmed_fraud", "false_positive")
RESOLUTIONS = ("confirmed_fraud", "false_positive")


def _case_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "decision_id": row["decision_id"],
        "policy": row["policy"],
        "status": row["status"],
        "assignee": row["assignee"],
        "claimed_at": row["claimed_at"],
        "resolution": row["resolution"],
        "note": row["note"],
        "resolved_by": row["resolved_by"],
        "resolved_at": row["resolved_at"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def list_cases(
    db,
    *,
    status: str | None = None,
    policy: str | None = None,
    assignee: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    where: list[str] = []
    params: list[Any] = []
    if status:
        if status not in CASE_STATUSES:
            raise Invalid(f"status 必须是 {CASE_STATUSES} 之一")
        where.append("c.status=?")
        params.append(status)
    if policy:
        where.append("c.policy=?")
        params.append(policy)
    if assignee is not None:
        if assignee == "unassigned":
            where.append("c.assignee IS NULL")
        else:
            where.append("c.assignee=?")
            params.append(assignee)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = int(db.scalar(f"SELECT COUNT(*) FROM cases c{clause}", params, default=0))
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    rows = db.query(
        "SELECT c.*, d.action AS d_action, d.risk_score AS d_risk_score, d.amount AS d_amount, "
        "d.currency AS d_currency, d.subject_json AS d_subject_json, d.occurred_at AS d_occurred_at, "
        "d.reason_codes_json AS d_reason_codes_json, d.event_id AS d_event_id, d.event_type AS d_event_type "
        f"FROM cases c JOIN decisions d ON d.id = c.decision_id{clause} "
        "ORDER BY c.created_at DESC, c.id DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    items = []
    for row in rows:
        item = _case_dict(row)
        item["decision"] = {
            "event_id": row["d_event_id"],
            "event_type": row["d_event_type"],
            "action": row["d_action"],
            "risk_score": int(row["d_risk_score"]),
            "amount": row["d_amount"],
            "currency": row["d_currency"],
            "subject": json.loads(row["d_subject_json"]),
            "occurred_at": row["d_occurred_at"],
            "reason_codes": json.loads(row["d_reason_codes_json"]),
        }
        items.append(item)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def get_case(db, case_id: str) -> dict:
    row = db.one("SELECT * FROM cases WHERE id=?", (case_id,))
    if row is None:
        raise NotFound("案件不存在", case_id=case_id)
    out = _case_dict(row)
    out["decision"] = engine.get_decision(db, row["decision_id"])
    links = db.query(
        "SELECT * FROM list_entries WHERE case_id=? ORDER BY created_at", (case_id,)
    )
    now = float(row["updated_at"])
    out["blacklist_entries"] = [lists_mod.serialize_entry(r, now) for r in links]
    return out


def _open_case_row(conn: sqlite3.Connection, case_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if row is None:
        raise NotFound("案件不存在", case_id=case_id)
    return row


def claim_case(db, now: float, actor: str, case_id: str) -> dict:
    with db.write() as conn:
        row = _open_case_row(conn, case_id)
        if row["status"] != "open":
            raise Conflict("案件已结案，不能认领", status=row["status"])
        if row["assignee"] == actor:
            return get_case(db, case_id)
        if row["assignee"] is not None:
            raise Conflict("案件已被其他审核员认领", assignee=row["assignee"])
        cur = conn.execute(
            "UPDATE cases SET assignee=?, claimed_at=?, updated_at=? "
            "WHERE id=? AND status='open' AND assignee IS NULL",
            (actor, float(now), float(now), case_id),
        )
        if cur.rowcount == 0:
            latest = _open_case_row(conn, case_id)
            raise Conflict("案件已被其他审核员认领", assignee=latest["assignee"])
        append_audit(db, now, actor, "case.claimed", "case", case_id, {"policy": row["policy"]})
    return get_case(db, case_id)


def resolve_case(
    db,
    now: float,
    actor: str,
    case_id: str,
    resolution: str,
    note: str = "",
    blacklist: list[str] | None = None,
) -> dict:
    if resolution not in RESOLUTIONS:
        raise Invalid(f"resolution 必须是 {RESOLUTIONS} 之一")
    if not isinstance(note, str) or len(note) > 1000:
        raise Invalid("note 必须是不超过 1000 字符的字符串")
    add_types: list[str] = []
    if blacklist is not None:
        if not isinstance(blacklist, list) or any(t not in ENTITY_TYPES for t in blacklist):
            raise Invalid(f"blacklist 必须是 {ENTITY_TYPES} 的子集数组")
        if blacklist and resolution != "confirmed_fraud":
            raise Invalid("只有 confirmed_fraud 结案才允许拉黑实体")
        for t in blacklist:
            if t not in add_types:
                add_types.append(t)
    added: list[dict] = []
    skipped: list[dict] = []
    with db.write() as conn:
        row = _open_case_row(conn, case_id)
        if row["status"] != "open":
            raise Conflict("案件已结案", status=row["status"], resolution=row["resolution"])
        assignee = row["assignee"]
        if assignee is not None and assignee != actor:
            raise Conflict("案件已被其他审核员认领，不能代为结案", assignee=assignee)
        cur = conn.execute(
            "UPDATE cases SET status=?, resolution=?, note=?, assignee=COALESCE(assignee, ?), "
            "claimed_at=COALESCE(claimed_at, ?), resolved_by=?, resolved_at=?, updated_at=? "
            "WHERE id=? AND status='open' AND (assignee IS NULL OR assignee=?)",
            (resolution, resolution, note, actor, float(now), actor, float(now), float(now), case_id, actor),
        )
        if cur.rowcount == 0:
            latest = _open_case_row(conn, case_id)
            raise Conflict("案件状态已变化或已被他人认领", assignee=latest["assignee"], status=latest["status"])
        if add_types:
            decision = conn.execute(
                "SELECT subject_json FROM decisions WHERE id=?", (row["decision_id"],)
            ).fetchone()
            subject = json.loads(decision["subject_json"])
            column_by_type = {"user": "user_id", "device": "device_id", "ip": "ip", "card": "card_id"}
            for entity_type in add_types:
                value = str(subject.get(column_by_type[entity_type], "") or "")
                if not value:
                    skipped.append({"entity_type": entity_type, "reason": "决策主体缺少该实体"})
                    continue
                try:
                    entry = lists_mod.add_entry(
                        db,
                        now,
                        actor,
                        {
                            "list_type": "blacklist",
                            "entity_type": entity_type,
                            "entity_value": value,
                            "reason": f"案件 {case_id} 确认欺诈",
                        },
                        source="case",
                        case_id=case_id,
                    )
                    added.append(entry)
                except Conflict as exc:
                    skipped.append(
                        {"entity_type": entity_type, "value": value, "reason": "名单中已存在", "detail": exc.detail}
                    )
        append_audit(
            db, now, actor, "case.resolved", "case", case_id,
            {
                "resolution": resolution,
                "policy": row["policy"],
                "note": note,
                "blacklist_added": [e["entity_type"] for e in added],
                "blacklist_skipped": [s["entity_type"] for s in skipped],
            },
        )
    out = get_case(db, case_id)
    out["blacklist_added"] = added
    out["blacklist_skipped"] = skipped
    return out


def case_stats(db) -> dict:
    by_status = {status: 0 for status in CASE_STATUSES}
    for row in db.query("SELECT status, COUNT(*) AS n FROM cases GROUP BY status"):
        by_status[row["status"]] = int(row["n"])
    confirmed = by_status.get("confirmed_fraud", 0)
    false_pos = by_status.get("false_positive", 0)
    closed = confirmed + false_pos
    unassigned = int(
        db.scalar("SELECT COUNT(*) FROM cases WHERE status='open' AND assignee IS NULL", default=0)
    )
    return {
        "by_status": by_status,
        "open": by_status.get("open", 0),
        "unassigned_open": unassigned,
        "confirmed_fraud_rate": round(confirmed / closed, 4) if closed else None,
    }
