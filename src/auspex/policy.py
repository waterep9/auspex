"""策略与规则版本生命周期。

状态机（每个策略至多一个 active、至多一个 shadow，由数据库部分唯一索引兜底）：

    draft --publish(active)--> active --(新版本发布 / 回滚 / 提升影子)--> archived
    draft --publish(shadow)--> shadow --promote--> active
    shadow --(新影子发布)--> archived
    active --(回滚到某个 archived 版本)--> archived, 目标版本 -> active

不变量：

* 草稿可改（乐观并发 `expected_revision`），**离开 draft 后内容不可变**；
* 发布前校验 fail-closed：非法规则集永远进不了 active/shadow；
* 回滚不是"改历史"，而是把历史版本重新指向 active —— 历史版本号与内容保持稳定，
  审计链完整记录每一次指针变化。
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from .errors import Conflict, Invalid, NotFound
from .rules import canonical, spec_fingerprint, validate_spec
from .security import append_audit

_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,39}$")
_STATUS_LABELS = ("draft", "active", "shadow", "archived")


def _validate_name(kind: str, value: Any) -> str:
    if not isinstance(value, str) or not _NAME_RE.match(value):
        raise Invalid(f"{kind} 需匹配 ^[a-z][a-z0-9_]{{1,39}}$", value=value)
    return value


def _check_note(note: Any) -> str:
    if note is None:
        return ""
    if not isinstance(note, str) or len(note) > 300:
        raise Invalid("note 必须是不超过 300 字符的字符串")
    return note


def _policy_from_row(row: sqlite3.Row) -> dict:
    return {
        "name": row["name"],
        "event_type": row["event_type"],
        "description": row["description"],
        "active_version": row["active_version"],
        "shadow_version": row["shadow_version"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _version_from_row(row: sqlite3.Row, *, include_spec: bool = False) -> dict:
    spec = json.loads(row["spec_json"])
    out = {
        "policy": row["policy"],
        "version": int(row["version"]),
        "status": row["status"],
        "revision": int(row["revision"]),
        "note": row["note"],
        "fingerprint": row["fingerprint"],
        "rule_count": len(spec.get("rules", [])),
        "indicator_count": len(spec.get("indicators", [])),
        "thresholds": spec.get("thresholds"),
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "published_by": row["published_by"],
        "published_at": row["published_at"],
        "published_mode": row["published_mode"],
        "archived_at": row["archived_at"],
    }
    if include_spec:
        out["spec"] = spec
    return out


def _policy_row(conn: sqlite3.Connection, name: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM policies WHERE name=?", (name,)).fetchone()
    if row is None:
        raise NotFound("策略不存在", policy=name)
    return row


def _version_row(conn: sqlite3.Connection, name: str, version: int) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM ruleset_versions WHERE policy=? AND version=?", (name, int(version))
    ).fetchone()
    if row is None:
        raise NotFound("规则版本不存在", policy=name, version=version)
    return row


# ---------------------------------------------------------------------------
# 策略
# ---------------------------------------------------------------------------


def create_policy(db, now: float, actor: str, name: str, event_type: str, description: str = "") -> dict:
    name = _validate_name("策略名 name", name)
    event_type = _validate_name("event_type", event_type)
    if not isinstance(description, str) or len(description) > 300:
        raise Invalid("description 必须是不超过 300 字符的字符串")
    with db.write() as conn:
        try:
            conn.execute(
                "INSERT INTO policies(name, event_type, description, active_version, shadow_version, "
                "next_version, created_by, created_at, updated_at) VALUES (?,?,?,NULL,NULL,1,?,?,?)",
                (name, event_type, description, actor, float(now), float(now)),
            )
        except sqlite3.IntegrityError as exc:
            raise Conflict("策略名或事件类型已存在", name=name, event_type=event_type) from exc
        append_audit(db, now, actor, "policy.created", "policy", name, {"event_type": event_type})
    return get_policy(db, name)


def list_policies(db) -> list[dict]:
    policies = [_policy_from_row(r) for r in db.query("SELECT * FROM policies ORDER BY name")]
    counts: dict[str, dict[str, int]] = {}
    for row in db.query("SELECT policy, status, COUNT(*) AS n FROM ruleset_versions GROUP BY policy, status"):
        counts.setdefault(row["policy"], {})[row["status"]] = int(row["n"])
    for item in policies:
        item["version_counts"] = {
            status: counts.get(item["name"], {}).get(status, 0) for status in _STATUS_LABELS
        }
    return policies


def get_policy(db, name: str) -> dict:
    row = db.one("SELECT * FROM policies WHERE name=?", (name,))
    if row is None:
        raise NotFound("策略不存在", policy=name)
    policy = _policy_from_row(row)
    versions = db.query(
        "SELECT * FROM ruleset_versions WHERE policy=? ORDER BY version DESC", (name,)
    )
    policy["versions"] = [_version_from_row(v) for v in versions]
    policy["active"] = (
        _version_from_row(db.one(
            "SELECT * FROM ruleset_versions WHERE policy=? AND version=?",
            (name, policy["active_version"]),
        ), include_spec=True)
        if policy["active_version"] is not None
        else None
    )
    policy["shadow"] = (
        _version_from_row(db.one(
            "SELECT * FROM ruleset_versions WHERE policy=? AND version=?",
            (name, policy["shadow_version"]),
        ), include_spec=True)
        if policy["shadow_version"] is not None
        else None
    )
    return policy


# ---------------------------------------------------------------------------
# 版本
# ---------------------------------------------------------------------------


def create_version(
    db, now: float, actor: str, policy_name: str, spec: Any, note: str = ""
) -> dict:
    note = _check_note(note)
    normalized = validate_spec(spec)
    spec_json = canonical(normalized)
    fingerprint = spec_fingerprint(normalized)
    with db.write() as conn:
        policy = _policy_row(conn, policy_name)
        next_version = int(policy["next_version"])
        conn.execute(
            "INSERT INTO ruleset_versions(policy, version, status, revision, spec_json, fingerprint, note, "
            "created_by, created_at, updated_at) VALUES (?,?, 'draft', 1, ?, ?, ?, ?, ?, ?)",
            (policy_name, next_version, spec_json, fingerprint, note, actor, float(now), float(now)),
        )
        conn.execute(
            "UPDATE policies SET next_version=next_version+1, updated_at=? WHERE name=?",
            (float(now), policy_name),
        )
        append_audit(
            db, now, actor, "version.created", "ruleset_version", f"{policy_name}@{next_version}",
            {"fingerprint": fingerprint, "rule_count": len(normalized["rules"])},
        )
        row = _version_row(conn, policy_name, next_version)
    return _version_from_row(row, include_spec=True)


def update_draft(
    db,
    now: float,
    actor: str,
    policy_name: str,
    version: int,
    spec: Any,
    *,
    note: str | None = None,
    expected_revision: int | None = None,
) -> dict:
    if note is not None:
        note = _check_note(note)
    normalized = validate_spec(spec)
    spec_json = canonical(normalized)
    fingerprint = spec_fingerprint(normalized)
    with db.write() as conn:
        _policy_row(conn, policy_name)
        row = _version_row(conn, policy_name, version)
        if row["status"] != "draft":
            raise Conflict("只有草稿版本可以修改", status=row["status"], version=int(version))
        current_revision = int(row["revision"])
        if expected_revision is not None and int(expected_revision) != current_revision:
            raise Conflict(
                "草稿版本已被其他写入修改（revision 不匹配）",
                current_revision=current_revision,
                expected_revision=int(expected_revision),
            )
        new_note = row["note"] if note is None else note
        cur = conn.execute(
            "UPDATE ruleset_versions SET spec_json=?, fingerprint=?, note=?, revision=revision+1, updated_at=? "
            "WHERE policy=? AND version=? AND status='draft' AND revision=?",
            (spec_json, fingerprint, new_note, float(now), policy_name, int(version), current_revision),
        )
        if cur.rowcount == 0:  # pragma: no cover - 写锁内不会发生
            raise Conflict("草稿版本并发修改冲突", version=int(version))
        conn.execute("UPDATE policies SET updated_at=? WHERE name=?", (float(now), policy_name))
        append_audit(
            db, now, actor, "version.updated", "ruleset_version", f"{policy_name}@{version}",
            {"revision": current_revision + 1, "fingerprint": fingerprint},
        )
        updated = _version_row(conn, policy_name, version)
    return _version_from_row(updated, include_spec=True)


def delete_draft(db, now: float, actor: str, policy_name: str, version: int) -> dict:
    with db.write() as conn:
        _policy_row(conn, policy_name)
        row = _version_row(conn, policy_name, version)
        if row["status"] != "draft":
            raise Conflict("只有草稿版本可以删除", status=row["status"], version=int(version))
        conn.execute(
            "DELETE FROM ruleset_versions WHERE policy=? AND version=? AND status='draft'",
            (policy_name, int(version)),
        )
        append_audit(
            db, now, actor, "version.deleted", "ruleset_version", f"{policy_name}@{version}", {}
        )
    return {"policy": policy_name, "version": int(version), "deleted": True}


def publish_version(
    db, now: float, actor: str, policy_name: str, version: int, mode: str = "active"
) -> dict:
    if mode not in ("active", "shadow"):
        raise Invalid("mode 必须是 active 或 shadow")
    with db.write() as conn:
        policy = _policy_row(conn, policy_name)
        row = _version_row(conn, policy_name, version)
        if row["status"] != "draft":
            raise Conflict("只有草稿版本可以发布", status=row["status"], version=int(version))
        # fail-closed：发布前对落库 spec 再校验一遍（防止绕过草稿写入路径的脏数据）
        try:
            normalized = validate_spec(json.loads(row["spec_json"]))
        except Invalid as exc:
            raise Invalid("规则集校验失败，拒绝发布", errors=exc.detail.get("errors", [])) from exc
        spec_json = canonical(normalized)
        fingerprint = spec_fingerprint(normalized)
        previous_active = policy["active_version"]
        previous_shadow = policy["shadow_version"]
        if mode == "shadow":
            if previous_active is None:
                raise Conflict("发布影子版本前必须先有一个生效版本", policy=policy_name)
            if previous_shadow is not None:
                conn.execute(
                    "UPDATE ruleset_versions SET status='archived', archived_at=? "
                    "WHERE policy=? AND version=? AND status='shadow'",
                    (float(now), policy_name, int(previous_shadow)),
                )
            cur = conn.execute(
                "UPDATE ruleset_versions SET status='shadow', spec_json=?, fingerprint=?, published_by=?, "
                "published_at=?, published_mode='shadow' WHERE policy=? AND version=? AND status='draft'",
                (spec_json, fingerprint, actor, float(now), policy_name, int(version)),
            )
            if cur.rowcount == 0:  # pragma: no cover
                raise Conflict("发布冲突", version=int(version))
            conn.execute(
                "UPDATE policies SET shadow_version=?, updated_at=? WHERE name=?",
                (int(version), float(now), policy_name),
            )
        else:
            if previous_active is not None:
                conn.execute(
                    "UPDATE ruleset_versions SET status='archived', archived_at=? "
                    "WHERE policy=? AND version=? AND status='active'",
                    (float(now), policy_name, int(previous_active)),
                )
            cur = conn.execute(
                "UPDATE ruleset_versions SET status='active', spec_json=?, fingerprint=?, published_by=?, "
                "published_at=?, published_mode='active' WHERE policy=? AND version=? AND status='draft'",
                (spec_json, fingerprint, actor, float(now), policy_name, int(version)),
            )
            if cur.rowcount == 0:  # pragma: no cover
                raise Conflict("发布冲突", version=int(version))
            conn.execute(
                "UPDATE policies SET active_version=?, updated_at=? WHERE name=?",
                (int(version), float(now), policy_name),
            )
        append_audit(
            db, now, actor, "version.published", "ruleset_version", f"{policy_name}@{version}",
            {
                "mode": mode,
                "previous_active": previous_active,
                "previous_shadow": previous_shadow,
                "fingerprint": fingerprint,
            },
        )
    return get_policy(db, policy_name)


def promote_shadow(db, now: float, actor: str, policy_name: str) -> dict:
    with db.write() as conn:
        policy = _policy_row(conn, policy_name)
        shadow_version = policy["shadow_version"]
        if shadow_version is None:
            raise Conflict("该策略没有影子版本可提升", policy=policy_name)
        previous_active = policy["active_version"]
        if previous_active is not None:
            conn.execute(
                "UPDATE ruleset_versions SET status='archived', archived_at=? "
                "WHERE policy=? AND version=? AND status='active'",
                (float(now), policy_name, int(previous_active)),
            )
        cur = conn.execute(
            "UPDATE ruleset_versions SET status='active', published_mode='active', archived_at=NULL "
            "WHERE policy=? AND version=? AND status='shadow'",
            (policy_name, int(shadow_version)),
        )
        if cur.rowcount == 0:  # pragma: no cover
            raise Conflict("影子版本状态已变化", version=int(shadow_version))
        conn.execute(
            "UPDATE policies SET active_version=?, shadow_version=NULL, updated_at=? WHERE name=?",
            (int(shadow_version), float(now), policy_name),
        )
        append_audit(
            db, now, actor, "shadow.promoted", "ruleset_version", f"{policy_name}@{shadow_version}",
            {"previous_active": previous_active, "version": int(shadow_version)},
        )
    return get_policy(db, policy_name)


def rollback(db, now: float, actor: str, policy_name: str, target_version: int) -> dict:
    with db.write() as conn:
        policy = _policy_row(conn, policy_name)
        target = _version_row(conn, policy_name, target_version)
        current_active = policy["active_version"]
        if current_active is not None and int(current_active) == int(target_version):
            raise Conflict("目标版本已是当前生效版本", version=int(target_version))
        if target["status"] == "draft":
            raise Conflict("草稿版本不能直接回滚，请使用发布", version=int(target_version))
        if target["status"] == "shadow":
            raise Conflict("影子版本请使用提升影子操作", version=int(target_version))
        if target["status"] != "archived":
            raise Conflict("只有已归档的历史版本可以回滚", status=target["status"])
        if current_active is not None:
            conn.execute(
                "UPDATE ruleset_versions SET status='archived', archived_at=? "
                "WHERE policy=? AND version=? AND status='active'",
                (float(now), policy_name, int(current_active)),
            )
        cur = conn.execute(
            "UPDATE ruleset_versions SET status='active', published_mode='active', archived_at=NULL "
            "WHERE policy=? AND version=? AND status='archived'",
            (policy_name, int(target_version)),
        )
        if cur.rowcount == 0:  # pragma: no cover
            raise Conflict("目标版本状态已变化", version=int(target_version))
        conn.execute(
            "UPDATE policies SET active_version=?, updated_at=? WHERE name=?",
            (int(target_version), float(now), policy_name),
        )
        append_audit(
            db, now, actor, "version.rolled_back", "ruleset_version", f"{policy_name}@{target_version}",
            {"from_version": current_active, "to_version": int(target_version)},
        )
    return get_policy(db, policy_name)


def list_versions(db, policy_name: str) -> list[dict]:
    if db.one("SELECT name FROM policies WHERE name=?", (policy_name,)) is None:
        raise NotFound("策略不存在", policy=policy_name)
    rows = db.query(
        "SELECT * FROM ruleset_versions WHERE policy=? ORDER BY version DESC", (policy_name,)
    )
    return [_version_from_row(r) for r in rows]


def get_version(db, policy_name: str, version: int) -> dict:
    if db.one("SELECT name FROM policies WHERE name=?", (policy_name,)) is None:
        raise NotFound("策略不存在", policy=policy_name)
    row = db.one(
        "SELECT * FROM ruleset_versions WHERE policy=? AND version=?", (policy_name, int(version))
    )
    if row is None:
        raise NotFound("规则版本不存在", policy=policy_name, version=version)
    return _version_from_row(row, include_spec=True)


# ---------------------------------------------------------------------------
# 版本对比
# ---------------------------------------------------------------------------


def diff_versions(db, policy_name: str, v1: int, v2: int) -> dict:
    a = get_version(db, policy_name, v1)
    b = get_version(db, policy_name, v2)
    sa, sb = a["spec"], b["spec"]

    thresholds_changed = [
        key
        for key in ("challenge", "review", "reject")
        if sa["thresholds"].get(key) != sb["thresholds"].get(key)
    ]
    ind_a = {i["name"]: i for i in sa.get("indicators", [])}
    ind_b = {i["name"]: i for i in sb.get("indicators", [])}
    rules_a = {r["id"]: r for r in sa.get("rules", [])}
    rules_b = {r["id"]: r for r in sb.get("rules", [])}
    rules_changed = []
    for rid in sorted(set(rules_a) & set(rules_b)):
        changes = {}
        for field in ("name", "priority", "when", "score", "action", "reason_code", "enabled", "description"):
            if rules_a[rid].get(field) != rules_b[rid].get(field):
                changes[field] = {"from": rules_a[rid].get(field), "to": rules_b[rid].get(field)}
        if changes:
            rules_changed.append({"id": rid, "changes": changes})
    order_a = [r["id"] for r in sa.get("rules", [])]
    order_b = [r["id"] for r in sb.get("rules", [])]
    common_order_a = [x for x in order_a if x in rules_b]
    common_order_b = [x for x in order_b if x in rules_a]
    return {
        "policy": policy_name,
        "v1": int(v1),
        "v2": int(v2),
        "same_fingerprint": a["fingerprint"] == b["fingerprint"],
        "description": {"from": sa.get("description", ""), "to": sb.get("description", ""),
                        "changed": sa.get("description", "") != sb.get("description", "")},
        "thresholds": {
            "from": sa["thresholds"],
            "to": sb["thresholds"],
            "changed": thresholds_changed,
        },
        "indicators": {
            "added": sorted(set(ind_b) - set(ind_a)),
            "removed": sorted(set(ind_a) - set(ind_b)),
            "changed": [
                {"name": name, "from": ind_a[name], "to": ind_b[name]}
                for name in sorted(set(ind_a) & set(ind_b))
                if ind_a[name] != ind_b[name]
            ],
        },
        "rules": {
            "added": [rules_b[rid] for rid in sorted(set(rules_b) - set(rules_a))],
            "removed": [rules_a[rid] for rid in sorted(set(rules_a) - set(rules_b))],
            "changed": rules_changed,
            "reordered": common_order_a != common_order_b,
        },
    }
