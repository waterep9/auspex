"""鉴权、限流、审计哈希链、幂等键。

硬约束：

* API Key **只存摘要**（sha256），明文只在创建时返回一次；
* 令牌格式 `sk_<8 hex>.<secret>`，用 `.` 分隔避免前缀下划线被切碎；
* 作用域判定用"或"语义：`require(p, "a", "b")` 表示有 a 或 b 即可；
  管理员（`admin` 或 `*`）隐式拥有全部作用域；
* 限流用每键令牌桶，桶不落库（保护机制，不是计费凭据）；
* 审计哈希链校验必须对**落库的 detail 字符串**重算，不能重建对象再序列化。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import dataclass
from typing import Iterable

from .errors import Conflict, Forbidden, NotFound, Unauthorized
from .ids import key_id as new_key_id
from .ids import token as new_token

SCOPES = frozenset(
    {
        "read",  # 读取策略、决策、名单、案件、仿真
        "decide",  # 提交风控决策
        "policies:write",  # 创建/编辑/发布/回滚规则版本
        "lists:write",  # 维护黑/白/灰名单
        "cases:write",  # 认领与结案
        "simulate",  # 回放仿真
        "audit:read",  # 审计查询与链校验
        "metrics:read",  # Prometheus 指标
        "admin",  # 密钥管理（隐式全部权限）
        "*",
    }
)

_WILDCARD = "*"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_scopes(scopes: Iterable[str]) -> list[str]:
    out: list[str] = []
    for scope in scopes:
        scope = str(scope).strip()
        if not scope:
            continue
        if scope not in SCOPES:
            raise Forbidden(f"未知作用域: {scope}", allowed=sorted(SCOPES))
        if scope not in out:
            out.append(scope)
    if not out:
        raise Forbidden("至少需要一个作用域")
    return out


@dataclass(frozen=True)
class Principal:
    name: str
    key_id: str
    scopes: frozenset[str]
    is_admin: bool = False

    def has(self, *scopes: str) -> bool:
        if self.is_admin or _WILDCARD in self.scopes or "admin" in self.scopes:
            return True
        if "read" in self.scopes and "read" in scopes:
            return True
        return any(scope in self.scopes for scope in scopes)

    def dump(self) -> dict:
        return {"name": self.name, "key_id": self.key_id, "scopes": sorted(self.scopes)}


def create_api_key(db, now: float, name: str, scopes: Iterable[str]) -> dict:
    scopes = normalize_scopes(scopes)
    prefix = os.urandom(4).hex()
    secret = new_token(24)
    plaintext = f"sk_{prefix}.{secret}"
    kid = new_key_id()
    with db.write() as conn:
        try:
            conn.execute(
                "INSERT INTO api_keys(id, name, prefix, digest, scopes, created_at) VALUES (?,?,?,?,?,?)",
                (kid, name, prefix, _sha256(plaintext), json.dumps(scopes), float(now)),
            )
        except Exception as exc:  # sqlite3.IntegrityError
            if "UNIQUE" in str(exc).upper():
                raise Conflict("密钥名称或前缀已存在", name=name) from exc
            raise
    return {"key_id": kid, "name": name, "scopes": scopes, "token": plaintext}


def resolve_token(db, token: str) -> Principal:
    token = (token or "").strip()
    if not token.startswith("sk_") or "." not in token:
        raise Unauthorized("令牌格式非法")
    prefix = token[3:].split(".", 1)[0]
    row = db.one(
        "SELECT id, name, digest, scopes, revoked_at FROM api_keys WHERE prefix=?",
        (prefix,),
    )
    if row is None or row["revoked_at"] is not None:
        raise Unauthorized("令牌无效或已吊销")
    if not hmac.compare_digest(str(row["digest"]), _sha256(token)):
        raise Unauthorized("令牌无效或已吊销")
    scopes = frozenset(json.loads(row["scopes"]))
    return Principal(
        name=str(row["name"]),
        key_id=str(row["id"]),
        scopes=scopes,
        is_admin=_WILDCARD in scopes or "admin" in scopes,
    )


def revoke_key(db, now: float, key_id: str) -> None:
    with db.write() as conn:
        cur = conn.execute(
            "UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
            (float(now), key_id),
        )
        if cur.rowcount == 0:
            raise NotFound("密钥不存在或已吊销", key_id=key_id)


def list_keys(db) -> list[dict]:
    rows = db.query(
        "SELECT id, name, prefix, scopes, created_at, revoked_at FROM api_keys ORDER BY created_at"
    )
    out = []
    for row in rows:
        out.append(
            {
                "key_id": row["id"],
                "name": row["name"],
                "prefix": row["prefix"],
                "scopes": json.loads(row["scopes"]),
                "created_at": row["created_at"],
                "revoked": row["revoked_at"] is not None,
                "revoked_at": row["revoked_at"],
            }
        )
    return out


def require(principal: Principal, *scopes: str) -> None:
    if not principal.has(*scopes):
        raise Forbidden(f"缺少作用域: {' / '.join(scopes)}", scopes=sorted(principal.scopes))


# ---------------------------------------------------------------------------
# 限流
# ---------------------------------------------------------------------------


class TokenBucket:
    """经典令牌桶：容量 + 每秒补充。线程安全，按 key 独立。"""

    def __init__(self, capacity: float, refill_per_second: float) -> None:
        self.capacity = float(capacity)
        self.refill = float(refill_per_second)
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0, now: float | None = None) -> tuple[bool, float]:
        now = time.time() if now is None else now
        with self._lock:
            tokens, stamp = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + max(0.0, now - stamp) * self.refill)
            if tokens >= cost:
                self._buckets[key] = (tokens - cost, now)
                return True, tokens - cost
            self._buckets[key] = (tokens, now)
            return False, tokens

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


# ---------------------------------------------------------------------------
# 审计哈希链
# ---------------------------------------------------------------------------


def canonical(detail: dict) -> str:
    return json.dumps(detail, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def append_audit(
    db,
    now: float,
    actor: str,
    action: str,
    object_type: str,
    object_id: str,
    detail: dict | None = None,
) -> dict:
    """在调用方的写事务里追加一条审计记录，并把前一条的哈希串进来。"""
    body = canonical(detail or {})
    with db.write() as conn:
        prev = conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = str(prev["hash"]) if prev else "genesis"
        payload = canonical(
            {
                "ts": round(float(now), 6),
                "actor": actor,
                "action": action,
                "object_type": object_type,
                "object_id": object_id,
                "detail": json.loads(body),
                "prev_hash": prev_hash,
            }
        )
        digest = _sha256(payload)
        cur = conn.execute(
            "INSERT INTO audit(ts, actor, action, object_type, object_id, detail, prev_hash, hash) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (float(now), actor, action, object_type, object_id, body, prev_hash, digest),
        )
        seq = cur.lastrowid
    return {"seq": int(seq), "hash": digest, "prev_hash": prev_hash}


def verify_audit_chain(db) -> dict:
    rows = db.query(
        "SELECT seq, ts, actor, action, object_type, object_id, detail, prev_hash, hash "
        "FROM audit ORDER BY seq"
    )
    prev_hash = "genesis"
    for row in rows:
        payload = canonical(
            {
                "ts": round(float(row["ts"]), 6),
                "actor": row["actor"],
                "action": row["action"],
                "object_type": row["object_type"],
                "object_id": row["object_id"],
                "detail": json.loads(row["detail"]),
                "prev_hash": prev_hash,
            }
        )
        if _sha256(payload) != row["hash"] or row["prev_hash"] != prev_hash:
            return {"ok": False, "broken_at": int(row["seq"]), "checked": int(row["seq"])}
        prev_hash = str(row["hash"])
    return {"ok": True, "checked": len(rows), "head": prev_hash}


def list_audit(db, limit: int = 50, offset: int = 0, action: str | None = None, object_type: str | None = None) -> dict:
    where = []
    params: list = []
    if action:
        where.append("action=?")
        params.append(action)
    if object_type:
        where.append("object_type=?")
        params.append(object_type)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = int(db.scalar(f"SELECT COUNT(*) FROM audit{clause}", params, default=0))
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    rows = db.query(
        f"SELECT seq, ts, actor, action, object_type, object_id, detail, prev_hash, hash "
        f"FROM audit{clause} ORDER BY seq DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    items = [
        {
            "seq": int(r["seq"]),
            "ts": r["ts"],
            "actor": r["actor"],
            "action": r["action"],
            "object_type": r["object_type"],
            "object_id": r["object_id"],
            "detail": json.loads(r["detail"]),
            "prev_hash": r["prev_hash"],
            "hash": r["hash"],
        }
        for r in rows
    ]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


# ---------------------------------------------------------------------------
# 通用幂等键（用于决策以外的写接口）
# ---------------------------------------------------------------------------


def body_fingerprint(body: dict | None) -> str:
    return _sha256(canonical(body or {}))


def idempotent_lookup(
    db, key: str, method: str, path: str, body: dict | None = None
) -> tuple[int, dict] | None:
    """同键同体 → 返回首次响应；同键异体 → 409。"""
    if not key:
        return None
    row = db.one(
        "SELECT method, path, body_hash, status, body FROM idempotency WHERE key=?", (key,)
    )
    if row is None:
        return None
    if row["method"] != method or row["path"] != path or row["body_hash"] != body_fingerprint(body):
        raise Conflict("幂等键已用于其它请求（方法/路径/请求体不一致）", key=key)
    return int(row["status"]), json.loads(row["body"])


def idempotent_store(
    db,
    now: float,
    key: str,
    method: str,
    path: str,
    status: int,
    body: dict,
    request_body: dict | None = None,
) -> None:
    if not key:
        return
    with db.write() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO idempotency(key, method, path, body_hash, status, body, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                key,
                method,
                path,
                body_fingerprint(request_body),
                int(status),
                json.dumps(body, ensure_ascii=False),
                float(now),
            ),
        )
