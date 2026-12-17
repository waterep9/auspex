"""风控决策引擎。

一次决策的完整链路（全部在同一个写事务里完成）：

    event_id / Idempotency-Key 去重
      -> 按 event_type 找生效策略（找不到 → fail-closed 422，不静默放行）
      -> 名单 as-of 命中（黑名单 > 白名单 > 灰名单；黑/白命中短路）
      -> 信号（new_device 等） + 生效版本指标（滑窗，排除本次事件）
      -> 规则求值 → 分数 / 阈值动作 / 显式动作 → 最终动作
      -> 影子版本并行求值（只记录、不影响返回）
      -> 落 decisions + risk_events（+ review 时建 case）

事件时间语义：指标窗口与名单命中都以 `occurred_at` 为参考时间，而不是服务器墙钟。
这让迟到事件仍按真实发生时间计入窗口，也让回放仿真可复现。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
from typing import Any

from . import indicators as indicators_mod
from . import lists as lists_mod
from . import rules as rules_mod
from .errors import Conflict, Invalid, NotFound
from .ids import case_id as new_case_id
from .ids import decision_id as new_decision_id
from .rules import canonical, compile_spec

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,39}$")
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
MAX_FUTURE_SKEW = 60.0
MAX_PAST_LATENESS = 7 * 86400.0
MAX_AMOUNT = 10**12
MAX_ATTRS_BYTES = 2048

_EVENT_KEYS = {"event_id", "event_type", "subject", "amount", "currency", "channel", "attrs", "occurred_at"}
_SUBJECT_KEYS = {"user_id", "device_id", "ip", "card_id"}

_COMPILED_CACHE: dict[tuple[str, int, str], dict] = {}
_CACHE_LOCK = threading.Lock()


def _compiled(policy: str, version: int, spec_json: str, fingerprint: str) -> dict:
    key = (policy, int(version), fingerprint)
    with _CACHE_LOCK:
        cached = _COMPILED_CACHE.get(key)
        if cached is not None:
            return cached
    compiled = compile_spec(json.loads(spec_json))
    with _CACHE_LOCK:
        if len(_COMPILED_CACHE) > 512:
            _COMPILED_CACHE.clear()
        _COMPILED_CACHE[key] = compiled
    return compiled


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _clean_str(value: Any, field: str, *, max_len: int = 80, required: bool = False) -> str:
    if value is None:
        if required:
            raise Invalid(f"{field} 不能为空")
        return ""
    if not isinstance(value, str):
        raise Invalid(f"{field} 必须是字符串")
    if value != value.strip():
        value = value.strip()
    if len(value) > max_len:
        raise Invalid(f"{field} 不能超过 {max_len} 字符")
    if required and not value:
        raise Invalid(f"{field} 不能为空")
    if any(ch.isspace() for ch in value):
        raise Invalid(f"{field} 不能包含空白字符")
    return value


def normalize_event(raw: Any, now: float) -> dict:
    """校验并规范化决策请求。对未知字段 fail-closed。"""
    if not isinstance(raw, dict):
        raise Invalid("事件体必须是 JSON 对象")
    extra = set(raw.keys()) - _EVENT_KEYS
    if extra:
        raise Invalid(f"事件包含未知字段: {sorted(extra)}", errors=[{"path": f"$.{k}", "message": "未知字段"} for k in sorted(extra)])
    event_id = _clean_str(raw.get("event_id"), "event_id", max_len=80, required=True)
    event_type = raw.get("event_type")
    if not isinstance(event_type, str) or not NAME_RE.match(event_type):
        raise Invalid("event_type 需匹配 ^[a-z][a-z0-9_]{1,39}$")
    subject_raw = raw.get("subject")
    if not isinstance(subject_raw, dict):
        raise Invalid("subject 必须是对象，至少包含 user_id")
    extra_subject = set(subject_raw.keys()) - _SUBJECT_KEYS
    if extra_subject:
        raise Invalid(f"subject 包含未知字段: {sorted(extra_subject)}")
    user_id = _clean_str(subject_raw.get("user_id"), "subject.user_id", max_len=80, required=True)
    device_id = _clean_str(subject_raw.get("device_id"), "subject.device_id", max_len=80)
    card_id = _clean_str(subject_raw.get("card_id"), "subject.card_id", max_len=80)
    ip_raw = _clean_str(subject_raw.get("ip"), "subject.ip", max_len=64)
    if ip_raw:
        try:
            ip = str(ipaddress.ip_address(ip_raw))
        except ValueError as exc:
            raise Invalid("subject.ip 不是合法 IP 地址", value=ip_raw) from exc
    else:
        ip = ""
    subject = {"user_id": user_id, "device_id": device_id, "ip": ip, "card_id": card_id}

    amount = raw.get("amount", 0)
    if amount is None:
        amount = 0
    if not isinstance(amount, int) or isinstance(amount, bool):
        raise Invalid("amount 必须是以最小货币单位（分）计的整数")
    if amount < 0 or amount > MAX_AMOUNT:
        raise Invalid(f"amount 必须在 0..{MAX_AMOUNT} 之间")
    currency = raw.get("currency", "CNY") or "CNY"
    if not isinstance(currency, str):
        raise Invalid("currency 必须是三位字母代码")
    currency = currency.strip().upper()
    if not CURRENCY_RE.match(currency):
        raise Invalid("currency 必须是三位字母代码", value=currency)
    channel = _clean_str(raw.get("channel"), "channel", max_len=32)
    attrs = raw.get("attrs", {})
    if attrs is None:
        attrs = {}
    if not isinstance(attrs, dict):
        raise Invalid("attrs 必须是 JSON 对象")
    if len(canonical(attrs).encode("utf-8")) > MAX_ATTRS_BYTES:
        raise Invalid(f"attrs 序列化后不能超过 {MAX_ATTRS_BYTES} 字节")

    occurred_raw = raw.get("occurred_at")
    if occurred_raw is None:
        occurred_at = float(now)
    else:
        if not _is_number(occurred_raw):
            raise Invalid("occurred_at 必须是 Unix 时间戳（秒）")
        occurred_at = float(occurred_raw)
    now = float(now)
    if occurred_at > now + MAX_FUTURE_SKEW:
        raise Invalid(
            "事件时间超前服务器时钟，拒绝受理",
            reason="clock_skew",
            skew_seconds=round(occurred_at - now, 3),
            max_skew_seconds=MAX_FUTURE_SKEW,
        )
    if occurred_at < now - MAX_PAST_LATENESS:
        raise Invalid(
            "事件时间过早（超过迟到上限）",
            reason="too_late",
            late_seconds=round(now - occurred_at, 3),
            max_lateness_seconds=MAX_PAST_LATENESS,
        )
    return {
        "event_id": event_id,
        "event_type": event_type,
        "occurred_at": occurred_at,
        "subject": subject,
        "amount": int(amount),
        "currency": currency,
        "channel": channel,
        "attrs": attrs,
    }


def _request_hash(raw: dict) -> str:
    return hashlib.sha256(canonical(raw).encode("utf-8")).hexdigest()


def build_values(event: dict, signals: dict, indicators: dict) -> dict:
    values: dict[str, Any] = {
        "amount": event["amount"],
        "currency": event["currency"],
        "channel": event["channel"],
        "event_type": event["event_type"],
    }
    for key in ("blacklist", "whitelist", "greylist", "new_device"):
        values[f"signals.{key}"] = bool(signals.get(key, False))
    for name, val in indicators.items():
        values[f"indicators.{name}"] = val
    return values


def serialize_decision(row, *, replayed: bool = False, include_payload: bool = False) -> dict:
    shadow = json.loads(row["shadow_json"]) if row["shadow_json"] else None
    out = {
        "decision_id": row["id"],
        "event_id": row["event_id"],
        "policy": row["policy"],
        "policy_version": int(row["policy_version"]),
        "event_type": row["event_type"],
        "occurred_at": row["occurred_at"],
        "received_at": row["received_at"],
        "subject": json.loads(row["subject_json"]),
        "amount": row["amount"],
        "currency": row["currency"],
        "channel": row["channel"],
        "action": row["action"],
        "risk_score": int(row["risk_score"]),
        "threshold_action": row["threshold_action"],
        "rule_action": row["rule_action"],
        "short_circuit": row["short_circuit"],
        "reason_codes": json.loads(row["reason_codes_json"]),
        "matched_rules": json.loads(row["matched_rules_json"]),
        "indicators": json.loads(row["indicators_json"]),
        "signals": json.loads(row["signals_json"]),
        "thresholds": json.loads(row["thresholds_json"]),
        "shadow": shadow,
        "latency_ms": row["latency_ms"],
        "replayed": bool(replayed),
    }
    if include_payload:
        out["payload"] = json.loads(row["payload_json"])
    return out


def decide(db, now: float, raw_event: Any, idempotency_key: str | None = None) -> tuple[bool, dict]:
    """执行一次风控决策，返回 (是否新建, 决策对象)。重复提交返回首次结果并标记 replayed。"""
    started = time.perf_counter()
    now = float(now)
    event = normalize_event(raw_event, now)
    request_hash = _request_hash(raw_event)
    idem_key = (idempotency_key or "").strip()[:200] or None
    subject = event["subject"]
    occurred_at = event["occurred_at"]

    with db.write() as conn:
        # -- 幂等：event_id 是事件天然主键；Idempotency-Key 提供跨事件重试保护
        existing = conn.execute("SELECT * FROM decisions WHERE event_id=?", (event["event_id"],)).fetchone()
        if existing is not None:
            if existing["request_hash"] != request_hash:
                raise Conflict(
                    "event_id 已被用于不同请求体",
                    event_id=event["event_id"],
                    existing_decision_id=existing["id"],
                )
            return False, serialize_decision(existing, replayed=True, include_payload=True)
        if idem_key:
            existing = conn.execute(
                "SELECT * FROM decisions WHERE idempotency_key=?", (idem_key,)
            ).fetchone()
            if existing is not None:
                if existing["request_hash"] != request_hash:
                    raise Conflict(
                        "幂等键已用于其它请求（请求体不一致）",
                        idempotency_key=idem_key,
                        existing_decision_id=existing["id"],
                    )
                return False, serialize_decision(existing, replayed=True, include_payload=True)

        # -- 生效策略（fail-closed）
        policy = conn.execute(
            "SELECT * FROM policies WHERE event_type=?", (event["event_type"],)
        ).fetchone()
        if policy is None or policy["active_version"] is None:
            raise Invalid(
                "该事件类型没有生效的风控策略，拒绝放行（fail-closed）",
                reason="no_active_policy",
                event_type=event["event_type"],
            )
        active_row = conn.execute(
            "SELECT * FROM ruleset_versions WHERE policy=? AND version=?",
            (policy["name"], int(policy["active_version"])),
        ).fetchone()
        compiled_active = _compiled(
            policy["name"], int(active_row["version"]), active_row["spec_json"], active_row["fingerprint"]
        )
        shadow_row = None
        compiled_shadow = None
        if policy["shadow_version"] is not None:
            shadow_row = conn.execute(
                "SELECT * FROM ruleset_versions WHERE policy=? AND version=?",
                (policy["name"], int(policy["shadow_version"])),
            ).fetchone()
            if shadow_row is not None:
                compiled_shadow = _compiled(
                    policy["name"], int(shadow_row["version"]), shadow_row["spec_json"], shadow_row["fingerprint"]
                )

        # -- 名单（以事件发生时间为参考，黑名单优先于白名单）
        list_hits = lists_mod.match_lists(conn, subject, occurred_at)
        signals = {
            "blacklist": list_hits["blacklist"],
            "whitelist": list_hits["whitelist"],
            "greylist": list_hits["greylist"],
            "new_device": indicators_mod.is_new_device(
                conn, subject["user_id"], subject["device_id"], occurred_at
            ),
        }
        short_circuit: str | None = None
        indicators: dict = {}
        shadow_info: dict | None = None
        thresholds = compiled_active["thresholds"]
        matched_rules: list[dict] = []
        rule_action: str | None = None
        if list_hits["blacklist"]:
            action, risk_score, threshold_action = "reject", 0, "allow"
            reason_codes = ["BLACKLIST_MATCH"]
            short_circuit = "blacklist"
        elif list_hits["whitelist"]:
            action, risk_score, threshold_action = "allow", 0, "allow"
            reason_codes = ["WHITELIST_MATCH"]
            short_circuit = "whitelist"
        else:
            indicators = indicators_mod.compute_indicators(
                conn, compiled_active["indicator_list"], subject, occurred_at
            )
            result = rules_mod.evaluate(compiled_active, build_values(event, signals, indicators))
            action = result["action"]
            risk_score = int(result["risk_score"])
            threshold_action = result["threshold_action"]
            rule_action = result["rule_action"]
            reason_codes = list(result["reason_codes"])
            matched_rules = result["matched_rules"]
            if compiled_shadow is not None and shadow_row is not None:
                shadow_indicators = indicators_mod.compute_indicators(
                    conn, compiled_shadow["indicator_list"], subject, occurred_at
                )
                shadow_result = rules_mod.evaluate(
                    compiled_shadow, build_values(event, signals, shadow_indicators)
                )
                shadow_info = {
                    "version": int(shadow_row["version"]),
                    "action": shadow_result["action"],
                    "risk_score": int(shadow_result["risk_score"]),
                    "reason_codes": shadow_result["reason_codes"],
                    "matched_rule_ids": [m["id"] for m in shadow_result["matched_rules"]],
                    "would_change": shadow_result["action"] != action,
                }
        latency_ms = round((time.perf_counter() - started) * 1000, 3)

        dec_id = new_decision_id()
        payload = dict(event)
        payload["subject"] = dict(subject)
        payload["attrs"] = event["attrs"]
        conn.execute(
            "INSERT INTO decisions(id, policy, policy_version, event_id, event_type, occurred_at, received_at, "
            "subject_json, amount, currency, channel, payload_json, request_hash, idempotency_key, action, "
            "risk_score, threshold_action, rule_action, short_circuit, reason_codes_json, matched_rules_json, "
            "indicators_json, signals_json, thresholds_json, shadow_json, latency_ms) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                dec_id,
                policy["name"],
                int(active_row["version"]),
                event["event_id"],
                event["event_type"],
                occurred_at,
                now,
                json.dumps(subject, ensure_ascii=False),
                event["amount"],
                event["currency"],
                event["channel"],
                json.dumps(payload, ensure_ascii=False),
                request_hash,
                idem_key,
                action,
                risk_score,
                threshold_action,
                rule_action,
                short_circuit,
                json.dumps(reason_codes, ensure_ascii=False),
                json.dumps(matched_rules, ensure_ascii=False),
                json.dumps(indicators, ensure_ascii=False),
                json.dumps(signals, ensure_ascii=False),
                json.dumps(thresholds, ensure_ascii=False),
                json.dumps(shadow_info, ensure_ascii=False) if shadow_info is not None else None,
                latency_ms,
            ),
        )
        conn.execute(
            "INSERT INTO risk_events(decision_id, policy, event_type, occurred_at, user_id, device_id, ip, "
            "card_id, amount, currency, channel, action) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                dec_id,
                policy["name"],
                event["event_type"],
                occurred_at,
                subject["user_id"],
                subject["device_id"],
                subject["ip"],
                subject["card_id"],
                event["amount"],
                event["currency"],
                event["channel"],
                action,
            ),
        )
        if action == "review":
            cid = new_case_id()
            conn.execute(
                "INSERT INTO cases(id, decision_id, policy, status, created_at, updated_at) VALUES (?,?,?,'open',?,?)",
                (cid, dec_id, policy["name"], now, now),
            )
        row = conn.execute("SELECT * FROM decisions WHERE id=?", (dec_id,)).fetchone()
    return True, serialize_decision(row, replayed=False, include_payload=True)


def _summary_from_row(row) -> dict:
    shadow = json.loads(row["shadow_json"]) if row["shadow_json"] else None
    return {
        "decision_id": row["id"],
        "event_id": row["event_id"],
        "policy": row["policy"],
        "policy_version": int(row["policy_version"]),
        "event_type": row["event_type"],
        "occurred_at": row["occurred_at"],
        "received_at": row["received_at"],
        "subject": json.loads(row["subject_json"]),
        "amount": row["amount"],
        "currency": row["currency"],
        "channel": row["channel"],
        "action": row["action"],
        "risk_score": int(row["risk_score"]),
        "reason_codes": json.loads(row["reason_codes_json"]),
        "short_circuit": row["short_circuit"],
        "shadow": (
            {
                "version": shadow.get("version"),
                "action": shadow.get("action"),
                "would_change": shadow.get("would_change"),
            }
            if shadow
            else None
        ),
        "case_id": row["case_id"] if "case_id" in row.keys() else None,
        "case_status": row["case_status"] if "case_status" in row.keys() else None,
        "latency_ms": row["latency_ms"],
    }


def list_decisions(
    db,
    *,
    policy: str | None = None,
    action: str | None = None,
    event_type: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    where: list[str] = []
    params: list[Any] = []
    if policy:
        where.append("d.policy=?")
        params.append(policy)
    if action:
        if action not in rules_mod.ACTIONS:
            raise Invalid(f"action 必须是 {rules_mod.ACTIONS} 之一")
        where.append("d.action=?")
        params.append(action)
    if event_type:
        where.append("d.event_type=?")
        params.append(event_type)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = int(db.scalar(f"SELECT COUNT(*) FROM decisions d{clause}", params, default=0))
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    rows = db.query(
        "SELECT d.*, c.id AS case_id, c.status AS case_status FROM decisions d "
        f"LEFT JOIN cases c ON c.decision_id = d.id{clause} ORDER BY d.seq DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    return {
        "items": [_summary_from_row(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def get_decision(db, decision_id: str) -> dict:
    row = db.one("SELECT * FROM decisions WHERE id=?", (decision_id,))
    if row is None:
        raise NotFound("决策不存在", decision_id=decision_id)
    out = serialize_decision(row, include_payload=True)
    case = db.one("SELECT * FROM cases WHERE decision_id=?", (decision_id,))
    if case is not None:
        out["case"] = {
            "id": case["id"],
            "status": case["status"],
            "assignee": case["assignee"],
            "resolution": case["resolution"],
            "note": case["note"],
            "resolved_by": case["resolved_by"],
            "resolved_at": case["resolved_at"],
        }
    else:
        out["case"] = None
    return out


def find_case_by_decision(db, decision_id: str):
    return db.one("SELECT * FROM cases WHERE decision_id=?", (decision_id,))
