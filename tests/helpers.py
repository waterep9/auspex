"""测试辅助：规则集与事件构造器。"""

from __future__ import annotations

from typing import Any


def leaf(field: str, op: str, value: Any) -> dict:
    return {"field": field, "op": op, "value": value}


def rule(rid: str, when: dict, *, score: int = 0, action: str | None = None, reason: str | None = None,
         priority: int = 100, enabled: bool = True, name: str = "") -> dict:
    return {
        "id": rid,
        "name": name or rid,
        "priority": priority,
        "when": when,
        "score": score,
        "action": action,
        "reason_code": reason or rid,
        "enabled": enabled,
    }


def indicator(name: str, entity: str = "user", measure: str = "count", window_sec: int = 3600, **extra) -> dict:
    item = {"name": name, "entity": entity, "measure": measure, "window_sec": window_sec}
    item.update(extra)
    return item


def spec(rules: list[dict], *, thresholds: dict | None = None, indicators: list[dict] | None = None,
         description: str = "") -> dict:
    return {
        "description": description,
        "thresholds": thresholds or {"challenge": 30, "review": 55, "reject": 80},
        "indicators": indicators or [],
        "rules": rules,
    }


def pay(event_id: str = "e1", *, user_id: str = "u1", device_id: str = "d1", ip: str = "198.51.100.1",
        card_id: str = "c1", amount: int = 1000, currency: str = "CNY", channel: str = "app",
        occurred_at: float | None = None, event_type: str = "payment", attrs: dict | None = None,
        **extra: Any) -> dict:
    body: dict[str, Any] = {
        "event_id": event_id,
        "event_type": event_type,
        "subject": {"user_id": user_id, "device_id": device_id, "ip": ip, "card_id": card_id},
        "amount": amount,
        "currency": currency,
        "channel": channel,
    }
    if occurred_at is not None:
        body["occurred_at"] = occurred_at
    if attrs is not None:
        body["attrs"] = attrs
    body.update(extra)
    return body


def login(event_id: str = "l1", *, user_id: str = "u1", device_id: str = "d1", ip: str = "10.0.0.1",
          occurred_at: float | None = None) -> dict:
    return pay(event_id, user_id=user_id, device_id=device_id, ip=ip, card_id="", amount=0,
               occurred_at=occurred_at, event_type="login")


def setup_policy(db, now: float, policy_spec: dict, *, name: str = "pay_risk", event_type: str = "payment",
                 actor: str = "tester") -> dict:
    from auspex import policy as policy_mod

    if db.one("SELECT name FROM policies WHERE name=?", (name,)) is None:
        policy_mod.create_policy(db, now, actor, name, event_type, "test policy")
    version = policy_mod.create_version(db, now, actor, name, policy_spec, "v")
    return policy_mod.publish_version(db, now, actor, name, version["version"], "active")
