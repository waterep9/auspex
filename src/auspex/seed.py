"""演示数据：一套可直接体验「决策 → 影子对比 → 回放仿真 → 人工案件 → 拉黑反馈」
完整闭环的支付/登录风控场景。

仅当库中没有任何策略时执行；时间基准取传入的 now，历史事件分布在最近 3.4 小时内。
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from . import cases as cases_mod, engine, lists as lists_mod, policy as policy_mod, replay as replay_mod, security
from .api import Settings, bootstrap_admin
from .db import Database


def _ind(name, entity, measure, window_sec, **extra):
    item = {"name": name, "entity": entity, "measure": measure, "window_sec": window_sec}
    item.update(extra)
    return item


def _rule(rid, when, score=0, action=None, reason_code=None, priority=100, name="", enabled=True):
    return {
        "id": rid,
        "name": name or rid,
        "priority": priority,
        "when": when,
        "score": score,
        "action": action,
        "reason_code": reason_code or rid,
        "enabled": enabled,
    }


def _field(field, op, value):
    return {"field": field, "op": op, "value": value}


def _all(*conds):
    return {"all": list(conds)}


def _payment_v1() -> dict:
    return {
        "description": "支付风控 v1：金额与短窗频次基线规则",
        "thresholds": {"challenge": 30, "review": 55, "reject": 80},
        "indicators": [
            _ind("user_tx_10m", "user", "count", 600),
            _ind("user_amount_1h", "user", "sum", 3600),
            _ind("user_devices_1h", "user", "distinct", 3600, field="device_id"),
        ],
        "rules": [
            _rule("R_LARGE_AMOUNT", _field("amount", "gte", 500000), 25, None, "LARGE_AMOUNT", 10, "大额交易"),
            _rule("R_VELOCITY_10M", _field("indicators.user_tx_10m", "gte", 5), 30, None, "VELOCITY_10M", 20, "10 分钟高频"),
            _rule("R_HOURLY_AMOUNT", _field("indicators.user_amount_1h", "gte", 1000000), 20, None, "HOURLY_AMOUNT", 30, "1 小时累计金额偏高"),
            _rule(
                "R_NEW_DEVICE_HIGH_AMOUNT",
                _all(_field("signals.new_device", "eq", True), _field("amount", "gte", 100000)),
                20,
                "challenge",
                "NEW_DEVICE_HIGH_AMOUNT",
                40,
                "新设备 + 较高金额",
            ),
        ],
    }


def _payment_v2() -> dict:
    spec = _payment_v1()
    spec["description"] = "支付风控 v2：增加设备共享、观察名单信号与人工审核动作"
    spec["indicators"] = spec["indicators"] + [_ind("device_users_1h", "device", "distinct", 3600, field="user_id")]
    spec["rules"] = spec["rules"] + [
        _rule(
            "R_SHARED_DEVICE",
            _field("indicators.device_users_1h", "gte", 3),
            45,
            "review",
            "SHARED_DEVICE",
            50,
            "设备短时多用户共用",
        ),
        _rule("R_GREYLIST", _field("signals.greylist", "eq", True), 25, None, "GREYLIST_HIT", 60, "观察名单命中"),
    ]
    return spec


def _payment_v3_shadow() -> dict:
    spec = _payment_v2()
    spec["description"] = "支付风控 v3（影子）：增加 1 小时频次、设备脉冲与新设备软信号"
    spec["thresholds"] = {"challenge": 25, "review": 50, "reject": 80}
    spec["indicators"] = spec["indicators"] + [
        _ind("user_tx_1h", "user", "count", 3600),
        _ind("device_tx_10m", "device", "count", 600),
    ]
    spec["rules"] = spec["rules"] + [
        _rule("R_VELOCITY_1H", _field("indicators.user_tx_1h", "gte", 12), 25, None, "VELOCITY_1H", 70, "1 小时高频"),
        _rule(
            "R_DEVICE_BURST",
            _field("indicators.device_tx_10m", "gte", 6),
            35,
            "review",
            "DEVICE_BURST",
            80,
            "单设备短时脉冲",
        ),
        _rule("R_NEW_DEVICE_SOFT", _field("signals.new_device", "eq", True), 15, None, "NEW_DEVICE_SOFT", 90, "新设备软信号"),
    ]
    return spec


def _login_v1() -> dict:
    return {
        "description": "登录风控 v1：失败尝试、IP 农场、共享设备与新设备",
        "thresholds": {"challenge": 40, "review": 60, "reject": 85},
        "indicators": [
            _ind("ip_users_1h", "ip", "distinct", 3600, field="user_id"),
            _ind("user_failures_30m", "user", "count", 1800, event_type="login", actions=["challenge", "review", "reject"]),
            _ind("device_users_24h", "device", "distinct", 86400, field="user_id"),
        ],
        "rules": [
            _rule(
                "R_FAILED_ATTEMPTS",
                _field("indicators.user_failures_30m", "gte", 3),
                45,
                "challenge",
                "FAILED_ATTEMPTS",
                10,
                "30 分钟内多次失败",
            ),
            _rule("R_IP_FARM", _field("indicators.ip_users_1h", "gte", 5), 50, "review", "IP_FARM", 20, "同一 IP 多账号登录"),
            _rule(
                "R_SHARED_DEVICE_LOGIN",
                _field("indicators.device_users_24h", "gte", 4),
                35,
                None,
                "SHARED_DEVICE_LOGIN",
                30,
                "设备多账号登录",
            ),
            _rule("R_NEW_DEVICE_LOGIN", _field("signals.new_device", "eq", True), 20, None, "NEW_DEVICE_LOGIN", 40, "新设备登录"),
            _rule("R_GREYLIST_LOGIN", _field("signals.greylist", "eq", True), 25, None, "GREYLIST_HIT", 50, "观察名单命中"),
        ],
    }


def _login_v2_draft() -> dict:
    spec = _login_v1()
    spec["description"] = "登录风控 v2（草稿）：更敏感的失败次数 + 设备跳跃检测"
    spec["indicators"] = spec["indicators"] + [
        _ind("user_devices_30m", "user", "distinct", 1800, field="device_id"),
    ]
    for rule in spec["rules"]:
        if rule["id"] == "R_FAILED_ATTEMPTS":
            rule["when"] = _field("indicators.user_failures_30m", "gte", 2)
            rule["score"] = 55
            rule["action"] = "challenge"
        elif rule["id"] == "R_NEW_DEVICE_LOGIN":
            rule["score"] = 25
    spec["rules"].append(
        _rule(
            "R_DEVICE_HOPPING",
            _field("indicators.user_devices_30m", "gte", 3),
            30,
            "review",
            "DEVICE_HOPPING",
            60,
            "30 分钟内频繁更换设备",
        )
    )
    return spec


def _publish(db, now, actor, policy, spec, note, mode="active"):
    created = policy_mod.create_version(db, now, actor, policy, spec, note)
    return policy_mod.publish_version(db, now, actor, policy, created["version"], mode)


def _create_demo_keys(db, now: float) -> dict:
    wanted = [
        ("risk-service", ["decide", "read"]),
        ("analyst", ["read", "cases:write", "lists:write"]),
        ("policy-admin", ["read", "policies:write", "simulate"]),
        ("ops", ["read", "audit:read", "metrics:read"]),
    ]
    keys: dict[str, dict] = {}
    for name, scopes in wanted:
        existing = db.one("SELECT id, revoked_at FROM api_keys WHERE name=?", (name,))
        if existing is not None and existing["revoked_at"] is None:
            continue
        if existing is not None:
            # 已吊销的同名密钥：重命名后重建，避免 UNIQUE 冲突
            with db.write() as conn:
                conn.execute("UPDATE api_keys SET name=? WHERE id=?", (f"{name}-revoked-{int(now)}", existing["id"]))
        created = security.create_api_key(db, now, name, scopes)
        security.append_audit(
            db, now, "seed", "key.created", "key", created["key_id"], {"name": name, "scopes": scopes}
        )
        keys[name] = created
    return keys


def seed_demo(db: Database, now: float, settings: Settings) -> dict:
    now = float(now)
    if int(db.scalar("SELECT COUNT(*) FROM policies", default=0)) > 0:
        return {"already_seeded": True, "policies": int(db.scalar("SELECT COUNT(*) FROM policies", default=0))}

    admin_token = bootstrap_admin(db, now, settings)
    demo_keys = _create_demo_keys(db, now)

    # -- 名单（时间戳设在历史事件之前，保证 as-of 判定在回放里可见）
    t_lists = now - 4 * 3600.0
    for data in (
        {"list_type": "blacklist", "entity_type": "device", "entity_value": "dev_fraud_001", "reason": "历史案件确认的批量注册设备"},
        {"list_type": "blacklist", "entity_type": "ip", "entity_value": "203.0.113.66", "reason": "代理出口 IP"},
        {"list_type": "blacklist", "entity_type": "card", "entity_value": "card_stolen_001", "reason": "盗刷卡号（合作方同步）"},
        {"list_type": "whitelist", "entity_type": "user", "entity_value": "u_vip_001", "reason": "VIP 客户误杀豁免"},
        {"list_type": "greylist", "entity_type": "user", "entity_value": "u_gray_001", "reason": "近期投诉观察名单"},
        {"list_type": "greylist", "entity_type": "user", "entity_value": "u_gray_login", "reason": "登录异常观察名单"},
    ):
        lists_mod.add_entry(db, t_lists, "seed", data)

    # -- 策略与版本
    t_pol = now - 4 * 3600.0 + 5
    policy_mod.create_policy(db, t_pol, "policy-admin", "payment_risk", "payment", "支付交易实时风控")
    policy_mod.create_policy(db, t_pol, "policy-admin", "login_risk", "login", "登录与账户安全风控")
    _publish(db, t_pol + 1, "policy-admin", "payment_risk", _payment_v1(), "v1 基线规则上线")
    _publish(db, t_pol + 2, "policy-admin", "payment_risk", _payment_v2(), "v2 增加共享设备与观察名单", "active")
    payment_v3 = policy_mod.create_version(
        db, t_pol + 3, "policy-admin", "payment_risk", _payment_v3_shadow(), "v3 增加 1 小时频次与设备脉冲"
    )
    payment_shadow_version = payment_v3["version"]
    policy_mod.publish_version(db, t_pol + 4, "policy-admin", "payment_risk", payment_shadow_version, "shadow")

    _publish(db, t_pol + 5, "policy-admin", "login_risk", _login_v1(), "v1 登录规则上线")
    login_draft = policy_mod.create_version(db, t_pol + 6, "policy-admin", "login_risk", _login_v2_draft(), "v2 草稿：失败阈值下调 + 设备跳跃")

    # -- 生成历史事件（按时间排序后逐条走真实决策引擎）
    rng = random.Random(20261216)
    t_start = now - 3.4 * 3600.0
    t_end = now - 30.0
    events: list[tuple[float, dict]] = []
    counter = {"pay": 0, "login": 0}

    def pay(t, user, device, ip, card, amount, channel="app", attrs=None):
        counter["pay"] += 1
        raw = {
            "event_id": f"seed-pay-{counter['pay']:05d}",
            "event_type": "payment",
            "occurred_at": round(t, 3),
            "subject": {"user_id": user, "device_id": device, "ip": ip, "card_id": card},
            "amount": int(amount),
            "currency": "CNY",
            "channel": channel,
            "attrs": attrs or {},
        }
        events.append((t, raw))

    def login(t, user, device, ip, channel="app"):
        counter["login"] += 1
        raw = {
            "event_id": f"seed-login-{counter['login']:05d}",
            "event_type": "login",
            "occurred_at": round(t, 3),
            "subject": {"user_id": user, "device_id": device, "ip": ip},
            "amount": 0,
            "currency": "CNY",
            "channel": channel,
            "attrs": {},
        }
        events.append((t, raw))

    # 1) 正常支付流水
    base_amounts = [990, 1990, 2500, 5900, 12800, 29900, 45900, 88000, 120000]
    for _ in range(260):
        t = rng.uniform(t_start, t_end)
        amount = rng.choice(base_amounts)
        if rng.random() < 0.05:
            amount *= 6
        pay(
            t,
            f"u_{rng.randint(1, 40):04d}",
            f"dev_{rng.randint(1, 60):04d}",
            f"198.51.100.{rng.randint(1, 40)}",
            f"card_{rng.randint(1, 80):04d}",
            amount,
            rng.choice(["app", "web", "mini"]),
        )

    # 2) 高频脉冲用户（10 分钟 14 笔）
    for i in range(14):
        pay(t_start + 3600 + i * 45, "u_burst_001", "dev_burst_001", "198.51.100.201", "card_burst_001", 20000, "app")
    # 3) 共享设备（6 个用户轮流使用同一设备）
    for i in range(6):
        user = f"u_shared_{i + 1}"
        for j in range(2):
            pay(
                t_start + 2000 + i * 120 + j * 55,
                user,
                "dev_shared_001",
                f"198.51.100.{210 + i}",
                f"card_shared_{i + 1}",
                30000,
                "web",
            )
    # 4) 黑名单短路样本
    pay(t_start + 1500, "u_fraud_x1", "dev_fraud_001", "198.51.100.230", "card_x1", 8800)
    pay(t_start + 2600, "u_fraud_x2", "dev_fraud_001", "198.51.100.231", "card_x2", 12800)
    pay(t_start + 3100, "u_fraud_x3", "dev_x3", "203.0.113.66", "card_x3", 9900)
    pay(t_start + 3300, "u_fraud_x4", "dev_x4", "198.51.100.232", "card_stolen_001", 45900)
    # 5) 白名单短路样本
    pay(t_start + 4200, "u_vip_001", "dev_vip_new", "198.51.100.233", "card_vip", 900000)
    # 6) 观察名单用户：一笔触发人工审核，一笔小额仅带分数放行
    pay(t_start + 5000, "u_gray_001", "dev_gray_new", "198.51.100.234", "card_gray", 600000)
    pay(t_start + 5600, "u_gray_001", "dev_gray_new", "198.51.100.234", "card_gray", 15000)
    # 7) 新设备 + 较高金额（触发 challenge）
    for i in range(5):
        pay(t_start + 1200 + i * 1700, f"u_{10 + i:04d}", f"dev_new_{i}", f"198.51.100.{240 + i}", f"card_new_{i}", 180000)
    # 8) 登录：正常流水
    for _ in range(70):
        t = rng.uniform(t_start, t_end)
        login(t, f"u_l_{rng.randint(1, 20):04d}", f"dev_l_{rng.randint(1, 25):04d}", f"10.0.0.{rng.randint(1, 20)}")
    # 9) 登录：共享设备 + 新设备 → challenge / review
    t_shared_login = t_start + 6000
    for i in range(5):
        login(t_shared_login + i * 70, f"u_ls_{i + 1}", "dev_login_shared", f"10.0.1.{i + 10}")
    # 10) 登录：同 IP 多账号（IP 农场）
    t_farm = t_start + 7200
    for i in range(7):
        login(t_farm + i * 200, f"u_lf_{i + 1}", f"dev_farm_{i + 1}", "10.20.30.40", "web")
    # 11) 登录：观察名单用户连续换设备（失败次数累积）
    t_gray_login = t_start + 8200
    for i in range(4):
        login(t_gray_login + i * 180, "u_gray_login", f"dev_gray_login_{i + 1}", f"10.0.9.{i + 30}", "web")

    events.sort(key=lambda item: (item[0], item[1]["event_id"]))
    for t, raw in events:
        engine.decide(db, t, raw)

    # -- 人工审核闭环：确认欺诈并拉黑设备；另一单判误报
    analyst = "analyst"
    fraud_row = db.one(
        "SELECT d.id AS decision_id, c.id AS case_id FROM decisions d JOIN cases c ON c.decision_id = d.id "
        "WHERE d.policy='payment_risk' AND d.amount=600000 AND d.subject_json LIKE '%u_gray_001%' ORDER BY d.seq LIMIT 1"
    )
    resolved = []
    if fraud_row is not None:
        cases_mod.claim_case(db, t_end + 5, analyst, fraud_row["case_id"])
        out = cases_mod.resolve_case(
            db, t_end + 10, analyst, fraud_row["case_id"], "confirmed_fraud",
            "观察名单用户大额 + 新设备，核实为盗刷", ["device"],
        )
        resolved.append({"case_id": out["id"], "resolution": out["resolution"], "blacklist_added": [e["entity_type"] for e in out.get("blacklist_added", [])]})
    burst_case = db.one(
        "SELECT c.id AS case_id FROM cases c JOIN decisions d ON d.id=c.decision_id "
        "WHERE c.status='open' AND d.policy='payment_risk' AND d.subject_json LIKE '%u_shared_%' ORDER BY c.created_at LIMIT 1"
    )
    if burst_case is not None:
        cases_mod.claim_case(db, t_end + 12, analyst, burst_case["case_id"])
        out = cases_mod.resolve_case(
            db, t_end + 15, analyst, burst_case["case_id"], "false_positive",
            "家庭共用设备产生的正常支付", None,
        )
        resolved.append({"case_id": out["id"], "resolution": out["resolution"]})

    # -- 预置两次回放仿真
    simulations = []
    sim = replay_mod.simulate(db, now - 20, "policy-admin", "payment_risk", payment_shadow_version, 200)
    simulations.append({"simulation_id": sim["simulation_id"], "policy": "payment_risk", "version": sim["version"], "changed": sim["summary"]["changed"]})
    sim2 = replay_mod.simulate(db, now - 15, "policy-admin", "login_risk", login_draft["version"], 150)
    simulations.append({"simulation_id": sim2["simulation_id"], "policy": "login_risk", "version": sim2["version"], "changed": sim2["summary"]["changed"]})

    # -- 输出演示密钥文件
    keys_path = Path(settings.db_path).resolve().parent / "demo_keys.json"
    payload = {name: item for name, item in demo_keys.items()}
    keys_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    action_counts = {
        row["action"]: int(row["n"])
        for row in db.query("SELECT action, COUNT(*) AS n FROM decisions GROUP BY action ORDER BY action")
    }
    return {
        "seeded": True,
        "admin_token_file": str(Path(settings.token_file)),
        "admin_token": admin_token,
        "demo_keys_file": str(keys_path),
        "decisions": int(db.scalar("SELECT COUNT(*) FROM decisions", default=0)),
        "decisions_by_action": action_counts,
        "risk_events": int(db.scalar("SELECT COUNT(*) FROM risk_events", default=0)),
        "cases": cases_mod.case_stats(db),
        "resolved_cases": resolved,
        "simulations": simulations,
        "audit_entries": int(db.scalar("SELECT COUNT(*) FROM audit", default=0)),
    }
