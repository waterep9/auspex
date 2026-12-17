"""端到端 HTTP 演练：覆盖幂等、滑窗、影子/提升/回滚、名单短路、TTL、案件闭环、并发抢单、权限与审计。

用法（服务需已启动）：
    python scripts/scenarios.py --base-url http://127.0.0.1:8080 --token-file data/admin.token
脚本自带唯一后缀，会在目标库里创建 scn_* 策略、密钥与决策，建议在独立数据库上运行。
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from pathlib import Path

import httpx

RESULTS: list[tuple[bool, str, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    RESULTS.append((bool(cond), name, detail))
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {name}" + (f" — {detail}" if detail else ""))


def spec_rules(amount_field: str = "amount"):
    return [
        {"id": "R_LARGE", "name": "大额", "priority": 10, "when": {"field": amount_field, "op": "gte", "value": 500000},
         "score": 25, "action": None, "reason_code": "LARGE_AMOUNT", "enabled": True},
        {"id": "R_VEL", "name": "短窗高频", "priority": 20,
         "when": {"field": "indicators.tx_10m", "op": "gte", "value": 3}, "score": 35, "action": None,
         "reason_code": "VELOCITY", "enabled": True},
        {"id": "R_NEW_DEVICE_HIGH", "name": "新设备大额", "priority": 30,
         "when": {"all": [{"field": "signals.new_device", "op": "eq", "value": True},
                          {"field": "amount", "op": "gte", "value": 300000}]},
         "score": 40, "action": "review", "reason_code": "NEW_DEVICE_HIGH", "enabled": True},
        {"id": "R_GREY", "name": "观察名单", "priority": 40,
         "when": {"field": "signals.greylist", "op": "eq", "value": True}, "score": 30, "action": None,
         "reason_code": "GREYLIST_HIT", "enabled": True},
    ]


def scenario_spec() -> dict:
    return {
        "description": "scenario v1",
        "thresholds": {"challenge": 30, "review": 55, "reject": 80},
        "indicators": [{"name": "tx_10m", "entity": "user", "measure": "count", "window_sec": 600}],
        "rules": spec_rules(),
    }


def shadow_spec() -> dict:
    s = scenario_spec()
    s["description"] = "scenario v2 shadow"
    s["thresholds"] = {"challenge": 20, "review": 55, "reject": 80}
    s["rules"] = s["rules"] + [
        {"id": "R_MID", "name": "中等金额", "priority": 50,
         "when": {"field": "amount", "op": "gte", "value": 200000}, "score": 25, "action": None,
         "reason_code": "MID_AMOUNT", "enabled": True},
    ]
    return s


class Client:
    def __init__(self, base_url: str, token: str) -> None:
        self.http = httpx.Client(base_url=base_url.rstrip("/"), timeout=15.0)
        self.admin = {"Authorization": f"Bearer {token}"}
        self.token = token

    def call(self, method: str, path: str, body=None, headers=None, extra=None):
        h = dict(self.admin if headers is None else headers)
        if extra:
            h.update(extra)
        resp = self.http.request(method, path, json=body, headers=h)
        try:
            data = resp.json()
        except Exception:
            data = {"_text": resp.text}
        return resp.status_code, data

    def make_key(self, name: str, scopes: list[str]) -> dict:
        status, data = self.call("POST", "/api/keys", {"name": name, "scopes": scopes})
        if status != 201:
            raise RuntimeError(f"create key {name} failed: {status} {data}")
        return {"Authorization": f"Bearer {data['token']}"}


def invoke(http: httpx.Client, method: str, path: str, headers: dict, body=None):
    resp = http.request(method, path, json=body, headers=headers)
    try:
        return resp.status_code, resp.json()
    except Exception:
        return resp.status_code, {"_text": resp.text}


def event(eid: str, event_type: str, user: str, device: str = "", ip: str = "", card: str = "", amount: int = 1000, **extra):
    body = {
        "event_id": eid,
        "event_type": event_type,
        "subject": {"user_id": user, "device_id": device, "ip": ip, "card_id": card},
        "amount": amount,
        "currency": "CNY",
        "channel": "app",
    }
    body.update(extra)
    return body


def run(base_url: str, token_file: str) -> int:
    token = Path(token_file).read_text(encoding="utf-8").strip()
    c = Client(base_url, token)
    sfx = str(int(time.time() * 1000))[-7:]
    policy = f"scn_pay_{sfx}"
    event_type = policy
    api = "/api/v1/decisions"

    status, data = c.call("GET", "/healthz")
    check("healthz 可用", status == 200 and data.get("status") == "ok")

    # -- 策略创建与校验
    status, _ = c.call("POST", "/api/policies", {"name": policy, "event_type": event_type, "description": "演练策略"})
    check("创建策略", status == 201)
    bad_spec = scenario_spec()
    bad_spec["thresholds"] = {"challenge": 50, "review": 40, "reject": 80}
    status, data = c.call("POST", f"/api/policies/{policy}/versions", {"spec": bad_spec})
    check("非法规则集被拒（阈值非单调）", status == 422 and data.get("error") == "invalid", f"status={status}")
    status, v1 = c.call("POST", f"/api/policies/{policy}/versions", {"spec": scenario_spec(), "note": "v1"})
    check("创建草稿 v1", status == 201 and v1.get("version") == 1)
    status, data = c.call("POST", f"/api/policies/{policy}/versions/1/publish", {"mode": "active"})
    check("发布 v1 为生效", status == 200 and data.get("active_version") == 1)

    # -- 基础放行 + 幂等
    e1 = event(f"scn-{sfx}-allow", event_type, f"u_scn_{sfx}", f"d_scn_{sfx}", "198.51.100.11", f"c_scn_{sfx}", 1000)
    status, d1 = c.call("POST", api, e1)
    check("首笔小额决策放行", status == 201 and d1.get("action") == "allow", f"action={d1.get('action')} score={d1.get('risk_score')}")
    status, d1r = c.call("POST", api, e1)
    check("同 event_id 重放返回首次结果", status == 200 and d1r.get("replayed") is True and d1r["decision_id"] == d1["decision_id"])
    e1_diff = dict(e1)
    e1_diff["amount"] = 1200
    status, data = c.call("POST", api, e1_diff)
    check("同 event_id 异体 409", status == 409 and data.get("error") == "conflict")

    e2 = event(f"scn-{sfx}-idem", event_type, f"u_idem_{sfx}", f"d_idem_{sfx}", "198.51.100.12", "", 1000)
    status, d2 = c.call("POST", api, e2, extra={"Idempotency-Key": f"scn-key-{sfx}"})
    check("幂等键首提 201", status == 201)
    status, d2r = c.call("POST", api, e2, extra={"Idempotency-Key": f"scn-key-{sfx}"})
    check("同幂等键同体重试 200", status == 200 and d2r.get("replayed") is True and d2r["decision_id"] == d2["decision_id"])
    e2_other = event(f"scn-{sfx}-other", event_type, f"u_idem_{sfx}", f"d_idem_{sfx}", "198.51.100.12", "", 1000)
    status, _ = c.call("POST", api, e2_other, extra={"Idempotency-Key": f"scn-key-{sfx}"})
    check("同幂等键异体 409", status == 409)

    # -- 滑窗频次
    vel_user = f"u_vel_{sfx}"
    vel_actions = []
    for i in range(4):
        status, d = c.call("POST", api, event(f"scn-{sfx}-vel-{i}", event_type, vel_user, f"d_vel_{sfx}", "198.51.100.13", "", 1000))
        vel_actions.append((status, d.get("action"), d.get("indicators", {}).get("tx_10m")))
    check("滑窗：前 3 笔放行、第 4 笔触发高频",
          [a for _, a, _ in vel_actions] == ["allow", "allow", "allow", "challenge"]
          and [i for _, _, i in vel_actions] == [0, 1, 2, 3],
          str(vel_actions))

    # -- 新设备大额 → 人工审核案件
    review_event = event(f"scn-{sfx}-review", event_type, f"u_fraud_{sfx}", f"d_fraud_{sfx}", "198.51.100.14", f"c_fraud_{sfx}", 350000)
    status, d_review = c.call("POST", api, review_event)
    check("新设备大额触发人工审核", status == 201 and d_review.get("action") == "review"
          and d_review.get("rule_action") == "review" and "NEW_DEVICE_HIGH" in d_review.get("reason_codes", []),
          f"action={d_review.get('action')} score={d_review.get('risk_score')} reasons={d_review.get('reason_codes')}")

    # -- 草稿乐观并发、影子、提升、回滚
    status, v2 = c.call("POST", f"/api/policies/{policy}/versions", {"spec": shadow_spec(), "note": "v2"})
    check("创建草稿 v2", status == 201 and v2.get("version") == 2)
    status, upd = c.call("PUT", f"/api/policies/{policy}/versions/2", {"spec": shadow_spec(), "expected_revision": 1})
    check("草稿按 expected_revision 更新", status == 200 and upd.get("revision") == 2)
    status, _ = c.call("PUT", f"/api/policies/{policy}/versions/2", {"spec": shadow_spec(), "expected_revision": 1})
    check("过期 revision 更新 409", status == 409)
    status, pub = c.call("POST", f"/api/policies/{policy}/versions/2/publish", {"mode": "shadow"})
    check("发布 v2 为影子", status == 200 and pub.get("shadow_version") == 2 and pub.get("active_version") == 1)

    mid_event = event(f"scn-{sfx}-mid", event_type, f"u_mid_{sfx}", f"d_mid_{sfx}", "198.51.100.15", "", 250000)
    status, d_mid = c.call("POST", api, mid_event)
    shadow = d_mid.get("shadow") or {}
    check("影子版本记录分歧且不影响返回（生效 allow / 影子 challenge）",
          status == 201 and d_mid.get("action") == "allow" and shadow.get("version") == 2
          and shadow.get("action") == "challenge" and shadow.get("would_change") is True,
          f"active={d_mid.get('action')} shadow={shadow}")

    status, promoted = c.call("POST", f"/api/policies/{policy}/promote-shadow", {})
    check("提升影子为生效", status == 200 and promoted.get("active_version") == 2 and promoted.get("shadow_version") is None)
    status, d_mid2 = c.call("POST", api, event(f"scn-{sfx}-mid2", event_type, f"u_mid2_{sfx}", f"d_mid2_{sfx}", "198.51.100.15", "", 250000))
    check("提升后中等金额触发 challenge", status == 201 and d_mid2.get("action") == "challenge"
          and "MID_AMOUNT" in d_mid2.get("reason_codes", []), f"action={d_mid2.get('action')}")
    status, rolled = c.call("POST", f"/api/policies/{policy}/rollback", {"version": 1})
    check("回滚到 v1", status == 200 and rolled.get("active_version") == 1)
    status, d_mid3 = c.call("POST", api, event(f"scn-{sfx}-mid3", event_type, f"u_mid3_{sfx}", f"d_mid3_{sfx}", "198.51.100.15", "", 250000))
    check("回滚后中等金额恢复放行", status == 201 and d_mid3.get("action") == "allow", f"action={d_mid3.get('action')}")

    # -- 名单优先级与短路
    white_user, black_dev, grey_user, ttl_card = f"u_white_{sfx}", f"d_black_{sfx}", f"u_grey_{sfx}", f"c_ttl_{sfx}"
    for body in (
        {"list_type": "whitelist", "entity_type": "user", "entity_value": white_user, "reason": "VIP"},
        {"list_type": "blacklist", "entity_type": "device", "entity_value": black_dev, "reason": "欺诈设备"},
        {"list_type": "greylist", "entity_type": "user", "entity_value": grey_user, "reason": "观察"},
    ):
        status, _ = c.call("POST", "/api/lists", body)
        if status != 201:
            raise RuntimeError(f"add list failed {status}")
    status, d_white = c.call("POST", api, event(f"scn-{sfx}-white", event_type, white_user, "", "198.51.100.16", "", 900000))
    check("白名单短路放行（即使金额触发 reject 级规则）",
          status == 201 and d_white.get("action") == "allow" and d_white.get("short_circuit") == "whitelist"
          and d_white.get("reason_codes") == ["WHITELIST_MATCH"], f"action={d_white.get('action')} reasons={d_white.get('reason_codes')}")
    status, d_black = c.call("POST", api, event(f"scn-{sfx}-black", event_type, f"u_x_{sfx}", black_dev, "198.51.100.16", "", 100))
    check("黑名单短路拒绝", status == 201 and d_black.get("action") == "reject"
          and d_black.get("short_circuit") == "blacklist" and d_black.get("reason_codes") == ["BLACKLIST_MATCH"])
    status, d_both = c.call("POST", api, event(f"scn-{sfx}-both", event_type, white_user, black_dev, "198.51.100.16", "", 100))
    check("黑名单优先于白名单", status == 201 and d_both.get("action") == "reject" and d_both.get("short_circuit") == "blacklist")
    status, d_grey = c.call("POST", api, event(f"scn-{sfx}-grey", event_type, grey_user, f"d_grey_{sfx}", "198.51.100.17", "", 100))
    check("灰名单提供信号并由规则打分（challenge）",
          status == 201 and d_grey.get("action") == "challenge" and d_grey.get("signals", {}).get("greylist") is True
          and "GREYLIST_HIT" in d_grey.get("reason_codes", []), f"action={d_grey.get('action')} score={d_grey.get('risk_score')}")
    status, _ = c.call("POST", "/api/lists", {"list_type": "blacklist", "entity_type": "card", "entity_value": ttl_card,
                                              "reason": "短时封禁", "ttl_seconds": 1})
    check("添加 TTL=1s 黑名单卡号", status == 201)
    status, d_ttl1 = c.call("POST", api, event(f"scn-{sfx}-ttl1", event_type, f"u_ttl_{sfx}", f"d_ttl_{sfx}", "198.51.100.18", ttl_card, 100))
    check("TTL 名单生效期内命中黑名单", status == 201 and d_ttl1.get("effect") is None and d_ttl1.get("action") == "reject"
          and d_ttl1.get("short_circuit") == "blacklist")
    time.sleep(1.15)
    status, d_ttl2 = c.call("POST", api, event(f"scn-{sfx}-ttl2", event_type, f"u_ttl2_{sfx}", f"d_ttl2_{sfx}", "198.51.100.18", ttl_card, 100))
    check("TTL 过期后不再命中黑名单", status == 201 and d_ttl2.get("action") == "allow"
          and d_ttl2.get("short_circuit") is None, f"action={d_ttl2.get('action')}")
    status, _ = c.call("POST", "/api/lists", {"list_type": "blacklist", "entity_type": "card", "entity_value": ttl_card, "reason": "重新加入"})
    check("过期后可重新加入同一名单项", status == 201)

    # -- 案件闭环
    status, detail = c.call("GET", f"/api/v1/decisions/{d_review['decision_id']}")
    case_id = (detail.get("case") or {}).get("id")
    check("review 决策自动生成 open 案件", status == 200 and bool(case_id) and detail["case"]["status"] == "open")
    analyst1 = c.make_key(f"scn_analyst1_{sfx}", ["read", "cases:write"])
    analyst2 = c.make_key(f"scn_analyst2_{sfx}", ["read", "cases:write"])
    status, claimed = c.call("POST", f"/api/cases/{case_id}/claim", {}, headers=analyst1)
    check("审核员 1 认领成功", status == 200 and claimed.get("assignee") == f"scn_analyst1_{sfx}")
    status, _ = c.call("POST", f"/api/cases/{case_id}/claim", {}, headers=analyst2)
    check("审核员 2 抢单 409", status == 409)
    status, _ = c.call("POST", f"/api/cases/{case_id}/resolve", {"resolution": "false_positive"}, headers=analyst2)
    check("非认领人结案 409", status == 409)
    status, resolved = c.call("POST", f"/api/cases/{case_id}/resolve",
                              {"resolution": "confirmed_fraud", "note": "确认欺诈", "blacklist": ["user", "device"]},
                              headers=analyst1)
    added = [e["entity_type"] for e in resolved.get("blacklist_added", [])]
    check("确认欺诈结案并拉黑 user/device",
          status == 200 and resolved.get("status") == "confirmed_fraud" and set(added) == {"user", "device"}, f"added={added}")
    status, d_blocked = c.call("POST", api, event(f"scn-{sfx}-blocked", event_type, f"u_fraud_{sfx}", f"d_other_{sfx}",
                                                   "198.51.100.19", "", 100))
    check("案件拉黑后同一用户被硬名单短路", status == 201 and d_blocked.get("action") == "reject"
          and d_blocked.get("short_circuit") == "blacklist")
    status, _ = c.call("POST", f"/api/cases/{case_id}/resolve", {"resolution": "false_positive"}, headers=analyst1)
    check("已结案不可重复结案 409", status == 409)

    # -- 并发抢单（5 个审核员同时认领新案件）
    status, d_review2 = c.call("POST", api, event(f"scn-{sfx}-review2", event_type, f"u_conc_{sfx}", f"d_conc_{sfx}",
                                                  "198.51.100.20", "", 360000))
    status, detail2 = c.call("GET", f"/api/v1/decisions/{d_review2['decision_id']}")
    case2 = detail2["case"]["id"]
    claimers = [c.make_key(f"scn_racer{i}_{sfx}", ["read", "cases:write"]) for i in range(5)]
    barrier = threading.Barrier(5)
    claim_results: list[int] = []
    lock = threading.Lock()

    def racer(headers):
        barrier.wait(timeout=5)
        st, _ = invoke(c.http, "POST", f"/api/cases/{case2}/claim", headers, {})
        with lock:
            claim_results.append(st)

    threads = [threading.Thread(target=racer, args=(h,)) for h in claimers]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    check("并发认领仅 1 人成功、其余 409", claim_results.count(200) == 1 and claim_results.count(409) == 4, str(claim_results))

    # -- 权限与限流边界
    reader = c.make_key(f"scn_reader_{sfx}", ["read"])
    status, _ = c.call("POST", api, event(f"scn-{sfx}-reader", event_type, f"u_r_{sfx}", "", "198.51.100.21", "", 100), headers=reader)
    check("只读密钥提交决策 403", status == 403)
    status, _ = c.call("POST", "/api/lists", {"list_type": "blacklist", "entity_type": "user", "entity_value": "x"}, headers=reader)
    check("只读密钥写名单 403", status == 403)
    status, _ = c.call("GET", "/api/audit", headers=reader)
    check("只读密钥读审计 403", status == 403)
    status, _ = c.call("GET", api, headers={"Authorization": "Bearer sk_00000000.invalid"})
    check("非法令牌 401", status == 401)

    # -- 无策略事件与时钟超前
    status, data = c.call("POST", api, event(f"scn-{sfx}-nopolicy", f"unknown_{sfx}", f"u_np_{sfx}", "", "198.51.100.22", "", 100))
    check("无生效策略的事件 422 fail-closed", status == 422 and data.get("detail", {}).get("reason") == "no_active_policy")
    future = time.time() + 120
    status, data = c.call("POST", api, event(f"scn-{sfx}-skew", event_type, f"u_skew_{sfx}", "", "198.51.100.22", "", 100, occurred_at=future))
    check("事件时间超前时钟 120s 被拒 422", status == 422 and data.get("detail", {}).get("reason") == "clock_skew")

    # -- 回放仿真
    status, sim = c.call("POST", f"/api/policies/{policy}/versions/1/simulate", {"sample_size": 100})
    summary = sim.get("summary", {})
    check("回放仿真可识别历史结论变化",
          status == 200 and summary.get("total", 0) > 0 and summary.get("changed", 0) >= 1
          and any(s.get("new_action") == "allow" and s.get("old_action") == "challenge" for s in sim.get("samples", [])),
          f"total={summary.get('total')} changed={summary.get('changed')} downgraded={summary.get('downgraded')}")

    # -- 审计与指标
    status, verify = c.call("GET", "/api/audit/verify")
    check("审计哈希链校验通过", status == 200 and verify.get("ok") is True and verify.get("checked", 0) > 0, str(verify))
    status, audit = c.call("GET", "/api/audit?limit=200")
    actions = {item["action"] for item in audit.get("items", [])}
    expected_actions = {"policy.created", "version.published", "shadow.promoted", "version.rolled_back",
                        "list.added", "case.resolved", "simulation.run"}
    check("关键治理动作均有审计记录", expected_actions <= actions, str(sorted(expected_actions - actions)))
    status, text = c.call("GET", "/metrics")
    text = (text or {}).get("_text", "")
    check("Prometheus 指标包含决策、影子与延迟直方图",
          status == 200 and "auspex_decisions_by_action" in text and "auspex_shadow_evaluations" in text
          and "auspex_http_request_duration_ms_bucket" in text and "auspex_decision_requests_total" in text)

    passed = sum(1 for ok, _, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"\n=== 演练完成：{passed}/{total} 通过 ===")
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Auspex 端到端 HTTP 演练")
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--token-file", default="data/admin.token")
    args = parser.parse_args()
    try:
        return run(args.base_url, args.token_file)
    except Exception as exc:  # pragma: no cover
        print(json.dumps({"error": repr(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
