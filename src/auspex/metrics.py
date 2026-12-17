"""Prometheus 文本指标 + 控制台总览聚合。

原则：**能从库里算出的事实就不要只在内存里计数** —— 进程重启后内存计数归零，
"决策动作分布 / 案件状态 / 有效名单数"这类状态必须从库里算；只有 HTTP 请求计数、
决策引擎调用计数与 HTTP 延迟直方图这类纯进程内现象放在内存里。
"""

from __future__ import annotations

import json
import math
import threading
from collections import defaultdict

from . import cases as cases_mod
from . import lists as lists_mod, rules as rules_mod

DEFAULT_BUCKETS = (5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0)


def _label_str(labels: dict[str, str] | None) -> str:
    if not labels:
        return ""
    parts = []
    for key in sorted(labels):
        val = str(labels[key]).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
        parts.append(f'{key}="{val}"')
    return "{" + ",".join(parts) + "}"


class MetricRegistry:
    def __init__(self) -> None:
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = defaultdict(float)
        self._hist: dict[str, dict] = {}
        self._lock = threading.Lock()

    def inc(self, name: str, labels: dict[str, str] | None = None, value: float = 1.0) -> None:
        key = (name, tuple(sorted((labels or {}).items())))
        with self._lock:
            self._counters[key] += float(value)

    def observe(self, name: str, value: float, buckets: tuple[float, ...] = DEFAULT_BUCKETS) -> None:
        with self._lock:
            hist = self._hist.get(name)
            if hist is None:
                hist = {"buckets": tuple(float(b) for b in buckets), "counts": [0] * (len(buckets) + 1), "sum": 0.0, "count": 0}
                self._hist[name] = hist
            val = float(value)
            placed = False
            for idx, upper in enumerate(hist["buckets"]):
                if val <= upper:
                    hist["counts"][idx] += 1
                    placed = True
                    break
            if not placed:
                hist["counts"][-1] += 1
            hist["sum"] += val
            hist["count"] += 1

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self._counters)

    def hist_snapshot(self) -> dict:
        with self._lock:
            return {name: {"buckets": h["buckets"], "counts": list(h["counts"]), "sum": h["sum"], "count": h["count"]} for name, h in self._hist.items()}

    def reset(self) -> None:
        with self._lock:
            self._counters.clear()
            self._hist.clear()

    def render(self, db, now: float) -> str:
        lines: list[str] = []

        def gauge(name: str, help_text: str, rows: list[tuple[str, float]]) -> None:
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} gauge")
            for labels, value in rows:
                lines.append(f"{name}{labels} {value:g}")

        action_rows = [
            (f'{{action="{row["action"]}"}}', int(row["n"]))
            for row in db.query("SELECT action, COUNT(*) AS n FROM decisions GROUP BY action ORDER BY action")
        ]
        gauge("auspex_decisions_by_action", "历史决策数量（按最终动作）", action_rows)

        case_rows = [
            (f'{{status="{row["status"]}"}}', int(row["n"]))
            for row in db.query("SELECT status, COUNT(*) AS n FROM cases GROUP BY status ORDER BY status")
        ]
        gauge("auspex_cases_by_status", "人工审核案件数量（按状态）", case_rows)

        list_rows = [
            (f'{{list_type="{row["list_type"]}"}}', int(row["n"]))
            for row in db.query(
                "SELECT list_type, COUNT(*) AS n FROM list_entries WHERE revoked_at IS NULL "
                "AND (expires_at IS NULL OR expires_at > ?) GROUP BY list_type ORDER BY list_type",
                (float(now),),
            )
        ]
        gauge("auspex_list_entries_active", "当前有效名单项数量", list_rows)

        gauge(
            "auspex_policies",
            "策略总数",
            [("", int(db.scalar("SELECT COUNT(*) FROM policies", default=0)))],
        )
        active = int(db.scalar("SELECT COUNT(*) FROM policies WHERE active_version IS NOT NULL", default=0))
        shadow = int(db.scalar("SELECT COUNT(*) FROM policies WHERE shadow_version IS NOT NULL", default=0))
        lines.append("# HELP auspex_policy_versions 策略版本数量（按状态）")
        lines.append("# TYPE auspex_policy_versions gauge")
        for status in ("draft", "active", "shadow", "archived"):
            n = int(db.scalar("SELECT COUNT(*) FROM ruleset_versions WHERE status=?", (status,), default=0))
            lines.append(f'auspex_policy_versions{{status="{status}"}} {n}')
        lines.append("# HELP auspex_policies_with_active 已配置生效版本的策略数")
        lines.append("# TYPE auspex_policies_with_active gauge")
        lines.append(f"auspex_policies_with_active {active}")
        lines.append("# HELP auspex_policies_with_shadow 已配置影子版本的策略数")
        lines.append("# TYPE auspex_policies_with_shadow gauge")
        lines.append(f"auspex_policies_with_shadow {shadow}")

        gauge(
            "auspex_risk_events_total",
            "风险事件历史表总行数（指标计算数据源）",
            [("", int(db.scalar("SELECT COUNT(*) FROM risk_events", default=0)))],
        )
        shadow_eval = int(db.scalar("SELECT COUNT(*) FROM decisions WHERE shadow_json IS NOT NULL", default=0))
        shadow_diff = int(
            db.scalar(
                "SELECT COUNT(*) FROM decisions WHERE shadow_json IS NOT NULL "
                "AND json_extract(shadow_json, '$.would_change') = 1",
                default=0,
            )
        )
        lines.append("# HELP auspex_shadow_evaluations 影子版本参与评估的决策数")
        lines.append("# TYPE auspex_shadow_evaluations counter")
        lines.append(f"auspex_shadow_evaluations {shadow_eval}")
        lines.append("# HELP auspex_shadow_disagreements 影子版本与生效版本结论不一致的决策数")
        lines.append("# TYPE auspex_shadow_disagreements counter")
        lines.append(f"auspex_shadow_disagreements {shadow_diff}")
        lines.append("# HELP auspex_audit_entries 审计链记录数")
        lines.append("# TYPE auspex_audit_entries gauge")
        lines.append(f"auspex_audit_entries {int(db.scalar('SELECT COUNT(*) FROM audit', default=0))}")

        for (name, labels), value in sorted(self.snapshot().items()):
            rendered = ",".join(f'{k}="{v}"' for k, v in labels)
            suffix = f"{{{rendered}}}" if rendered else ""
            lines.append(f"{name}{suffix} {value:g}")
        for name, hist in sorted(self.hist_snapshot().items()):
            for idx, upper in enumerate(hist["buckets"]):
                lines.append(f'{name}_bucket{{le="{upper:g}"}} {hist["counts"][idx]}')
            lines.append(f'{name}_bucket{{le="+Inf"}} {hist["counts"][-1]}')
            lines.append(f"{name}_sum {hist['sum']:.3f}")
            lines.append(f"{name}_count {hist['count']}")
        lines.append("")
        return "\n".join(lines)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100.0 * len(ordered)))
    return float(ordered[min(len(ordered) - 1, rank - 1)])


def overview(db, now: float) -> dict:
    actions_total = {a: 0 for a in rules_mod.ACTIONS}
    for row in db.query("SELECT action, COUNT(*) AS n FROM decisions GROUP BY action"):
        actions_total[row["action"]] = int(row["n"])
    actions_24h = {a: 0 for a in rules_mod.ACTIONS}
    since = float(now) - 86400.0
    for row in db.query(
        "SELECT action, COUNT(*) AS n FROM decisions WHERE received_at >= ? GROUP BY action", (since,)
    ):
        actions_24h[row["action"]] = int(row["n"])

    policies = []
    for row in db.query("SELECT * FROM policies ORDER BY name"):
        policies.append(
            {
                "name": row["name"],
                "event_type": row["event_type"],
                "description": row["description"],
                "active_version": row["active_version"],
                "shadow_version": row["shadow_version"],
                "updated_at": row["updated_at"],
            }
        )

    recent_rows = db.query(
        "SELECT d.*, c.id AS case_id, c.status AS case_status FROM decisions d "
        "LEFT JOIN cases c ON c.decision_id = d.id ORDER BY d.seq DESC LIMIT 8"
    )
    recent = []
    for row in recent_rows:
        shadow = row["shadow_json"]
        recent.append(
            {
                "decision_id": row["id"],
                "event_id": row["event_id"],
                "policy": row["policy"],
                "event_type": row["event_type"],
                "occurred_at": row["occurred_at"],
                "action": row["action"],
                "risk_score": int(row["risk_score"]),
                "reason_codes": json.loads(row["reason_codes_json"]),
                "amount": row["amount"],
                "currency": row["currency"],
                "subject": json.loads(row["subject_json"]),
                "shadow_changed": bool(json.loads(shadow).get("would_change")) if shadow else False,
                "case_id": row["case_id"],
                "latency_ms": row["latency_ms"],
            }
        )

    latencies = [
        float(r["latency_ms"])
        for r in db.query("SELECT latency_ms FROM decisions ORDER BY seq DESC LIMIT 500")
    ]
    shadow_eval = int(db.scalar("SELECT COUNT(*) FROM decisions WHERE shadow_json IS NOT NULL", default=0))
    shadow_diff = int(
        db.scalar(
            "SELECT COUNT(*) FROM decisions WHERE shadow_json IS NOT NULL "
            "AND json_extract(shadow_json, '$.would_change') = 1",
            default=0,
        )
    )
    reason_counts: dict[str, int] = {}
    for r in db.query("SELECT reason_codes_json FROM decisions ORDER BY seq DESC LIMIT 300"):
        for code in json.loads(r["reason_codes_json"]):
            reason_counts[code] = reason_counts.get(code, 0) + 1
    top_reasons = [
        {"code": code, "count": count}
        for code, count in sorted(reason_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
    ]
    total_decisions = sum(actions_total.values())
    rejected = actions_total.get("reject", 0) + actions_total.get("review", 0)
    return {
        "time": float(now),
        "decisions": {
            "total": total_decisions,
            "actions_total": actions_total,
            "actions_24h": actions_24h,
            "non_allow_rate": round(rejected / total_decisions, 4) if total_decisions else 0.0,
            "recent": recent,
            "top_reasons": top_reasons,
        },
        "latency_ms": {
            "avg": round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
            "p50": round(_percentile(latencies, 50), 3),
            "p95": round(_percentile(latencies, 95), 3),
        },
        "shadow": {
            "evaluated": shadow_eval,
            "disagreements": shadow_diff,
            "disagreement_rate": round(shadow_diff / shadow_eval, 4) if shadow_eval else 0.0,
        },
        "policies": policies,
        "cases": cases_mod.case_stats(db),
        "lists": lists_mod.active_list_counts(db, now),
        "simulations": int(db.scalar("SELECT COUNT(*) FROM simulations", default=0)),
        "audit": {"entries": int(db.scalar("SELECT COUNT(*) FROM audit", default=0))},
        "risk_events": int(db.scalar("SELECT COUNT(*) FROM risk_events", default=0)),
    }

