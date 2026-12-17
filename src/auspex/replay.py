"""回放仿真：在历史决策上重算候选规则版本，预估上线影响。

关键设计：

* **as-of 还原**：名单按历史事件发生时间判定；指标按 `cutoff_id` 只统计该事件之前
  已写入的风险事件（`id < cutoff_id`）且 `occurred_at <= 发生时间`。后来才拉黑的设备、
  后来才写入的事件都不会影响历史回放；
* 候选版本可以是 draft / shadow / archived / active 任意状态（只需 spec 合法）；
* 对比基线是每条历史决策当时真实返回的 `action`（而非当前 active 版本），
  因此能真实反映"如果当时用的是新版本，结果会怎样"；
* 仿真结果落库并记录审计，便于上线前留档与事后追责。
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from . import indicators as indicators_mod
from . import lists as lists_mod
from . import rules as rules_mod
from .engine import build_values
from .errors import Invalid, NotFound
from .ids import simulation_id
from .rules import ACTION_SEVERITY, ACTIONS, compile_spec, validate_spec
from .security import append_audit

MAX_SAMPLE_SIZE = 1000
DEFAULT_SAMPLE_SIZE = 200
MAX_CHANGED_SAMPLES = 30


def _sim_dict(row: sqlite3.Row, *, include_samples: bool) -> dict:
    out = {
        "simulation_id": row["id"],
        "policy": row["policy"],
        "version": int(row["version"]),
        "sample_size": int(row["sample_size"]),
        "summary": json.loads(row["summary_json"]),
        "created_by": row["created_by"],
        "created_at": row["created_at"],
    }
    if include_samples:
        out["samples"] = json.loads(row["samples_json"])
    return out


def simulate(
    db,
    now: float,
    actor: str,
    policy_name: str,
    version: int,
    sample_size: int = DEFAULT_SAMPLE_SIZE,
) -> dict:
    if not isinstance(sample_size, int) or isinstance(sample_size, bool) or not (1 <= sample_size <= MAX_SAMPLE_SIZE):
        raise Invalid(f"sample_size 必须是 1..{MAX_SAMPLE_SIZE} 的整数")
    with db.write() as conn:
        policy = conn.execute("SELECT * FROM policies WHERE name=?", (policy_name,)).fetchone()
        if policy is None:
            raise NotFound("策略不存在", policy=policy_name)
        version_row = conn.execute(
            "SELECT * FROM ruleset_versions WHERE policy=? AND version=?", (policy_name, int(version))
        ).fetchone()
        if version_row is None:
            raise NotFound("规则版本不存在", policy=policy_name, version=version)
        normalized = validate_spec(json.loads(version_row["spec_json"]))
        compiled = compile_spec(normalized)
        decisions = conn.execute(
            "SELECT * FROM decisions WHERE policy=? ORDER BY seq DESC LIMIT ?",
            (policy_name, int(sample_size)),
        ).fetchall()

        matrix = {old: {new: 0 for new in ACTIONS} for old in ACTIONS}
        transitions: dict[str, int] = {}
        old_counts = {a: 0 for a in ACTIONS}
        new_counts = {a: 0 for a in ACTIONS}
        added_reasons: dict[str, int] = {}
        changed = upgraded = downgraded = 0
        score_delta_total = 0
        baseline_versions: set[int] = set()
        samples: list[dict] = []

        for d in reversed(decisions):  # 按决策序号升序处理，输出样本更符合时间直觉
            old_action = d["action"]
            old_score = int(d["risk_score"])
            old_reasons = json.loads(d["reason_codes_json"])
            baseline_versions.add(int(d["policy_version"]))
            occurred_at = float(d["occurred_at"])
            subject = json.loads(d["subject_json"])
            event_row = conn.execute(
                "SELECT id FROM risk_events WHERE decision_id=?", (d["id"],)
            ).fetchone()
            cutoff_id = int(event_row["id"]) if event_row is not None else None
            list_hits = lists_mod.match_lists(conn, subject, occurred_at)
            signals = {
                "blacklist": list_hits["blacklist"],
                "whitelist": list_hits["whitelist"],
                "greylist": list_hits["greylist"],
                "new_device": indicators_mod.is_new_device(
                    conn, subject.get("user_id", ""), subject.get("device_id", ""), occurred_at, cutoff_id
                ),
            }
            matched_ids: list[str] = []
            if list_hits["blacklist"]:
                new_action, new_score, new_reasons = "reject", 0, ["BLACKLIST_MATCH"]
            elif list_hits["whitelist"]:
                new_action, new_score, new_reasons = "allow", 0, ["WHITELIST_MATCH"]
            else:
                ind_values = indicators_mod.compute_indicators(
                    conn, compiled["indicator_list"], subject, occurred_at, cutoff_id
                )
                event = {
                    "amount": d["amount"],
                    "currency": d["currency"],
                    "channel": d["channel"],
                    "event_type": d["event_type"],
                }
                res = rules_mod.evaluate(compiled, build_values(event, signals, ind_values))
                new_action = res["action"]
                new_score = int(res["risk_score"])
                new_reasons = res["reason_codes"]
                matched_ids = [m["id"] for m in res["matched_rules"]]

            old_counts[old_action] += 1
            new_counts[new_action] += 1
            matrix[old_action][new_action] += 1
            score_delta_total += new_score - old_score
            if new_action != old_action:
                changed += 1
                key = f"{old_action}->{new_action}"
                transitions[key] = transitions.get(key, 0) + 1
                if ACTION_SEVERITY[new_action] > ACTION_SEVERITY[old_action]:
                    upgraded += 1
                else:
                    downgraded += 1
                for code in new_reasons:
                    if code not in old_reasons:
                        added_reasons[code] = added_reasons.get(code, 0) + 1
                if len(samples) < MAX_CHANGED_SAMPLES:
                    samples.append(
                        {
                            "decision_id": d["id"],
                            "event_id": d["event_id"],
                            "event_type": d["event_type"],
                            "occurred_at": occurred_at,
                            "subject": subject,
                            "amount": d["amount"],
                            "currency": d["currency"],
                            "old_action": old_action,
                            "old_score": old_score,
                            "old_reasons": old_reasons,
                            "new_action": new_action,
                            "new_score": new_score,
                            "new_reasons": new_reasons,
                            "matched_rule_ids": matched_ids,
                            "would_change": True,
                        }
                    )

        total = len(decisions)
        summary = {
            "total": total,
            "changed": changed,
            "upgraded": upgraded,
            "downgraded": downgraded,
            "change_rate": round(changed / total, 4) if total else 0.0,
            "by_transition": dict(sorted(transitions.items(), key=lambda kv: (-kv[1], kv[0]))),
            "matrix": matrix,
            "stored_action_counts": old_counts,
            "candidate_action_counts": new_counts,
            "delta_by_action": {a: new_counts[a] - old_counts[a] for a in ACTIONS},
            "added_reason_codes": [
                {"code": code, "count": count}
                for code, count in sorted(added_reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
            ],
            "avg_score_delta": round(score_delta_total / total, 3) if total else 0.0,
            "baseline_versions": sorted(baseline_versions),
            "candidate_version": int(version),
            "policy_active_version": policy["active_version"],
            "policy_shadow_version": policy["shadow_version"],
        }
        sim_id = simulation_id()
        conn.execute(
            "INSERT INTO simulations(id, policy, version, sample_size, summary_json, samples_json, created_by, created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                sim_id,
                policy_name,
                int(version),
                total,
                json.dumps(summary, ensure_ascii=False),
                json.dumps(samples, ensure_ascii=False),
                actor,
                float(now),
            ),
        )
        append_audit(
            db,
            now,
            actor,
            "simulation.run",
            "simulation",
            sim_id,
            {
                "policy": policy_name,
                "version": int(version),
                "total": total,
                "changed": changed,
                "upgraded": upgraded,
                "downgraded": downgraded,
            },
        )
        row = conn.execute("SELECT * FROM simulations WHERE id=?", (sim_id,)).fetchone()
    return _sim_dict(row, include_samples=True)


def list_simulations(
    db, *, policy: str | None = None, limit: int = 20, offset: int = 0
) -> dict:
    where = " WHERE policy=?" if policy else ""
    params: list[Any] = [policy] if policy else []
    total = int(db.scalar(f"SELECT COUNT(*) FROM simulations{where}", params, default=0))
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    rows = db.query(
        f"SELECT * FROM simulations{where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    return {
        "items": [_sim_dict(r, include_samples=False) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def get_simulation(db, simulation_id_value: str) -> dict:
    row = db.one("SELECT * FROM simulations WHERE id=?", (simulation_id_value,))
    if row is None:
        raise NotFound("仿真记录不存在", simulation_id=simulation_id_value)
    return _sim_dict(row, include_samples=True)
