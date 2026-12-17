"""滑窗指标计算：基于风险事件历史做「精确滑动窗口」聚合。

语义约定（测试与文档必须一致）：

* 评估参考时间 `as_of` = 事件的发生时间 `occurred_at`（事件时间语义，不是服务器墙钟）；
* 窗口为左开右闭 `(as_of - window_sec, as_of]`，只统计**本次事件之前已落库**的事件；
* 在线判定时当前事件尚未写入 `risk_events`，因此不会把自己算进去；
* 回放仿真时传入 `cutoff_id`（当前决策对应的事件行号），只统计 `id < cutoff_id` 的行，
  既排除自己，也排除"决策发生之后才迟到写入"的事件 —— 与当时引擎看到的世界一致；
* 实体值缺失（如登录事件没有 card_id）时指标返回 0，不报错。
"""

from __future__ import annotations

import sqlite3
from typing import Any

from .rules import ENTITY_COLUMNS, ENTITY_FIELDS

_AGGREGATES = {
    "count": "COUNT(*)",
    "sum": "COALESCE(SUM(amount), 0)",
    "avg": "COALESCE(AVG(amount), 0)",
    "max": "COALESCE(MAX(amount), 0)",
}


def _aggregate_sql(indicator: dict) -> str:
    measure = indicator["measure"]
    if measure == "distinct":
        field = indicator["field"]
        if field not in ENTITY_FIELDS:  # pragma: no cover - 校验层已拦截
            raise ValueError(f"非法 distinct 字段: {field}")
        return f"COUNT(DISTINCT NULLIF({field}, ''))"
    return _AGGREGATES[measure]


def indicator_value(
    conn: sqlite3.Connection,
    indicator: dict,
    subject: dict,
    as_of: float,
    cutoff_id: int | None = None,
) -> int | float:
    entity_col = ENTITY_COLUMNS[indicator["entity"]]
    entity_value = str(subject.get(entity_col, "") or "")
    if not entity_value:
        return 0
    sql = (
        f"SELECT {_aggregate_sql(indicator)} AS v FROM risk_events "
        f"WHERE {entity_col}=? AND occurred_at > ? AND occurred_at <= ?"
    )
    params: list[Any] = [entity_value, float(as_of) - int(indicator["window_sec"]), float(as_of)]
    if cutoff_id is not None:
        sql += " AND id < ?"
        params.append(int(cutoff_id))
    if indicator.get("event_type"):
        sql += " AND event_type = ?"
        params.append(indicator["event_type"])
    actions = indicator.get("actions")
    if actions:
        sql += " AND action IN (" + ",".join("?" for _ in actions) + ")"
        params.extend(actions)
    row = conn.execute(sql, params).fetchone()
    raw = row[0] if row is not None else 0
    if indicator["measure"] == "avg":
        return round(float(raw or 0), 4)
    return int(raw or 0)


def compute_indicators(
    conn: sqlite3.Connection,
    indicator_list: list[dict],
    subject: dict,
    as_of: float,
    cutoff_id: int | None = None,
) -> dict[str, int | float]:
    out: dict[str, int | float] = {}
    for indicator in indicator_list:
        out[indicator["name"]] = indicator_value(conn, indicator, subject, as_of, cutoff_id)
    return out


def is_new_device(
    conn: sqlite3.Connection,
    user_id: str,
    device_id: str,
    as_of: float,
    cutoff_id: int | None = None,
) -> bool:
    """该用户在此时间点之前是否从未用过这台设备（缺设备号时恒为 False）。"""
    if not user_id or not device_id:
        return False
    sql = "SELECT 1 FROM risk_events WHERE user_id=? AND device_id=? AND occurred_at <= ?"
    params: list[Any] = [user_id, device_id, float(as_of)]
    if cutoff_id is not None:
        sql += " AND id < ?"
        params.append(int(cutoff_id))
    sql += " LIMIT 1"
    return conn.execute(sql, params).fetchone() is None
