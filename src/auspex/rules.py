"""规则集模型：校验、规范化、编译与求值。

设计取向：

* **fail-closed 校验**：规则集在创建草稿与发布时都要过同一套校验，字段、操作符、
  值类型、阈值单调性、指标引用、节点数/嵌套深度全部检查；未知键直接拒绝，
  避免拼错的字段静默失效。
* **可解释求值**：求值只返回"哪些规则命中、各贡献多少分、阈值给出什么动作、
  显式动作是什么"，最终决策在引擎层按严重级取最大值，并保留完整命中轨迹。
* **规范形态**：规范化后按 (priority, id) 排序、补齐默认值，落库 JSON 与指纹稳定。
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .errors import Invalid

ACTIONS = ("allow", "challenge", "review", "reject")
ACTION_SEVERITY = {"allow": 0, "challenge": 1, "review": 2, "reject": 3}
SEVERITY_ACTION = {v: k for k, v in ACTION_SEVERITY.items()}
RULE_ACTIONS = ("challenge", "review", "reject")
LIST_TYPES = ("blacklist", "whitelist", "greylist")
ENTITY_TYPES = ("user", "device", "ip", "card")
ENTITY_COLUMNS = {"user": "user_id", "device": "device_id", "ip": "ip", "card": "card_id"}
ENTITY_FIELDS = ("user_id", "device_id", "ip", "card_id")
MEASURES = ("count", "sum", "distinct", "max", "avg")

MAX_INDICATORS = 30
MAX_RULES = 100
MAX_COND_DEPTH = 6
MAX_COND_NODES = 64
MAX_WINDOW_SEC = 30 * 86400
MAX_LIST_VALUES = 100

RESERVED_REASONS = frozenset({"SCORE_THRESHOLD", "WHITELIST_MATCH", "BLACKLIST_MATCH"})

FIXED_FIELDS: dict[str, str] = {
    "amount": "number",
    "currency": "string",
    "channel": "string",
    "event_type": "string",
    "signals.blacklist": "bool",
    "signals.whitelist": "bool",
    "signals.greylist": "bool",
    "signals.new_device": "bool",
}

_OPS_BY_TYPE = {
    "number": {"eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "between"},
    "string": {"eq", "ne", "in", "not_in"},
    "bool": {"eq", "ne"},
}

_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,39}$")
_INDICATOR_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_RULE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{1,39}$")
_REASON_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,47}$")

_INDICATOR_KEYS = {"name", "entity", "measure", "window_sec", "field", "event_type", "actions"}
_RULE_KEYS = {
    "id",
    "name",
    "priority",
    "when",
    "score",
    "action",
    "reason_code",
    "enabled",
    "description",
}
_SPEC_KEYS = {"description", "thresholds", "indicators", "rules"}
_THRESHOLD_KEYS = {"challenge", "review", "reject"}


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def spec_fingerprint(spec: dict) -> str:
    return hashlib.sha256(canonical(spec).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------


def _field_type(field: Any, declared: set[str]) -> str | None:
    if not isinstance(field, str):
        return None
    if field in FIXED_FIELDS:
        return FIXED_FIELDS[field]
    if field.startswith("indicators."):
        name = field[len("indicators.") :]
        return "number" if name in declared else None
    return None


def _value_matches_type(value: Any, ftype: str) -> bool:
    if ftype == "number":
        return _is_number(value)
    if ftype == "string":
        return isinstance(value, str)
    if ftype == "bool":
        return isinstance(value, bool)
    return False


def _validate_condition(
    cond: Any,
    declared: set[str],
    path: str,
    errors: list[dict],
    depth: int,
    counter: list[int],
) -> None:
    counter[0] += 1
    if counter[0] > MAX_COND_NODES:
        if not any(e.get("path") == path for e in errors):
            errors.append({"path": path, "message": f"条件节点数超过上限 {MAX_COND_NODES}"})
        return
    if depth > MAX_COND_DEPTH:
        errors.append({"path": path, "message": f"条件嵌套深度超过上限 {MAX_COND_DEPTH}"})
        return
    if not isinstance(cond, dict):
        errors.append({"path": path, "message": "条件必须是 JSON 对象"})
        return
    keys = set(cond.keys())
    if "all" in keys or "any" in keys:
        op = "all" if "all" in keys else "any"
        if keys != {op}:
            errors.append({"path": path, "message": f"组合条件只能包含 {op} 一个键"})
            return
        children = cond[op]
        if not isinstance(children, list) or not children:
            errors.append({"path": f"{path}.{op}", "message": "组合条件必须是非空数组"})
            return
        for idx, child in enumerate(children):
            _validate_condition(child, declared, f"{path}.{op}[{idx}]", errors, depth + 1, counter)
        return
    if "not" in keys:
        if keys != {"not"}:
            errors.append({"path": path, "message": "not 条件只能包含 not 一个键"})
            return
        _validate_condition(cond["not"], declared, f"{path}.not", errors, depth + 1, counter)
        return
    if keys != {"field", "op", "value"}:
        errors.append(
            {"path": path, "message": "叶子条件必须且只能包含 field / op / value（组合节点使用 all/any/not）"}
        )
        return
    field = cond["field"]
    op = cond["op"]
    value = cond["value"]
    ftype = _field_type(field, declared)
    if ftype is None:
        hint = "未声明的指标" if isinstance(field, str) and field.startswith("indicators.") else "未知字段"
        errors.append({"path": f"{path}.field", "message": f"{hint}: {field!r}"})
        return
    if op not in _OPS_BY_TYPE[ftype]:
        errors.append({"path": f"{path}.op", "message": f"字段 {field}（{ftype}）不支持操作符 {op!r}"})
        return
    if op in ("eq", "ne", "gt", "gte", "lt", "lte"):
        if not _value_matches_type(value, ftype):
            errors.append({"path": f"{path}.value", "message": f"值类型应为 {ftype}"})
    elif op in ("in", "not_in"):
        if not isinstance(value, list) or not value:
            errors.append({"path": f"{path}.value", "message": "in / not_in 需要非空数组"})
        elif len(value) > MAX_LIST_VALUES:
            errors.append({"path": f"{path}.value", "message": f"候选值不能超过 {MAX_LIST_VALUES} 个"})
        elif not all(_value_matches_type(item, ftype) for item in value):
            errors.append({"path": f"{path}.value", "message": f"候选值类型应全部为 {ftype}"})
    elif op == "between":
        if (
            not isinstance(value, list)
            or len(value) != 2
            or not _is_number(value[0])
            or not _is_number(value[1])
        ):
            errors.append({"path": f"{path}.value", "message": "between 需要 [下界, 上界] 两个数值"})
        elif value[0] > value[1]:
            errors.append({"path": f"{path}.value", "message": "between 下界不能大于上界"})


def _validate_indicator(item: Any, path: str, errors: list[dict]) -> dict | None:
    if not isinstance(item, dict):
        errors.append({"path": path, "message": "指标定义必须是 JSON 对象"})
        return None
    extra = set(item.keys()) - _INDICATOR_KEYS
    if extra:
        errors.append({"path": path, "message": f"指标定义包含未知键: {sorted(extra)}"})
    ok = not extra
    name = item.get("name")
    if not isinstance(name, str) or not _INDICATOR_RE.match(name):
        errors.append({"path": f"{path}.name", "message": "指标名需匹配 ^[a-z][a-z0-9_]{0,39}$"})
        ok = False
    entity = item.get("entity")
    if entity not in ENTITY_TYPES:
        errors.append({"path": f"{path}.entity", "message": f"entity 必须是 {ENTITY_TYPES} 之一"})
        ok = False
    measure = item.get("measure")
    if measure not in MEASURES:
        errors.append({"path": f"{path}.measure", "message": f"measure 必须是 {MEASURES} 之一"})
        ok = False
    window = item.get("window_sec")
    if not _is_int(window) or not (1 <= window <= MAX_WINDOW_SEC):
        errors.append({"path": f"{path}.window_sec", "message": f"window_sec 必须是 1..{MAX_WINDOW_SEC} 的整数"})
        ok = False
    field = item.get("field")
    if measure == "distinct":
        if field not in ENTITY_FIELDS:
            errors.append({"path": f"{path}.field", "message": f"distinct 需要 field ∈ {ENTITY_FIELDS}"})
            ok = False
    elif field is not None:
        errors.append({"path": f"{path}.field", "message": "只有 distinct 指标可以指定 field"})
        ok = False
    event_type = item.get("event_type")
    if event_type is not None and (not isinstance(event_type, str) or not _NAME_RE.match(event_type)):
        errors.append({"path": f"{path}.event_type", "message": "event_type 需匹配 ^[a-z][a-z0-9_]{1,39}$ 或为 null"})
        ok = False
    actions = item.get("actions")
    if actions is not None:
        if (
            not isinstance(actions, list)
            or not actions
            or len(set(actions)) != len(actions)
            or any(a not in ACTIONS for a in actions)
        ):
            errors.append({"path": f"{path}.actions", "message": f"actions 必须是由 {ACTIONS} 组成的非空去重数组"})
            ok = False
    if not ok:
        return None
    return {
        "name": name,
        "entity": entity,
        "measure": measure,
        "window_sec": int(window),
        "field": field if measure == "distinct" else None,
        "event_type": event_type,
        "actions": list(actions) if actions is not None else None,
    }


def _validate_rule(item: Any, path: str, declared: set[str], errors: list[dict]) -> dict | None:
    if not isinstance(item, dict):
        errors.append({"path": path, "message": "规则必须是 JSON 对象"})
        return None
    before = len(errors)
    extra = set(item.keys()) - _RULE_KEYS
    if extra:
        errors.append({"path": path, "message": f"规则包含未知键: {sorted(extra)}"})
    rid = item.get("id")
    if not isinstance(rid, str) or not _RULE_ID_RE.match(rid):
        errors.append({"path": f"{path}.id", "message": "规则 id 需匹配 ^[A-Za-z][A-Za-z0-9_.-]{1,39}$"})
    name = item.get("name", "")
    if not isinstance(name, str) or len(name) > 80:
        errors.append({"path": f"{path}.name", "message": "name 必须是不超过 80 字符的字符串"})
        name = ""
    description = item.get("description", "")
    if not isinstance(description, str) or len(description) > 300:
        errors.append({"path": f"{path}.description", "message": "description 必须是不超过 300 字符的字符串"})
        description = ""
    priority = item.get("priority", 100)
    if not _is_int(priority) or not (-10000 <= priority <= 10000):
        errors.append({"path": f"{path}.priority", "message": "priority 必须是 -10000..10000 的整数"})
        priority = 100
    score = item.get("score", 0)
    if not _is_int(score) or not (0 <= score <= 100):
        errors.append({"path": f"{path}.score", "message": "score 必须是 0..100 的整数"})
        score = 0
    action = item.get("action")
    if action is not None and action not in RULE_ACTIONS:
        errors.append({"path": f"{path}.action", "message": f"action 必须是 null 或 {RULE_ACTIONS} 之一"})
        action = None
    reason_code = item.get("reason_code")
    if not isinstance(reason_code, str) or not _REASON_RE.match(reason_code):
        errors.append({"path": f"{path}.reason_code", "message": "reason_code 需匹配 ^[A-Z][A-Z0-9_]{1,47}$"})
        reason_code = ""
    elif reason_code in RESERVED_REASONS:
        errors.append({"path": f"{path}.reason_code", "message": f"reason_code 不能使用保留值 {reason_code}"})
    enabled = item.get("enabled", True)
    if not isinstance(enabled, bool):
        errors.append({"path": f"{path}.enabled", "message": "enabled 必须是布尔值"})
        enabled = True
    if "when" not in item:
        errors.append({"path": f"{path}.when", "message": "缺少 when 条件"})
    else:
        _validate_condition(item["when"], declared, f"{path}.when", errors, 0, [0])
    if len(errors) > before:
        return None
    return {
        "id": rid,
        "name": name,
        "priority": int(priority),
        "when": item["when"],
        "score": int(score),
        "action": action,
        "reason_code": reason_code,
        "enabled": enabled,
        "description": description,
    }


def validate_spec(spec: Any) -> dict:
    """校验规则集并返回规范化形态；失败抛 Invalid（携带全部错误路径）。"""
    errors: list[dict] = []
    if not isinstance(spec, dict):
        raise Invalid("规则集校验失败", errors=[{"path": "$", "message": "规则集必须是 JSON 对象"}])
    extra = set(spec.keys()) - _SPEC_KEYS
    if extra:
        errors.append({"path": "$", "message": f"规则集包含未知键: {sorted(extra)}"})
    description = spec.get("description", "")
    if not isinstance(description, str) or len(description) > 300:
        errors.append({"path": "description", "message": "description 必须是不超过 300 字符的字符串"})
        description = ""

    # -- thresholds
    thresholds_raw = spec.get("thresholds")
    thresholds: dict[str, int] = {"challenge": 0, "review": 0, "reject": 0}
    if not isinstance(thresholds_raw, dict):
        errors.append({"path": "thresholds", "message": "thresholds 必须是包含 challenge/review/reject 的对象"})
    else:
        if set(thresholds_raw.keys()) != _THRESHOLD_KEYS:
            errors.append({"path": "thresholds", "message": "thresholds 必须且只能包含 challenge / review / reject"})
        for key in ("challenge", "review", "reject"):
            val = thresholds_raw.get(key)
            if not _is_int(val) or not (0 <= val <= 100):
                errors.append({"path": f"thresholds.{key}", "message": "阈值必须是 0..100 的整数"})
            else:
                thresholds[key] = int(val)
        if thresholds["challenge"] > thresholds["review"] or thresholds["review"] > thresholds["reject"]:
            errors.append(
                {"path": "thresholds", "message": "阈值必须满足 challenge <= review <= reject（分数越高越严格）"}
            )

    # -- indicators
    indicators_raw = spec.get("indicators", [])
    indicators: list[dict] = []
    declared: set[str] = set()
    if not isinstance(indicators_raw, list):
        errors.append({"path": "indicators", "message": "indicators 必须是数组"})
    else:
        if len(indicators_raw) > MAX_INDICATORS:
            errors.append({"path": "indicators", "message": f"指标数量不能超过 {MAX_INDICATORS}"})
        for idx, item in enumerate(indicators_raw[:MAX_INDICATORS]):
            parsed = _validate_indicator(item, f"indicators[{idx}]", errors)
            if parsed is not None:
                if parsed["name"] in declared:
                    errors.append({"path": f"indicators[{idx}].name", "message": f"指标名重复: {parsed['name']}"})
                else:
                    declared.add(parsed["name"])
                    indicators.append(parsed)

    # -- rules
    rules_raw = spec.get("rules")
    rules: list[dict] = []
    if not isinstance(rules_raw, list) or not rules_raw:
        errors.append({"path": "rules", "message": "rules 必须是非空数组"})
    else:
        if len(rules_raw) > MAX_RULES:
            errors.append({"path": "rules", "message": f"规则数量不能超过 {MAX_RULES}"})
        seen_ids: set[str] = set()
        for idx, item in enumerate(rules_raw[:MAX_RULES]):
            parsed = _validate_rule(item, f"rules[{idx}]", declared, errors)
            if parsed is not None:
                if parsed["id"] in seen_ids:
                    errors.append({"path": f"rules[{idx}].id", "message": f"规则 id 重复: {parsed['id']}"})
                else:
                    seen_ids.add(parsed["id"])
                    rules.append(parsed)
        if not any(r["enabled"] for r in rules) and not errors:
            errors.append({"path": "rules", "message": "至少需要一条启用的规则"})

    if errors:
        raise Invalid("规则集校验失败", errors=errors)
    rules.sort(key=lambda r: (r["priority"], r["id"]))
    return {
        "description": description,
        "thresholds": thresholds,
        "indicators": indicators,
        "rules": rules,
    }


# ---------------------------------------------------------------------------
# 编译与求值
# ---------------------------------------------------------------------------


def compile_spec(spec: dict) -> dict:
    """把规范化 spec 编译成求值结构（纯函数，可缓存）。"""
    return {
        "thresholds": dict(spec["thresholds"]),
        "indicator_list": list(spec["indicators"]),
        "indicator_map": {ind["name"]: ind for ind in spec["indicators"]},
        "rules": list(spec["rules"]),
    }


def match_condition(cond: dict, values: dict) -> bool:
    if "all" in cond:
        return all(match_condition(child, values) for child in cond["all"])
    if "any" in cond:
        return any(match_condition(child, values) for child in cond["any"])
    if "not" in cond:
        return not match_condition(cond["not"], values)
    field = cond["field"]
    if field not in values:
        return False
    actual = values[field]
    op = cond["op"]
    expected = cond["value"]
    try:
        if op == "eq":
            return actual == expected
        if op == "ne":
            return actual != expected
        if op == "gt":
            return actual > expected
        if op == "gte":
            return actual >= expected
        if op == "lt":
            return actual < expected
        if op == "lte":
            return actual <= expected
        if op == "in":
            return actual in expected
        if op == "not_in":
            return actual not in expected
        if op == "between":
            return expected[0] <= actual <= expected[1]
    except TypeError:
        return False
    return False


def action_from_score(score: int, thresholds: dict) -> str:
    if score >= thresholds["reject"]:
        return "reject"
    if score >= thresholds["review"]:
        return "review"
    if score >= thresholds["challenge"]:
        return "challenge"
    return "allow"


def max_action(*actions: str | None) -> str:
    best = "allow"
    for action in actions:
        if action and ACTION_SEVERITY.get(action, 0) > ACTION_SEVERITY[best]:
            best = action
    return best


def evaluate(compiled: dict, values: dict) -> dict:
    """规则求值：返回完整可解释结果（不落库、无副作用）。"""
    matched: list[dict] = []
    reasons: list[str] = []
    total = 0
    rule_action: str | None = None
    for rule in compiled["rules"]:
        if not rule["enabled"]:
            continue
        if not match_condition(rule["when"], values):
            continue
        total += int(rule["score"])
        matched.append(
            {
                "id": rule["id"],
                "name": rule["name"],
                "priority": rule["priority"],
                "score": rule["score"],
                "action": rule["action"],
                "reason_code": rule["reason_code"],
            }
        )
        if rule["reason_code"] not in reasons:
            reasons.append(rule["reason_code"])
        if rule["action"]:
            rule_action = max_action(rule_action, rule["action"])
    risk_score = min(100, total)
    thresholds = compiled["thresholds"]
    threshold_action = action_from_score(risk_score, thresholds)
    if threshold_action != "allow" and "SCORE_THRESHOLD" not in reasons:
        reasons.append("SCORE_THRESHOLD")
    final_action = max_action(threshold_action, rule_action)
    return {
        "action": final_action,
        "risk_score": risk_score,
        "threshold_action": threshold_action,
        "rule_action": rule_action,
        "reason_codes": reasons,
        "matched_rules": matched,
        "thresholds": dict(thresholds),
    }
