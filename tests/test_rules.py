from __future__ import annotations

import pytest

from auspex import rules
from auspex.errors import Invalid
from helpers import indicator, leaf, rule, spec


def errors_of(fn):
    with pytest.raises(Invalid) as exc:
        fn()
    return exc.value.detail.get("errors", [])


# ---------------------------------------------------------------------------
# 规范化与校验
# ---------------------------------------------------------------------------


def test_validate_normalizes_defaults_and_sorts_rules():
    raw = {
        "thresholds": {"challenge": 20, "review": 50, "reject": 80},
        "rules": [
            {"id": "R_LOW", "when": leaf("amount", "gte", 100), "reason_code": "LOW"},
            {"id": "R_HIGH", "priority": 5, "when": leaf("amount", "gte", 200), "score": 10,
             "action": "review", "reason_code": "HIGH", "enabled": False, "name": "高", "description": "d"},
        ],
    }
    out = rules.validate_spec(raw)
    assert out["description"] == ""
    assert out["indicators"] == []
    assert [r["id"] for r in out["rules"]] == ["R_HIGH", "R_LOW"]
    low = out["rules"][1]
    assert low["priority"] == 100 and low["score"] == 0 and low["action"] is None and low["enabled"] is True
    assert low["name"] == "" and low["description"] == ""


def test_fingerprint_is_stable_across_defaults_and_order():
    a = {
        "thresholds": {"challenge": 20, "review": 50, "reject": 80},
        "rules": [
            {"id": "R_B", "when": leaf("amount", "gte", 200), "reason_code": "RB", "priority": 20},
            {"id": "R_A", "when": leaf("amount", "gte", 100), "reason_code": "RA", "priority": 10},
        ],
    }
    b = {
        "description": "",
        "thresholds": {"reject": 80, "challenge": 20, "review": 50},
        "indicators": [],
        "rules": [
            {"id": "R_A", "when": leaf("amount", "gte", 100), "reason_code": "RA", "priority": 10, "score": 0,
             "action": None, "enabled": True, "name": "", "description": ""},
            {"id": "R_B", "when": leaf("amount", "gte", 200), "reason_code": "RB", "priority": 20, "score": 0,
             "action": None, "enabled": True, "name": "", "description": ""},
        ],
    }
    assert rules.spec_fingerprint(rules.validate_spec(a)) == rules.spec_fingerprint(rules.validate_spec(b))


@pytest.mark.parametrize("bad", ["x", [], None, 5])
def test_spec_must_be_object(bad):
    errs = errors_of(lambda: rules.validate_spec(bad))
    assert errs[0]["path"] == "$"


def test_unknown_top_level_key_rejected():
    errs = errors_of(lambda: rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3},
                                                  "rules": [rule("R1", leaf("amount", "gte", 1))], "extra": 1}))
    assert any("未知键" in e["message"] for e in errs)


@pytest.mark.parametrize(
    "thresholds,needle",
    [
        ({"challenge": 1, "review": 2}, "challenge / review / reject"),
        ({"challenge": 1, "review": 2, "reject": 3, "x": 4}, "challenge / review / reject"),
        ({"challenge": 10, "review": 5, "reject": 30}, "challenge <= review <= reject"),
        ({"challenge": 10, "review": 60, "reject": 50}, "challenge <= review <= reject"),
        ({"challenge": -1, "review": 5, "reject": 30}, "0..100"),
        ({"challenge": 1, "review": 5, "reject": 101}, "0..100"),
        ({"challenge": True, "review": 5, "reject": 30}, "0..100"),
        ({"challenge": 1.5, "review": 5, "reject": 30}, "0..100"),
    ],
)
def test_invalid_thresholds(thresholds, needle):
    errs = errors_of(lambda: rules.validate_spec({"thresholds": thresholds, "rules": [rule("R1", leaf("amount", "gte", 1))]}))
    assert any(needle in e["message"] for e in errs)


def test_thresholds_required():
    errs = errors_of(lambda: rules.validate_spec({"rules": [rule("R1", leaf("amount", "gte", 1))]}))
    assert any(e["path"] == "thresholds" for e in errs)


def test_rules_must_be_non_empty_and_have_enabled():
    errs = errors_of(lambda: rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3}, "rules": []}))
    assert any(e["path"] == "rules" for e in errs)
    errs = errors_of(lambda: rules.validate_spec({
        "thresholds": {"challenge": 1, "review": 2, "reject": 3},
        "rules": [rule("R1", leaf("amount", "gte", 1), enabled=False)],
    }))
    assert any("至少需要一条启用" in e["message"] for e in errs)


def test_valid_spec_with_indicators_and_all_measures():
    s = spec(
        rules=[rule("R1", leaf("indicators.user_tx", "gte", 2), score=10, reason="TX")],
        indicators=[
            indicator("user_tx", "user", "count", 600),
            indicator("user_amt", "user", "sum", 600),
            indicator("user_avg", "user", "avg", 600),
            indicator("user_max", "user", "max", 600),
            indicator("user_dev", "user", "distinct", 600, field="device_id"),
        ],
    )
    out = rules.validate_spec(s)
    assert len(out["indicators"]) == 5
    distinct = [i for i in out["indicators"] if i["measure"] == "distinct"][0]
    assert distinct["field"] == "device_id"
    plain = [i for i in out["indicators"] if i["measure"] == "count"][0]
    assert plain["field"] is None and plain["event_type"] is None and plain["actions"] is None


def test_indicator_field_rules():
    base = {"thresholds": {"challenge": 1, "review": 2, "reject": 3}, "rules": [rule("R1", leaf("amount", "gte", 1))]}
    bad_cases = [
        indicator("A", "user", "count", 60),  # 名字必须小写开头
        indicator("ok", "user", "count", 60, field="device_id"),
        indicator("ok", "user", "distinct", 60),
        indicator("ok", "user", "distinct", 60, field="amount"),
        indicator("ok", "user", "count", 0),
        indicator("ok", "user", "count", 10**9),
        indicator("ok", "user", "count", True),
        indicator("ok", "alien", "count", 60),
        indicator("ok", "user", "median", 60),
        indicator("ok", "user", "count", 60, actions=[]),
        indicator("ok", "user", "count", 60, actions=["deny"]),
        indicator("ok", "user", "count", 60, actions=["challenge", "challenge"]),
        indicator("ok", "user", "count", 60, event_type="Bad-Type"),
        indicator("ok", "user", "count", 60, unexpected=1),
    ]
    for item in bad_cases:
        errs = errors_of(lambda item=item: rules.validate_spec({**base, "indicators": [item]}))
        assert errs, f"应拒绝 {item}"


def test_indicator_name_duplicate_rejected():
    base = {"thresholds": {"challenge": 1, "review": 2, "reject": 3}, "rules": [rule("R1", leaf("amount", "gte", 1))]}
    errs = errors_of(lambda: rules.validate_spec({**base, "indicators": [indicator("dup", "user", "count", 60), indicator("dup", "user", "sum", 60)]}))
    assert any("指标名重复" in e["message"] for e in errs)


def test_too_many_indicators_and_rules():
    base = {"thresholds": {"challenge": 1, "review": 2, "reject": 3}}
    inds = [indicator(f"i{i:02d}", "user", "count", 60) for i in range(31)]
    errs = errors_of(lambda: rules.validate_spec({**base, "indicators": inds, "rules": [rule("R1", leaf("amount", "gte", 1))]}))
    assert any("指标数量" in e["message"] for e in errs)
    many_rules = [rule(f"R{i:03d}", leaf("amount", "gte", i)) for i in range(101)]
    errs = errors_of(lambda: rules.validate_spec({**base, "rules": many_rules}))
    assert any("规则数量" in e["message"] for e in errs)


@pytest.mark.parametrize(
    "overrides,needle",
    [
        ({"id": "1bad"}, "规则 id"),
        ({"id": "A"}, "规则 id"),
        ({"name": "x" * 81}, "name"),
        ({"description": "x" * 301}, "description"),
        ({"priority": 1.5}, "priority"),
        ({"priority": True}, "priority"),
        ({"score": -1}, "score"),
        ({"score": 101}, "score"),
        ({"score": False}, "score"),
        ({"action": "allow"}, "action"),
        ({"action": "deny"}, "action"),
        ({"reason_code": "bad-code"}, "reason_code"),
        ({"reason_code": "SCORE_THRESHOLD"}, "保留值"),
        ({"reason_code": "BLACKLIST_MATCH"}, "保留值"),
        ({"reason_code": "WHITELIST_MATCH"}, "保留值"),
        ({"enabled": "yes"}, "enabled"),
        ({"unknown": 1}, "未知键"),
    ],
)
def test_invalid_rule_fields(overrides, needle):
    item = {"id": "R_OK", "when": leaf("amount", "gte", 1), "reason_code": "OK"}
    item.update(overrides)
    errs = errors_of(lambda: rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3}, "rules": [item]}))
    assert any(needle in e["message"] for e in errs), errs


def test_missing_when_and_duplicate_rule_ids():
    errs = errors_of(lambda: rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3},
                                                  "rules": [{"id": "R_OK", "reason_code": "OK"}]}))
    assert any("缺少 when" in e["message"] for e in errs)
    errs = errors_of(lambda: rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3},
                                                  "rules": [rule("R_DUP", leaf("amount", "gte", 1), reason="RA"),
                                                            rule("R_DUP", leaf("amount", "gte", 2), reason="RB")]}))
    assert any("规则 id 重复" in e["message"] for e in errs)


# ---------------------------------------------------------------------------
# 条件校验
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "when,needle",
    [
        ({"field": "amount", "op": "gte"}, "field / op / value"),
        ({"field": "nope", "op": "gte", "value": 1}, "未知字段"),
        ({"field": "indicators.missing", "op": "gte", "value": 1}, "未声明的指标"),
        ({"field": "amount", "op": "in", "value": []}, "非空数组"),
        ({"field": "amount", "op": "between", "value": [5, 1]}, "下界不能大于上界"),
        ({"field": "amount", "op": "between", "value": [1]}, "两个数值"),
        ({"field": "amount", "op": "between", "value": "1-5"}, "两个数值"),
        ({"field": "currency", "op": "gt", "value": "CNY"}, "不支持操作符"),
        ({"field": "currency", "op": "eq", "value": 1}, "值类型"),
        ({"field": "amount", "op": "eq", "value": "10"}, "值类型"),
        ({"field": "amount", "op": "eq", "value": True}, "值类型"),
        ({"field": "signals.new_device", "op": "gte", "value": True}, "不支持操作符"),
        ({"field": "signals.new_device", "op": "eq", "value": 1}, "值类型"),
        ({"field": "amount", "op": "in", "value": [1, "2"]}, "候选值类型"),
        ({"field": "amount", "op": "not_in", "value": []}, "非空数组"),
        ({"all": []}, "非空数组"),
        ({"any": "x"}, "非空数组"),
        ({"all": [leaf("amount", "gte", 1)], "any": [leaf("amount", "lte", 5)]}, "只能包含 all 一个键"),
        ({"not": leaf("amount", "gte", 1), "all": []}, "只能包含"),
    ],
)
def test_invalid_conditions(when, needle):
    errs = errors_of(lambda: rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3},
                                                  "rules": [{"id": "R_BAD", "when": when, "reason_code": "BAD"}]}))
    assert any(needle in e["message"] for e in errs), errs


def test_in_operator_candidate_limit():
    values = list(range(101))
    errs = errors_of(lambda: rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3},
                                                  "rules": [{"id": "R_BIG", "when": leaf("amount", "in", values), "reason_code": "BIG"}]}))
    assert any("100" in e["message"] for e in errs)


def test_condition_depth_limit():
    cond = leaf("amount", "gte", 1)
    for _ in range(7):
        cond = {"not": cond}
    errs = errors_of(lambda: rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3},
                                                  "rules": [{"id": "R_DEEP", "when": cond, "reason_code": "DEEP"}]}))
    assert any("嵌套深度" in e["message"] for e in errs)


def test_condition_node_limit():
    cond = {"any": [leaf("amount", "gte", i) for i in range(70)]}
    errs = errors_of(lambda: rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3},
                                                  "rules": [{"id": "R_WIDE", "when": cond, "reason_code": "WIDE"}]}))
    assert any("节点数" in e["message"] for e in errs)


def test_nested_combinators_accepted():
    when = {"all": [leaf("amount", "between", [100, 500]), {"any": [leaf("currency", "in", ["CNY", "USD"]),
                                                                   {"not": leaf("channel", "eq", "web")}]}]}
    out = rules.validate_spec({"thresholds": {"challenge": 1, "review": 2, "reject": 3},
                               "rules": [{"id": "R_OK", "when": when, "reason_code": "OK"}]})
    assert out["rules"][0]["when"] == when


# ---------------------------------------------------------------------------
# 求值
# ---------------------------------------------------------------------------


def compile_one(spec_dict):
    return rules.compile_spec(rules.validate_spec(spec_dict))


def base_values(**overrides):
    values = {
        "amount": 100,
        "currency": "CNY",
        "channel": "app",
        "event_type": "payment",
        "signals.blacklist": False,
        "signals.whitelist": False,
        "signals.greylist": False,
        "signals.new_device": False,
    }
    values.update(overrides)
    return values


def test_evaluate_threshold_boundaries_and_reasons():
    s = spec([rule("R_SCORE", leaf("amount", "gte", 100), score=30, reason="AMOUNT_HIT")],
             thresholds={"challenge": 30, "review": 55, "reject": 80})
    compiled = compile_one(s)
    res = rules.evaluate(compiled, base_values(amount=100))
    assert res["action"] == "challenge" and res["risk_score"] == 30
    assert res["threshold_action"] == "challenge" and res["rule_action"] is None
    assert res["reason_codes"] == ["AMOUNT_HIT", "SCORE_THRESHOLD"]
    assert [m["id"] for m in res["matched_rules"]] == ["R_SCORE"]

    assert rules.evaluate(compiled, base_values(amount=50))["action"] == "allow"
    assert rules.evaluate(compiled, base_values(amount=50))["reason_codes"] == []


def test_evaluate_review_and_reject_thresholds():
    s = spec([rule("R1", leaf("amount", "gte", 1), score=35), rule("R2", leaf("amount", "gte", 1), score=25)],
             thresholds={"challenge": 30, "review": 55, "reject": 80})
    compiled = compile_one(s)
    res = rules.evaluate(compiled, base_values(amount=10))
    assert res["risk_score"] == 60 and res["action"] == "review"
    s2 = spec([rule("R1", leaf("amount", "gte", 1), score=50), rule("R2", leaf("amount", "gte", 1), score=50)],
              thresholds={"challenge": 30, "review": 55, "reject": 80})
    res2 = rules.evaluate(compile_one(s2), base_values(amount=10))
    assert res2["risk_score"] == 100 and res2["action"] == "reject"


def test_score_is_capped_at_100():
    s = spec([rule("R1", leaf("amount", "gte", 1), score=90), rule("R2", leaf("amount", "gte", 1), score=90)])
    res = rules.evaluate(compile_one(s), base_values(amount=10))
    assert res["risk_score"] == 100 and res["action"] == "reject"


def test_explicit_rule_action_takes_max_severity():
    s = spec([
        rule("R_CHALLENGE", leaf("amount", "gte", 1), score=0, action="challenge", reason="RA"),
        rule("R_REJECT", leaf("amount", "gte", 1), score=0, action="reject", reason="RB"),
    ], thresholds={"challenge": 90, "review": 95, "reject": 100})
    res = rules.evaluate(compile_one(s), base_values(amount=10))
    assert res["action"] == "reject" and res["rule_action"] == "reject"
    assert res["threshold_action"] == "allow"
    assert res["reason_codes"] == ["RA", "RB"]


def test_threshold_action_beats_lower_rule_action():
    s = spec(
        [rule("R_CH", leaf("amount", "gte", 1), score=60, action="challenge", reason="RA")],
        thresholds={"challenge": 30, "review": 55, "reject": 80},
    )
    res = rules.evaluate(compile_one(s), base_values(amount=10))
    assert res["threshold_action"] == "review" and res["rule_action"] == "challenge"
    assert res["action"] == "review"
    assert res["reason_codes"] == ["RA", "SCORE_THRESHOLD"]


def test_disabled_rule_and_priority_order_and_reason_dedupe():
    s = spec([
        rule("R_OFF", leaf("amount", "gte", 1), score=90, reason="OFF", enabled=False),
        rule("R_B", leaf("amount", "gte", 1), score=10, reason="SAME", priority=5),
        rule("R_A", leaf("amount", "gte", 1), score=10, reason="SAME", priority=1),
    ])
    res = rules.evaluate(compile_one(s), base_values(amount=10))
    assert [m["id"] for m in res["matched_rules"]] == ["R_A", "R_B"]
    assert res["risk_score"] == 20
    assert res["reason_codes"].count("SAME") == 1


def test_condition_operators_and_missing_field():
    compiled = compile_one(spec([
        rule("R_EQ", leaf("currency", "eq", "USD"), score=1, reason="EQ"),
        rule("R_NE", leaf("currency", "ne", "USD"), score=1, reason="NE"),
        rule("R_IN", leaf("amount", "in", [10, 20, 30]), score=1, reason="IN"),
        rule("R_NIN", leaf("amount", "not_in", [5, 6]), score=1, reason="NIN"),
        rule("R_BET", leaf("amount", "between", [10, 20]), score=1, reason="BET"),
        rule("R_GT", leaf("amount", "gt", 15), score=1, reason="GT"),
        rule("R_LT", leaf("amount", "lt", 15), score=1, reason="LT"),
        rule("R_LTE", leaf("amount", "lte", 15), score=1, reason="LTE"),
        rule("R_NEW", leaf("signals.new_device", "eq", True), score=1, reason="NEW"),
        rule("R_NOT", {"not": leaf("channel", "eq", "web")}, score=1, reason="NOT"),
        rule("R_ANY", {"any": [leaf("channel", "eq", "web"), leaf("amount", "gte", 999)]}, score=1, reason="ANY"),
    ]))
    res = rules.evaluate(compiled, base_values(amount=20, currency="USD", channel="app", **{"signals.new_device": True}))
    ids = {m["id"] for m in res["matched_rules"]}
    assert ids == {"R_EQ", "R_IN", "R_NIN", "R_BET", "R_GT", "R_NEW", "R_NOT"}
    assert rules.match_condition(leaf("missing.field", "eq", 1), base_values()) is False
    assert rules.match_condition(leaf("amount", "gt", "oops"), base_values()) is False


def test_action_helpers():
    assert rules.action_from_score(0, {"challenge": 1, "review": 2, "reject": 3}) == "allow"
    assert rules.action_from_score(30, {"challenge": 30, "review": 55, "reject": 80}) == "challenge"
    assert rules.action_from_score(55, {"challenge": 30, "review": 55, "reject": 80}) == "review"
    assert rules.action_from_score(100, {"challenge": 30, "review": 55, "reject": 80}) == "reject"
    assert rules.max_action(None, "allow", "review", "challenge") == "review"
    assert rules.max_action(None, None) == "allow"
