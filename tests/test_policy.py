from __future__ import annotations

import pytest

from auspex import policy as policy_mod, security
from auspex.errors import Conflict, Invalid, NotFound
from helpers import leaf, rule, spec

T = 1_700_000_000.0


def v1_spec():
    return spec([rule("R_AMOUNT", leaf("amount", "gte", 1000), score=30, reason="LARGE")])


def v2_spec():
    return spec(
        [
            rule("R_AMOUNT", leaf("amount", "gte", 500), score=40, action="review", reason="LARGE", priority=10),
            rule("R_NEW", leaf("signals.new_device", "eq", True), score=10, reason="NEW_DEV", priority=20),
        ],
        thresholds={"challenge": 20, "review": 50, "reject": 75},
        description="v2",
    )


def new_policy(db, name="pay", event_type="payment"):
    return policy_mod.create_policy(db, T, "tester", name, event_type, "支付风控")


def test_create_and_get_policy(db):
    created = new_policy(db)
    assert created["name"] == "pay" and created["active_version"] is None
    assert created["versions"] == [] and created["active"] is None and created["shadow"] is None
    listed = policy_mod.list_policies(db)
    assert [p["name"] for p in listed] == ["pay"]
    assert listed[0]["version_counts"] == {"draft": 0, "active": 0, "shadow": 0, "archived": 0}


def test_create_policy_conflicts_and_validation(db):
    new_policy(db)
    with pytest.raises(Conflict):
        new_policy(db, name="pay", event_type="other")
    with pytest.raises(Conflict):
        new_policy(db, name="other", event_type="payment")
    for bad in ("Bad", "a", "1abc", "has space", "x" * 41, ""):
        with pytest.raises(Invalid):
            new_policy(db, name=bad, event_type="nope_" + "x" if bad == "" else "evt_" + str(abs(hash(bad)) % 1000))
    with pytest.raises(Invalid):
        policy_mod.create_policy(db, T, "tester", "ok_name", "bad event")
    with pytest.raises(NotFound):
        policy_mod.get_policy(db, "missing")


def test_version_draft_create_update_and_optimistic_revision(db):
    new_policy(db)
    v1 = policy_mod.create_version(db, T + 1, "tester", "pay", v1_spec(), "first")
    assert v1["version"] == 1 and v1["status"] == "draft" and v1["revision"] == 1
    assert v1["spec"]["rules"][0]["id"] == "R_AMOUNT"

    updated = policy_mod.update_draft(db, T + 2, "tester", "pay", 1, v2_spec(), expected_revision=1, note="second")
    assert updated["revision"] == 2 and updated["note"] == "second" and updated["spec"]["description"] == "v2"
    assert updated["rule_count"] == 2

    with pytest.raises(Conflict) as exc:
        policy_mod.update_draft(db, T + 3, "tester", "pay", 1, v1_spec(), expected_revision=1)
    assert exc.value.detail["current_revision"] == 2

    # 不传 expected_revision 时直接更新，note 保留
    updated2 = policy_mod.update_draft(db, T + 4, "tester", "pay", 1, v1_spec())
    assert updated2["revision"] == 3 and updated2["note"] == "second"

    with pytest.raises(Invalid):
        policy_mod.update_draft(db, T + 5, "tester", "pay", 1, {"rules": []})


def test_version_creation_validates_spec(db):
    new_policy(db)
    with pytest.raises(Invalid):
        policy_mod.create_version(db, T, "tester", "pay", {"thresholds": {"challenge": 1, "review": 2, "reject": 3}, "rules": []})
    with pytest.raises(NotFound):
        policy_mod.create_version(db, T, "tester", "missing", v1_spec())
    versions = policy_mod.list_versions(db, "pay")
    assert versions == []


def test_publish_active_archives_previous_and_is_immutable(db):
    new_policy(db)
    policy_mod.create_version(db, T, "tester", "pay", v1_spec(), "v1")
    pub1 = policy_mod.publish_version(db, T + 1, "tester", "pay", 1, "active")
    assert pub1["active_version"] == 1 and pub1["shadow_version"] is None
    assert pub1["active"]["spec"]["rules"][0]["score"] == 30

    policy_mod.create_version(db, T + 2, "tester", "pay", v2_spec(), "v2")
    pub2 = policy_mod.publish_version(db, T + 3, "tester", "pay", 2, "active")
    assert pub2["active_version"] == 2
    statuses = {v["version"]: v["status"] for v in pub2["versions"]}
    assert statuses == {1: "archived", 2: "active"}
    v1 = policy_mod.get_version(db, "pay", 1)
    assert v1["status"] == "archived" and v1["archived_at"] == T + 3

    # 已发布版本不可改、不可再发布、不可删
    with pytest.raises(Conflict):
        policy_mod.update_draft(db, T + 4, "tester", "pay", 2, v1_spec())
    with pytest.raises(Conflict):
        policy_mod.publish_version(db, T + 4, "tester", "pay", 2, "active")
    with pytest.raises(Conflict):
        policy_mod.delete_draft(db, T + 4, "tester", "pay", 2)
    with pytest.raises(Invalid):
        policy_mod.publish_version(db, T + 4, "tester", "pay", 1, "weird")
    with pytest.raises(NotFound):
        policy_mod.publish_version(db, T + 4, "tester", "pay", 99, "active")


def test_shadow_lifecycle_replace_and_promote(db):
    new_policy(db)
    policy_mod.create_version(db, T, "tester", "pay", v1_spec())
    policy_mod.publish_version(db, T + 1, "tester", "pay", 1, "active")
    policy_mod.create_version(db, T + 2, "tester", "pay", v2_spec())
    # 有 active 才能发 shadow
    pub = policy_mod.publish_version(db, T + 3, "tester", "pay", 2, "shadow")
    assert pub["active_version"] == 1 and pub["shadow_version"] == 2
    assert {v["version"]: v["status"] for v in pub["versions"]} == {1: "active", 2: "shadow"}
    assert policy_mod.get_version(db, "pay", 2)["published_mode"] == "shadow"

    # 新影子会归档旧影子
    policy_mod.create_version(db, T + 4, "tester", "pay", v1_spec(), "v3")
    pub = policy_mod.publish_version(db, T + 5, "tester", "pay", 3, "shadow")
    assert pub["shadow_version"] == 3
    assert {v["version"]: v["status"] for v in pub["versions"]} == {1: "active", 2: "archived", 3: "shadow"}

    promoted = policy_mod.promote_shadow(db, T + 6, "tester", "pay")
    assert promoted["active_version"] == 3 and promoted["shadow_version"] is None
    assert {v["version"]: v["status"] for v in promoted["versions"]} == {1: "archived", 2: "archived", 3: "active"}
    assert policy_mod.get_version(db, "pay", 3)["published_mode"] == "active"
    with pytest.raises(Conflict):
        policy_mod.promote_shadow(db, T + 7, "tester", "pay")


def test_shadow_requires_active_version(db):
    new_policy(db)
    policy_mod.create_version(db, T, "tester", "pay", v1_spec())
    with pytest.raises(Conflict) as exc:
        policy_mod.publish_version(db, T + 1, "tester", "pay", 1, "shadow")
    assert "生效版本" in exc.value.message
    assert policy_mod.get_version(db, "pay", 1)["status"] == "draft"


def test_rollback_rules_and_success(db):
    new_policy(db)
    for i, s in enumerate((v1_spec(), v2_spec()), start=1):
        policy_mod.create_version(db, T + i, "tester", "pay", s)
        policy_mod.publish_version(db, T + i, "tester", "pay", i, "active")
    policy_mod.create_version(db, T + 5, "tester", "pay", v1_spec(), "draft")
    with pytest.raises(Conflict) as exc:
        policy_mod.rollback(db, T + 6, "tester", "pay", 2)
    assert "当前生效" in exc.value.message
    with pytest.raises(Conflict) as exc:
        policy_mod.rollback(db, T + 6, "tester", "pay", 3)
    assert "草稿" in exc.value.message

    out = policy_mod.rollback(db, T + 7, "tester", "pay", 1)
    assert out["active_version"] == 1
    assert {v["version"]: v["status"] for v in out["versions"]} == {1: "active", 2: "archived", 3: "draft"}
    # 再回滚到 2
    out2 = policy_mod.rollback(db, T + 8, "tester", "pay", 2)
    assert out2["active_version"] == 2
    assert {v["version"]: v["status"] for v in out2["versions"]} == {1: "archived", 2: "active", 3: "draft"}
    with pytest.raises(NotFound):
        policy_mod.rollback(db, T + 9, "tester", "pay", 99)


def test_rollback_on_shadow_target_rejected(db):
    new_policy(db)
    policy_mod.create_version(db, T, "tester", "pay", v1_spec())
    policy_mod.publish_version(db, T + 1, "tester", "pay", 1, "active")
    policy_mod.create_version(db, T + 2, "tester", "pay", v2_spec())
    policy_mod.publish_version(db, T + 3, "tester", "pay", 2, "shadow")
    with pytest.raises(Conflict) as exc:
        policy_mod.rollback(db, T + 4, "tester", "pay", 2)
    assert "影子" in exc.value.message


def test_delete_draft(db):
    new_policy(db)
    policy_mod.create_version(db, T, "tester", "pay", v1_spec())
    out = policy_mod.delete_draft(db, T + 1, "tester", "pay", 1)
    assert out["deleted"] is True
    assert policy_mod.list_versions(db, "pay") == []
    # 删除草稿后版本号也不复用，避免审计里出现两个同号版本
    v2 = policy_mod.create_version(db, T + 2, "tester", "pay", v1_spec())
    assert v2["version"] == 2


def test_version_numbering_is_monotonic(db):
    new_policy(db)
    for i in range(3):
        created = policy_mod.create_version(db, T + i, "tester", "pay", v1_spec())
        assert created["version"] == i + 1


def test_diff_versions(db):
    new_policy(db)
    s1 = spec(
        [
            rule("R_SAME", leaf("amount", "gte", 100), score=10, reason="SAME", priority=1),
            rule("R_CHANGED", leaf("amount", "gte", 500), score=20, reason="CHANGED", priority=2),
            rule("R_REMOVED", leaf("amount", "gte", 900), score=30, reason="REMOVED", priority=3),
        ],
        thresholds={"challenge": 30, "review": 55, "reject": 80},
        indicators=[],
    )
    s2 = spec(
        [
            rule("R_SAME", leaf("amount", "gte", 100), score=10, reason="SAME", priority=1),
            rule("R_CHANGED", leaf("amount", "gte", 300), score=45, action="review", reason="CHANGED", priority=2),
            rule("R_ADDED", leaf("signals.greylist", "eq", True), score=25, reason="ADDED", priority=4),
        ],
        thresholds={"challenge": 20, "review": 55, "reject": 85},
        indicators=[],
        description="new",
    )
    policy_mod.create_version(db, T, "t", "pay", s1)
    policy_mod.create_version(db, T + 1, "t", "pay", s2)
    diff = policy_mod.diff_versions(db, "pay", 1, 2)
    assert diff["same_fingerprint"] is False
    assert diff["description"]["changed"] is True
    assert diff["thresholds"]["changed"] == ["challenge", "reject"]
    assert [r["id"] for r in diff["rules"]["added"]] == ["R_ADDED"]
    assert [r["id"] for r in diff["rules"]["removed"]] == ["R_REMOVED"]
    changed = diff["rules"]["changed"]
    assert len(changed) == 1 and changed[0]["id"] == "R_CHANGED"
    assert set(changed[0]["changes"].keys()) == {"when", "score", "action"}
    same = policy_mod.diff_versions(db, "pay", 1, 1)
    assert same["same_fingerprint"] is True
    assert same["rules"]["added"] == [] and same["rules"]["changed"] == []


def test_audit_trail_recorded_for_policy_transitions(db):
    new_policy(db)
    policy_mod.create_version(db, T, "tester", "pay", v1_spec())
    policy_mod.publish_version(db, T + 1, "tester", "pay", 1, "active")
    policy_mod.create_version(db, T + 2, "tester", "pay", v2_spec())
    policy_mod.publish_version(db, T + 3, "tester", "pay", 2, "active")
    policy_mod.rollback(db, T + 4, "tester", "pay", 1)
    result = security.verify_audit_chain(db)
    assert result["ok"] is True
    actions = [r["action"] for r in db.query("SELECT action FROM audit ORDER BY seq")]
    assert actions == [
        "policy.created",
        "version.created",
        "version.published",
        "version.created",
        "version.published",
        "version.rolled_back",
    ]
