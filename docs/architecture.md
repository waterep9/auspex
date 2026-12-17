# Auspex 架构与设计说明

本文记录 Auspex 的领域模型、关键执行路径、数据模型与设计取舍。README 负责「是什么、怎么用」，本文负责「为什么这样设计、边界在哪里」。

---

## 1. 设计目标与约束

1. **决策可解释**：一次决策必须能回答「哪条规则命中了、当时指标是多少、名单信号是什么、分数如何映射为动作、影子版本会怎么判」。
2. **策略可安全演进**：任何规则改动都可以先影子验证、再回放仿真、再发布；发布后可一键回滚；每个版本语义不可变、版本号永不复用。
3. **事件时间一致**：线上决策与历史回放在同一套时间语义下计算指标与名单命中，不允许「回放结果和当时线上不一样」。
4. **状态变更可审计**：策略、名单、案件、密钥、仿真等治理动作与关键决策动作进入哈希链审计。
5. **单进程、零外部依赖可运行**：作为可验证的架构样例，必须能在一台笔记本上完整跑通全部链路；同时模块边界按未来拆分服务的切面划分。

**非目标**：高并发分布式决策（> 数千 QPS）、实时流式计算引擎、机器学习模型评分、跨区域多活。

---

## 2. 分层与依赖方向

```mermaid
flowchart LR
    subgraph L1["接口层 api.py / cli.py"]
        HTTP["REST + 控制台静态资源"]
        CLI["seed / serve / verify"]
    end
    subgraph L2["领域服务层"]
        E[engine]
        R[replay]
        P[policy]
        C[cases]
        L[lists]
        I[indicators]
        RU[rules]
        S[security]
        M[metrics]
    end
    subgraph L3["基础设施层"]
        DB[(db.py SQLite WAL)]
        ERR[errors.py 领域错误]
        IDS[ids.py / clock.py]
    end

    L1 --> L2
    E --> RU & I & L & C
    R --> RU & I & L
    P --> RU
    C --> L
    L2 --> DB
    L2 --> ERR
```

**依赖规则**

- 上层可以调用下层，下层不反向依赖 `api.py`；所有业务能力均可由 Python 直接调用（测试与 `seed.py` 即如此），HTTP 层只负责鉴权、参数绑定、幂等封装与错误映射。
- 跨模块写操作共享同一个 `db.write()` 事务：`engine.decide` 在一个事务内写 `decisions`、`risk_events`、`cases`；`cases.resolve_case` 在一个事务内更新案件并调用 `lists.add_entry`（借助可重入事务）；`policy.publish_version` 在一个事务内归档旧版本并激活新版本。
- 领域错误（`Invalid / Conflict / NotFound / Forbidden / Unauthorized / RateLimited / PayloadTooLarge`）由服务层抛出，API 层统一转换为 `{error, message, detail}`。

---

## 3. 数据模型（SQLite）

```
policies(name PK, event_type UNIQUE, description, active_version, shadow_version,
         next_version DEFAULT 1, created_by, created_at, updated_at)

ruleset_versions(PK policy+version; status∈{draft,active,shadow,archived}, revision,
                 spec_json, fingerprint, note, created_by, created_at, updated_at,
                 published_by, published_at, published_mode, archived_at)
  └─ 部分唯一索引：每策略至多 1 条 status='active'，至多 1 条 status='shadow'

list_entries(id PK, list_type∈{blacklist,whitelist,greylist},
             entity_type∈{user,device,ip,card}, entity_value, reason,
             source∈{manual,case}, case_id, created_by, created_at,
             expires_at, revoked_at, revoked_by)
  └─ 部分唯一索引：(list_type, entity_type, entity_value) WHERE revoked_at IS NULL

decisions(id PK, policy, policy_version, event_id UNIQUE, event_type,
          occurred_at, received_at, subject_json, amount, currency, channel,
          payload_json, request_hash, idempotency_key,
          action, risk_score, threshold_action, rule_action, short_circuit,
          reason_codes_json, matched_rules_json, indicators_json, signals_json,
          thresholds_json, shadow_json, latency_ms)
  └─ 部分唯一索引：idempotency_key WHERE idempotency_key IS NOT NULL

risk_events(id INTEGER PK AUTOINCREMENT, decision_id UNIQUE, policy, event_type,
            occurred_at, user_id, device_id, ip, card_id, amount, currency, channel, action)
  └─ 索引：(user_id/device_id/ip/card_id, occurred_at)，(policy, occurred_at)

cases(id PK, decision_id UNIQUE, policy, status∈{open,confirmed_fraud,false_positive},
      assignee, claimed_at, resolution, note, resolved_by, resolved_at,
      created_at, updated_at)

simulations(id PK, policy, version, sample_size, summary_json, samples_json,
            created_by, created_at)

audit(seq INTEGER PK AUTOINCREMENT, ts, actor, action, object_type, object_id,
      detail, prev_hash, hash)          -- sha256 哈希链，prev 初始为 "genesis"

idempotency(key, method, path, request_hash, status, response_json, created_at, ...)
api_keys(id, name UNIQUE, prefix, digest, scopes_json, created_at, created_by, revoked_at)
meta(key PK, value)
```

**为什么单独建 `risk_events` 而不是直接对 `decisions` 做聚合？**

1. 滑窗查询只关心实体列、`occurred_at`、动作、金额等少量字段；窄表 + 覆盖索引比在宽表（含多个 JSON 大字段）上扫描快一个数量级。
2. 自增 `id` 为回放提供**精确的时间截断点**：回放某条历史决策时，只统计 `risk_events.id < cutoff_id` 的事件，排除该决策之后才迟到写入的事件。
3. 未来接入特征存储或离线数仓时，`risk_events` 就是天然的事件流出口。

---

## 4. 规则集模型

### 4.1 Spec 结构

```json
{
  "description": "≤300 字符",
  "thresholds": {"challenge": 30, "review": 55, "reject": 80},
  "indicators": [
    {"name": "user_tx_1h", "entity": "user", "measure": "count", "window_sec": 3600,
     "field": null, "event_type": null, "actions": null}
  ],
  "rules": [
    {"id": "R_NEW_DEVICE", "name": "…", "priority": 10,
     "when": {"field": "signals.new_device", "op": "eq", "value": true},
     "score": 35, "action": null, "reason_code": "NEW_DEVICE_HIGH",
     "enabled": true, "description": "…"}
  ]
}
```

### 4.2 校验（fail-closed）

`rules.validate_spec()` 收集**全部**错误后一次性抛出 `Invalid(errors=[{path, message}])`，而不是遇到第一处就返回：

- 顶层只能包含 `description / thresholds / indicators / rules`，任何未知键拒绝；
- `thresholds` 必须且只能含三个键，值为 0..100 整数且 `challenge <= review <= reject`；
- 指标：名称 `^[a-z][a-z0-9_]{0,39}$` 且不重复；`entity ∈ user/device/ip/card`；`measure ∈ count/sum/distinct/max/avg`；`window_sec` 为 1..30 天整数；`field` 仅 `distinct` 使用且必须是 `user_id/device_id/ip/card_id`；`event_type`/`actions` 可选（`actions ⊆ {challenge, review, reject}`）；最多 30 个指标；
- 规则：`id` 匹配 `^[A-Za-z][A-Za-z0-9_.-]{1,39}$` 且不重复；`priority` 整数；`score` 为 0..100 整数；`action ∈ {null, challenge, review, reject}`（`allow` 不允许作为规则显式动作，只能由分数阈值得到）；`reason_code` 匹配 `^[A-Z][A-Z0-9_]{1,47}$` 且不能使用保留码；最多 100 条规则；
- 条件树：深度 ≤ 6、节点 ≤ 64；叶子只能 `{field, op, value}`，组合节点只能 `{all:[...]} / {any:[...]} / {not:{...}}`；字段必须在固定字段或已声明指标内；操作符必须与字段类型匹配；`in/not_in` 的候选值必须是非空数组且 ≤ 100 项；`between` 值为 `[low, high]` 且 `low <= high`；类型不匹配直接报错。

校验通过后**规范化**：指标按 `name` 排序、规则按 `(priority, id)` 排序、补齐默认字段，随后计算 `sha256(canonical_json(spec))` 作为 `fingerprint`。同一语义的规则集无论键顺序如何都得到同一指纹，用于版本 diff 判断「语义未变」以及引擎编译缓存键。

### 4.3 求值与动作合并

1. 遍历启用规则（按规范化后的顺序），条件为真则累加 `score`（总分封顶 100），记录 `matched_rules`，其 `reason_code` 加入 `reason_codes`；
2. `threshold_action`：`score >= reject → reject`，否则按 `review`、`challenge`，否则 `allow`；
3. `rule_action`：命中规则中显式 `action` 最严格者（`allow < challenge < review < reject`），无则 `null`；
4. `final = max(threshold_action, rule_action)`；若 `threshold_action != allow`，在 `reason_codes` 中追加 `SCORE_THRESHOLD`（该原因码为保留码，规则不可占用）。

把「分数阈值动作」与「规则显式动作」分开并全部暴露在响应里，使策略调优可以区分「分数堆高了」与「硬规则命中」，也避免规则显式 `action=review` 被低分阈值降级为 `challenge`。

---

## 5. 决策主链路

```mermaid
sequenceDiagram
    autonumber
    participant C as 调用方
    participant A as api.py
    participant E as engine.decide
    participant D as SQLite 写事务
    C->>A: POST /api/v1/decisions (+Idempotency-Key)
    A->>A: 鉴权 / 作用域 decide / 令牌桶 / 请求体上限
    A->>E: decide(db, now, payload, idem_key)
    E->>E: normalize_event() 校验与规范化（fail-closed）
    E->>D: BEGIN IMMEDIATE
    alt event_id 已存在
        D-->>E: 同体 → 返回首次结果 replayed=true (HTTP 200)；异体 → 409
    else Idempotency-Key 已存在
        D-->>E: 同体重放 / 异体 409
    else 新事件
        E->>D: 按 event_type 找生效策略（无 → 422 no_active_policy）
        E->>D: 名单 as-of 命中（occurred_at）
        alt 黑名单命中
            E->>E: 短路 reject，reason=[BLACKLIST_MATCH]
        else 白名单命中
            E->>E: 短路 allow，reason=[WHITELIST_MATCH]
        else 正常求值
            E->>D: 滑窗指标 SQL（as_of=occurred_at）+ new_device 判定
            E->>E: 规则求值 → action/score/reason_codes
            E->>D: 影子版本并行求值与指标（若存在）
        end
        E->>D: INSERT decisions + risk_events (+ cases if review)
        D-->>E: COMMIT
        E-->>A: 决策对象（replayed=false）
        A-->>C: 201
    end
```

### 5.1 事件校验与事件时间

- 未知顶层字段 / 未知 `subject` 字段直接 422，避免下游字段名拼错被静默忽略。
- `occurred_at` 缺省为 `now`；`occurred_at > now + 60s` 拒绝 `reason=clock_skew`；`occurred_at < now - 7d` 拒绝 `reason=too_late`。这两条是**可观测的拒绝**：调用方拿到明确的 `reason` 与 `skew_seconds/late_seconds`，而不是让指标悄悄偏移。
- `ip` 用 `ipaddress.ip_address` 归一化（如 `203.0.113.066` 非法直接拒绝；IPv6 压缩为规范文本），保证名单命中不受写法差异影响。
- 幂等判定使用**原始请求体**的 sha256（`request_hash`）：同 `event_id` 但请求体任何差异（包括 `occurred_at`）都视为冲突 409，而不是返回旧结果。

### 5.2 滑窗指标精确语义

```
窗口 = (as_of - window_sec, as_of]        -- 左开右闭
as_of = occurred_at                        -- 事件时间，不是 received_at
在线决策：当前事件尚未写入 risk_events，当前事件自然不在窗口内
回放仿真：额外条件 risk_events.id < cutoff_id（cutoff_id = 该决策对应事件行号）
```

- `count` / `sum(amount)` / `avg(amount)` / `max(amount)` 直接 SQL 聚合；`distinct(field)` 使用 `COUNT(DISTINCT NULLIF(field, ''))`，登录等没有 `card_id` 的事件不会把空串算成一个「实体」。
- 指标可限定 `event_type` 与 `actions`（例如「30 分钟内被 challenge/review/reject 的登录次数」）。
- 主体缺少被聚合实体（如登录事件无 `card_id` 却声明了 card 维度指标）时返回 0 而不是报错。
- `is_new_device(user_id, device_id, as_of)`：`risk_events` 中该用户在该时间点之前从未使用过此设备，且缺 `device_id` 时恒为 `false`；回放时同样带 `cutoff_id` 条件。

### 5.3 名单 as-of 语义

```
命中条件：created_at <= as_of
      AND (expires_at IS NULL OR expires_at > as_of)
      AND (revoked_at IS NULL OR revoked_at > as_of)
```

- 在线决策 `as_of = occurred_at`；回放与历史事件重算同样用历史 `occurred_at`，因此「案件结案后拉黑的设备」不会被算到结案前的历史决策上。
- 黑名单优先于白名单：两者同时命中时短路 `reject`，`reason_codes=[BLACKLIST_MATCH]`；灰名单不短路，只设置 `signals.greylist=true` 供规则打分。
- 优先级在代码中的显式顺序：`blacklist → whitelist → 正常求值`；这样设计的理由是黑名单通常来自确认欺诈或监管名单，误拦代价低于漏放代价。
- **TTL 过期与唯一索引**：索引约束 `(list_type, entity_type, entity_value) WHERE revoked_at IS NULL`。过期不是后台删除，而是把 `revoked_at` 写成 `expires_at`、`revoked_by='system:expired'`——既保留历史记录供审计，又立即释放唯一索引允许多次重新加入。写入新名单项前会先清理同实体的过期项（触发 `lists.expired` 审计，`trigger=add_entry`），后台巡检线程则周期扫描并写 `actor=system:sweeper` 的审计。

### 5.4 影子版本

- 发布 shadow 前要求策略已有 active 版本，否则没有基线可言；
- 决策走正常求值路径且存在 shadow 时，用影子规则集与它自己的指标声明并行求值，只把 `{version, action, risk_score, reason_codes, matched_rule_ids, would_change}` 写入 `decisions.shadow_json`，**不影响返回动作与建案**；
- 黑/白名单短路路径不计算影子（`shadow=null`）：硬名单结论是确定的，影子在这里没有决策价值，同时能把最短路径延迟压到最低。

---

## 6. 策略版本状态机

```mermaid
stateDiagram-v2
    [*] --> draft: POST /versions（校验 spec，版本号=next_version++）
    draft --> draft: PUT（仅草稿；expected_revision 乐观锁）
    draft --> active: publish mode=active（旧 active → archived）
    draft --> shadow: publish mode=shadow（要求已有 active；旧 shadow → archived）
    draft --> [*]: DELETE（仅草稿）
    shadow --> active: promote-shadow（旧 active → archived）
    active --> archived: 新 active 发布 / 提升影子 / 回滚
    archived --> active: rollback（仅 archived 目标；当前 active → archived）
    archived --> archived: 被新的 active 替换
```

不变量与实现要点：

- `policies.active_version / shadow_version` 是指针，真实状态在 `ruleset_versions.status`；两者在同一事务内更新，部分唯一索引 `idx_versions_one_active`、`idx_versions_one_shadow` 在数据库层兜底「至多一个」。
- 发布前**再次完整校验** `spec_json`（防止绕过创建接口的脏数据）并重新计算指纹。
- `promote_shadow` 不要求「立即变为 active 的版本」重新校验（它已通过发布校验）。
- `rollback(target)` 只接受 `archived` 版本；把当前 active 归档、目标激活，并移动 active 指针。回滚到一个正在 shadow 或 draft 的版本会被 409 拒绝。
- 草稿更新支持 `expected_revision`：读 → 改 → 写之间若被他人更新，revision 不匹配返回 409，避免覆盖别人的修改；非 draft 状态任何修改都 409。
- 删除草稿不会回退 `next_version`：版本号只增不减，防止历史审计与回放中的「v2」指向不同语义。
- `diff_versions(db, v1, v2)` 输出描述、阈值、指标增删改、规则增删改、顺序变化，以及 `same_fingerprint`——语义未变的重新保存能被一眼识别。

---

## 7. 回放仿真（Replay）

目标：在不影响线上流量的前提下回答「如果把候选版本放到过去 N 条真实决策上，会发生什么」。

```mermaid
flowchart LR
    A["取最近 N 条该策略历史决策<br/>(1..1000, 默认 200)"] --> B["逐条取 risk_events.id 作为 cutoff_id"]
    B --> C["以该决策 occurred_at 为 as_of"]
    C --> D["名单 as-of 命中 + 指标 SQL(id < cutoff_id) + new_device"]
    D --> E["按候选规则集求值 → 候选 action/score/reasons"]
    E --> F["与历史真实 action 对比：升级/降级/不变"]
    F --> G["汇总迁移矩阵、by_transition、平均分差、新增原因码、样本(≤30)"]
    G --> H["simulations 落库 + 审计 simulation.run"]
```

**基线选择**：基线是每条历史决策**当时真实返回的 `action`**，而不是「用策略当前 active 版本重算的结果」。这样即使策略在历史区间内换过版本，仿真衡量的仍然是「候选版本相对当时线上决策的变化」。

**as-of 的关键细节**：

- 角色字段直接用历史决策的 `subject_json / amount / currency / channel`（即当时规范化后的输入）；
- 名单命中用历史 `occurred_at` 重算，因此历史事件发生后才加入的黑名单不会「穿越」影响回放；
- 指标查询带 `id < cutoff_id`：既排除当前决策自身，也排除在它之后才写入但 `occurred_at` 更早的迟到事件；
- `summary` 包含：`total`、`changed`、`upgraded`、`downgraded`、`change_rate`、`by_transition`（如 `challenge→review`）、`matrix`（历史动作 × 候选动作）、`stored_action_counts`、`candidate_action_counts`、`delta_by_action`、`added_reason_codes`、`avg_score_delta`、`baseline_versions`、`candidate_version` 以及策略当前 active/shadow 指针；
- `samples` 最多保留 30 条变化样本（含事件 ID、用户、原/候选动作、分数、原因码、金额、时间），供人工抽检。

**已知边界**：回放只重算 action/score/reasons，不会创建案件、不会产生审计决策流水以外的副作用；候选版本如果新增了需要新指标的规则，会按当前 `risk_events` 重新聚合，因此要求历史事件字段完整（本系统所有事件都落窄表，满足该前提）。

---

## 8. 案件审核闭环

- `review` 决策在**同一事务**中创建 `cases(id, decision_id UNIQUE, status='open')`，不会出现「有决策无案件」或「有案件无决策」的中间态。
- **认领并发控制**：`UPDATE cases SET assignee=?, claimed_at=?, updated_at=? WHERE id=? AND status='open' AND (assignee IS NULL OR assignee=?)`，受影响行数为 0 时区分「不存在 404」「已结案 409」「已被他人认领 409」。同一审核员重复认领幂等返回 200。
- **结案**：只允许 `open` 案件；`resolution ∈ {confirmed_fraud, false_positive}`；未认领时结案自动认领；已认领且操作者不是认领人时 409（防止跨人覆盖）。已结案再结案 409。
- **拉黑反哺**：`resolve_case(..., blacklist=[...])` 在结案同一事务内，按决策主体读取对应实体（user/device/ip/card）写入黑名单，`source='case'`、`case_id` 关联；已存在（含重复实体或已被手工拉黑）计入 `blacklist_skipped`；主体缺少该实体（如登录事件无 card）也跳过；`false_positive` 传 `blacklist` 直接 422，避免误操作把正常用户拉黑。
- 结案后写入 `blacklist_added / blacklist_skipped` 返回体与 `case.resolved` 审计详情。

---

## 9. 横切能力

### 9.1 幂等

- `event_id` 是决策的天然幂等键：库内 `UNIQUE`，重复提交且请求体哈希一致时返回首次决策、`replayed=true`、HTTP 200；
- `Idempotency-Key` 头（决策接口与其余写接口通用）：`idempotency(key, method, path, request_hash, status, response_json)` 缓存首次响应；同键异体 409；
- 幂等记录与业务写入**不在同一事务**（通用封装在业务函数返回后单独存储），极端崩溃窗口下可能重复执行一次——因此业务层自身仍需靠唯一索引/条件更新保持幂等（如 `event_id UNIQUE`、`cases.decision_id UNIQUE`、名单部分唯一索引、草稿乐观锁），通用幂等键只是减少重复副作用的优化层。

### 9.2 并发控制

| 场景 | 机制 |
| --- | --- |
| 并发写同一 SQLite 库 | 线程局部连接 + WAL + 进程级 RLock + `BEGIN IMMEDIATE`，写事务串行化 |
| 并发提交同一 `event_id` | 唯一索引 + 单写事务内先查后插（测试/fault_check 验证 24 并发仅 1 条落库，其余重放） |
| 并发抢单 | 条件 UPDATE + 受影响行数判断 |
| 并发发布 / 提升影子 / 回滚 | 单事务 + 部分唯一索引兜底，冲突返回领域错误 |
| 并发修改草稿 | `expected_revision` 乐观锁 → 409 |
| 重复加入名单 | 部分唯一索引 `(list_type, entity_type, entity_value) WHERE revoked_at IS NULL` |
| 并发刷接口 | 每 key 独立令牌桶（线程安全） |

### 9.3 审计哈希链

```
payload = canonical_json({ts: round(ts,6), actor, action, object_type, object_id,
                          detail: json.loads(detail), prev_hash})
hash    = sha256(payload)         prev_hash 初始为 "genesis"
```

- 记录的动作：`key.created / key.revoked / policy.created / version.created / version.updated / version.deleted / version.published / shadow.promoted / policy.rolled_back / list.added / list.revoked / lists.expired / case.claimed / case.resolved / simulation.run / decision.*` 等。
- `verify` 从 `seq` 最小行开始，用**落库后的 `ts` 值** `round(ts, 6)` 重算，避免浮点格式化差异造成误报；`prev_hash` 与 `hash` 任一不匹配即返回 `{ok:false, broken_at: seq, checked: seq}`。
- 审计写入与业务写入处于同一个数据库连接/事务（`append_audit` 使用 `db.write()` 可重入事务），不会出现业务成功但审计丢失。

### 9.4 鉴权、限流与请求体上限

- Key 格式 `sk_<8hex>.<secret>`；库中仅存 `prefix`（用于定位）与 `digest = sha256(token)`；校验使用 `hmac.compare_digest`；吊销后立即失效。
- 作用域集合：`read / decide / policies:write / lists:write / cases:write / simulate / audit:read / metrics:read / admin / *`；`admin` 或 `*` 拥有全部权限。
- 令牌桶：容量 `AUSPEX_RATE_CAPACITY`（默认 1200），每秒回填 `AUSPEX_RATE_REFILL`（默认 600），按 `key_id` 独立；拒绝时返回 429、`Retry-After: 1` 与 `{error: "rate_limited"}`，并计入 `auspex_http_rate_limited_total`。
- 请求体上限中间件按 `Content-Length` / 实际读取字节限制 `AUSPEX_MAX_BODY_BYTES`（默认 1MiB），超限 413；同时记录 HTTP 请求数与耗时。

### 9.5 可观测性

- `/healthz` 公开，探活数据库与后台线程；
- `/metrics` 需 `metrics:read`，输出 Prometheus 文本（gauge 来自 DB 实时聚合，counter/histogram 来自进程内 `MetricRegistry`）；
- 每条决策落库 `latency_ms`（服务层耗时），`/api/overview` 提供 P50/P95 与影子分歧率；
- 进程内指标在重启后归零，持久事实（决策、案件、事件、审计）来自数据库聚合，保证重启后 gauge 仍准确。

---

## 10. 取舍与反模式记录

1. **为什么不用 ORM？** 滑窗聚合与部分唯一索引需要精确控制 SQL；裸 SQL + 显式事务边界让性能路径与锁范围一目了然。代价是 schema 变更需手写迁移（当前只有一个 `SCHEMA` 常量）。
2. **为什么 `risk_events` 不随 `decisions` 一起删改？** 事件是审计与指标的事实来源；系统不提供删除决策接口，回放与指标都依赖事件不可变。
3. **为什么把规则显式 `action` 限定为 challenge/review/reject？** `allow` 若由规则显式给出，会与「分数阈值」和「最严格者胜」产生歧义；放行应由低分自然得到。
4. **为什么影子不参与建案？** 影子只是离线评估，若影子命中 review 也建案会污染人工队列。
5. **为什么结案拉黑只允许 `confirmed_fraud`？** `false_positive` 意味着原始判定是误报，若仍允许拉黑容易把正常用户加入黑名单；接口层直接 422。
6. **为什么 `revoked_at` 写 `expires_at` 而不是 `now`？** 这样历史查询（`revoked_at > as_of`）能还原「在 as_of 时刻它仍有效、直到 expires_at 才过期」的事实，与回放 as-of 语义一致。
7. **为什么回放样本上限 30 条？** 仿真用于决策判断而非导出明细；全量明细可由历史决策流水按需查询，避免 `simulations.samples_json` 无界膨胀。
8. **为什么单进程后台线程而不是 Celery/APScheduler？** 巡检只是把过期名单标撤销的轻量周期任务，单线程 + 可配置间隔足够，且和写事务共享同一套锁；引入外部调度器会让「零外部依赖可运行」失效。生产多实例时应改为租约选主或独立任务服务。

---

## 11. 验证策略

- **规则层**（70 用例）：校验矩阵（未知键、类型、阈值、深度、节点数、保留原因码、候选值上限）、操作符与类型、组合条件、分数封顶、动作合并、指纹稳定性与敏感性。
- **策略层**：版本状态机全路径、并发/重复发布、影子发布需 active、提升与回滚、diff、草稿乐观锁、版本号不复用。
- **指标层**：窗口左开右闭边界、事件时间 as-of、`distinct` 排除空值、`event_type`/`actions` 过滤、缺实体返回 0、`new_device`、`cutoff_id` 切断。
- **决策层**（35 用例）：事件校验与未知字段、时钟偏移/迟到、黑/白/灰名单优先级、短路、幂等重放与冲突、影子分歧、建案、并发同事件与串行可见性。
- **名单 / 案件 / 回放 / 安全**：TTL 与自动清理、并发认领与结案拉黑、回放迟到事件 cutoff 与名单 as-of、Key 摘要与作用域、令牌桶、审计链篡改定位。
- **API 层**：端到端状态码、错误体、权限、筛选与分页；`test_seed.py` 验证种子数据满足业务不变量（动作分布、案件闭环、仿真产物、审计链完整）。
- **脚本级**：`scenarios.py` 48 项黑盒 HTTP 断言；`fault_check.py` 20 项隔离实例的限流/上限/并发/巡检/篡改演练；`bench.py` 输出吞吐与分位延迟。

> 压测结论：单进程 GIL 与 SQLite 单写者决定了并发 >1 时吞吐回落、延迟上升；该结果被如实记录在 README，不作为线性扩展的证明。若需要横向扩展，扩展点已在第 2 节与 README 第 11 节列出：规则求值无状态化、指标预聚合、存储迁移 PostgreSQL、令牌桶迁移 Redis、后台巡检租约化。
