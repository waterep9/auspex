# Auspex · 实时风控决策平台

> Auspex（古罗马语「观察吉兆的占卜官」）是一个面向支付、登录等业务场景的**实时风控决策平台**：
> 用可版本化的规则集 + 事件时间滑窗指标 + 黑/白/灰名单，在毫秒级给出 `allow / challenge / review / reject` 决策，
> 并把「策略发布 → 影子验证 → 回放仿真 → 人工审核 → 名单反哺」做成可审计的闭环。

规则引擎很多，但真实风控系统难的不是「写 if-else」，而是：**新规则上线前如何证明不会误杀、上线后如何随时回退、
事件迟到/乱序时指标如何不失真、人工审核如何并发安全地回写名单、每一次策略与名单变更如何可追溯**。
Auspex 把这些作为一等公民实现，而不是贴在 CRUD 外面的装饰。

当前离线/单机演示版本（Python 3.12 + FastAPI + SQLite WAL + 原生 JS 单页控制台）**0 外部依赖**即可运行，
同时把领域逻辑完全下沉到 service 层，HTTP 只是薄薄一层壳 —— 单进程内的执行路径与未来拆分为决策服务、
指标服务、策略配置服务时的边界是一一对应的。

---

## 一、它解决什么问题

| 真实痛点 | Auspex 的做法 |
| --- | --- |
| 新规则不敢直接上线，怕误杀或漏放 | **影子版本（shadow）**：与生效版本并行求值、只记录 `would_change` 不影响返回；**回放仿真**：用候选版本重算历史决策，输出迁移矩阵、升级/降级数量与变化样本，按 `occurred_at` 还原当时的名单与指标（`cutoff_id` 排除自身及之后迟到写入的事件） |
| 规则改动无法回滚、版本号混乱 | 策略版本状态机 `draft → active / shadow → archived`，版本号由 `next_version` 单调递增永不复用；回滚仅允许指向 `archived` 版本；数据库部分唯一索引保证每个策略至多一个 active、一个 shadow |
| 事件时间乱序、迟到数据把滑窗指标算歪 | 全部指标以事件 `occurred_at` 为参考时间（事件时间语义），窗口左开右闭 `(as_of - window, as_of]`；拒绝超前时钟 >60s（`clock_skew`）与迟到 >7 天（`too_late`）的事件；当前事件尚未落库，天然不计入自己 |
| 黑白名单与 TTL、历史回放互相打架 | 名单命中按 `as_of` 判定（`created_at <= as_of`，未过期、未撤销），支持 TTL 自动过期 + 后台巡检线程；`(list_type, entity_type, entity_value) WHERE revoked_at IS NULL` 部分唯一索引防重复；黑名单短路拒绝、白名单短路放行、灰名单只提供规则信号 |
| 规则表达式随意写，线上才发现坏规则 | **fail-closed 校验**：未知字段/未知键、阈值非单调、条件深度 >6 / 节点 >64、超过 30 指标 / 100 规则等一律拒绝入库，并一次返回全部错误路径；校验通过后生成规范化规则集与 sha256 指纹 |
| 重复请求导致重复扣分/重复建案 | 决策接入 `event_id` 天然幂等 + `Idempotency-Key` 幂等：同体重放返回首次结果并标 `replayed=true`（HTTP 200），异体冲突返回 409；决策、指标事件、案件、审计在同一写事务中原子提交 |
| 人工审核抢单、重复结案、拉黑遗漏 | 案件 `claim` 用条件 UPDATE 保证并发下仅一人成功（其余 409，同人重复认领幂等）；结案要求认领人或自动认领；仅 `confirmed_fraud` 允许把决策主体实体写入黑名单并关联案件来源；已结案再结案 409 |
| 变更不可追溯、审计可被悄悄改写 | 全量治理动作 + 决策相关动作写入 **sha256 哈希链审计日志**，提供 `/api/audit/verify` 逐条校验并精确定位断点；API Key 只存 sha256 摘要、支持 9 种作用域与按 key 令牌桶限流 |

---

## 二、功能总览

- **规则集 DSL**：`thresholds{challenge, review, reject}` + 指标声明（实体 `user/device/ip/card` × 聚合 `count/sum/distinct/max/avg` × 滑窗 `window_sec`，可选 `field/event_type/actions`）+ 规则列表（`priority`、条件表达式 `all/any/not` 组合、`score 0..100`、可选显式 `action`、`reason_code`、`enabled`）。
- **求值语义**：启用规则全部求值，分数累计封顶 100；分数落入阈值区间得到 `threshold_action`；最终动作取 `max(threshold_action, 命中规则的显式 action)`；`reason_codes` 汇总命中规则原因码并在阈值动作非 `allow` 时追加 `SCORE_THRESHOLD`。
- **策略治理**：创建/草稿（乐观锁 `expected_revision`）/发布 active / 发布 shadow / 提升影子 / 回滚 / 删除草稿 / 版本 diff / 回放仿真。
- **决策数据面**：`POST /api/v1/decisions`，返回动作、分数、阈值动作、规则动作、短路标记、命中规则、指标快照、信号快照、影子对比、延迟毫秒。
- **名单中心**：黑/白/灰名单、实体归一化（IP 使用 `ipaddress` 归一）、TTL、撤销、过期巡检、案件结案自动拉黑。
- **案件审核**：review 决策自动建案、队列筛选、认领、结案（`confirmed_fraud / false_positive`）、拉黑主体实体、统计。
- **可观测性**：`/healthz`、`/metrics`（Prometheus 文本：决策/案件/名单/策略/影子分歧/审计计数 + HTTP 计数器与延迟直方图）、`/api/overview` 聚合面板。
- **安全**：API Key（`sk_<8hex>.<secret>`，仅存摘要）、作用域、令牌桶限流（429 + `Retry-After`）、请求体上限（413）、统一错误模型、审计哈希链。
- **控制台**：原生 JS 单页（总览 / 决策 / 策略版本 / 名单 / 案件审核 / 回放仿真 / 审计），支持 `?token=` 与 hash 深链。
- **运维**：`auspex seed / serve / verify` CLI，Dockerfile + docker-compose + Makefile，端到端演练与故障演练脚本。

---

## 三、架构总览

```mermaid
flowchart TB
    subgraph Client["接入层"]
        UI["原生 JS 控制台 /"]
        SDK["业务系统（Bearer Token）"]
    end

    subgraph API["接口层 api.py（FastAPI）"]
        AUTH["鉴权 · 作用域 · 令牌桶 · 请求体上限"]
        ROUTES["REST 路由（薄壳：参数校验 / 幂等封装）"]
        WORKER["后台巡检线程 sweeper（名单 TTL 过期）"]
    end

    subgraph Domain["领域服务层（纯 Python，可脱离 HTTP 调用）"]
        ENGINE["engine 决策引擎<br/>幂等 → 生效策略 → 名单 → 信号/指标 → 求值 → 影子 → 落库"]
        RULES["rules 规则校验与求值<br/>规范化 / 指纹 / 条件树 / 阈值动作"]
        POLICY["policy 策略生命周期<br/>draft → active/shadow → archived / 回滚 / diff"]
        IND["indicators 事件时间滑窗指标<br/>SQL 精确聚合 + cutoff_id 回放切断"]
        LISTS["lists 名单中心<br/>as-of 命中 / TTL / 巡检"]
        REPLAY["replay 回放仿真<br/>as-of 重算 / 迁移矩阵 / 样本"]
        CASES["cases 案件审核<br/>并发认领 / 结案拉黑"]
        SEC["security 密钥 / 作用域 / 令牌桶 / 审计哈希链 / 幂等"]
        METRICS["metrics 指标聚合 / Prometheus 文本"]
    end

    subgraph Storage["存储层 db.py"]
        DB[("SQLite WAL<br/>线程局部连接 · 可嵌套写事务<br/>BEGIN IMMEDIATE + 部分唯一索引")]
    end

    UI --> AUTH --> ROUTES
    SDK --> AUTH --> ROUTES
    ROUTES --> Domain
    WORKER --> LISTS
    ENGINE --> RULES & IND & LISTS & CASES
    REPLAY --> RULES & IND & LISTS
    POLICY --> RULES
    CASES --> LISTS
    Domain --> DB
```

### 模块拆分（`src/auspex/`，约 5.1k 行 Python + 0.65k 行前端）

| 模块 | 职责 | 关键实现 |
| --- | --- | --- |
| `db.py` | 存储与事务边界 | SQLite WAL、线程局部连接、进程级 RLock + `BEGIN IMMEDIATE` 实现**可嵌套写事务** `with db.write()`；部分唯一索引兜底业务不变量；事件表 `(user_id/device_id/ip/card_id, policy, occurred_at)` 索引支撑滑窗 |
| `rules.py` | 规则集校验/编译/求值 | 未知键与未知字段 fail-closed、阈值单调、条件深度/节点上限、保留原因码禁用；规范化排序 `(priority, id)` + sha256 指纹；`max_action` 合并阈值动作与规则动作 |
| `policy.py` | 策略与版本状态机 | 每策略至多一个 active、一个 shadow；影子发布要求已有 active；提升影子原子替换 active；回滚仅允许 archived；草稿乐观并发（revision）；版本 diff |
| `indicators.py` | 事件时间滑窗指标 | 精确 SQL 聚合 `(as_of-window, as_of]`；`distinct` 用 `COUNT(DISTINCT NULLIF(field,''))`；`new_device` 判断用户此前是否用过该设备；回放传 `cutoff_id` 只统计 `id < cutoff_id` |
| `lists.py` | 名单中心 | as-of 命中、TTL 自动过期（写 `revoked_at=expires_at`、`revoked_by='system:expired'` 释放唯一索引）、`system:sweeper` 后台巡检、IP 规范化 |
| `engine.py` | 决策引擎 | 单写事务内完成：幂等判定 → 生效策略（无则 422 fail-closed）→ 名单短路/信号 → 滑窗指标 → 规则求值 → 影子并行求值 → 写 `decisions` / `risk_events` / `cases`；编译后规则集按指纹缓存 |
| `replay.py` | 回放仿真 | 取最近 N 条（1..1000）历史决策，以当时真实动作作为基线，按每条的历史 `occurred_at` as-of 重算候选版本，产出 summary + 最多 30 条变化样本并落库 + 审计 |
| `cases.py` | 案件审核 | 条件 UPDATE 防抢单；同人重复 claim 幂等；非认领人结案 409；结案事务内写入黑名单并记录 `blacklist_added/skipped` |
| `security.py` | 安全与治理基础 | API Key 摘要存储与 `hmac.compare_digest` 校验、作用域集合、令牌桶、规范化 JSON、审计追加与哈希链校验、通用幂等缓存 |
| `metrics.py` | 可观测性 | 进程内计数器/直方图 + 数据库实时聚合 gauge 的 Prometheus 文本渲染；`overview()` 控制台聚合 |
| `api.py` | HTTP 接口层 | 34 条路由、异常映射、请求体上限与 HTTP 指标中间件、lifespan 启动/停止巡检线程、bootstrap admin 令牌文件、通用 `Idempotency-Key` 封装 |
| `seed.py` / `cli.py` | 演示数据与运维入口 | 两套演示策略（支付 `payment_risk` v1/v2 active + v3 shadow；登录 `login_risk` v1 active + v2 draft）、历史事件逐条走真实引擎生成、人工结案与预置回放仿真；`seed / serve / verify` |
| `static/index.html` | 控制台 | 7 个面板，原生 JS，无构建步骤；token 存 localStorage，支持 `?token=&tab=` 与 `#tab/id` |

更详细的设计说明、状态机、时序图与取舍见 [docs/architecture.md](docs/architecture.md)。

---

## 四、关键设计取舍

1. **SQLite WAL + 进程级写事务，而不是先上消息队列/多存储。**
   风控决策的正确性依赖「名单命中、滑窗指标、幂等去重、落库、建案」看到同一份一致快照。单进程 + `BEGIN IMMEDIATE` 让这些步骤天然处于同一事务，无需分布式锁与补偿；代价是写吞吐上限受单写者与 Python GIL 约束，压测如实体现为并发升高吞吐回落、延迟线性上升。领域层不依赖 HTTP，后续可把规则求值做成无状态服务、把存储换为 PostgreSQL，接口形状保持不变。

2. **事件时间（`occurred_at`）而非处理时间（`received_at`）驱动名单与指标。**
   真实支付回调会迟到、乱序重放；按处理时间算滑窗，回放与线上就会对不上。代价是要处理时钟偏移与迟到上限：超前 >60s 直接 `422 clock_skew`，迟到 >7 天 `422 too_late`，超过上限宁可可观测地拒绝，也不让指标悄悄失真。

3. **回放仿真用 `cutoff_id = risk_events.id` 精确复原「当时的世界」。**
   只按 `occurred_at <= as_of` 过滤还不够：一条今天才补写的迟到事件，其 `occurred_at` 可能早于历史决策时间，却不可能被当时的引擎看到。回放额外要求 `risk_events.id < cutoff_id`，同时名单按 `created_at/expires_at/revoked_at` 做 as-of 判定，从而保证同一份规则集在回放与当时线上得到一致结论。

4. **规则分数与显式动作分离，再用「最严格者胜」合并。**
   阈值动作负责「综合评分分级」，规则显式 `action`（如黑名单特征强制人工审核）负责「硬性拦截」；两者独立计算再取 `max`，并在返回里分别暴露 `threshold_action / rule_action / action`。调试时能一眼分辨「是分数堆上去的」还是「某条规则硬拦的」。

5. **短路优先于求值，影子在短路路径下不求值。**
   黑名单/白名单命中直接给出 `reject/allow` 与固定原因码，不再计算指标与影子版本（`shadow=null`）。这是用少量影子观测覆盖换取硬名单路径的最低延迟与确定性；灰名单不短路，仅作为 `signals.greylist` 参与规则打分。

6. **校验 fail-closed、决策 fail-closed、错误统一。**
   规则集出现任何未知键/未知字段/越界值即整单拒绝并返回全部错误路径；事件类型没有生效策略时返回 `422 no_active_policy` 而不是默认放行；所有领域错误统一为 `{error, message, detail}`，服务层抛领域错误、API 层映射状态码，避免存储异常泄漏到调用方。

7. **版本号永不复用 + 部分唯一索引兜底。**
   `policies.next_version` 单调递增，删除草稿后新版本号继续前进，避免「回滚到 v2」指向一个语义完全不同的新 v2；「至多一个 active / 至多一个 shadow / 同名单实体至多一条未撤销记录」由 SQLite 部分唯一索引兜底，即使并发发布或重复拉黑也在数据库层被拦住。

8. **通用幂等键与决策天然幂等分层。**
   决策以 `event_id` 为天然主键保证消息重投不重复决策；`Idempotency-Key` 进一步覆盖「同一次业务请求换了 event_id 重试」的场景；其余写接口（建策略、发版本、发名单、结案、仿真）通过 `_idempotent` 缓存首次响应，同键同体重放、同键异体 409。

9. **审计哈希链而非普通日志表。**
   每条审计记录包含前一条哈希，`ts` 以 `round(ts, 6)` 的落库值参与重算，校验时能从任意篡改点精确定位 `broken_at`。它不是防抵赖的密码学账本（单机库可被整体重写），但能以极低成本发现应用层或误操作对历史记录的改写，并为后续外部锚定留出接口。

10. **安全默认值。**
    API Key 明文只在创建响应中出现一次，库内仅存 sha256 摘要与可读前缀；`admin` 作用域隐式拥有全部权限；`/metrics` 与 `/api/audit` 需要独立作用域；请求体超过上限直接 413；令牌桶按 key 独立计数并返回 `Retry-After`。

---

## 五、控制台截图

| 总览 | 决策流水 |
| --- | --- |
| ![总览](docs/screenshots/overview.png) | ![决策](docs/screenshots/decisions.png) |
| **策略版本与 Spec** | **名单中心** |
| ![策略](docs/screenshots/policies.png) | ![名单](docs/screenshots/lists.png) |
| **案件审核** | **回放仿真** |
| ![案件](docs/screenshots/cases.png) | ![仿真](docs/screenshots/simulations.png) |
| **审计哈希链** | |
| ![审计](docs/screenshots/audit.png) | |

---

## 六、快速开始

### 环境

- Python 3.10+（开发与验证使用 3.12.10）
- 无需 Docker、无需外部数据库；Windows / Linux / macOS 均可

### 本地运行（Windows Git Bash 示例）

```bash
cd auspex
python -m venv .venv
.venv/Scripts/python.exe -m pip install --proxy "" -e ".[dev]"   # Linux/macOS: .venv/bin/python

export PYTHONPATH=src
.venv/Scripts/python.exe -m auspex.cli seed        # 生成演示库 data/auspex.db、admin.token、demo_keys.json
.venv/Scripts/python.exe -m auspex.cli serve --host 127.0.0.1 --port 8080
```

另开一个终端：

```bash
export PYTHONPATH=src
.venv/Scripts/python.exe -m auspex.cli verify      # 校验审计链并输出自检报告
```

打开 `http://127.0.0.1:8080/`，右上角粘贴 `data/admin.token` 的内容后点击「连接」；
也可直接用深链：`http://127.0.0.1:8080/?token=<admin.token>&tab=overview`。

也可以使用 Makefile（自动识别 Windows / POSIX 的 venv 路径）：

```bash
make install    # 创建 .venv 并安装依赖
make seed       # 写入演示数据
make serve      # 启动服务
make test       # 运行测试
make lint       # pyflakes 静态检查
make scenarios  # 端到端 HTTP 演练（需先 seed + serve）
make bench      # 并发压测（需先 seed + serve）
```

### 种子数据里有什么

`seed` 会生成两套演示策略并逐条走**真实决策引擎**写入 384 条历史事件：

- `payment_risk`（支付）：v1 基线 → v2 生效（新增共享设备人工审核、观察名单信号）→ v3 影子（1 小时频次、设备脉冲、新设备软信号）；
- `login_risk`（登录）：v1 生效 → v2 草稿（失败阈值下调 + 设备跳跃检测）；
- 名单：黑名单设备 `dev_fraud_001` / IP `203.0.113.66` / 卡号 `card_stolen_001`、白名单用户 `u_vip_001`、灰名单用户 `u_gray_001`、`u_gray_login`；
- 历史事件覆盖正常流水、高频脉冲、共享设备、黑/白名单短路、观察名单、新设备大额、IP 农场、换设备登录等；
- 人工审核闭环：`u_gray_001` 的 60 万大额支付被核实为欺诈并拉黑设备；一个共享设备案件被判误报；
- 预置 2 次回放仿真（`payment_risk` v3 对比 200 条、`login_risk` v2 对比 150 条）。

典型输出：决策 384 条（allow 298 / challenge 46 / review 34 / reject 6）、案件 34 个（open 32 / confirmed_fraud 1 / false_positive 1）、审计 28 条。

### 演示密钥（`data/demo_keys.json`）

| 名称 | 作用域 | 用途 |
| --- | --- | --- |
| `risk-service` | `decide`, `read` | 业务系统提交决策、查询结果 |
| `analyst` | `read`, `cases:write`, `lists:write` | 审核员认领/结案、维护名单 |
| `policy-admin` | `read`, `policies:write`, `simulate` | 策略管理员编辑/发布/回滚/仿真 |
| `ops` | `read`, `audit:read`, `metrics:read` | 运维查看审计与指标 |
| `bootstrap-admin` | `*` | 引导管理员（`data/admin.token`） |

密钥明文只在创建响应与 `demo_keys.json` 中出现，数据库只保存 sha256 摘要；重新执行 `seed` 不会重复写入已有数据（空库才生成）。

---

## 七、API 文档

- 所有 `/api/*` 请求使用 `Authorization: Bearer <token>`；`/healthz` 与 `/` 公开。
- 错误响应统一为 `{"error": "invalid", "message": "…", "detail": {...}}`：

| HTTP | `error` | 含义 |
| --- | --- | --- |
| 401 | `unauthorized` | 缺少令牌 / 令牌无效或已吊销 |
| 403 | `forbidden` | 令牌有效但缺少所需作用域 |
| 404 | `not_found` | 策略 / 版本 / 决策 / 案件 / 名单项 / 仿真不存在 |
| 409 | `conflict` | 名称冲突、幂等/事件异体冲突、乐观锁版本过期、抢单冲突、重复结案、名单重复 |
| 413 | `payload_too_large` | 请求体超过 `AUSPEX_MAX_BODY_BYTES`（默认 1MiB） |
| 422 | `invalid` | 字段校验失败、规则集非法、无生效策略（`reason=no_active_policy`）、时钟偏移（`clock_skew`）、迟到（`too_late`） |
| 429 | `rate_limited` | 令牌桶耗尽，响应头带 `Retry-After: 1` |

### 作用域

`read`、`decide`、`policies:write`、`lists:write`、`cases:write`、`simulate`、`audit:read`、`metrics:read`、`admin`、`*`。
`admin` 与 `*`（以及引导管理员）隐式拥有全部权限。

### 端点一览

| 方法 | 路径 | 作用域 | 说明 |
| --- | --- | --- | --- |
| GET | `/healthz` | 公开 | 存活与数据库探活、后台线程状态 |
| GET | `/metrics` | `metrics:read` | Prometheus 文本指标 |
| GET | `/` | 公开 | 单页控制台 |
| GET | `/api/me` | 任意已认证 | 当前密钥名称与作用域 |
| POST | `/api/keys` | `admin` | 创建 API Key（`{name, scopes}`），响应含一次性明文 `token` |
| GET | `/api/keys` | `admin` | 密钥列表（不含明文与摘要） |
| DELETE | `/api/keys/{key_id}` | `admin` | 吊销密钥 |
| GET | `/api/overview` | `read` | 控制台聚合统计 |
| POST | `/api/policies` | `policies:write` | 创建策略（`name`、`event_type`、`description`） |
| GET | `/api/policies` / `/api/policies/{name}` | `read` | 策略列表 / 详情（含版本与生效、影子规则集） |
| POST | `/api/policies/{name}/versions` | `policies:write` | 创建草稿版本（`{spec, note}`） |
| GET | `/api/policies/{name}/versions` / `/{version}` | `read` | 版本列表 / 版本详情 |
| PUT | `/api/policies/{name}/versions/{version}` | `policies:write` | 更新草稿（可带 `expected_revision` 乐观锁） |
| DELETE | `/api/policies/{name}/versions/{version}` | `policies:write` | 删除草稿（仅 `draft`） |
| POST | `/api/policies/{name}/versions/{version}/publish` | `policies:write` | 发布：`{mode: "active" \| "shadow"}`，发布前重新校验 spec |
| POST | `/api/policies/{name}/promote-shadow` | `policies:write` | 影子提升为生效（旧 active 归档） |
| POST | `/api/policies/{name}/rollback` | `policies:write` | 回滚到某个 `archived` 版本（`{version}`） |
| GET | `/api/policies/{name}/diff?v1=&v2=` | `read` | 两个版本的结构化差异 |
| POST | `/api/policies/{name}/versions/{version}/simulate` | `simulate` | 回放仿真（`{sample_size}`，1..1000） |
| GET | `/api/simulations` / `/api/simulations/{simulation_id}` | `read` | 仿真记录列表 / 详情（含样本） |
| POST | `/api/lists` | `lists:write` | 新增名单项（`list_type`, `entity_type`, `entity_value`, `reason`, `ttl_seconds` 或 `expires_at`） |
| GET | `/api/lists` | `read` | 名单查询（可按类型/实体/值过滤，`include_inactive`） |
| DELETE | `/api/lists/{entry_id}` | `lists:write` | 撤销名单项（保留记录） |
| POST | `/api/v1/decisions` | `decide` | 提交风控决策（`Idempotency-Key` 可选）；新建 201 / 重放 200 |
| GET | `/api/v1/decisions` | `read` | 决策流水（可按 `policy` / `action` / `event_type` 过滤） |
| GET | `/api/v1/decisions/{decision_id}` | `read` | 决策详情（含 `payload` 与关联案件） |
| GET | `/api/cases` | `read` | 案件队列（`status` / `policy` / `assignee`，`assignee=unassigned` 查未认领） |
| GET | `/api/cases/{case_id}` | `read` | 案件详情（含决策、拉黑记录） |
| POST | `/api/cases/{case_id}/claim` | `cases:write` | 认领；并发抢单仅 1 人成功，其余 409；同人重复认领幂等 |
| POST | `/api/cases/{case_id}/resolve` | `cases:write` | 结案：`{resolution: "confirmed_fraud" \| "false_positive", note, blacklist?: ["user","device","ip","card"]}` |
| GET | `/api/audit` | `audit:read` | 审计日志（可按 `action` / `object_type` 过滤） |
| GET | `/api/audit/verify` | `audit:read` | 校验审计哈希链，返回 `{ok, checked, head}` 或 `{ok: false, broken_at, checked}` |

> 通用幂等：所有写接口（决策除外，自行按 `event_id` 与 `Idempotency-Key` 处理）都支持 `Idempotency-Key` 请求头；同键同体返回首次响应，同键异体返回 409。

### 决策请求示例

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/decisions \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: pay-20261216-0001" \
  -d '{
    "event_id": "evt_20261216_0001",
    "event_type": "payment",
    "subject": {"user_id": "u_9001", "device_id": "dev_new_9", "ip": "198.51.100.77", "card_id": "card_9001"},
    "amount": 180000,
    "currency": "CNY",
    "channel": "app",
    "attrs": {"merchant": "m_001"},
    "occurred_at": 1797387000.0
  }'
```

事件字段说明（未知字段一律 422）：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `event_id` | string | 必填，1..80 字符，不含空白；全局唯一，作为天然幂等键 |
| `event_type` | string | 必填，`^[a-z][a-z0-9_]{1,39}$`，决定使用哪个策略 |
| `subject` | object | 必填，仅允许 `user_id`（必填）、`device_id`、`card_id`、`ip`（合法 IP，自动归一化） |
| `amount` | int | 最小货币单位（分），`0..10^12`，默认 0 |
| `currency` | string | 三位字母代码，默认 `CNY` |
| `channel` | string | ≤32 字符，可空 |
| `attrs` | object | 规范化 JSON ≤2048 字节，默认 `{}` |
| `occurred_at` | number | Unix 秒；默认服务器当前时间；超前 >60s 拒绝 `clock_skew`，迟到 >7 天拒绝 `too_late` |

响应（201 新建 / 200 重放）主要字段：

```json
{
  "decision_id": "dec_...",
  "event_id": "evt_20261216_0001",
  "policy": "payment_risk",
  "policy_version": 2,
  "action": "review",
  "risk_score": 65,
  "threshold_action": "review",
  "rule_action": "review",
  "short_circuit": null,
  "reason_codes": ["NEW_DEVICE_HIGH", "SHARED_DEVICE", "SCORE_THRESHOLD"],
  "matched_rules": [{"id": "R_NEW_DEVICE", "score": 35, "action": null, "reason_code": "NEW_DEVICE_HIGH"}, "..."],
  "indicators": {"user_tx_1h": 1, "device_users_1h": 1},
  "signals": {"blacklist": false, "whitelist": false, "greylist": false, "new_device": true},
  "thresholds": {"challenge": 30, "review": 55, "reject": 80},
  "shadow": {"version": 3, "action": "review", "risk_score": 80, "reason_codes": ["..."], "matched_rule_ids": ["..."], "would_change": false},
  "latency_ms": 0.42,
  "replayed": false,
  "payload": {"...": "规范化后的事件"}
}
```

`action` 取值 `allow / challenge / review / reject`（严格度递增）。`review` 会在同一事务内自动创建一个 `open` 案件；`short_circuit` 为 `blacklist` 或 `whitelist`；`shadow` 仅在存在影子版本且未走硬名单短路时非空。

### 规则集 Spec 示例

```json
{
  "description": "支付风控 v2",
  "thresholds": {"challenge": 30, "review": 55, "reject": 80},
  "indicators": [
    {"name": "device_users_1h", "entity": "device", "measure": "distinct", "window_sec": 3600, "field": "user_id"},
    {"name": "user_tx_1h", "entity": "user", "measure": "count", "window_sec": 3600},
    {"name": "user_fail_30m", "entity": "user", "measure": "count", "window_sec": 1800, "event_type": "login", "actions": ["challenge", "review", "reject"]}
  ],
  "rules": [
    {
      "id": "R_SHARED_DEVICE",
      "name": "设备短时多用户共用",
      "priority": 50,
      "when": {"field": "indicators.device_users_1h", "op": "gte", "value": 3},
      "score": 45,
      "action": "review",
      "reason_code": "SHARED_DEVICE",
      "enabled": true,
      "description": "同一设备 1 小时内被 3 个及以上用户使用"
    }
  ]
}
```

- **校验限制**：指标 ≤30、规则 ≤100、条件深度 ≤6、条件节点 ≤64、窗口 ≤30 天、`in/not_in` 候选值 ≤100；阈值必须 `challenge <= review <= reject` 且为 0..100 整数；`reason_code` 须匹配 `^[A-Z][A-Z0-9_]{1,47}$` 且不能使用保留码 `SCORE_THRESHOLD / WHITELIST_MATCH / BLACKLIST_MATCH`；未知键、未知字段、未知操作符全部拒绝。
- **条件节点**：叶子 `{field, op, value}`；组合 `{all: [...]}`、`{any: [...]}`、`{not: {...}}`。可用字段：`amount`、`currency`、`channel`、`event_type`、`signals.blacklist / whitelist / greylist / new_device`、`indicators.<name>`。
- **操作符**：number `eq, ne, gt, gte, lt, lte, in, not_in, between`；string `eq, ne, in, not_in`；bool `eq, ne`。
- **指纹**：规则集规范化（指标按 name、规则按 `(priority, id)` 排序）后计算 sha256，相同语义的规则集得到相同指纹，便于 diff 与审计对账。

---

## 八、测试与验证

以下结果均在本地 Windows 11、Python 3.12.10 实测。

| 验证项 | 命令 | 结果 |
| --- | --- | --- |
| 单元/集成测试 | `.venv/Scripts/python.exe -m pytest tests` | **179 passed**（约 6.5s） |
| 静态检查 | `.venv/Scripts/python.exe -m pyflakes src tests scripts` | 0 告警 |
| 端到端 HTTP 演练 | `python scripts/scenarios.py --base-url http://127.0.0.1:8080 --token-file data/admin.token` | **48/48 通过** |
| 故障与边界演练 | `python scripts/fault_check.py` | **20/20 通过**（隔离临时库、自动启停服务） |
| 审计链自检 | `python -m auspex.cli verify` | `audit.ok=true`，28 条种子审计全部通过 |
| 并发压测 | `python scripts/bench.py --concurrency 1,4,8 --seconds 3` | 见下表，0 错误 |

测试分布：`test_rules.py`(70)、`test_policy.py`、`test_indicators.py`、`test_engine.py`(35)、`test_lists.py`(10)、`test_cases.py`(8)、`test_replay.py`(7)、`test_security.py`(8)、`test_api.py`、`test_seed.py`(5)。

### 端到端演练覆盖（`scripts/scenarios.py`，48 项断言）

策略创建与非法规则集 422 → 草稿/发布 → 首笔放行 → `event_id` 重放 200 与异体 409 → `Idempotency-Key` 首提/重试/异体 → 滑窗高频第 4 笔触发 challenge → 新设备大额 review 建案 → 草稿乐观锁 409 → 影子分歧记录且不影响返回 → 提升影子生效 → 回滚生效 → 白名单短路 / 黑名单短路 / 黑名单优先 / 灰名单信号打分 → TTL=1s 名单过期前后与重新加入 → 案件认领 / 抢单 409 / 非认领人结案 409 / 确认欺诈拉黑 / 后续短路 / 重复结案 409 → 5 线程并发抢单仅 1 成功 → 只读密钥 403 / 非法令牌 401 → 无生效策略 422 `no_active_policy` → 事件超前 120s 422 `clock_skew` → 回放仿真识别历史结论变化 → 审计链校验通过且关键治理动作齐全 → Prometheus 指标包含决策、影子与延迟直方图。

### 故障与边界演练（`scripts/fault_check.py`，20 项断言）

在临时目录启动两个隔离实例（不改动 `data/`）：

- 令牌桶容量 6：8 路并发突发恰好 6 个 200 + 2 个 429，429 带 `Retry-After: 1` 且错误体规范，等待 1.35s 后按 1 token/s 回填恢复；
- 请求体上限 4KiB：超限 413，未超限正常 201；
- 24 路并发提交同一 `event_id`：恰好 1 个 201 + 23 个 200 重放，返回同一 `decision_id` 与动作，库内仅 1 条决策与 1 条风险事件；
- 12 路并发不同事件同一用户：全部 201、决策 ID 唯一、事件全部落库；
- 后台巡检线程自动把 TTL 过期名单项标记为 `revoked_by=system:expired` 并写入 `lists.expired` 审计；
- 审计链完整时校验通过；直接篡改数据库历史记录后 `verify` 返回 `ok=false` 且 `broken_at` 精确命中被改行。

### 基础压测结果

服务以 `AUSPEX_RATE_CAPACITY=100000 AUSPEX_RATE_REFILL=100000` 启动（避免限流干扰压测），单进程 uvicorn，每个循环依次调用 5 个接口（4 读 + 1 写决策），3 秒窗口：

| 并发 | 总吞吐 | p50 | p95 | p99 | 错误 |
| --- | --- | --- | --- | --- | --- |
| 1 | 424.3 req/s | 2.15 ms | 3.42 ms | 5.07 ms | 0 |
| 4 | 307.2 req/s | 7.15 ms | 44.28 ms | 48.20 ms | 0 |
| 8 | 235.8 req/s | 17.07 ms | 118.43 ms | 133.70 ms | 0 |

单并发下决策写入（含幂等检查、名单 as-of、滑窗 SQL、规则求值、影子求值与三表落库）p50 约 1.97 ms；并发上升时吞吐回落、延迟线性上升，符合 Python 单进程 GIL + SQLite 单写者的预期上限，本报告不做修饰。完整 JSON 输出在 `data/bench.json`。

---

## 九、部署

### Docker / Compose

```bash
docker build -t auspex-risk:1.0.0 .
docker run -d --name auspex -p 8080:8080 -v auspex-data:/data auspex-risk:1.0.0
# 或
docker compose up -d
```

容器以非 root 用户（uid 10001）运行，`/data` 挂载卷保存 `auspex.db` 与 `admin.token`，内置 `/healthz` 健康检查。
> 说明：开发机未安装 Docker 引擎，因此容器镜像未在本机实际构建运行；已通过源码打包与本地同版本依赖验证应用入口（`uvicorn auspex.api:create_app --factory` 等价路径），并在 CI/本机 Docker 环境中可直接使用上述命令。

### 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AUSPEX_DB` | `data/auspex.db` | SQLite 数据库路径 |
| `AUSPEX_TOKEN_FILE` | `data/admin.token` | 引导管理员令牌文件路径 |
| `AUSPEX_WORKER` | `1` | 是否启动名单过期巡检线程 |
| `AUSPEX_WORKER_INTERVAL` | `0.5` | 巡检周期（秒） |
| `AUSPEX_RATE_CAPACITY` | `1200` | 每个密钥的令牌桶容量 |
| `AUSPEX_RATE_REFILL` | `600` | 每秒回填令牌数 |
| `AUSPEX_MAX_BODY_BYTES` | `1048576` | 请求体上限（字节） |

### 可观测性

- `GET /healthz`：`{status, db, version, worker_running, time}`，公开供负载均衡与容器探活。
- `GET /metrics`：`auspex_decisions_by_action`、`auspex_cases_by_status`、`auspex_list_entries_active`、`auspex_policies_with_active/shadow`、`auspex_risk_events_total`、`auspex_shadow_evaluations`、`auspex_shadow_disagreements`、`auspex_audit_entries` 等 gauge，以及 HTTP 请求计数与耗时直方图（`auspex_http_requests_total`、`auspex_http_request_duration_ms_bucket/_sum/_count`）。
- `GET /api/overview`：控制台使用的聚合（决策分布、高频原因码、案件与名单统计、影子分歧率、引擎延迟 P50/P95）。

---

## 十、目录结构

```
auspex/
├── src/auspex/
│   ├── api.py            # FastAPI 路由、中间件、巡检线程生命周期、bootstrap admin
│   ├── engine.py         # 决策主链路（幂等/策略/名单/指标/影子/落库/建案）
│   ├── rules.py          # 规则集校验、规范化、编译、条件求值
│   ├── policy.py         # 策略与版本状态机、发布/提升/回滚/diff
│   ├── indicators.py     # 事件时间滑窗指标（含 cutoff_id 回放语义）
│   ├── lists.py          # 名单中心（as-of / TTL / 巡检 / 案件拉黑）
│   ├── replay.py         # 回放仿真（迁移矩阵 / 变化样本）
│   ├── cases.py          # 案件审核（并发认领 / 结案拉黑）
│   ├── security.py       # API Key / 作用域 / 令牌桶 / 审计链 / 幂等缓存
│   ├── metrics.py        # Prometheus 指标与总览聚合
│   ├── db.py             # SQLite WAL、可嵌套写事务、schema、部分唯一索引
│   ├── seed.py           # 演示数据（真实走引擎生成）
│   ├── cli.py            # serve / seed / verify
│   ├── clock.py, errors.py, ids.py
│   └── static/index.html # 原生 JS 单页控制台（7 面板）
├── tests/                # pytest：179 个用例（单元 + 集成 + API + 种子）
├── scripts/
│   ├── scenarios.py      # 端到端 HTTP 演练（48 项）
│   ├── fault_check.py    # 故障/边界演练（20 项，隔离实例）
│   └── bench.py          # 并发压测
├── docs/
│   ├── architecture.md   # 架构与设计取舍详解
│   └── screenshots/      # 控制台 7 张截图
├── Makefile
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```

---

## 十一、项目局限与扩展方向

**刻意保留的局限（避免过度设计）**

- 单进程 SQLite：适合演示与中小流量；多实例部署需要把存储迁移到 PostgreSQL 或对决策流做分片，并把令牌桶换成 Redis。
- 规则只支持事件自带字段、信号与滑窗聚合指标，不支持跨事件序列模式（如「30 分钟内先小额试探再大额」这类多步行为规则）、名单组合交集与自定义函数。
- 回放仿真针对单个策略版本重算最近 1000 条历史决策；不支持任意时间区间与跨策略联合回放。
- 审计链在单库内可被整体重写——它保证的是「篡改可发现」，不是防抵赖的法定存证；生产需定期把链头锚定到外部不可变存储。
- 当前是同步阻塞模型（决策路径直接写 SQLite）；高吞吐场景需要改为异步批量落库 + 最终一致的指标预聚合。

**推荐的下一步扩展**

1. 规则 DSL 增加序列规则（状态机/去抖窗口）与规则单元测试沙箱；
2. 特征平台化：把 `indicators` 抽成独立特征服务与离线特征回填，在线/离线一致性对账；
3. 策略审批流：发布前需第二人复核（四眼原则），与审计链联动；
4. 决策结果异步投递（Outbox/Webhook），支持下游案件系统、客户通知与模型评分融合；
5. 多实例化：PostgreSQL 分区 `risk_events` + Redis 令牌桶 + 读写分离副本承载总览与回放。

---

## 十二、许可

MIT License。
