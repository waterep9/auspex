"""SQLite 持久层。

几条踩过坑的约束（与同系列项目保持同一套基础设施约定）：

1. **WAL + 逐连接 PRAGMA**：`journal_mode` 是库级设置只设一次；`synchronous` /
   `busy_timeout` 是每连接的，只在初始化连接上设等于没设（会导致每次 commit 都 fsync）。
2. **进程级写锁 + BEGIN IMMEDIATE**：把写事务在进程内串行化，避免 SQLite busy handler
   指数退避造成写 p99 到秒级。风控决策的「读历史指标 → 判定 → 落事件」必须在同一
   写事务里完成，否则并发请求会看到彼此未提交的中间态。
3. **线程局部连接**：FastAPI 同步路由在线程池里执行，连接按线程复用且
   `check_same_thread=False`（后台巡检线程也会用）。
4. **可嵌套写事务**：外层服务调用内层服务（决策判定 → 落事件 → 建案件）时共享最外层事务，
   保证一次决策的副作用原子提交。
"""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any, Iterable, Sequence

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  prefix     TEXT NOT NULL UNIQUE,
  digest     TEXT NOT NULL,
  scopes     TEXT NOT NULL,
  created_at REAL NOT NULL,
  revoked_at REAL
);

CREATE TABLE IF NOT EXISTS policies (
  name           TEXT PRIMARY KEY,
  event_type     TEXT NOT NULL UNIQUE,
  description    TEXT NOT NULL DEFAULT '',
  active_version INTEGER,
  shadow_version INTEGER,
  next_version   INTEGER NOT NULL DEFAULT 1,
  created_by     TEXT NOT NULL DEFAULT '',
  created_at     REAL NOT NULL,
  updated_at     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS ruleset_versions (
  policy         TEXT NOT NULL,
  version        INTEGER NOT NULL,
  status         TEXT NOT NULL DEFAULT 'draft',
  revision       INTEGER NOT NULL DEFAULT 1,
  spec_json      TEXT NOT NULL,
  fingerprint    TEXT NOT NULL,
  note           TEXT NOT NULL DEFAULT '',
  created_by     TEXT NOT NULL DEFAULT '',
  created_at     REAL NOT NULL,
  updated_at     REAL NOT NULL,
  published_by   TEXT,
  published_at   REAL,
  published_mode TEXT,
  archived_at    REAL,
  PRIMARY KEY (policy, version)
);

CREATE TABLE IF NOT EXISTS list_entries (
  id           TEXT PRIMARY KEY,
  list_type    TEXT NOT NULL,
  entity_type  TEXT NOT NULL,
  entity_value TEXT NOT NULL,
  reason       TEXT NOT NULL DEFAULT '',
  source       TEXT NOT NULL DEFAULT 'manual',
  case_id      TEXT,
  created_by   TEXT NOT NULL DEFAULT '',
  created_at   REAL NOT NULL,
  expires_at   REAL,
  revoked_at   REAL,
  revoked_by   TEXT
);

CREATE TABLE IF NOT EXISTS decisions (
  seq              INTEGER PRIMARY KEY AUTOINCREMENT,
  id               TEXT NOT NULL UNIQUE,
  policy           TEXT NOT NULL,
  policy_version   INTEGER NOT NULL,
  event_id         TEXT NOT NULL UNIQUE,
  event_type       TEXT NOT NULL,
  occurred_at      REAL NOT NULL,
  received_at      REAL NOT NULL,
  subject_json     TEXT NOT NULL,
  amount           INTEGER NOT NULL DEFAULT 0,
  currency         TEXT NOT NULL DEFAULT 'CNY',
  channel          TEXT NOT NULL DEFAULT '',
  payload_json     TEXT NOT NULL,
  request_hash     TEXT NOT NULL,
  idempotency_key  TEXT,
  action           TEXT NOT NULL,
  risk_score       INTEGER NOT NULL DEFAULT 0,
  threshold_action TEXT NOT NULL DEFAULT 'allow',
  rule_action      TEXT,
  short_circuit    TEXT,
  reason_codes_json TEXT NOT NULL DEFAULT '[]',
  matched_rules_json TEXT NOT NULL DEFAULT '[]',
  indicators_json  TEXT NOT NULL DEFAULT '{}',
  signals_json     TEXT NOT NULL DEFAULT '{}',
  thresholds_json  TEXT NOT NULL DEFAULT '{}',
  shadow_json      TEXT,
  latency_ms       REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS risk_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  decision_id TEXT NOT NULL UNIQUE,
  policy      TEXT NOT NULL,
  event_type  TEXT NOT NULL,
  occurred_at REAL NOT NULL,
  user_id     TEXT NOT NULL DEFAULT '',
  device_id   TEXT NOT NULL DEFAULT '',
  ip          TEXT NOT NULL DEFAULT '',
  card_id     TEXT NOT NULL DEFAULT '',
  amount      INTEGER NOT NULL DEFAULT 0,
  currency    TEXT NOT NULL DEFAULT 'CNY',
  channel     TEXT NOT NULL DEFAULT '',
  action      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
  id          TEXT PRIMARY KEY,
  decision_id TEXT NOT NULL UNIQUE,
  policy      TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'open',
  assignee    TEXT,
  claimed_at  REAL,
  resolution  TEXT,
  note        TEXT NOT NULL DEFAULT '',
  resolved_by TEXT,
  resolved_at REAL,
  created_at  REAL NOT NULL,
  updated_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS simulations (
  id            TEXT PRIMARY KEY,
  policy        TEXT NOT NULL,
  version       INTEGER NOT NULL,
  sample_size   INTEGER NOT NULL,
  summary_json  TEXT NOT NULL,
  samples_json  TEXT NOT NULL DEFAULT '[]',
  created_by    TEXT NOT NULL DEFAULT '',
  created_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          REAL NOT NULL,
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id   TEXT NOT NULL DEFAULT '',
  detail      TEXT NOT NULL DEFAULT '{}',
  prev_hash   TEXT NOT NULL,
  hash        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency (
  key        TEXT PRIMARY KEY,
  method     TEXT NOT NULL,
  path       TEXT NOT NULL,
  body_hash  TEXT NOT NULL DEFAULT '',
  status     INTEGER NOT NULL,
  body       TEXT NOT NULL,
  created_at REAL NOT NULL
);

-- 同一策略至多一个生效版本、至多一个影子版本：并发发布由数据库唯一索引兜底
CREATE UNIQUE INDEX IF NOT EXISTS idx_versions_one_active
  ON ruleset_versions(policy) WHERE status = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS idx_versions_one_shadow
  ON ruleset_versions(policy) WHERE status = 'shadow';
CREATE INDEX IF NOT EXISTS idx_versions_policy ON ruleset_versions(policy, version);

-- 名单：同一 (类型, 实体类型, 实体值) 同时只允许一条未撤销记录
CREATE UNIQUE INDEX IF NOT EXISTS idx_lists_active
  ON list_entries(list_type, entity_type, entity_value) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_lists_lookup
  ON list_entries(entity_type, entity_value, list_type);
CREATE INDEX IF NOT EXISTS idx_lists_case ON list_entries(case_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_decisions_idem
  ON decisions(idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_decisions_policy ON decisions(policy, seq);
CREATE INDEX IF NOT EXISTS idx_decisions_action ON decisions(action, received_at);
CREATE INDEX IF NOT EXISTS idx_decisions_event_type ON decisions(event_type, received_at);

-- 指标计算走 (实体列, 发生时间) 覆盖索引做范围扫描
CREATE INDEX IF NOT EXISTS idx_events_user ON risk_events(user_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_device ON risk_events(device_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_ip ON risk_events(ip, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_card ON risk_events(card_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_policy ON risk_events(policy, occurred_at);

CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status, created_at);
CREATE INDEX IF NOT EXISTS idx_cases_assignee ON cases(assignee, status);
CREATE INDEX IF NOT EXISTS idx_cases_policy ON cases(policy, status);
CREATE INDEX IF NOT EXISTS idx_simulations_policy ON simulations(policy, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_obj ON audit(object_type, object_id);
"""

TABLES = (
    "policies",
    "ruleset_versions",
    "list_entries",
    "decisions",
    "risk_events",
    "cases",
    "simulations",
    "audit",
    "api_keys",
)


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        self._local = threading.local()
        self._write_lock = threading.RLock()
        parent = os.path.dirname(os.path.abspath(path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with self._write_lock:
            conn = self.conn()
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            conn.commit()
            conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '1')"
            )
            conn.commit()

    # -- 连接 -------------------------------------------------------------
    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=10.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=10000")
            # per-connection：不设这里，每次 commit 都会 fsync
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
        return conn

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # -- 读写 -------------------------------------------------------------
    @contextmanager
    def write(self):
        """写事务。嵌套调用共享最外层事务（同一线程）。"""
        with self._write_lock:
            conn = self.conn()
            outer = not conn.in_transaction
            if outer:
                conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                if outer:
                    conn.rollback()
                raise
            else:
                if outer:
                    conn.commit()

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        return list(self.conn().execute(sql, params).fetchall())

    def one(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        return self.conn().execute(sql, params).fetchone()

    def scalar(self, sql: str, params: Sequence[Any] = (), default: Any = None) -> Any:
        row = self.one(sql, params)
        if row is None:
            return default
        value = row[0]
        return default if value is None else value

    def execute(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        """需要 rowcount / lastrowid 时的便捷入口（写事务内使用）。"""
        return self.conn().execute(sql, params)

    def execute_many(self, sql: str, rows: Iterable[Sequence[Any]]) -> None:
        self.conn().executemany(sql, list(rows))

    # -- meta -------------------------------------------------------------
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self.one("SELECT value FROM meta WHERE key=?", (key,))
        return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self.write() as conn:
            conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    def table_counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for table in TABLES:
            out[table] = int(self.scalar(f"SELECT COUNT(*) FROM {table}", default=0))
        return out
