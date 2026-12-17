"""FastAPI 接口层。

分层约定：**路由只做参数校验、鉴权与幂等封装，业务全部下沉到 service 模块**，
同一套能力可被 CLI / 演练脚本 / 单测直接调用，不依赖 HTTP。
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import Body, Depends, FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

from . import __version__, cases as cases_mod, engine, lists as lists_mod, metrics as metrics_mod, policy as policy_mod, replay as replay_mod, security
from .clock import Clock
from .db import Database
from .errors import AuspexError, PayloadTooLarge, RateLimited, Unauthorized
from .metrics import MetricRegistry


@dataclass
class Settings:
    db_path: str = os.environ.get("AUSPEX_DB", "data/auspex.db")
    token_file: str = os.environ.get("AUSPEX_TOKEN_FILE", "data/admin.token")
    start_worker: bool = os.environ.get("AUSPEX_WORKER", "1") not in ("0", "false", "no")
    worker_interval: float = float(os.environ.get("AUSPEX_WORKER_INTERVAL", "0.5"))
    rate_capacity: float = float(os.environ.get("AUSPEX_RATE_CAPACITY", "1200"))
    rate_refill: float = float(os.environ.get("AUSPEX_RATE_REFILL", "600"))
    max_body_bytes: int = int(os.environ.get("AUSPEX_MAX_BODY_BYTES", str(1 * 1024 * 1024)))
    static_dir: str = os.path.join(os.path.dirname(__file__), "static")


# ---------------------------------------------------------------------------
# 请求体
# ---------------------------------------------------------------------------


class KeyIn(BaseModel):
    name: str
    scopes: list[str]


class PolicyIn(BaseModel):
    name: str
    event_type: str
    description: str = ""


class VersionIn(BaseModel):
    spec: dict[str, Any]
    note: str = ""


class VersionPatchIn(BaseModel):
    spec: dict[str, Any]
    note: str | None = None
    expected_revision: int | None = None


class PublishIn(BaseModel):
    mode: str = "active"


class RollbackIn(BaseModel):
    version: int


class SimulateIn(BaseModel):
    sample_size: int = 200


class ListEntryIn(BaseModel):
    list_type: str
    entity_type: str
    entity_value: str
    reason: str = ""
    ttl_seconds: float | None = None
    expires_at: float | None = None


class CaseResolveIn(BaseModel):
    resolution: str
    note: str = ""
    blacklist: list[str] | None = None


# ---------------------------------------------------------------------------
# 依赖与辅助
# ---------------------------------------------------------------------------


def authenticate(request: Request) -> security.Principal:
    state = request.app.state
    header = request.headers.get("authorization") or ""
    if not header.lower().startswith("bearer "):
        raise Unauthorized("缺少 Bearer 令牌")
    principal = security.resolve_token(state.db, header[7:].strip())
    allowed, _ = state.buckets.allow(principal.key_id, 1.0, time.time())
    if not allowed:
        state.metrics.inc("auspex_http_rate_limited_total", {"key": principal.name})
        raise RateLimited("请求过于频繁", retry_after=1.0)
    request.state.principal = principal
    return principal


def guard(principal: security.Principal, *scopes: str) -> security.Principal:
    security.require(principal, *scopes)
    return principal


def _new_admin_token() -> str:
    return "sk_" + os.urandom(4).hex() + "." + os.urandom(24).hex()


def bootstrap_admin(db: Database, now: float, settings: Settings) -> str:
    """确保存在引导管理员密钥，并把明文令牌写入 token 文件（库里只存摘要）。"""
    token_path = Path(settings.token_file)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    row = db.one("SELECT id, revoked_at FROM api_keys WHERE name='bootstrap-admin'")
    if row is not None and row["revoked_at"] is None and token_path.exists():
        text = token_path.read_text(encoding="utf-8").strip()
        if text:
            return text
    if row is None:
        created = security.create_api_key(db, now, "bootstrap-admin", ["*"])
        token = created["token"]
    else:
        # 令牌文件丢失：轮换 bootstrap-admin 的密钥材料
        token = _new_admin_token()
        prefix = token[3:].split(".", 1)[0]
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with db.write() as conn:
            conn.execute(
                "UPDATE api_keys SET prefix=?, digest=?, revoked_at=NULL WHERE id=?",
                (prefix, digest, row["id"]),
            )
    token_path.write_text(token + "\n", encoding="utf-8")
    try:
        os.chmod(token_path, 0o600)
    except OSError:  # pragma: no cover - Windows 上可能不支持
        pass
    return token


def _idempotent(request: Request, method: str, path: str, body: Any, produce) -> JSONResponse:
    """幂等封装：produce(now) -> (status, body_dict)。同键同体返回首次响应，同键异体 409。"""
    state = request.app.state
    now = state.clock.now()
    key = (request.headers.get("idempotency-key") or "").strip()[:200]
    if key:
        cached = security.idempotent_lookup(state.db, key, method, path, body)
        if cached is not None:
            status, cached_body = cached
            return JSONResponse(status_code=status, content=cached_body)
    status, result = produce(now)
    if key:
        security.idempotent_store(state.db, now, key, method, path, status, result, request_body=body)
    return JSONResponse(status_code=status, content=result)


def create_app(settings: Settings | None = None, clock: Clock | None = None) -> FastAPI:
    settings = settings or Settings()
    clock = clock or Clock()
    db = Database(settings.db_path)
    metrics = MetricRegistry()
    buckets = security.TokenBucket(settings.rate_capacity, settings.rate_refill)
    stop_event = threading.Event()
    worker_thread: threading.Thread | None = None

    def worker_loop() -> None:
        while not stop_event.is_set():
            try:
                expired = lists_mod.sweep_expired(db, clock.now())
                if expired:
                    metrics.inc("auspex_list_entries_expired_total", None, expired)
            except Exception as exc:  # pragma: no cover - 后台线程守护
                metrics.inc("auspex_worker_errors_total", {"error": type(exc).__name__})
                try:
                    db.set_meta("worker.last_error", repr(exc)[:300])
                except Exception:
                    pass
            stop_event.wait(settings.worker_interval)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal worker_thread
        bootstrap_admin(db, clock.now(), settings)
        if settings.start_worker:
            stop_event.clear()
            worker_thread = threading.Thread(target=worker_loop, name="auspex-sweeper", daemon=True)
            worker_thread.start()
        try:
            yield
        finally:
            stop_event.set()
            if worker_thread is not None:
                worker_thread.join(timeout=3.0)

    app = FastAPI(
        title="Auspex",
        version=__version__,
        description="实时风控决策平台：规则版本管理、滑窗指标、名单、人工案件、影子版本、回放仿真",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.db = db
    app.state.clock = clock
    app.state.metrics = metrics
    app.state.buckets = buckets

    # -- 异常与横切 --------------------------------------------------------
    @app.exception_handler(AuspexError)
    async def handle_error(request: Request, exc: AuspexError):
        headers = {"Retry-After": "1"} if isinstance(exc, RateLimited) else None
        return JSONResponse(status_code=exc.status, content=exc.as_dict(), headers=headers)

    @app.middleware("http")
    async def observe(request: Request, call_next):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > settings.max_body_bytes:
            return JSONResponse(
                status_code=413,
                content={
                    "error": PayloadTooLarge.code,
                    "message": "请求体超过大小限制",
                    "detail": {"max_bytes": settings.max_body_bytes},
                },
            )
        started = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        try:
            metrics.inc(
                "auspex_http_requests_total",
                {"method": request.method, "status": str(response.status_code)},
            )
            metrics.observe("auspex_http_request_duration_ms", elapsed_ms)
        except Exception:  # pragma: no cover
            pass
        return response

    # -- 基础 --------------------------------------------------------------
    @app.get("/healthz")
    def healthz(request: Request):
        db.scalar("SELECT 1", default=0)
        return {
            "status": "ok",
            "db": "ok",
            "version": __version__,
            "worker_running": bool(worker_thread and worker_thread.is_alive()),
            "time": clock.now(),
        }

    @app.get("/metrics")
    def prometheus_metrics(request: Request, principal: security.Principal = Depends(authenticate)):
        guard(principal, "metrics:read")
        return PlainTextResponse(metrics.render(db, clock.now()), media_type="text/plain; version=0.0.4")

    @app.get("/")
    def console(request: Request):
        index_path = os.path.join(settings.static_dir, "index.html")
        if os.path.exists(index_path):
            return FileResponse(index_path, media_type="text/html; charset=utf-8")
        return JSONResponse({"name": "Auspex", "message": "控制台静态资源未找到，请直接使用 /api/* 接口"})

    # -- 密钥管理 ----------------------------------------------------------
    @app.post("/api/keys", status_code=201)
    def create_key(payload: KeyIn, request: Request, principal: security.Principal = Depends(authenticate)):
        guard(principal, "admin")
        now = clock.now()
        created = security.create_api_key(db, now, payload.name, payload.scopes)
        security.append_audit(
            db, now, principal.name, "key.created", "key", created["key_id"],
            {"name": payload.name, "scopes": created["scopes"]},
        )
        return created

    @app.get("/api/keys")
    def get_keys(principal: security.Principal = Depends(authenticate)):
        guard(principal, "admin")
        return {"items": security.list_keys(db)}

    @app.delete("/api/keys/{key_id}")
    def delete_key(key_id: str, principal: security.Principal = Depends(authenticate)):
        guard(principal, "admin")
        now = clock.now()
        security.revoke_key(db, now, key_id)
        security.append_audit(db, now, principal.name, "key.revoked", "key", key_id, {})
        return {"key_id": key_id, "revoked": True}

    @app.get("/api/me")
    def whoami(principal: security.Principal = Depends(authenticate)):
        return principal.dump()

    # -- 总览 --------------------------------------------------------------
    @app.get("/api/overview")
    def get_overview(principal: security.Principal = Depends(authenticate)):
        guard(principal, "read")
        return metrics_mod.overview(db, clock.now())

    # -- 策略与版本 --------------------------------------------------------
    @app.post("/api/policies", status_code=201)
    def create_policy(payload: PolicyIn, request: Request, principal: security.Principal = Depends(authenticate)):
        guard(principal, "policies:write")
        body = payload.model_dump()

        def produce(now: float):
            return 201, policy_mod.create_policy(db, now, principal.name, body["name"], body["event_type"], body["description"])

        return _idempotent(request, "POST", "/api/policies", body, produce)

    @app.get("/api/policies")
    def get_policies(principal: security.Principal = Depends(authenticate)):
        guard(principal, "read")
        return {"items": policy_mod.list_policies(db)}

    @app.get("/api/policies/{name}")
    def get_policy(name: str, principal: security.Principal = Depends(authenticate)):
        guard(principal, "read")
        return policy_mod.get_policy(db, name)

    @app.post("/api/policies/{name}/versions", status_code=201)
    def create_version(
        name: str, payload: VersionIn, request: Request, principal: security.Principal = Depends(authenticate)
    ):
        guard(principal, "policies:write")
        body = payload.model_dump()

        def produce(now: float):
            created = policy_mod.create_version(db, now, principal.name, name, body["spec"], body["note"])
            return 201, created

        return _idempotent(request, "POST", f"/api/policies/{name}/versions", body, produce)

    @app.get("/api/policies/{name}/versions")
    def get_versions(name: str, principal: security.Principal = Depends(authenticate)):
        guard(principal, "read")
        return {"items": policy_mod.list_versions(db, name)}

    @app.get("/api/policies/{name}/versions/{version}")
    def get_version(name: str, version: int, principal: security.Principal = Depends(authenticate)):
        guard(principal, "read")
        return policy_mod.get_version(db, name, version)

    @app.put("/api/policies/{name}/versions/{version}")
    def update_version_draft(
        name: str, version: int, payload: VersionPatchIn, principal: security.Principal = Depends(authenticate)
    ):
        guard(principal, "policies:write")
        return policy_mod.update_draft(
            db,
            clock.now(),
            principal.name,
            name,
            version,
            payload.spec,
            note=payload.note,
            expected_revision=payload.expected_revision,
        )

    @app.delete("/api/policies/{name}/versions/{version}")
    def delete_version_draft(name: str, version: int, principal: security.Principal = Depends(authenticate)):
        guard(principal, "policies:write")
        return policy_mod.delete_draft(db, clock.now(), principal.name, name, version)

    @app.post("/api/policies/{name}/versions/{version}/publish")
    def publish_version(
        name: str,
        version: int,
        payload: PublishIn,
        request: Request,
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "policies:write")
        body = payload.model_dump()

        def produce(now: float):
            return 200, policy_mod.publish_version(db, now, principal.name, name, version, body["mode"])

        return _idempotent(request, "POST", f"/api/policies/{name}/versions/{version}/publish", body, produce)

    @app.post("/api/policies/{name}/promote-shadow")
    def promote_shadow(name: str, request: Request, principal: security.Principal = Depends(authenticate)):
        guard(principal, "policies:write")
        body: dict = {}

        def produce(now: float):
            return 200, policy_mod.promote_shadow(db, now, principal.name, name)

        return _idempotent(request, "POST", f"/api/policies/{name}/promote-shadow", body, produce)

    @app.post("/api/policies/{name}/rollback")
    def rollback_policy(
        name: str, payload: RollbackIn, request: Request, principal: security.Principal = Depends(authenticate)
    ):
        guard(principal, "policies:write")
        body = payload.model_dump()

        def produce(now: float):
            return 200, policy_mod.rollback(db, now, principal.name, name, body["version"])

        return _idempotent(request, "POST", f"/api/policies/{name}/rollback", body, produce)

    @app.get("/api/policies/{name}/diff")
    def diff_policy(
        name: str,
        v1: int = Query(...),
        v2: int = Query(...),
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "read")
        return policy_mod.diff_versions(db, name, v1, v2)

    @app.post("/api/policies/{name}/versions/{version}/simulate")
    def simulate_version(
        name: str,
        version: int,
        payload: SimulateIn,
        request: Request,
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "simulate")
        body = payload.model_dump()

        def produce(now: float):
            return 200, replay_mod.simulate(db, now, principal.name, name, version, body["sample_size"])

        return _idempotent(request, "POST", f"/api/policies/{name}/versions/{version}/simulate", body, produce)

    @app.get("/api/simulations")
    def get_simulations(
        policy: str | None = None,
        limit: int = 20,
        offset: int = 0,
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "read")
        return replay_mod.list_simulations(db, policy=policy, limit=limit, offset=offset)

    @app.get("/api/simulations/{simulation_id}")
    def get_simulation(simulation_id: str, principal: security.Principal = Depends(authenticate)):
        guard(principal, "read")
        return replay_mod.get_simulation(db, simulation_id)

    # -- 名单 --------------------------------------------------------------
    @app.post("/api/lists", status_code=201)
    def add_list_entry(payload: ListEntryIn, request: Request, principal: security.Principal = Depends(authenticate)):
        guard(principal, "lists:write")
        body = payload.model_dump()

        def produce(now: float):
            return 201, lists_mod.add_entry(db, now, principal.name, body)

        return _idempotent(request, "POST", "/api/lists", body, produce)

    @app.get("/api/lists")
    def get_list_entries(
        list_type: str | None = None,
        entity_type: str | None = None,
        entity_value: str | None = None,
        include_inactive: bool = False,
        limit: int = 50,
        offset: int = 0,
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "read")
        return lists_mod.list_entries(
            db,
            clock.now(),
            list_type=list_type,
            entity_type=entity_type,
            entity_value=entity_value,
            include_inactive=include_inactive,
            limit=limit,
            offset=offset,
        )

    @app.delete("/api/lists/{entry_id}")
    def revoke_list_entry(entry_id: str, principal: security.Principal = Depends(authenticate)):
        guard(principal, "lists:write")
        return lists_mod.revoke_entry(db, clock.now(), principal.name, entry_id)

    # -- 决策 --------------------------------------------------------------
    @app.post("/api/v1/decisions")
    def decide(
        request: Request,
        payload: dict[str, Any] = Body(...),
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "decide")
        now = clock.now()
        idem_key = request.headers.get("idempotency-key")
        created, decision = engine.decide(db, now, payload, idem_key)
        if created:
            metrics.inc(
                "auspex_decision_requests_total",
                {"policy": decision["policy"], "action": decision["action"]},
            )
            if decision.get("shadow") and decision["shadow"].get("would_change"):
                metrics.inc("auspex_shadow_changes_total", {"policy": decision["policy"]})
        return JSONResponse(status_code=201 if created else 200, content=decision)

    @app.get("/api/v1/decisions")
    def get_decisions(
        policy: str | None = None,
        action: str | None = None,
        event_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "read")
        return engine.list_decisions(db, policy=policy, action=action, event_type=event_type, limit=limit, offset=offset)

    @app.get("/api/v1/decisions/{decision_id}")
    def get_decision(decision_id: str, principal: security.Principal = Depends(authenticate)):
        guard(principal, "read")
        return engine.get_decision(db, decision_id)

    # -- 案件 --------------------------------------------------------------
    @app.get("/api/cases")
    def get_cases(
        status: str | None = None,
        policy: str | None = None,
        assignee: str | None = None,
        limit: int = 50,
        offset: int = 0,
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "read")
        return cases_mod.list_cases(db, status=status, policy=policy, assignee=assignee, limit=limit, offset=offset)

    @app.get("/api/cases/{case_id}")
    def get_case(case_id: str, principal: security.Principal = Depends(authenticate)):
        guard(principal, "read")
        return cases_mod.get_case(db, case_id)

    @app.post("/api/cases/{case_id}/claim")
    def claim_case(case_id: str, principal: security.Principal = Depends(authenticate)):
        guard(principal, "cases:write")
        return cases_mod.claim_case(db, clock.now(), principal.name, case_id)

    @app.post("/api/cases/{case_id}/resolve")
    def resolve_case(
        case_id: str,
        payload: CaseResolveIn,
        request: Request,
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "cases:write")
        body = payload.model_dump()

        def produce(now: float):
            return 200, cases_mod.resolve_case(
                db, now, principal.name, case_id, body["resolution"], body["note"], body["blacklist"]
            )

        return _idempotent(request, "POST", f"/api/cases/{case_id}/resolve", body, produce)

    # -- 审计 --------------------------------------------------------------
    @app.get("/api/audit")
    def get_audit(
        limit: int = 50,
        offset: int = 0,
        action: str | None = None,
        object_type: str | None = None,
        principal: security.Principal = Depends(authenticate),
    ):
        guard(principal, "audit:read")
        return security.list_audit(db, limit=limit, offset=offset, action=action, object_type=object_type)

    @app.get("/api/audit/verify")
    def verify_audit(principal: security.Principal = Depends(authenticate)):
        guard(principal, "audit:read")
        return security.verify_audit_chain(db)

    return app
