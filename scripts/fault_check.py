"""故障与边界场景演练：在隔离的临时库上拉起两个独立服务，验证限流、请求体上限、
并发幂等、并发写串行化、后台名单巡检与审计篡改检测。

用法：

    python scripts/fault_check.py

脚本不依赖已有 data/ 目录，所有状态都在临时目录内；结束后自动停止子进程并清理。
"""

from __future__ import annotations

import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
PYTHON = sys.executable

passed = 0
failed = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global passed, failed
    if ok:
        passed += 1
        print(f"[PASS] {name}" + (f" — {detail}" if detail else ""))
    else:
        failed += 1
        print(f"[FAIL] {name}" + (f" — {detail}" if detail else ""))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Server:
    def __init__(self, tmp: Path, name: str, extra_env: dict[str, str]) -> None:
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.db_path = tmp / f"{name}.db"
        self.token_file = tmp / f"{name}.token"
        env = os.environ.copy()
        env.update(
            {
                "PYTHONPATH": str(ROOT / "src"),
                "AUSPEX_DB": str(self.db_path),
                "AUSPEX_TOKEN_FILE": str(self.token_file),
                "AUSPEX_WORKER": "0",
                "AUSPEX_WORKER_INTERVAL": "0.2",
            }
        )
        env.update(extra_env)
        self.proc = subprocess.Popen(
            [
                PYTHON, "-m", "auspex.cli", "serve",
                "--host", "127.0.0.1", "--port", str(self.port),
                "--db", str(self.db_path), "--token-file", str(self.token_file),
                "--log-level", "warning",
            ],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def wait_ready(self, timeout: float = 25.0) -> str:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("服务进程提前退出")
            try:
                r = httpx.get(self.base + "/healthz", timeout=1.0, trust_env=False)
                if r.status_code == 200 and self.token_file.exists():
                    token = self.token_file.read_text(encoding="utf-8").strip()
                    if token:
                        return token
            except Exception:
                pass
            time.sleep(0.2)
        raise RuntimeError("等待服务就绪超时")

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def basic_spec() -> dict:
    return {
        "description": "故障演练最小规则集",
        "thresholds": {"challenge": 30, "review": 55, "reject": 80},
        "indicators": [],
        "rules": [
            {
                "id": "R_HIGH",
                "name": "大额挑战",
                "priority": 10,
                "when": {"field": "amount", "op": "gte", "value": 10000},
                "score": 35,
                "action": None,
                "reason_code": "HIGH_AMOUNT",
                "enabled": True,
                "description": "金额达到 1 万分触发挑战",
            }
        ],
    }


def event(event_id: str, user: str = "u_fault", amount: int = 20000) -> dict:
    return {
        "event_id": event_id,
        "event_type": "fault_pay",
        "subject": {"user_id": user, "device_id": "dev_fault", "ip": "198.51.100.77", "card_id": "card_fault"},
        "amount": amount,
        "currency": "CNY",
        "channel": "app",
        "attrs": {"source": "fault_check"},
    }


def run_limit_checks(tmp: Path) -> None:
    print("\n== 服务 A：令牌桶限流与请求体上限 ==")
    server = Server(
        tmp, "limits",
        {"AUSPEX_RATE_CAPACITY": "6", "AUSPEX_RATE_REFILL": "1", "AUSPEX_MAX_BODY_BYTES": "4096", "AUSPEX_WORKER": "0"},
    )
    try:
        token = server.wait_ready()
        h = headers(token)
        health = httpx.get(server.base + "/healthz", timeout=5, trust_env=False).json()
        check("隔离服务就绪且未启动后台线程", health.get("status") == "ok" and health.get("worker_running") is False, str(health))

        # 8 路同时并发打满容量 6 的桶（同一瞬间到达，回填可忽略）
        burst_n = 8
        burst_barrier = threading.Barrier(burst_n)
        burst_results: list[tuple[int, str, dict]] = [None] * burst_n  # type: ignore[list-item]

        def burst_worker(i: int) -> None:
            with httpx.Client(timeout=10.0, trust_env=False) as bc:
                burst_barrier.wait()
                rr = bc.get(server.base + "/api/policies", headers=h)
                body = {}
                try:
                    body = rr.json()
                except Exception:
                    pass
                burst_results[i] = (rr.status_code, rr.headers.get("Retry-After"), body)

        threads = [threading.Thread(target=burst_worker, args=(i,)) for i in range(burst_n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        statuses = sorted(s for s, _, _ in burst_results)
        check("容量 6 的令牌桶：8 路并发突发恰好 6 个 200 + 2 个 429",
              statuses == [200] * 6 + [429] * 2, f"statuses={statuses}")
        limited = [(ra, b) for s, ra, b in burst_results if s == 429]
        check("429 响应携带 Retry-After: 1 且错误体规范",
              bool(limited) and all(ra == "1" and b.get("error") == "rate_limited" for ra, b in limited),
              f"sample={limited[0] if limited else None}")
        time.sleep(1.35)
        r = httpx.get(server.base + "/api/policies", headers=h, timeout=5, trust_env=False)
        check("等待 1.35s 后按 1 token/s 回填恢复放行", r.status_code == 200, f"status={r.status_code}")

        time.sleep(1.05)
        big = {"name": "too_big", "event_type": "too_big", "description": "x" * 5000}
        r = httpx.post(server.base + "/api/policies", headers=h, json=big, timeout=5, trust_env=False)
        check("超过 4KiB 的请求体被 413 拒绝", r.status_code == 413, f"status={r.status_code} body={r.text[:90]}")

        time.sleep(1.05)
        small = {"name": "ok_small", "event_type": "ok_small", "description": "small"}
        r = httpx.post(server.base + "/api/policies", headers=h, json=small, timeout=5, trust_env=False)
        check("未超限的小请求体正常通过（对照）", r.status_code == 201, f"status={r.status_code}")
    finally:
        server.stop()


def run_consistency_checks(tmp: Path) -> None:
    print("\n== 服务 B：并发幂等、串行写、后台巡检与审计防篡改 ==")
    server = Server(tmp, "faults", {"AUSPEX_RATE_CAPACITY": "100000", "AUSPEX_RATE_REFILL": "100000", "AUSPEX_WORKER": "1"})
    try:
        token = server.wait_ready()
        h = headers(token)
        health = httpx.get(server.base + "/healthz", timeout=5, trust_env=False).json()
        check("隔离服务就绪且后台巡检线程运行中", health.get("status") == "ok" and health.get("worker_running") is True, str(health))

        r = httpx.post(server.base + "/api/policies", headers=h, json={"name": "fault_pay", "event_type": "fault_pay", "description": "故障演练"}, timeout=5, trust_env=False)
        check("创建演练策略", r.status_code == 201, f"status={r.status_code} {r.text[:100]}")
        r = httpx.post(server.base + "/api/policies/fault_pay/versions", headers=h, json={"spec": basic_spec(), "note": "v1"}, timeout=5, trust_env=False)
        check("创建演练规则集版本", r.status_code == 201, f"status={r.status_code} {r.text[:100]}")
        version = r.json().get("version")
        r = httpx.post(server.base + "/api/policies/fault_pay/versions/1/publish", headers=h, json={"mode": "active"}, timeout=5, trust_env=False)
        check("发布生效版本", r.status_code == 200 and version == 1, f"status={r.status_code}")

        # -- 并发同 event_id：只允许一条决策落库，其余全部重放
        n = 24
        barrier = threading.Barrier(n)
        results: list[tuple[int, dict]] = [None] * n  # type: ignore[list-item]

        def same_worker(i: int) -> None:
            with httpx.Client(timeout=20.0, trust_env=False) as c:
                c.get(server.base + "/healthz")
                barrier.wait()
                rr = c.post(server.base + "/api/v1/decisions", headers=h, json=event("fault-same-1"))
                results[i] = (rr.status_code, rr.json())

        threads = [threading.Thread(target=same_worker, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        codes = [s for s, _ in results]
        decision_ids = {b.get("decision_id") for _, b in results}
        actions = {b.get("action") for _, b in results}
        check("24 路并发提交同一 event_id：恰好 1 个 201 + 23 个 200 重放",
              codes.count(201) == 1 and codes.count(200) == n - 1,
              f"201={codes.count(201)} 200={codes.count(200)} other={[c for c in codes if c not in (200, 201)]}")
        check("并发重放返回同一 decision_id 与同一动作", len(decision_ids) == 1 and actions == {"challenge"},
              f"ids={len(decision_ids)} actions={actions}")
        replayed_flags = sorted(bool(b.get("replayed")) for _, b in results)
        check("首个响应 replayed=false，其余 23 个 replayed=true",
              replayed_flags.count(False) == 1 and replayed_flags.count(True) == n - 1,
              f"replayed false/true = {replayed_flags.count(False)}/{replayed_flags.count(True)}")

        conn = sqlite3.connect(str(server.db_path), timeout=5)
        try:
            d_count = conn.execute("SELECT COUNT(*) FROM decisions WHERE event_id='fault-same-1'").fetchone()[0]
            e_count = conn.execute(
                "SELECT COUNT(*) FROM risk_events WHERE decision_id IN (SELECT id FROM decisions WHERE event_id='fault-same-1')"
            ).fetchone()[0]
        finally:
            conn.close()
        check("库内仅 1 条决策与 1 条风险事件（幂等无重复落库）", d_count == 1 and e_count == 1, f"decisions={d_count} events={e_count}")

        # -- 并发不同 event_id 同一用户：串行落库、各自返回 201
        m = 12
        barrier2 = threading.Barrier(m)
        results2: list[tuple[int, str]] = [None] * m  # type: ignore[list-item]

        def diff_worker(i: int) -> None:
            with httpx.Client(timeout=20.0, trust_env=False) as c:
                c.get(server.base + "/healthz")
                barrier2.wait()
                rr = c.post(server.base + "/api/v1/decisions", headers=h, json=event(f"fault-diff-{i}", user="u_same", amount=100))
                results2[i] = (rr.status_code, rr.json().get("decision_id", ""))

        threads = [threading.Thread(target=diff_worker, args=(i,)) for i in range(m)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        codes2 = [s for s, _ in results2]
        ids2 = {d for _, d in results2 if d}
        conn = sqlite3.connect(str(server.db_path), timeout=5)
        try:
            flow_count = conn.execute("SELECT COUNT(*) FROM risk_events WHERE user_id='u_same'").fetchone()[0]
        finally:
            conn.close()
        check("12 路并发不同事件同一用户：全部 201、决策 ID 唯一、事件全部落库",
              codes2 == [201] * m and len(ids2) == m and flow_count == m,
              f"201={codes2.count(201)} unique_ids={len(ids2)} events={flow_count}")

        # -- 后台巡检线程清理过期名单
        r = httpx.post(server.base + "/api/lists", headers=h, json={
            "list_type": "blacklist", "entity_type": "ip", "entity_value": "203.0.113.200",
            "reason": "临时封禁 1 秒", "ttl_seconds": 1.0,
        }, timeout=5, trust_env=False)
        check("写入 TTL=1s 的临时黑名单", r.status_code == 201, f"status={r.status_code} {r.text[:100]}")
        conn = sqlite3.connect(str(server.db_path), timeout=5)
        try:
            before = conn.execute(
                "SELECT revoked_at, revoked_by FROM list_entries WHERE entity_value='203.0.113.200'"
            ).fetchone()
        finally:
            conn.close()
        deadline = time.time() + 5.0
        after = before
        while time.time() < deadline:
            time.sleep(0.25)
            conn = sqlite3.connect(str(server.db_path), timeout=5)
            try:
                after = conn.execute(
                    "SELECT revoked_at, revoked_by FROM list_entries WHERE entity_value='203.0.113.200'"
                ).fetchone()
            finally:
                conn.close()
            if after and after[1] == "system:expired":
                break
        check("后台巡检线程自动撤销过期名单项（revoked_by=system:expired）",
              before is not None and before[0] is None and after is not None and after[1] == "system:expired",
              f"revoked_by={after[1] if after else None}")
        r = httpx.get(server.base + "/api/audit?action=lists.expired&limit=10", headers=h, timeout=5, trust_env=False)
        items = r.json().get("items", []) if r.status_code == 200 else []
        check("过期清理写入审计（lists.expired）", any(i.get("actor") == "system:sweeper" for i in items),
              f"status={r.status_code} items={len(items)}")

        # -- 审计哈希链：完整时通过，篡改后定位到具体 seq
        r = httpx.get(server.base + "/api/audit/verify", headers=h, timeout=5, trust_env=False)
        v1 = r.json()
        check("未篡改时审计链校验通过", r.status_code == 200 and v1.get("ok") is True, str(v1))

        conn = sqlite3.connect(str(server.db_path), timeout=5)
        try:
            target = conn.execute("SELECT MIN(seq) FROM audit").fetchone()[0]
            conn.execute("UPDATE audit SET actor='tampered' WHERE seq=?", (int(target),))
            conn.commit()
        finally:
            conn.close()
        r = httpx.get(server.base + "/api/audit/verify", headers=h, timeout=5, trust_env=False)
        v2 = r.json()
        check("篡改历史审计记录后校验失败并精确定位 broken_at",
              r.status_code == 200 and v2.get("ok") is False and v2.get("broken_at") == int(target) and v2.get("checked") == int(target),
              str(v2))
    finally:
        server.stop()


def cleanup(tmp: Path) -> None:
    for _ in range(10):
        try:
            shutil.rmtree(tmp, ignore_errors=False)
            return
        except Exception:
            time.sleep(0.3)
    shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="auspex-fault-"))
    try:
        run_limit_checks(tmp)
        run_consistency_checks(tmp)
    finally:
        cleanup(tmp)
    total = passed + failed
    print(f"\n=== 故障演练完成：{passed}/{total} 通过 ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
