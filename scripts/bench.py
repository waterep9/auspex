"""风控决策平台压测：对运行中的服务打 HTTP 负载，输出吞吐与分位延迟。

用法：

    python scripts/bench.py --base-url http://127.0.0.1:8080 --token-file data/admin.token \
        --concurrency 1,4,8 --seconds 3

被测接口覆盖控制面读（总览、策略详情、开放案件、审计尾部）与数据面写（决策提交）。
决策写入是 SQLite 单写者：并发升高时写吞吐持平、延迟线性上升属于预期；脚本只如实呈现。

注意：默认令牌桶容量 1200、回填 600/s，持续压测可能触发 429。压测前建议用高限流参数启动服务：

    AUSPEX_RATE_CAPACITY=100000 AUSPEX_RATE_REFILL=100000 python -m auspex.cli serve --port 8080
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import threading
import time

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(q * (len(ordered) - 1))))
    return ordered[index]


def build_workload(base: str, run_id: str) -> list[tuple[str, str, str, callable]]:
    """返回 (名称, 方法, URL, 请求体工厂)。请求体工厂保证每次写事件 event_id 唯一。"""

    def decision_body(seq: int, token: str) -> dict:
        user = f"u_bench_{seq % 50:04d}"
        device = f"dev_bench_{seq % 200:04d}"
        return {
            "event_id": f"bench-{run_id}-{token}-{seq}",
            "event_type": "payment",
            "subject": {
                "user_id": user,
                "device_id": device,
                "ip": f"198.51.100.{1 + seq % 60}",
                "card_id": f"card_bench_{seq % 100:04d}",
            },
            "amount": 5000 + (seq % 7) * 1000,
            "currency": "CNY",
            "channel": "app",
            "attrs": {"bench": True},
        }

    return [
        ("overview", "GET", base + "/api/overview", None),
        ("policy_detail", "GET", base + "/api/policies/payment_risk", None),
        ("cases_open", "GET", base + "/api/cases?status=open&limit=20", None),
        ("audit_tail", "GET", base + "/api/audit?limit=50", None),
        ("decision_write", "POST", base + "/api/v1/decisions", decision_body),
    ]


def run_concurrency(
    headers: dict,
    base: str,
    targets: list[tuple[str, str, str, object]],
    concurrency: int,
    seconds: float,
    run_id: str,
) -> dict:
    names = [name for name, _, _, _ in targets]
    per_thread: list[dict[str, list[float]]] = [{name: [] for name in names} for _ in range(concurrency)]
    errors = [0] * concurrency
    status_errors: dict[int, int] = {}
    lock = threading.Lock()
    barrier = threading.Barrier(concurrency + 1)
    start_at = [0.0] * concurrency
    end_at = [0.0] * concurrency

    def worker(index: int) -> None:
        client = httpx.Client(
            timeout=20.0,
            limits=httpx.Limits(max_connections=8, max_keepalive_connections=8),
            trust_env=False,
        )
        local_errors: dict[int, int] = {}
        seq = index * 1_000_000
        try:
            # 预热连接，不计入统计窗口
            try:
                client.get(targets[0][2], headers=headers)
            except Exception:
                pass
            barrier.wait()
            start_at[index] = time.perf_counter()
            deadline = start_at[index] + seconds
            while time.perf_counter() < deadline:
                for name, method, url, body_factory in targets:
                    seq += 1
                    t0 = time.perf_counter()
                    try:
                        if method == "GET":
                            res = client.get(url, headers=headers)
                        else:
                            payload = body_factory(seq, f"t{index}")
                            res = client.post(url, headers=headers, json=payload)
                        if res.status_code not in (200, 201):
                            errors[index] += 1
                            local_errors[res.status_code] = local_errors.get(res.status_code, 0) + 1
                    except Exception:
                        errors[index] += 1
                        local_errors[0] = local_errors.get(0, 0) + 1
                    dt = (time.perf_counter() - t0) * 1000.0
                    per_thread[index][name].append(dt)
            end_at[index] = time.perf_counter()
        finally:
            client.close()
            with lock:
                for code, n in local_errors.items():
                    status_errors[code] = status_errors.get(code, 0) + n

    threads = [threading.Thread(target=worker, args=(i,), name=f"bench-{i}") for i in range(concurrency)]
    for t in threads:
        t.start()
    barrier.wait()
    for t in threads:
        t.join()

    window = max(end_at) - min(start_at)
    all_lat = [x for d in per_thread for v in d.values() for x in v]
    per_endpoint = {}
    total = 0
    for name in names:
        vals = [x for d in per_thread for x in d[name]]
        total += len(vals)
        per_endpoint[name] = {
            "count": len(vals),
            "rps": round(len(vals) / window, 1),
            "p50_ms": round(percentile(vals, 0.50), 2),
            "p95_ms": round(percentile(vals, 0.95), 2),
            "p99_ms": round(percentile(vals, 0.99), 2),
            "mean_ms": round(statistics.fmean(vals), 2) if vals else 0.0,
        }
    return {
        "run_id": run_id,
        "concurrency": concurrency,
        "window_sec": round(window, 2),
        "requests": total,
        "rps": round(total / window, 1),
        "p50_ms": round(percentile(all_lat, 0.50), 2),
        "p95_ms": round(percentile(all_lat, 0.95), 2),
        "p99_ms": round(percentile(all_lat, 0.99), 2),
        "mean_ms": round(statistics.fmean(all_lat), 2),
        "errors": sum(errors),
        "error_status": {str(k): v for k, v in sorted(status_errors.items())},
        "endpoints": per_endpoint,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Auspex HTTP 压测")
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--token", default=None)
    parser.add_argument("--token-file", default=None)
    parser.add_argument("--concurrency", default="1,4,8")
    parser.add_argument("--seconds", type=float, default=3.0)
    parser.add_argument("--out", default=os.path.join(ROOT, "data", "bench.json"))
    args = parser.parse_args(argv)

    base = args.base_url.rstrip("/")
    token = args.token
    if not token:
        path = args.token_file or os.path.join(ROOT, "data", "admin.token")
        token = open(path, encoding="utf-8").read().strip()
    headers = {"Authorization": f"Bearer {token}"}

    run_id = str(int(time.time() * 1000))[-9:]
    with httpx.Client(timeout=10.0, trust_env=False) as client:
        res = client.get(base + "/api/policies/payment_risk", headers=headers)
        if res.status_code != 200:
            raise SystemExit(f"无法读取 payment_risk 策略（HTTP {res.status_code}），请先 seed 并启动服务")
        health = client.get(base + "/healthz")
        if health.status_code != 200:
            raise SystemExit("服务健康检查失败")

    targets = build_workload(base, run_id)
    results = []
    for concurrency in [int(x) for x in args.concurrency.split(",") if x.strip()]:
        res = run_concurrency(headers, base, targets, concurrency, args.seconds, run_id)
        results.append(res)
        print(
            f"c={concurrency:<2} rps={res['rps']:>7} p50={res['p50_ms']:>6}ms p95={res['p95_ms']:>7}ms "
            f"p99={res['p99_ms']:>7}ms err={res['errors']} ({res['requests']} req / {res['window_sec']}s)"
        )
        for name, stats in res["endpoints"].items():
            print(
                f"    {name:<15} n={stats['count']:<5} rps={stats['rps']:>7} p50={stats['p50_ms']:>6}ms "
                f"p95={stats['p95_ms']:>7}ms p99={stats['p99_ms']:>7}ms"
            )

    report = {"base_url": base, "run_id": run_id, "timestamp": time.time(), "results": results}
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    print(f"\n已写入 {args.out}")
    return 0 if all(r["errors"] == 0 for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
