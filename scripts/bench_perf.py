"""Bench perf local (BNF01) - pipeline en mémoire, sans Docker/Redis.

Usage:
  python scripts/bench_perf.py --events 5000 --batch 100
"""

from __future__ import annotations

import argparse
import asyncio
import statistics
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from soc_platform.config.loader import load_rules
from soc_platform.correlation.engine import CorrelationEngine
from soc_platform.correlation.pipeline import Pipeline

RULES_DIR = ROOT / "soc_platform" / "config" / "rules"


class _Store:
    async def insert_many(self, events):
        return len(events)

    async def insert_alert(self, row):
        return 1


class _Incidents:
    async def __call__(self, alert):
        return 1


async def main(events: int, batch: int) -> int:
    rules = load_rules(RULES_DIR)
    pipeline = Pipeline(
        CorrelationEngine(rules),
        _Store().insert_many,
        _Incidents(),
        alert_persist=_Store().insert_alert,
    )
    now = datetime.now(UTC)
    payload = []
    for i in range(events):
        payload.append(
            {
                "agent_id": "bench",
                "timestamp": now + timedelta(milliseconds=i),
                "event_type": "ssh_auth_failure" if i % 10 else "syn_flood",
                "source_ip": f"198.51.100.{(i % 200) + 1}",
                "dest_ip": "10.0.0.10",
                "dest_port": 22,
            }
        )
    latencies = []
    t0 = time.perf_counter()
    for i in range(0, len(payload), batch):
        b = payload[i : i + batch]
        s = time.perf_counter()
        await pipeline.run(b)
        latencies.append((time.perf_counter() - s) * 1000)
    total = time.perf_counter() - t0
    eps = events / total if total else 0
    p95 = statistics.quantiles(latencies, n=20)[18] if len(latencies) >= 20 else max(latencies)
    print(
        f"events={events} batch={batch} total_s={total:.3f} events_per_s={eps:.1f} batch_p95_ms={p95:.2f}"
    )
    print(
        "NOTE: Bench local en mémoire; pour BNF01 exécuter sur stack Docker/VM cible avec Redis+Timescale."
    )
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=2000)
    ap.add_argument("--batch", type=int, default=100)
    args = ap.parse_args()
    raise SystemExit(asyncio.run(main(args.events, args.batch)))
