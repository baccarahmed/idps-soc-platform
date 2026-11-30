"""Generateur d'evenements synthetiques (BNF06) - scenario 1 (§6.1).

Produit un flux JSONL d'evenements normalises simulant un brute-force SSH :
des salves d'echecs d'authentification d'une ou plusieurs sources vers un
serveur victime, entrecoupees de trafic benin (sessions SSH reussies, HTTP).

Ce jeu de donnees alimente le collecteur (V2) et declenche la regle de
correlation ``ssh_bruteforce`` (15 echecs / 60 s, seuil 10) puis le playbook
``block_ssh_bruteforce`` (BF06).

Usage:
    python -m soc_platform.scripts.generate_events --out data/events_ssh.jsonl
    python -m soc_platform.scripts.generate_events --push http://localhost:8001
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from soc_platform.normalizer.schema import NormalizedEvent

DEFAULT_VICTIM_IP = "10.0.0.10"
DEFAULT_VICTIM_HOST = "ssh-web-01.corp.local"
DEFAULT_ATTACKER_BASE = "198.51.100."


def _base_timestamp(value: float | None) -> datetime:
    if value is not None:
        return datetime.fromtimestamp(value, tz=UTC)
    return datetime(2032, 1, 1, tzinfo=UTC).replace(
        hour=0, minute=0, second=0, microsecond=0
    )


def make_events(
    rng: random.Random,
    agent_id: str,
    base: datetime,
    attacker_count: int,
    failures_per_burst: int,
    bursts: int,
    burst_interval_s: int,
    benign_interval_s: int,
) -> list[dict]:
    """Construit la liste d'evenements normalises du scenario brute-force SSH."""
    events: list[NormalizedEvent] = []
    t = base

    attacker_ips = [f"{DEFAULT_ATTACKER_BASE}{66 + i}" for i in range(attacker_count)]

    # Trafic benin de fond (sessions SSH reussies) toutes les `benign_interval_s`.
    for i in range(max(1, bursts * burst_interval_s // benign_interval_s) + 1):
        events.append(
            NormalizedEvent(
                agent_id=agent_id,
                timestamp=t,
                event_type="ssh_auth_success",
                source_ip=f"10.0.0.{20 + i}",
                dest_ip=DEFAULT_VICTIM_IP,
                dest_port=22,
                protocol="ssh",
                user_name="srv-backup",
                severity=None,
                raw_message=f"Accepted publickey for srv-backup from 10.0.0.{20 + i} port 5{i:02d} ssh2",
                mitre_technique=None,
            )
        )
        t = t + timedelta(seconds=benign_interval_s)

    # Salves de brute-force : chaque source inonde la victime en < 60 s.
    for i, attacker in enumerate(attacker_ips):
        burst_t = base + timedelta(seconds=90 * i)
        for _ in range(bursts):
            for _ in range(failures_per_burst):
                user = rng.choice(["root", "admin", "ubuntu", "oracle"])
                source_port = rng.randint(40000, 49999)
                events.append(
                    NormalizedEvent(
                        agent_id=agent_id,
                        timestamp=burst_t,
                        event_type="ssh_auth_failure",
                        source_ip=attacker,
                        dest_ip=DEFAULT_VICTIM_IP,
                        source_port=source_port,
                        dest_port=22,
                        protocol="ssh",
                        user_name=user,
                        rule_id="ssh_failed_password",
                        severity="Low",
                        raw_message=(
                            f"Failed password for {user} from {attacker} "
                            f"port {source_port} ssh2"
                        ),
                        mitre_technique="T1110",
                    )
                )
                burst_t = burst_t + timedelta(seconds=rng.uniform(0.5, 2.0))
            burst_t = burst_t + timedelta(seconds=burst_interval_s)

    return [event.as_dict() for event in events]


def _write_jsonl(path: Path, events: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")


def _push(url: str, events: list[dict], api_key: str) -> int:
    import httpx

    response = httpx.post(
        f"{url.rstrip('/')}/events/batch",
        json=events,
        headers={"X-API-Key": api_key},
        timeout=30.0,
    )
    response.raise_for_status()
    return len(events)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("data/events_ssh.jsonl"))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--agent-id", default="generator-1")
    parser.add_argument("--attacker-count", type=int, default=2)
    parser.add_argument("--failures-per-burst", type=int, default=16)
    parser.add_argument("--bursts", type=int, default=3)
    parser.add_argument("--burst-interval-s", type=int, default=300)
    parser.add_argument("--benign-interval-s", type=int, default=1800)
    parser.add_argument("--base-ts", type=float, default=None)
    parser.add_argument("--push", default=None, help="URL du collecteur (POST /events/batch)")
    parser.add_argument(
        "--push-api-key",
        default=os.environ.get("SOC_API_KEY"),
        help="Clé API du collecteur (défaut : variable d'environnement SOC_API_KEY)",
    )
    args = parser.parse_args(argv)

    rng = random.Random(args.seed)
    base = _base_timestamp(args.base_ts)
    events = make_events(
        rng,
        agent_id=args.agent_id,
        base=base,
        attacker_count=args.attacker_count,
        failures_per_burst=args.failures_per_burst,
        bursts=args.bursts,
        burst_interval_s=args.burst_interval_s,
        benign_interval_s=args.benign_interval_s,
    )

    if args.push:
        _push(args.push, events, args.push_api_key)
        print(f"Pousse {len(events)} evenements vers {args.push}")
    else:
        _write_jsonl(args.out, events)
        print(f"{len(events)} evenements ecrits dans {args.out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
