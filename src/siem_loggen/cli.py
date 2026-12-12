from __future__ import annotations

import argparse
from datetime import datetime, timezone

from .generator import GenConfig, write_outputs


def parse_start(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="siem_loggen", description="Generate synthetic SIEM auth/API logs (JSONL).")
    ap.add_argument("--seed", type=int, default=1337, help="PRNG seed; same seed + args => byte-identical output")
    ap.add_argument("--out", default="out", help="output directory (created if missing)")
    ap.add_argument("--start", type=parse_start, default="2026-01-05T00:00:00Z", help="window start, ISO-8601 UTC")
    ap.add_argument("--hours", type=int, default=24, help="window length in hours")
    ap.add_argument("--users", type=int, default=60, help="number of baseline users")
    ap.add_argument("--no-attacks", action="store_true", help="baseline traffic only")
    ap.add_argument("--labels", action="store_true", help="also write labels.jsonl ground truth (event_id -> scenario)")
    a = ap.parse_args(argv)
    if isinstance(a.start, str):
        a.start = parse_start(a.start)
    cfg = GenConfig(seed=a.seed, start=a.start, hours=a.hours, users=a.users, attacks=not a.no_attacks)
    counts = write_outputs(cfg, a.out, labels=a.labels)
    for name, n in counts.items():
        print(f"{name}: {n} events")
    return 0
