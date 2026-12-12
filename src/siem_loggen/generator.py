"""Synthetic auth + API telemetry.

Determinism: every random choice comes from one ``random.Random(seed)``;
timestamps derive from ``GenConfig.start`` (never the wall clock); event ids
are sequential. Same config => byte-identical files.

Safety: all source IPs are RFC 5737 documentation ranges or RFC 1918 space,
and no real credentials/tokens are ever emitted (sessions are short hashes).
"""
from __future__ import annotations

import hashlib
import json
import os
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "okhttp/4.12.0",
]
ATTACK_UAS = ["python-requests/2.32.3", "curl/8.5.0", "Go-http-client/2.0", "Hydra v9.5"]
# Relative traffic weight per UTC hour (office-hours peak).
HOUR_WEIGHT = [1, 1, 1, 1, 1, 2, 3, 5, 8, 10, 10, 9, 8, 9, 10, 10, 9, 7, 5, 4, 3, 2, 2, 1]
FIRST = ["amina", "bilal", "chen", "diana", "elif", "farhan", "gita", "hassan", "ivan", "jun", "kiran", "lena",
         "maya", "noor", "omar", "priya", "qasim", "rania", "sara", "tariq", "uma", "vik", "wei", "yusra", "zain"]
CITIES = ["Islamabad", "Lahore", "Karachi", "Dubai", "London", "Berlin", "Toronto", "Singapore"]


@dataclass(frozen=True)
class GenConfig:
    seed: int = 1337
    start: datetime = datetime(2026, 1, 5, tzinfo=timezone.utc)
    hours: int = 24
    users: int = 60
    attacks: bool = True


class _Ctx:
    def __init__(self, cfg: GenConfig):
        self.cfg = cfg
        self.rng = random.Random(cfg.seed)
        self.t0 = cfg.start.astimezone(timezone.utc)
        self.span = cfg.hours * 3600.0
        self.events: list[dict] = []

    def ts(self, offset: float) -> datetime:
        return self.t0 + timedelta(seconds=offset)

    def add(self, kind: str, offset: float, scenario: str, **fields) -> None:
        if not 0 <= offset < self.span:
            return
        self.events.append({"_t": offset, "_kind": kind, "_scenario": scenario, "ts": self.ts(offset), **fields})

    def rand_offset(self) -> float:
        """Pick a time in the window weighted by the diurnal curve."""
        rng = self.rng
        while True:
            off = rng.uniform(0, self.span)
            hour = self.ts(off).hour
            if rng.random() < HOUR_WEIGHT[hour] / 10:
                return off


def _sess(seed: int, user: str, n: int) -> str:
    return "s_" + hashlib.sha256(f"{seed}:{user}:{n}".encode()).hexdigest()[:12]


def _make_users(ctx: _Ctx) -> list[dict]:
    rng = ctx.rng
    users = []
    for i in range(ctx.cfg.users):
        name = f"{FIRST[i % len(FIRST)]}{i // len(FIRST) or ''}"
        users.append({
            "id": f"u{1000 + i}",
            "name": name,
            "email": f"{name}@example.test",
            "ip": f"203.0.113.{rng.randint(2, 250)}" if rng.random() < 0.6 else f"198.51.100.{rng.randint(2, 250)}",
            "ua": rng.choice(USER_AGENTS),
            "geo": rng.choice(CITIES),
            "mfa": rng.random() < 0.7,
            # each user owns a contiguous slice of object ids -> IDOR ground truth
            "orders": list(range(5000 + i * 20, 5000 + i * 20 + rng.randint(5, 20))),
        })
    return users


def _baseline(ctx: _Ctx, users: list[dict]) -> None:
    rng = ctx.rng
    per_user = max(3, int(ctx.cfg.hours * 0.6))
    for u in users:
        for n in range(per_user):
            off = ctx.rand_offset()
            sid = _sess(ctx.cfg.seed, u["id"], n)
            # Occasional typo before a successful login.
            if rng.random() < 0.08:
                ctx.add("auth", off - rng.uniform(3, 20), "baseline", event="login", outcome="failure",
                        reason="bad_password", user=u["email"], user_id=u["id"], src_ip=u["ip"], ua=u["ua"], geo=u["geo"])
            ctx.add("auth", off, "baseline", event="login", outcome="success", reason=None,
                    user=u["email"], user_id=u["id"], src_ip=u["ip"], ua=u["ua"], geo=u["geo"],
                    mfa=("passed" if u["mfa"] else "not_enrolled"), session=sid)
            t = off + rng.uniform(1, 4)
            for _ in range(rng.randint(2, 12)):
                t += rng.expovariate(1 / 25)
                r = rng.random()
                if r < 0.45:
                    oid = rng.choice(u["orders"])
                    ctx.add("api", t, "baseline", method="GET", path=f"/api/v1/orders/{oid}", status=200,
                            user_id=u["id"], session=sid, src_ip=u["ip"], ua=u["ua"], resource_owner=u["id"],
                            authz="allow", bytes=rng.randint(600, 4000), latency_ms=rng.randint(18, 140))
                elif r < 0.65:
                    ctx.add("api", t, "baseline", method="GET", path="/api/v1/orders", status=200,
                            user_id=u["id"], session=sid, src_ip=u["ip"], ua=u["ua"], resource_owner=u["id"],
                            authz="allow", bytes=rng.randint(1500, 9000), latency_ms=rng.randint(30, 220))
                elif r < 0.80:
                    ctx.add("api", t, "baseline", method="GET", path="/api/v1/profile", status=200,
                            user_id=u["id"], session=sid, src_ip=u["ip"], ua=u["ua"], resource_owner=u["id"],
                            authz="allow", bytes=rng.randint(300, 900), latency_ms=rng.randint(10, 60))
                elif r < 0.90:
                    ctx.add("api", t, "baseline", method="POST", path="/api/v1/orders", status=201,
                            user_id=u["id"], session=sid, src_ip=u["ip"], ua=u["ua"], resource_owner=u["id"],
                            authz="allow", bytes=rng.randint(200, 700), latency_ms=rng.randint(60, 380))
                elif r < 0.96:
                    ctx.add("api", t, "baseline", method="GET", path=f"/api/v1/orders/{rng.randint(9000, 9999)}",
                            status=404, user_id=u["id"], session=sid, src_ip=u["ip"], ua=u["ua"], resource_owner=None,
                            authz="allow", bytes=90, latency_ms=rng.randint(8, 40))
                else:
                    ctx.add("api", t, "baseline", method="GET", path="/api/v1/profile", status=500,
                            user_id=u["id"], session=sid, src_ip=u["ip"], ua=u["ua"], resource_owner=u["id"],
                            authz="allow", bytes=120, latency_ms=rng.randint(300, 1500))
            ctx.add("auth", t + rng.uniform(5, 60), "baseline", event="logout", outcome="success", reason=None,
                    user=u["email"], user_id=u["id"], src_ip=u["ip"], ua=u["ua"], geo=u["geo"], session=sid)


def _brute_force(ctx: _Ctx, users: list[dict]) -> None:
    """One IP hammering one account; ends with a successful login (compromise)."""
    rng = ctx.rng
    victim = rng.choice(users)
    ip = f"192.0.2.{rng.randint(10, 240)}"
    ua = rng.choice(ATTACK_UAS)
    t = ctx.span * rng.uniform(0.15, 0.4)
    for _ in range(rng.randint(60, 120)):
        t += rng.uniform(0.4, 2.5)
        ctx.add("auth", t, "brute_force", event="login", outcome="failure", reason="bad_password",
                user=victim["email"], user_id=victim["id"], src_ip=ip, ua=ua, geo="Unknown")
    ctx.add("auth", t + rng.uniform(1, 3), "brute_force", event="login", outcome="success", reason=None,
            user=victim["email"], user_id=victim["id"], src_ip=ip, ua=ua, geo="Unknown",
            mfa=("not_enrolled" if not victim["mfa"] else "bypassed"), session=_sess(ctx.cfg.seed, victim["id"], 9001))


def _password_spray(ctx: _Ctx, users: list[dict]) -> None:
    """Low-and-slow: a few IPs, many accounts, ~1 try per account, plus unknown users."""
    rng = ctx.rng
    ips = [f"198.51.100.{rng.randint(251, 254)}", f"203.0.113.{rng.randint(251, 254)}", f"192.0.2.{rng.randint(241, 254)}"]
    ua = rng.choice(ATTACK_UAS)
    t = ctx.span * rng.uniform(0.5, 0.7)
    targets = rng.sample(users, k=min(len(users), 40))
    for u in targets:
        t += rng.uniform(8, 40)
        ctx.add("auth", t, "password_spray", event="login", outcome="failure", reason="bad_password",
                user=u["email"], user_id=u["id"], src_ip=rng.choice(ips), ua=ua, geo="Unknown")
    for g in rng.sample(FIRST, k=8):
        t += rng.uniform(8, 40)
        ctx.add("auth", t, "password_spray", event="login", outcome="failure", reason="unknown_user",
                user=f"{g}.admin@example.test", user_id=None, src_ip=rng.choice(ips), ua=ua, geo="Unknown")


def _idor(ctx: _Ctx, users: list[dict]) -> None:
    """Authenticated user walks sequential order ids that belong to other users."""
    rng = ctx.rng
    attacker = rng.choice(users)
    sid = _sess(ctx.cfg.seed, attacker["id"], 7001)
    ip = f"203.0.113.{rng.randint(2, 250)}"
    ua = rng.choice(ATTACK_UAS)
    t = ctx.span * rng.uniform(0.72, 0.9)
    ctx.add("auth", t - 2, "idor_probe", event="login", outcome="success", reason=None, user=attacker["email"],
            user_id=attacker["id"], src_ip=ip, ua=ua, geo=attacker["geo"], mfa="passed", session=sid)
    owner_of = {oid: u["id"] for u in users for oid in u["orders"]}
    start = rng.randint(5000, 5000 + max(1, len(users) - 10) * 20)
    for oid in range(start, start + rng.randint(120, 260)):
        t += rng.uniform(0.15, 0.9)
        owner = owner_of.get(oid)
        if owner is None:
            status, authz, size = 404, "allow", 90
        elif owner == attacker["id"]:
            status, authz, size = 200, "allow", rng.randint(600, 4000)
        elif rng.random() < 0.06:  # a few endpoints are missing the ownership check
            status, authz, size = 200, "allow", rng.randint(600, 4000)
        else:
            status, authz, size = 403, "deny_not_owner", 64
        ctx.add("api", t, "idor_probe", method="GET", path=f"/api/v1/orders/{oid}", status=status,
                user_id=attacker["id"], session=sid, src_ip=ip, ua=ua, resource_owner=owner, authz=authz,
                bytes=size, latency_ms=rng.randint(6, 45))


def generate(cfg: GenConfig) -> list[dict]:
    ctx = _Ctx(cfg)
    users = _make_users(ctx)
    _baseline(ctx, users)
    if cfg.attacks:
        _brute_force(ctx, users)
        _password_spray(ctx, users)
        _idor(ctx, users)
    ctx.events.sort(key=lambda e: (e["_t"], e["_kind"], e.get("user_id") or "", e.get("path") or ""))
    for n, e in enumerate(ctx.events):
        e["event_id"] = f"evt-{cfg.seed:08x}-{n:07d}"
    return ctx.events


def _fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _public(e: dict) -> dict:
    out = {"ts": _fmt_ts(e["ts"]), "event_id": e["event_id"]}
    out.update({k: v for k, v in e.items() if not k.startswith("_") and k not in ("ts", "event_id")})
    return out


def write_outputs(cfg: GenConfig, out_dir: str, labels: bool = False) -> dict[str, int]:
    events = generate(cfg)
    os.makedirs(out_dir, exist_ok=True)
    counts: dict[str, int] = {}
    for kind, fname in (("auth", "auth.jsonl"), ("api", "api.jsonl")):
        rows = [e for e in events if e["_kind"] == kind]
        with open(os.path.join(out_dir, fname), "w", encoding="utf-8", newline="\n") as f:
            for e in rows:
                f.write(json.dumps(_public(e), separators=(",", ":"), sort_keys=False) + "\n")
        counts[fname] = len(rows)
    if labels:
        with open(os.path.join(out_dir, "labels.jsonl"), "w", encoding="utf-8", newline="\n") as f:
            for e in events:
                f.write(json.dumps({"event_id": e["event_id"], "scenario": e["_scenario"]}, separators=(",", ":")) + "\n")
        counts["labels.jsonl"] = len(events)
    return counts
