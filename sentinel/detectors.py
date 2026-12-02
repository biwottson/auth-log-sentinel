"""Detection rules. Each returns a list of Finding objects."""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Dict, List

from .parser import Event


@dataclass
class Finding:
    rule: str
    severity: str
    ip: str
    detail: str
    attack: str  # MITRE ATT&CK technique
    users: List[str] = field(default_factory=list)


def _by_ip(events: List[Event]) -> Dict[str, List[Event]]:
    groups: Dict[str, List[Event]] = defaultdict(list)
    for e in sorted(events, key=lambda x: x.time):
        groups[e.ip].append(e)
    return groups


def brute_force(events, threshold=5, window=timedelta(minutes=2)):
    """Many failures from one IP inside a short window (T1110.001)."""
    out = []
    for ip, evs in _by_ip(events).items():
        fails = [e for e in evs if e.kind == "failed"]
        start = 0
        for end in range(len(fails)):
            while fails[end].time - fails[start].time > window:
                start += 1
            if end - start + 1 >= threshold:
                n = len([f for f in fails if f.time >= fails[start].time and f.time <= fails[start].time + window])
                out.append(Finding("brute_force", "high", ip,
                                   f"{n} failed logins within {int(window.total_seconds())}s starting {fails[start].time:%H:%M:%S}",
                                   "T1110.001", sorted({f.user for f in fails})))
                break
    return out


def password_spray(events, min_users=5):
    """One IP failing against many different accounts (T1110.003)."""
    out = []
    for ip, evs in _by_ip(events).items():
        users = {e.user for e in evs if e.kind == "failed"}
        if len(users) >= min_users:
            out.append(Finding("password_spray", "high", ip,
                               f"failed logins against {len(users)} different accounts", "T1110.003", sorted(users)))
    return out


def success_after_failures(events, min_failures=3):
    """A successful login from an IP that had earlier failures: possible compromise (T1078)."""
    out = []
    for ip, evs in _by_ip(events).items():
        fails = 0
        for e in evs:
            if e.kind == "failed":
                fails += 1
            elif e.kind == "accepted" and fails >= min_failures:
                out.append(Finding("success_after_failures", "critical", ip,
                                   f"'{e.user}' logged in at {e.time:%Y-%m-%d %H:%M:%S} after {fails} failures",
                                   "T1078", [e.user]))
                break
    return out


def off_hours_login(events, start=22, end=5):
    """Successful login outside normal hours (T1078). Window wraps midnight."""
    out = []
    for e in events:
        if e.kind != "accepted":
            continue
        h = e.time.hour
        off = (h >= start or h < end) if start > end else (start <= h < end)
        if off:
            out.append(Finding("off_hours_login", "medium", e.ip,
                               f"'{e.user}' logged in at {e.time:%Y-%m-%d %H:%M:%S}, outside quiet hours {start:02d}:00-{end:02d}:00",
                               "T1078", [e.user]))
    return out


def summarize(events, top=5):
    """Top attacking IPs and most-targeted accounts by failed logins."""
    from collections import Counter
    ips = Counter(e.ip for e in events if e.kind == "failed")
    users = Counter(e.user for e in events if e.kind == "failed")
    return {"events": len(events), "failed": sum(ips.values()),
            "accepted": sum(1 for e in events if e.kind == "accepted"),
            "top_ips": ips.most_common(top), "top_users": users.most_common(top)}


def filter_allowed(events, allow):
    """Drop events from allowlisted IPs or CIDR ranges (e.g. your own scanners)."""
    import ipaddress
    nets = [ipaddress.ip_network(a, strict=False) for a in allow]
    def ok(ip):
        try:
            return not any(ipaddress.ip_address(ip) in n for n in nets)
        except ValueError:
            return True
    return [e for e in events if ok(e.ip)]


def run_all(events, bf_threshold=5, bf_window=120, spray_users=5, success_failures=3, quiet_hours=(22, 5)):
    findings = (brute_force(events, bf_threshold, timedelta(seconds=bf_window))
                + password_spray(events, spray_users)
                + success_after_failures(events, success_failures)
                + off_hours_login(events, *quiet_hours))
    order = {"critical": 0, "high": 1, "medium": 2}
    return sorted(findings, key=lambda f: (order.get(f.severity, 9), f.ip))
