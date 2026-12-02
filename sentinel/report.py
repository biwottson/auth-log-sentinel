import csv
import io
import json
from dataclasses import asdict


def as_text(findings):
    if not findings:
        return "No suspicious activity detected.\n"
    lines = [f"{len(findings)} finding(s)", ""]
    for f in findings:
        lines.append(f"[{f.severity.upper()}] {f.rule}  ip={f.ip}  ({f.attack})")
        lines.append(f"    {f.detail}")
        if f.users:
            lines.append(f"    accounts: {', '.join(f.users[:8])}{' ...' if len(f.users) > 8 else ''}")
    return "\n".join(lines) + "\n"


def as_json(findings):
    return json.dumps([asdict(f) for f in findings], indent=2)


def summary_text(s):
    lines = [f"Events: {s['events']}  failed: {s['failed']}  accepted: {s['accepted']}"]
    if s["top_ips"]:
        lines.append("Top attacking IPs: " + ", ".join(f"{ip} ({n})" for ip, n in s["top_ips"]))
        lines.append("Most targeted accounts: " + ", ".join(f"{u} ({n})" for u, n in s["top_users"]))
    return "\n".join(lines) + "\n\n"


def as_csv(findings):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "rule", "ip", "attack", "detail", "accounts"])
    for f in findings:
        w.writerow([f.severity, f.rule, f.ip, f.attack, f.detail, ";".join(f.users)])
    return buf.getvalue()
