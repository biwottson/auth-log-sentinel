"""Generate a synthetic auth.log with three attacks hidden in normal traffic. No real data."""
import random
from datetime import datetime, timedelta

random.seed(7)
t = datetime(2026, 11, 3, 8, 0, 0)
out = []
def add(dt, msg, pid=1000):
    out.append(f"{dt:%b %e %H:%M:%S} web01 sshd[{pid + random.randint(0, 99)}]: {msg}")

for i in range(12):  # normal logins
    add(t + timedelta(minutes=i * 17), f"Accepted publickey for deploy from 10.0.0.{5 + i % 3} port 4{i}22 ssh2")
b = t + timedelta(hours=2)  # brute force, then success
for i in range(14):
    add(b + timedelta(seconds=i * 4), f"Failed password for root from 203.0.113.50 port 5{i}00 ssh2")
add(b + timedelta(seconds=70), "Accepted password for root from 203.0.113.50 port 5999 ssh2")
s = t + timedelta(hours=5)  # password spray
for i, u in enumerate(["admin", "test", "oracle", "ubuntu", "git", "postgres", "ftp"]):
    add(s + timedelta(seconds=i * 30), f"Failed password for invalid user {u} from 198.51.100.23 port 4{i}11 ssh2")
out.sort(key=lambda l: l[:15])
open("samples/auth.sample.log", "w").write("\n".join(out) + "\n")
print("wrote", len(out), "lines")
