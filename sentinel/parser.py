"""Parse OpenSSH events from syslog-style auth logs (e.g. /var/log/auth.log)."""
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator, Optional

LINE = re.compile(r"^(?P<ts>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$")
FAILED = re.compile(r"Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
ACCEPTED = re.compile(r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")


@dataclass(frozen=True)
class Event:
    time: datetime
    host: str
    kind: str  # "failed" or "accepted"
    user: str
    ip: str
    method: str = ""


def parse_line(line: str, year: int) -> Optional[Event]:
    m = LINE.match(line.rstrip("\n"))
    if not m:
        return None
    try:
        ts = datetime.strptime(f"{year} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    msg = m["msg"]
    for rx, kind in ((FAILED, "failed"), (INVALID, "failed"), (ACCEPTED, "accepted")):
        g = rx.search(msg)
        if g:
            d = g.groupdict()
            return Event(ts, m["host"], kind, d["user"], d["ip"], d.get("method", ""))
    return None


def parse_lines(lines: Iterable[str], year: int) -> Iterator[Event]:
    for line in lines:
        ev = parse_line(line, year)
        if ev:
            yield ev
