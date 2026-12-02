import argparse
import sys
from datetime import datetime

from . import __version__
from .detectors import filter_allowed, run_all, summarize
from .html_report import render
from .parser import parse_lines
from .report import as_csv, as_json, as_text, summary_text


def main(argv=None):
    p = argparse.ArgumentParser(prog="sentinel", description="Detect SSH attacks in a Linux auth log.")
    p.add_argument("logfile", help="path to auth.log (use - for stdin)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year of the log (syslog omits it)")
    p.add_argument("--json", action="store_true", help="output JSON instead of text")
    p.add_argument("--csv", action="store_true", help="output CSV (for spreadsheets or a SIEM import)")
    p.add_argument("--html", metavar="FILE", help="also write a self-contained HTML dashboard to FILE")
    p.add_argument("--allow", action="append", default=[], metavar="IP/CIDR", help="ignore this IP or range (repeatable)")
    p.add_argument("--quiet-hours", default="22-5", help="off-hours window as START-END, 24h clock (default 22-5)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--bf-threshold", type=int, default=5, help="failures that trigger brute_force (default 5)")
    p.add_argument("--bf-window", type=int, default=120, help="brute_force window in seconds (default 120)")
    p.add_argument("--spray-users", type=int, default=5, help="distinct accounts that trigger password_spray (default 5)")
    p.add_argument("--success-failures", type=int, default=3, help="prior failures before a success is flagged (default 3)")
    a = p.parse_args(argv)
    fh = sys.stdin if a.logfile == "-" else open(a.logfile, errors="replace")
    with fh:
        events = filter_allowed(list(parse_lines(fh, a.year)), a.allow)
    qs, qe = (int(x) for x in a.quiet_hours.split("-"))
    findings = run_all(events, a.bf_threshold, a.bf_window, a.spray_users, a.success_failures, (qs, qe))
    if a.html:
        with open(a.html, "w", encoding="utf-8") as out:
            out.write(render(events, findings, summarize(events)))
    if a.json:
        print(as_json(findings))
    elif a.csv:
        print(as_csv(findings), end="")
    else:
        print(summary_text(summarize(events)) + as_text(findings), end="")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
