# auth-log-sentinel

![CI](https://github.com/biwottson/auth-log-sentinel/actions/workflows/ci.yml/badge.svg) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green)

A small Python tool that reads a Linux SSH authentication log and flags attacks against it. It uses only the standard library.

![Dashboard](docs/02-dashboard.png)

**New here?** Follow the [step-by-step tutorial](docs/TUTORIAL.md), which walks through a full incident from first run to response.

## What it detects

| Rule | What it looks for | MITRE ATT&CK |
|---|---|---|
| `brute_force` | 5 or more failed logins from one IP within 2 minutes | T1110.001 |
| `password_spray` | One IP failing against 5 or more different accounts | T1110.003 |
| `off_hours_login` | A successful login during quiet hours (default 22:00 to 05:00) | T1078 |
| `success_after_failures` | A successful login from an IP that had 3 or more earlier failures (possible compromise) | T1078 |

## Usage

```bash
python3 -m sentinel /var/log/auth.log --year 2026
python3 -m sentinel samples/auth.sample.log --year 2026 --json
```

## Dashboard

```bash
python3 -m sentinel samples/auth.sample.log --year 2026 --html report.html
```

Writes a self-contained HTML dashboard (summary cards, failed logins per hour, top attacking IPs, targeted accounts and a findings table with ATT&CK tags). It is interactive (severity filters, search, sortable columns, a detail panel with response advice and a MITRE ATT&CK link, CSV and JSON export, and a copy-blocklist button that writes `ufw` commands for public IPs only). It makes no network requests, enforced by a Content-Security-Policy. Log values are never inserted as HTML, because usernames in auth logs are attacker-controlled. A pre-built example is in `docs/sample-report.html`; download it and open it in a browser.

Output formats: text (with a summary of top attacking IPs and targeted accounts), `--json` and `--csv`. Use `--allow 10.0.0.0/24` to ignore your own scanners and `--quiet-hours 20-6` to change the off-hours window.

Thresholds are adjustable, for example `--bf-threshold 10 --bf-window 60 --spray-users 8`. Run `python3 -m sentinel --help` for all options.

The exit code is 1 when something is found and 0 when the log is clean, so it can run from cron or a script.

## Try it

```bash
python3 samples/make_sample.py     # builds a synthetic log with 3 attack patterns
python3 -m unittest discover -s tests -v
```

The sample log is generated and contains no real data. The IP addresses come from reserved documentation ranges.

## How it compares

Simple scripts count failures per IP. This tool also correlates events: it separates brute force from spraying, flags a success after failures (the case that matters most), flags off-hours logins, supports IPv6 and allowlists, and ships tests and CI.

## Layout

- `sentinel/parser.py` turns log lines into events.
- `sentinel/detectors.py` holds the detection rules.
- `sentinel/report.py` writes text, JSON or CSV output.
- `sentinel/html_report.py` builds the HTML dashboard.
- `docs/` holds the tutorial, screenshots and a sample report.
- `tests/` holds unit tests for the parser and every rule.

## Limits and next steps

Only OpenSSH events are parsed. Planned additions: `journald` input, GeoIP enrichment and a live tail mode.

## License

MIT. See `LICENSE`.
