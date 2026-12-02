# Tutorial: investigating an SSH attack with auth-log-sentinel

This walkthrough follows a realistic incident from first run to response. It uses the synthetic log in `samples/`, so you can follow along without touching a real server.

**You will learn how to:** run the tool, read the findings, use the dashboard, and decide what to do next.

## Scenario

A web server (`web01`) exposes SSH to the internet. Overnight, someone hammered it with login attempts. You have the `auth.log` and need to answer three questions: Was there an attack? Did it work? What do we do now?

## Step 1: Run the analysis

```bash
git clone https://github.com/biwottson/auth-log-sentinel.git
cd auth-log-sentinel
python3 -m sentinel samples/auth.sample.log --year 2026
```

On a real server the log is usually `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure` (RHEL, CentOS). Syslog lines carry no year, so pass `--year`.

![Terminal output](01-terminal.png)

The summary at the top tells you the scale: 34 events, 21 failures and two IPs responsible for all of them. Below it, findings are sorted with the most serious first.

## Step 2: Read the findings

| Finding | What it means | MITRE ATT&CK |
|---|---|---|
| `brute_force` from `203.0.113.50` | 14 failed logins against `root` in under a minute | T1110.001 |
| `success_after_failures` from `203.0.113.50` | The same IP then **logged in as root** | T1078 |
| `password_spray` from `198.51.100.23` | One failed attempt against each of 7 accounts | T1110.003 |
| `brute_force` from `198.51.100.23` | Those attempts were fast enough to count as brute force too | T1110.001 |

**The critical finding is the one to act on first.** Brute force that fails is noise. Brute force that is followed by a success means an attacker may now be inside.

The spraying IP is different in style: one attempt per account is a way to stay under lockout limits. It has no success, so it is a lower priority, but its account list (`admin`, `oracle`, `postgres`, ...) shows what the attacker expects to find.

## Step 3: Open the dashboard

```bash
python3 -m sentinel samples/auth.sample.log --year 2026 --html report.html
```

Open `report.html` in a browser. It is a single file with no network access, so it is safe to attach to a ticket or email to a teammate.

![Dashboard overview](02-dashboard.png)

Read it top to bottom:

1. **Cards** give the scale at a glance. A red Critical card means start there.
2. **Failed logins per hour** shows when the attack happened. A spike at an odd hour is a classic sign of automation.
3. **Top attacking IPs** and **Most targeted accounts** show who and what. `root` taking most of the hits is typical.
4. **Findings** is the table you work from.

## Step 4: Investigate a finding

Click any row to open its detail panel.

![Finding detail](03-finding-detail.png)

The panel gives the exact evidence, the accounts involved, recommended next steps and a link to the matching MITRE ATT&CK technique. For `success_after_failures` the advice is to treat it as a compromise: check the session, kill it, rotate credentials and look for new SSH keys or other persistence.

## Step 5: Filter and search

Use the severity buttons to focus. Here only the High findings are shown:

![Filtered view](04-filter-critical.png)

The search box matches IPs, rules and account names. Click a column heading to sort.

## Step 6: Respond

Do these in order:

1. **Contain.** If the success was real, end that session and lock or rotate the account.
2. **Block.** Click **Copy blocklist** for ready-made `ufw deny` commands for the public IPs. Read them before you run them. Private addresses are left out on purpose, so you do not lock out your own network.
3. **Harden.** Set `PasswordAuthentication no` and use keys, disable root login (`PermitRootLogin no`), and add rate limiting or fail2ban.
4. **Record.** Click **Export CSV** or **Export JSON** and attach the file to your incident notes.

## Step 7: Tune it for your environment

```bash
# ignore your own scanner and VPN range
python3 -m sentinel /var/log/auth.log --year 2026 --allow 10.0.0.0/24

# stricter brute-force rule: 10 failures in 60 seconds
python3 -m sentinel /var/log/auth.log --year 2026 --bf-threshold 10 --bf-window 60

# machine-readable output for a pipeline
python3 -m sentinel /var/log/auth.log --year 2026 --json
```

The exit code is 1 when anything is found, so it can run from cron and alert on failure.

## Limits to keep in mind

- It reads OpenSSH events only, and it sees what is in the log file. If an attacker cleared the log, there is nothing to find.
- Thresholds are heuristics. A noisy internet-facing server may need higher values, and a quiet internal one lower.
- A tool like this supports an investigation. It does not replace one.
