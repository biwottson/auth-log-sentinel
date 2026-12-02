import unittest
from datetime import datetime, timedelta

from sentinel.detectors import (brute_force, filter_allowed, off_hours_login, password_spray, run_all,
                                success_after_failures, summarize)
from sentinel.html_report import render
from sentinel.parser import Event, parse_line

T = datetime(2026, 1, 1, 12, 0, 0)


def fails(ip, n, users=("root",), step=2):
    return [Event(T + timedelta(seconds=i * step), "h", "failed", users[i % len(users)], ip) for i in range(n)]


class ParserTests(unittest.TestCase):
    def test_failed_password(self):
        e = parse_line("Nov  3 10:15:22 web01 sshd[1234]: Failed password for root from 1.2.3.4 port 22 ssh2", 2026)
        self.assertEqual((e.kind, e.user, e.ip), ("failed", "root", "1.2.3.4"))

    def test_invalid_user(self):
        e = parse_line("Nov  3 10:15:22 web01 sshd[1]: Failed password for invalid user bob from 5.6.7.8 port 22 ssh2", 2026)
        self.assertEqual((e.kind, e.user, e.ip), ("failed", "bob", "5.6.7.8"))

    def test_accepted(self):
        e = parse_line("Nov  3 10:15:22 web01 sshd[1]: Accepted publickey for deploy from 10.0.0.5 port 22 ssh2", 2026)
        self.assertEqual(e.kind, "accepted")

    def test_ipv6(self):
        e = parse_line("Nov  3 10:15:22 web01 sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2", 2026)
        self.assertEqual(e.ip, "2001:db8::1")

    def test_ignores_noise(self):
        self.assertIsNone(parse_line("Nov  3 10:15:22 web01 cron[1]: job done", 2026))
        self.assertIsNone(parse_line("garbage", 2026))


class DetectorTests(unittest.TestCase):
    def test_brute_force_fires(self):
        self.assertEqual(len(brute_force(fails("9.9.9.9", 8))), 1)

    def test_slow_attempts_do_not_fire(self):
        self.assertEqual(brute_force(fails("9.9.9.9", 8, step=60)), [])

    def test_spray_fires(self):
        ev = fails("8.8.8.8", 6, users=("a", "b", "c", "d", "e", "f"), step=30)
        self.assertEqual(len(password_spray(ev)), 1)

    def test_success_after_failures_is_critical(self):
        ev = fails("7.7.7.7", 4) + [Event(T + timedelta(minutes=5), "h", "accepted", "root", "7.7.7.7")]
        f = success_after_failures(ev)
        self.assertEqual(f[0].severity, "critical")

    def test_threshold_is_configurable(self):
        self.assertEqual(len(run_all(fails("9.9.9.9", 3), bf_threshold=3)), 1)
        self.assertEqual(run_all(fails("9.9.9.9", 3), bf_threshold=4), [])

    def test_off_hours_login(self):
        night = Event(datetime(2026, 1, 1, 3, 0, 0), "h", "accepted", "root", "5.5.5.5")
        day = Event(datetime(2026, 1, 1, 14, 0, 0), "h", "accepted", "root", "5.5.5.5")
        self.assertEqual(len(off_hours_login([night, day])), 1)

    def test_allowlist_cidr(self):
        ev = fails("10.0.0.7", 8) + fails("9.9.9.9", 8)
        kept = filter_allowed(ev, ["10.0.0.0/24"])
        self.assertTrue(all(e.ip == "9.9.9.9" for e in kept))

    def test_summary_counts(self):
        s = summarize(fails("9.9.9.9", 4) + [Event(T, "h", "accepted", "deploy", "10.0.0.5")])
        self.assertEqual((s["failed"], s["accepted"], s["top_ips"][0][0]), (4, 1, "9.9.9.9"))

    def test_html_report_escapes_attacker_input(self):
        ev = [Event(T + timedelta(seconds=i), "h", "failed", "<script>alert(1)</script>", "9.9.9.9") for i in range(6)]
        page = render(ev, run_all(ev), summarize(ev))
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_clean_traffic(self):
        ev = [Event(T, "h", "accepted", "deploy", "10.0.0.5")]
        self.assertEqual(run_all(ev), [])


if __name__ == "__main__":
    unittest.main()
