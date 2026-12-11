# Node 4 tests: the collector joins scan -> snapshot -> diff -> alerts and runs unattended.
# Run from week4/:   python3 -m unittest discover tests
# The scan, discovery and classify steps are fakes here; the real ones (week 2, needs root) are wired in main().
import json
import logging
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
import collector
from collector import (EXIT_FAILED, EXIT_OK, EXIT_PARTIAL, EXIT_REFUSED, EXIT_SKIPPED, RedactFilter,
                       acquire_lock, check_scope, coverage_from, host_status, load_state, redact, run,
                       save_state, score_report, split_scope)

X, Y, Z, KALI = "192.168.1.250", "192.168.1.251", "192.168.1.252", "192.168.1.249"
MON = datetime(2026, 12, 7, 3, 0, tzinfo=timezone.utc)
TUE = datetime(2026, 12, 8, 3, 0, tzinfo=timezone.utc)
WED = datetime(2026, 12, 9, 3, 0, tzinfo=timezone.utc)

OPEN = {"tcp": {22: {"state": "open"}}, "udp": {}}
FILTERED = {"tcp": {22: {"state": "filtered"}, 80: {"state": "filtered"}}, "udp": {161: {"state": "open|filtered"}}}


def f(ip, port, rule, severity="high", confidence="confirmed"):
    return {"ip": ip, "port": port, "protocol": "tcp", "rule": rule, "severity": severity,
            "confidence": confidence, "title": rule, "evidence": "", "remediation": "", "names": []}


def snap(coverage, findings=(), when=MON):
    return {"generated_at": when.isoformat(), "coverage": coverage, "assets": [], "findings": list(findings)}


class ScopeTest(unittest.TestCase):

    def test_scope_must_sit_inside_the_lab(self):
        check_scope("192.168.1.248/29")
        check_scope("192.168.1.250/32")
        for bad in ("192.168.1.0/24", "10.0.0.0/8", "not-a-network"):
            with self.assertRaises(ValueError, msg=bad):
                check_scope(bad)

    def test_split_scope(self):
        names = {X: ["admin.seclab.test"], "10.0.0.5": ["promo.seclab.test"], KALI: ["kali.seclab.test"]}
        inside, outside = split_scope(names, "192.168.1.248/29", own_ip=KALI)
        self.assertEqual({X: ["admin.seclab.test"]}, inside)         # Kali itself is never scanned
        self.assertEqual({"10.0.0.5": ["promo.seclab.test"]}, outside)


class CoverageTest(unittest.TestCase):

    def test_one_open_port_means_up(self):
        self.assertEqual("up", host_status(OPEN))
        self.assertEqual("up", host_status({"udp": {53: {"state": "open"}}}))

    def test_filtered_and_open_filtered_are_not_evidence(self):
        self.assertEqual("down", host_status(FILTERED))             # -Pn listed it, but nothing answered
        self.assertEqual("down", host_status({}))

    def test_a_failed_scan_is_error(self):
        self.assertEqual("error", host_status({"error": "timeout"}))

    def test_a_host_the_scan_never_reported_is_error(self):
        self.assertEqual({X: "up", Y: "error"}, coverage_from({X: OPEN}, [X, Y]))


class ScoreTest(unittest.TestCase):
    """The check 4.1 example: unknown is None, never 100 and never Monday's number."""

    def setUp(self):
        monday = snap({X: "up", Y: "up", Z: "up"},
                      [f(X, 6379, "redis-no-auth", "critical"), f(X, 80, "a", "high"), f(X, 81, "b", "high"),
                       f(X, 82, "c", "high"), f(Y, 443, "d", "high"), f(Y, 444, "e", "high"), f(Y, 445, "f", "high")])
        self.base = collector.baseline([monday])

    def test_check_question(self):
        tue = snap({X: "down", Y: "error", Z: "up"}, when=TUE)
        report = score_report(tue, self.base)
        self.assertEqual({"score": None, "previous": 45, "change": None}, report["hosts"][X])
        self.assertEqual({"score": None, "previous": 70, "change": None}, report["hosts"][Y])
        self.assertEqual({"score": 100, "previous": 100, "change": 0}, report["hosts"][Z])
        self.assertIsNone(report["total"])

    def test_all_up_gives_a_total_and_changes(self):
        tue = snap({X: "up", Y: "up", Z: "up"}, [f(X, 80, "a", "high"), f(Y, 443, "d", "high")], when=TUE)
        report = score_report(tue, self.base)
        self.assertEqual({"score": 90, "previous": 45, "change": 45}, report["hosts"][X])
        self.assertEqual(80, report["total"])

    def test_a_host_missing_from_this_run_makes_the_total_unknown(self):
        tue = snap({X: "up", Z: "up"}, when=TUE)                                       # Y not even attempted
        report = score_report(tue, self.base)
        self.assertIsNone(report["hosts"][Y]["score"])
        self.assertIsNone(report["total"])

    def test_a_new_host_has_no_previous(self):
        tue = snap({X: "up", Y: "up", Z: "up", "192.168.1.253": "up"}, when=TUE)
        self.assertEqual({"score": 100, "previous": None, "change": None},
                         score_report(tue, self.base)["hosts"]["192.168.1.253"])


class RedactTest(unittest.TestCase):

    def test_redact(self):
        self.assertEqual("GET /host?key=*** failed", redact("GET /host?key=s3cr3tKEY failed", ["s3cr3tKEY"]))

    def test_empty_secrets_are_ignored(self):
        self.assertEqual("nothing to hide", redact("nothing to hide", ["", None]))   # "" would match everywhere

    def test_the_filter_catches_secrets_passed_as_arguments(self):
        logger = logging.getLogger("collector.redact-test")
        logger.propagate = False
        with self.assertLogs(logger, level="INFO") as cm:
            logger.handlers[-1].addFilter(RedactFilter(["s3cr3tKEY"]))
            logger.info("calling %s with key %s", "shodan", "s3cr3tKEY")
        self.assertEqual(["calling shodan with key ***"], [r.getMessage() for r in cm.records])


class FilesTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_only_one_holder_of_the_lock(self):
        first = acquire_lock(self.dir / "collector.lock")
        self.assertIsNotNone(first)
        self.assertIsNone(acquire_lock(self.dir / "collector.lock"))
        os.close(first)                                            # what the kernel does when the process dies
        again = acquire_lock(self.dir / "collector.lock")
        self.assertIsNotNone(again)
        os.close(again)

    def test_state_round_trip(self):
        path = self.dir / "alerts" / "state.json"
        self.assertEqual({}, load_state(path))                      # no file yet
        save_state({"host:x:new": {"status": "open"}}, path)
        self.assertEqual({"host:x:new": {"status": "open"}}, load_state(path))
        self.assertEqual(["state.json"], sorted(p.name for p in path.parent.iterdir()))   # no .tmp left


class Lab:
    """Fake discover/scan/classify. Change .scans and .findings between runs."""

    def __init__(self):
        self.names = {X: ["admin.seclab.test"], Y: ["staging.seclab.test"], Z: ["db.seclab.test"]}
        self.scans = {X: OPEN, Y: OPEN, Z: OPEN}
        self.findings = {X: [], Y: [], Z: []}
        self.scanned = []

    def discover(self):
        return dict(self.names)

    def scan(self, ips):
        self.scanned.append(list(ips))
        return {ip: self.scans[ip] for ip in ips if ip in self.scans}

    def classify(self, hosts, names_by_ip):
        return {"assets": [{"ip": ip, "names": names_by_ip[ip], "services": []} for ip in sorted(hosts)],
                "findings": [x for ip in sorted(hosts) for x in self.findings[ip]]}


class RunTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.lab = Lab()

    def tearDown(self):
        self.tmp.cleanup()

    def run_at(self, when, **kw):
        return run(self.home, self.lab.discover, self.lab.scan, self.lab.classify, when, own_ip=KALI, **kw)

    def snapshots(self):
        return sorted(p.name for p in (self.home / "history").glob("*.json"))

    def sent(self):
        path = self.home / "alerts" / "sent.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_first_run_is_a_baseline_without_alerts(self):
        self.lab.findings[Y] = [f(Y, 6379, "redis-no-auth")]
        self.assertEqual(EXIT_OK, self.run_at(MON))
        self.assertEqual(["2026-12-07T030000Z.json"], self.snapshots())
        self.assertEqual([], self.sent())                          # everything is "new" on day 1: that is not news

    def test_a_new_finding_is_alerted_and_the_snapshot_has_scores(self):
        self.run_at(MON)
        self.lab.findings[Y] = [f(Y, 6379, "redis-no-auth")]
        self.assertEqual(EXIT_OK, self.run_at(TUE))
        self.assertEqual([("finding:%s:6379:tcp:redis-no-auth" % Y, "unauth-db")],
                         [(a["id"], a["rule"]) for a in self.sent()])
        self.assertIn("finding:%s:6379:tcp:redis-no-auth" % Y, load_state(self.home / "alerts" / "state.json"))
        latest = json.loads((self.home / "history" / "2026-12-08T030000Z.json").read_text())
        self.assertEqual({"score": 90, "previous": 100, "change": -10}, latest["scores"]["hosts"][Y])

    def test_a_scan_error_is_partial_and_does_not_resolve_findings(self):
        self.lab.findings[Y] = [f(Y, 6379, "redis-no-auth")]
        self.run_at(MON)
        self.lab.scans[Y] = {"error": "nmap timeout"}
        with self.assertLogs("collector", level="ERROR") as cm:
            self.assertEqual(EXIT_PARTIAL, self.run_at(TUE))
        self.assertTrue(any(Y in line and "nmap timeout" in line for line in cm.output))
        latest = json.loads((self.home / "history" / "2026-12-08T030000Z.json").read_text())
        self.assertEqual("error", latest["coverage"][Y])
        self.assertNotIn("finding-resolved", [a["rule"] for a in self.sent()])
        self.assertIn("host-unreachable", [a["rule"] for a in self.sent()])

    def test_no_host_up_means_a_failed_run_with_nothing_saved(self):
        self.run_at(MON)
        self.lab.scans = {X: FILTERED, Y: FILTERED, Z: FILTERED}   # most likely Kali's Wi-Fi, not three outages
        with self.assertLogs("collector", level="ERROR"):
            self.assertEqual(EXIT_FAILED, self.run_at(TUE))
        self.assertEqual(["2026-12-07T030000Z.json"], self.snapshots())
        self.assertEqual([], self.sent())

    def test_classify_gets_the_scan_data_of_up_hosts_only(self):
        self.lab.scans[Z] = FILTERED
        seen = {}
        real = self.lab.classify
        def spy(hosts, names_by_ip):
            seen["hosts"], seen["names"] = hosts, names_by_ip
            return real(hosts, names_by_ip)
        self.lab.classify = spy
        self.run_at(MON)
        self.assertEqual({X: OPEN, Y: OPEN}, seen["hosts"])          # the ports, not just the IPs: week 2 needs them
        self.assertEqual({X: ["admin.seclab.test"], Y: ["staging.seclab.test"]}, seen["names"])

    def test_locked_run_is_skipped_before_anything_runs(self):
        fd = acquire_lock(self.home / "collector.lock")
        try:
            self.assertEqual(EXIT_SKIPPED, self.run_at(MON))
        finally:
            os.close(fd)
        self.assertEqual([], self.lab.scanned)
        self.assertEqual([], self.snapshots())

    def test_a_wide_scope_is_refused_before_anything_runs(self):
        self.lab.discover = mock.Mock(side_effect=AssertionError("discover must not run"))
        with self.assertLogs("collector", level="ERROR"):
            self.assertEqual(EXIT_REFUSED, self.run_at(MON, scope="192.168.1.0/24"))
        self.assertEqual([], self.lab.scanned)

    def test_out_of_scope_names_are_logged_not_scanned(self):
        self.lab.names["10.0.0.5"] = ["promo.seclab.test"]
        with self.assertLogs("collector", level="WARNING") as cm:
            self.run_at(MON)
        self.assertEqual([[X, Y, Z]], self.lab.scanned)
        self.assertTrue(any("promo.seclab.test" in line and "10.0.0.5" in line for line in cm.output))

    def test_a_crash_is_failed_and_releases_the_lock(self):
        self.lab.scan = mock.Mock(side_effect=RuntimeError("masscan died"))
        with self.assertLogs("collector", level="ERROR"):
            self.assertEqual(EXIT_FAILED, self.run_at(MON))
        fd = acquire_lock(self.home / "collector.lock")
        self.assertIsNotNone(fd)
        os.close(fd)

    def test_a_crash_after_the_alert_state_is_saved_sends_nothing_twice(self):
        self.run_at(MON)
        self.lab.findings[Y] = [f(Y, 6379, "redis-no-auth")]
        with mock.patch("collector.save", side_effect=OSError("disk full")), self.assertLogs("collector", level="ERROR"):
            self.assertEqual(EXIT_FAILED, self.run_at(TUE))        # killed before the snapshot was written
        self.assertEqual(1, len(self.sent()))
        self.assertEqual(EXIT_OK, self.run_at(WED))                # same diff again: decide() remembers
        self.assertEqual(1, len(self.sent()))

    def test_old_snapshots_are_pruned(self):
        for when in (MON, TUE, WED):
            self.run_at(when, keep=2)
        self.assertEqual(["2026-12-08T030000Z.json", "2026-12-09T030000Z.json"], self.snapshots())


if __name__ == "__main__":
    unittest.main()
