# Node 2 tests: change detection between runs, with a baseline per host.
# Run from week4/:   python3 -m unittest discover tests
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from diff import baseline, diff

X, Y, Z, W = "192.168.1.250", "192.168.1.251", "192.168.1.252", "192.168.1.253"
MON, TUE, WED = "2026-12-07T03:00:00+00:00", "2026-12-08T03:00:00+00:00", "2026-12-09T03:00:00+00:00"


def f(ip, port, rule, severity="high", confidence="confirmed", evidence="", protocol="tcp"):
    return {"ip": ip, "port": port, "protocol": protocol, "rule": rule, "severity": severity,
            "confidence": confidence, "title": rule, "evidence": evidence, "remediation": "", "names": []}


def asset(ip, *names):
    return {"ip": ip, "names": [n + ".seclab.test" for n in names], "services": []}


def snap(when, coverage, assets=(), findings=()):
    """A snapshot as history.make_snapshot builds it (results only for hosts marked up)."""
    return {"generated_at": when, "coverage": dict(coverage), "assets": list(assets), "findings": list(findings)}


def rules(items):
    return [(x["ip"], x["port"], x["rule"]) for x in items]


class BaselineTest(unittest.TestCase):

    def test_each_host_comes_from_its_newest_up_run(self):
        mon = snap(MON, {X: "up", Y: "up"}, [asset(X, "win"), asset(Y, "legacy")],
                   [f(X, 21, "ftp-anonymous"), f(Y, 80, "web-env-exposed")])
        tue = snap(TUE, {X: "error", Y: "up"}, [asset(Y, "legacy")], [f(Y, 6379, "redis-no-auth")])
        base = baseline([mon, tue])
        self.assertEqual({X: MON, Y: TUE}, base["from"])
        self.assertEqual([(X, 21, "ftp-anonymous"), (Y, 6379, "redis-no-auth")], sorted(rules(base["findings"])))
        self.assertEqual(["win.seclab.test"], [a for a in base["assets"] if a["ip"] == X][0]["names"])

    def test_hosts_never_up_are_not_in_the_baseline(self):
        base = baseline([snap(MON, {X: "down", Y: "up"}, [asset(Y, "legacy")])])
        self.assertEqual({Y: MON}, base["from"])

    def test_empty_history_is_an_empty_baseline(self):
        self.assertEqual({"from": {}, "assets": [], "findings": []}, baseline([]))

    def test_does_not_change_the_snapshots(self):
        history = [snap(MON, {Y: "up"}, [asset(Y, "legacy")], [f(Y, 80, "web-env-exposed")])]
        before = json.dumps(history, sort_keys=True)
        base = baseline(history)
        base["findings"].clear()
        base["assets"][0]["names"].append("x")
        self.assertEqual(before, json.dumps(history, sort_keys=True))


class FindingDiffTest(unittest.TestCase):
    """The step 1 check question: A-E."""

    def setUp(self):
        prev = snap(TUE, {X: "up", Y: "up", Z: "up"}, [], [
            f(Y, 6379, "redis-no-auth", evidence="redis_version:6.2.13"),           # A
            f(Y, 80, "web-env-exposed"),                                            # B
            f(Z, 5432, "postgres-exposed", "medium", "likely"),                     # C
            f(X, 21, "ftp-anonymous"),                                              # E
        ])
        curr = snap(WED, {X: "error", Y: "up", Z: "up"}, [], [
            f(Y, 6379, "redis-no-auth", evidence="redis_version:6.2.14"),           # A
            f(Z, 5432, "postgres-exposed", "medium", "confirmed"),                  # C
            f(Z, 27017, "mongodb-no-auth"),                                         # D
        ])
        self.d = diff(baseline([prev]), curr)["findings"]

    def test_outcomes(self):
        self.assertEqual([(Y, 6379, "redis-no-auth")], rules(self.d["unchanged"]))      # A: evidence is not identity
        self.assertEqual([(Y, 80, "web-env-exposed")], rules(self.d["resolved"]))       # B
        self.assertEqual([(Z, 5432, "postgres-exposed")], rules(self.d["escalated"]))   # C
        self.assertEqual([(Z, 27017, "mongodb-no-auth")], rules(self.d["new"]))         # D
        self.assertEqual([(X, 21, "ftp-anonymous")], rules(self.d["unknown"]))          # E: host not seen
        self.assertEqual([], self.d["lowered"])

    def test_unchanged_and_new_carry_the_current_finding(self):
        self.assertEqual("redis_version:6.2.14", self.d["unchanged"][0]["evidence"])

    def test_resolved_and_unknown_carry_the_previous_finding(self):
        self.assertEqual("high", self.d["resolved"][0]["severity"])
        self.assertEqual("ftp-anonymous", self.d["unknown"][0]["rule"])

    def test_escalated_says_what_it_was(self):
        c = self.d["escalated"][0]
        self.assertEqual("confirmed", c["confidence"])
        self.assertEqual({"severity": "medium", "confidence": "likely"}, c["previous"])


class RankTest(unittest.TestCase):

    def outcome(self, before, after):
        prev = snap(TUE, {Y: "up"}, [], [f(Y, 80, "r", *before)])
        curr = snap(WED, {Y: "up"}, [], [f(Y, 80, "r", *after)])
        d = diff(baseline([prev]), curr)["findings"]
        return [k for k in ("unchanged", "escalated", "lowered") if d[k]]

    def test_severity_counts_first_then_confidence(self):
        self.assertEqual(["escalated"], self.outcome(("medium", "confirmed"), ("high", "version-only")))
        self.assertEqual(["lowered"], self.outcome(("high", "version-only"), ("medium", "confirmed")))
        self.assertEqual(["escalated"], self.outcome(("low", "version-only"), ("low", "likely")))
        self.assertEqual(["lowered"], self.outcome(("critical", "confirmed"), ("critical", "likely")))
        self.assertEqual(["unchanged"], self.outcome(("low", "likely"), ("low", "likely")))


class BaselinePerHostTest(unittest.TestCase):
    """Step 1 Q3: a host that errored is compared with its last good run, not with the failed one."""

    def test_finding_after_an_error_run_is_unchanged_not_new(self):
        mon = snap(MON, {X: "up"}, [asset(X, "win")], [f(X, 21, "ftp-anonymous")])
        tue = snap(TUE, {X: "error"})
        wed = snap(WED, {X: "up"}, [asset(X, "win")], [f(X, 21, "ftp-anonymous")])
        d = diff(baseline([mon, tue]), wed)
        self.assertEqual([(X, 21, "ftp-anonymous")], rules(d["findings"]["unchanged"]))
        self.assertEqual([], d["findings"]["new"])
        self.assertEqual({"current": WED, "baseline": {X: MON}}, d["compared"])


class HostDiffTest(unittest.TestCase):

    def test_new_and_unreachable_hosts(self):
        prev = snap(TUE, {X: "up", Y: "up"}, [asset(X), asset(Y)])
        curr = snap(WED, {X: "error", Y: "up", W: "up"}, [asset(Y), asset(W, "cms")], [f(W, 80, "web-x")])
        d = diff(baseline([prev]), curr)
        self.assertEqual({"new": [W], "unreachable": [X]}, d["hosts"])
        self.assertEqual([(W, 80, "web-x")], rules(d["findings"]["new"]))

    def test_a_host_missing_from_this_run_is_unreachable(self):
        prev = snap(TUE, {X: "up", Y: "up"}, [asset(X, "win"), asset(Y)])
        curr = snap(WED, {Y: "up"}, [asset(Y)])                 # X dropped out of the targets entirely
        self.assertEqual([X], diff(baseline([prev]), curr)["hosts"]["unreachable"])

    def test_a_host_down_now_and_never_up_before_is_neither(self):
        d = diff(baseline([snap(TUE, {Y: "up"}, [asset(Y)])]), snap(WED, {Y: "up", W: "down"}, [asset(Y)]))
        self.assertEqual({"new": [], "unreachable": []}, d["hosts"])


class NameDiffTest(unittest.TestCase):
    """The step 2 check question."""

    def setUp(self):
        mon = snap(MON, {Y: "up", Z: "up"}, [asset(Y, "legacy"), asset(Z, "db")])
        tue = snap(TUE, {Y: "up", Z: "error"}, [asset(Y, "legacy")])
        wed = snap(WED, {Y: "up", Z: "up", W: "up"},
                   [asset(Y, "promo"), asset(Z, "legacy", "db"), asset(W, "cms")])
        self.d = diff(baseline([mon, tue]), wed)

    def test_baseline_per_host(self):
        self.assertEqual({Y: TUE, Z: MON}, self.d["compared"]["baseline"])

    def test_new_moved_removed(self):
        names = self.d["names"]
        self.assertEqual([{"name": "cms.seclab.test", "ip": W}, {"name": "promo.seclab.test", "ip": Y}], names["new"])
        self.assertEqual([{"name": "legacy.seclab.test", "from": Y, "to": Z}], names["moved"])
        self.assertEqual([], names["removed"])

    def test_removed_only_when_its_host_was_scanned(self):
        prev = snap(TUE, {Y: "up", Z: "up"}, [asset(Y, "beta"), asset(Z, "sql")])
        curr = snap(WED, {Y: "up", Z: "down"}, [asset(Y)])
        names = diff(baseline([prev]), curr)["names"]
        self.assertEqual([{"name": "beta.seclab.test", "ip": Y}], names["removed"])    # Y scanned: really gone
        self.assertNotIn("sql.seclab.test", json.dumps(names))                         # Z down: unknown, not removed


class FirstRunTest(unittest.TestCase):

    def test_with_no_history_everything_is_new(self):
        curr = snap(WED, {Y: "up"}, [asset(Y, "legacy")], [f(Y, 6379, "redis-no-auth")])
        d = diff(baseline([]), curr)
        self.assertEqual([Y], d["hosts"]["new"])
        self.assertEqual([(Y, 6379, "redis-no-auth")], rules(d["findings"]["new"]))
        self.assertEqual([{"name": "legacy.seclab.test", "ip": Y}], d["names"]["new"])

    def test_result_is_plain_json(self):
        prev = snap(TUE, {Y: "up"}, [asset(Y, "legacy")], [f(Y, 80, "web-env-exposed", "medium")])
        curr = snap(WED, {Y: "up"}, [asset(Y, "beta")], [f(Y, 80, "web-env-exposed", "high")])
        d = diff(baseline([prev]), curr)
        self.assertEqual(d, json.loads(json.dumps(d)))        # no tuples, no sets


if __name__ == "__main__":
    unittest.main()
