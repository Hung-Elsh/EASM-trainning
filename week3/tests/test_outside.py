# Step 6a tests: outside sightings -> outside findings -> before and after scores.
# Run from week3/:   python3 -m unittest discover tests
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from merge import mark_checked, observe
from outside import host_scores, load_rules, match_rule, outside_findings

TODAY = "2026-12-03"
X, Y, Z = "192.168.1.250", "192.168.1.251", "192.168.1.252"
RULES = load_rules()


def svc(ip, port, protocol="tcp", product=""):
    return {"ip": ip, "port": port, "protocol": protocol, "product": product, "version": ""}


def lab(ip, port, rule, severity, confidence="confirmed", protocol="tcp"):
    # the shape of a week 2 finding (only the fields these functions use)
    return {"ip": ip, "port": port, "protocol": protocol, "rule": rule,
            "severity": severity, "confidence": confidence}


class RulesTest(unittest.TestCase):

    def test_rules_load_from_week3_rules(self):
        ids = {r["id"] for r in RULES}
        self.assertIn("rdp-exposed", ids)       # week 2's id, reused
        self.assertIn("redis-exposed", ids)     # new: week 2 only has redis-no-auth

    def test_match_on_port_and_protocol(self):
        self.assertEqual("rdp-exposed", match_rule(3389, "tcp", RULES)["id"])
        self.assertEqual("memcached-udp", match_rule(11211, "udp", RULES)["id"])
        self.assertEqual("memcached-exposed", match_rule(11211, "tcp", RULES)["id"])
        self.assertIsNone(match_rule(3389, "udp", RULES))
        self.assertIsNone(match_rule(8080, "tcp", RULES))       # no exposure rule for 8080


class OutsideFindingsTest(unittest.TestCase):

    def test_case_a_lab_finding_on_the_service_blocks_the_outside_one(self):
        assets = {}
        observe(assets, "lab", svc(Y, 6379), TODAY)
        observe(assets, "censys", svc(Y, 6379), "2026-11-30")
        found = outside_findings(assets, [lab(Y, 6379, "redis-no-auth", "high")], RULES, TODAY)
        self.assertEqual([], found)

    def test_case_b_no_lab_finding_counts_with_trust(self):
        assets = {}
        observe(assets, "shodan", svc(Z, 3389), "2026-10-24")          # 40 days -> 0.25
        [f] = outside_findings(assets, [], RULES, TODAY)
        self.assertEqual((Z, 3389, "tcp", "rdp-exposed"), (f["ip"], f["port"], f["protocol"], f["rule"]))
        self.assertEqual(("medium", "likely"), (f["severity"], f["confidence"]))
        self.assertEqual(0.25, f["trust"])
        self.assertEqual(1, f["penalty"])
        self.assertEqual([{"source": "shodan", "last_seen": "2026-10-24", "trust": 0.25}], f["evidence"])

    def test_case_c_same_rule_from_lab_adds_nothing(self):
        assets = {}
        observe(assets, "zoomeye", svc(X, 3389), "2026-12-02")
        found = outside_findings(assets, [lab(X, 3389, "rdp-exposed", "medium", "likely")], RULES, TODAY)
        self.assertEqual([], found)

    def test_several_sources_count_once_at_the_highest_trust(self):
        assets = {}
        observe(assets, "shodan", svc(Z, 3389), "2026-11-28")          # 5 days -> 1.0
        observe(assets, "censys", svc(Z, 3389), "2026-11-13")          # 20 days -> 0.5
        [f] = outside_findings(assets, [], RULES, TODAY)
        self.assertEqual(1.0, f["trust"])
        self.assertEqual(4, f["penalty"])                               # not 4 + 2
        self.assertEqual(["shodan", "censys"], [e["source"] for e in f["evidence"]])

    def test_faded_sighting_is_shown_with_zero_penalty(self):
        assets = {}
        observe(assets, "zoomeye", svc(Z, 23), "2026-07-01")            # over 90 days -> 0
        [f] = outside_findings(assets, [], RULES, TODAY)
        self.assertEqual(("telnet-exposed", 0.0, 0), (f["rule"], f["trust"], f["penalty"]))

    def test_lab_observations_are_not_outside_evidence(self):
        # the lab saw 3389 but week 2 raised no finding: only outside sources may create one
        assets = {}
        observe(assets, "lab", svc(Z, 3389), TODAY)
        mark_checked(assets, "lab", Z, TODAY)
        self.assertEqual([], outside_findings(assets, [], RULES, TODAY))

    def test_ports_without_a_rule_give_nothing(self):
        assets = {}
        observe(assets, "shodan", svc(Z, 8080, product="Adminer"), "2026-12-01")
        self.assertEqual([], outside_findings(assets, [], RULES, TODAY))

    def test_sorted_by_ip_then_port(self):
        assets = {}
        observe(assets, "shodan", svc(Z, 5432), "2026-12-01")
        observe(assets, "shodan", svc(Y, 6379), "2026-12-01")
        observe(assets, "shodan", svc(Z, 3389), "2026-12-01")
        found = outside_findings(assets, [], RULES, TODAY)
        self.assertEqual([(Y, 6379), (Z, 3389), (Z, 5432)], [(f["ip"], f["port"]) for f in found])


class HostScoresTest(unittest.TestCase):

    def test_the_6_1_check_question(self):
        lab_findings = [lab(X, 21, "ftp-anonymous", "high"),
                        lab(X, 3389, "rdp-exposed", "medium", "likely")]
        assets = {}
        observe(assets, "shodan", svc(X, 3389), "2026-11-28")           # covered by the lab finding
        observe(assets, "censys", svc(X, 6379, product="Redis"), "2026-11-10")   # 23 days -> 0.5
        observe(assets, "zoomeye", svc(X, 23), "2026-07-01")            # faded
        outside = outside_findings(assets, lab_findings, RULES, TODAY)
        [host] = host_scores(lab_findings, outside, [X])
        self.assertEqual({"ip": X, "before_penalty": 14, "before": 86,
                          "after_penalty": 16, "after": 84}, host)

    def test_version_only_is_halved_in_before(self):
        [host] = host_scores([lab(X, 80, "nginx-outdated", "low", "version-only"),
                              lab(X, 80, "web-git-exposed", "high")], [], [X])
        self.assertEqual(10.5, host["before_penalty"])

    def test_host_with_no_lab_findings_starts_at_100(self):
        outside = [{"ip": Z, "penalty": 4}, {"ip": Z, "penalty": 1}]
        [host] = host_scores([], outside, [Z])
        self.assertEqual((100, 95), (host["before"], host["after"]))

    def test_score_never_goes_below_zero(self):
        many = [lab(X, p, f"r{p}", "critical") for p in range(1, 6)]    # 5 x 25 = 125
        [host] = host_scores(many, [], [X])
        self.assertEqual(0, host["before"])

    def test_one_entry_per_ip_in_the_given_order(self):
        hosts = host_scores([], [], [Z, X, Y])
        self.assertEqual([Z, X, Y], [h["ip"] for h in hosts])


if __name__ == "__main__":
    unittest.main()
