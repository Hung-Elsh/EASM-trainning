# Step 2 tests: scoring with outside evidence (vantage point, age, count once).
# Run from week3/:   python3 -m unittest discover tests
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from merge import mark_checked, observe
from score import age_days, finding_score, weight

TODAY = "2026-12-01"
IP = "192.168.1.250"


def rdp():
    return {"ip": IP, "port": 3389, "protocol": "tcp", "product": "ms-wbt-server"}


def outside(last_seen):
    # An observation from Shodan, Censys or ZoomEye: never has last_checked
    return {"source": "shodan", "last_seen": last_seen, "first_seen": last_seen}


class AgeTest(unittest.TestCase):

    def test_age_in_days(self):
        self.assertEqual(0, age_days("2026-12-01", TODAY))
        self.assertEqual(46, age_days("2026-10-15", "2026-11-30"))   # the 2.2 check question
        self.assertEqual(1, age_days("2025-12-31", "2026-01-01"))    # across a year


class WeightTest(unittest.TestCase):

    def test_outside_weight_fades_in_steps(self):
        cases = [
            ("2026-12-01", 1.0),    # 0 days
            ("2026-11-24", 1.0),    # 7 days: last day of the first step
            ("2026-11-23", 0.5),    # 8 days
            ("2026-11-01", 0.5),    # 30 days
            ("2026-10-31", 0.25),   # 31 days
            ("2026-09-02", 0.25),   # 90 days
            ("2026-09-01", 0.0),    # 91 days: kept as history, not scored
        ]
        for last_seen, expected in cases:
            with self.subTest(last_seen=last_seen):
                self.assertEqual(expected, weight(outside(last_seen), TODAY))

    def test_lab_open_fades_like_any_sighting(self):
        assets = {}
        observe(assets, "lab", rdp(), "2026-11-11")
        mark_checked(assets, "lab", IP, "2026-11-11")       # last lab scan was 20 days ago
        lab = assets[(IP, 3389, "tcp")]["observations"][0]
        self.assertEqual(0.5, weight(lab, TODAY))

    def test_lab_not_seen_at_last_check_is_zero(self):
        # We looked ourselves and it wasn't there: zero at once, whatever the age
        assets = {}
        observe(assets, "lab", rdp(), "2026-11-30")
        mark_checked(assets, "lab", IP, "2026-12-01")
        lab = assets[(IP, 3389, "tcp")]["observations"][0]
        self.assertEqual(0.0, weight(lab, TODAY))

    def test_outside_silence_is_not_zero(self):
        # No last_checked: only age can bring an outside sighting to zero
        self.assertEqual(1.0, weight(outside("2026-11-30"), TODAY))


class FindingScoreTest(unittest.TestCase):

    def test_host_x_counts_once(self):
        # RDP (high, 10): lab open today, Shodan and Censys this week
        assets = {}
        observe(assets, "lab", rdp(), TODAY)
        observe(assets, "shodan", rdp(), "2026-11-28")
        observe(assets, "censys", rdp(), "2026-11-26")
        mark_checked(assets, "lab", IP, TODAY)
        observations = assets[(IP, 3389, "tcp")]["observations"]
        self.assertEqual(10, finding_score(10, observations, TODAY))     # not 30

    def test_host_y_outside_evidence_survives_a_closed_lab_scan(self):
        # Redis without auth (critical, 25): lab didn't see it at the last check,
        # Shodan saw it 20 days ago
        redis = {"ip": IP, "port": 6379, "protocol": "tcp", "product": "Redis"}
        assets = {}
        observe(assets, "lab", redis, "2026-11-20")
        observe(assets, "shodan", redis, "2026-11-11")
        mark_checked(assets, "lab", IP, "2026-11-29")
        observations = assets[(IP, 6379, "tcp")]["observations"]
        self.assertEqual(12.5, finding_score(25, observations, TODAY))

    def test_no_observations_scores_zero(self):
        self.assertEqual(0, finding_score(25, [], TODAY))


if __name__ == "__main__":
    unittest.main()
