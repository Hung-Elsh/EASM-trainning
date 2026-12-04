# Tests /api/enriched-findings on a tiny temp file (the shape week3's enrich.py writes). No network.
# Run from week2/:   .venv/bin/python -m unittest discover tests
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "webapp"))
import app as webapp

X, Y = "192.168.1.250", "192.168.1.251"


def lookups(shodan="data", censys="no_data", zoomeye="data"):
    entry = lambda kind: {"result": kind, "message": "HTTP 429: retry after 3600 s" if kind == "error" else None,
                          "accepted": 1 if kind == "data" else 0, "rejected": 0}
    return {"shodan": entry(shodan), "censys": entry(censys), "zoomeye": entry(zoomeye)}


def outside(ip, port, rule, trust, penalty, protocol="tcp"):
    return {"ip": ip, "port": port, "protocol": protocol, "rule": rule, "severity": "medium",
            "confidence": "likely", "title": rule, "remediation": "", "trust": trust, "penalty": penalty,
            "evidence": [{"source": "shodan", "last_seen": "2026-12-01", "trust": trust}]}


ENRICHED = {
    "today": "2026-12-04",
    "lab_generated_at": "2026-12-03T11:31:38+00:00",
    "hosts": [
        {"ip": X, "names": ["win.seclab.test"], "before_penalty": 532, "before": 0,
         "after_penalty": 536, "after": 0, "change": 4, "lookups": lookups()},
        {"ip": Y, "names": ["beta.seclab.test", "legacy.seclab.test"], "before_penalty": 44.5, "before": 56,
         "after_penalty": 46.5, "after": 54, "change": 2, "lookups": lookups(shodan="error")},
    ],
    "outside_findings": [
        outside(X, 3389, "rdp-exposed", 1.0, 4),
        outside(Y, 9200, "elasticsearch-exposed", 0.0, 0),
        outside(Y, 11211, "memcached-udp", 0.5, 2, "udp"),
    ],
    "rejected": [{"ip": Y, "provider": "zoomeye", "record": {"port": 80}, "reason": "record is for another host"}],
}


class EnrichedApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "enriched.json")
        with open(self.path, "w") as f:
            json.dump(ENRICHED, f)
        os.environ["ENRICHED_FILE"] = self.path
        self.client = webapp.app.test_client()

    def tearDown(self):
        del os.environ["ENRICHED_FILE"]
        self.tmp.cleanup()

    def get(self, query=""):
        return self.client.get("/api/enriched-findings" + query)

    def test_before_and_after_per_host(self):
        body = self.get().get_json()
        self.assertEqual(("2026-12-04", "2026-12-03T11:31:38+00:00"), (body["today"], body["lab_generated_at"]))
        got = [(h["ip"], h["before"], h["after"], h["change"]) for h in body["hosts"]]
        self.assertEqual([(X, 0, 0, 4), (Y, 56, 54, 2)], got)
        self.assertEqual(["beta.seclab.test", "legacy.seclab.test"], body["hosts"][1]["names"])

    def test_each_host_carries_its_own_outside_findings(self):
        hosts = {h["ip"]: h for h in self.get().get_json()["hosts"]}
        self.assertEqual(["rdp-exposed"], [f["rule"] for f in hosts[X]["outside_findings"]])
        self.assertEqual(["elasticsearch-exposed", "memcached-udp"],
                         [f["rule"] for f in hosts[Y]["outside_findings"]])
        self.assertEqual("shodan", hosts[X]["outside_findings"][0]["evidence"][0]["source"])

    def test_lookups_and_rejected_are_shown(self):
        body = self.get().get_json()
        self.assertEqual("error", body["hosts"][1]["lookups"]["shodan"]["result"])
        self.assertIn("3600", body["hosts"][1]["lookups"]["shodan"]["message"])
        self.assertEqual(1, body["rejected"])                  # a count; the records stay in the file

    def test_filter_by_ip(self):
        body = self.get(f"?ip={Y}").get_json()
        self.assertEqual([Y], [h["ip"] for h in body["hosts"]])

    def test_invalid_ip_is_400(self):
        for value in ["abc", "192.168.1.999", "192.168.1.251;id"]:
            with self.subTest(value=value):
                response = self.get(f"?ip={value}")
                self.assertEqual(400, response.status_code)
                self.assertIn("error", response.get_json())

    def test_unknown_ip_is_404(self):
        response = self.get("?ip=192.168.1.252")
        self.assertEqual(404, response.status_code)
        self.assertEqual({"error": "No enriched results for that host"}, response.get_json())

    def test_missing_or_broken_file_is_503(self):
        for content in [None, "{not json", "[1, 2]"]:
            with self.subTest(content=content):
                path = os.path.join(self.tmp.name, "other.json")
                if content is not None:
                    with open(path, "w") as f:
                        f.write(content)
                elif os.path.exists(path):
                    os.remove(path)
                os.environ["ENRICHED_FILE"] = path
                response = self.get()
                self.assertEqual(503, response.status_code)
                self.assertEqual({"error": "No enriched results yet: run week 3's enrich.py first"},
                                 response.get_json())

    def test_week2_routes_do_not_need_the_enriched_file(self):
        os.environ["ENRICHED_FILE"] = os.path.join(self.tmp.name, "nope.json")
        self.assertEqual(200, self.client.get("/").status_code)


if __name__ == "__main__":
    unittest.main()
