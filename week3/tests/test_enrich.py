# Step 6b tests: the enrich pipeline. Lab result + mock outside data -> before/after per host.
# Uses the real mock files in week3/mocks/ and a small fixed lab result, so the numbers stay put.
# Run from week3/:   python3 -m unittest discover tests
import json
import sys
import tempfile
import unittest
from pathlib import Path

WEEK3 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEEK3 / "scripts" / "python"))
from enrich import PROVIDERS, enrich, lab_assets, mock_raw_call, run, today_from
from lookup import NO_DATA_REPLIES

MOCKS = WEEK3 / "mocks"
TODAY = "2026-12-04"
X, Y, Z = "192.168.1.250", "192.168.1.251", "192.168.1.252"


def service(port, protocol="tcp", state="open", name="", product="", version=""):
    return {"port": port, "protocol": protocol, "state": state,
            "name": name, "product": product, "version": version}


def finding(ip, port, rule, severity, confidence="confirmed", protocol="tcp"):
    return {"ip": ip, "port": port, "protocol": protocol, "rule": rule,
            "severity": severity, "confidence": confidence}


# The shape of week2/scans/pipeline_result.json, cut down. It covers the same services as the real scan.
LAB = {
    "generated_at": "2026-12-03T11:31:38.384705+00:00",
    "assets": [
        {"ip": X, "names": ["win.seclab.test"],
         "services": [service(21, name="ftp"), service(23, name="telnet"),
                      service(53, "udp", "open|filtered", "domain")]},
        {"ip": Y, "names": ["beta.seclab.test", "legacy.seclab.test"],
         "services": [service(80, name="http", product="nginx", version="1.18.0"),
                      service(6379, name="redis"), service(11211, "udp", "open|filtered", "memcache")]},
        {"ip": Z, "names": ["db.seclab.test", "sql.seclab.test"],
         "services": [service(5432, name="postgresql"), service(8080, name="http")]},
    ],
    "findings": [
        finding(X, 21, "ftp-anonymous", "high"),
        finding(X, 23, "telnet-exposed", "high"),
        finding(Y, 6379, "redis-no-auth", "high"),
        finding(Y, 80, "web-env-exposed", "high"),
        finding(Z, 5432, "postgres-exposed", "medium", "likely"),
    ],
}


def run_enrich(**kwargs):
    sleeps = []
    result = enrich(LAB, MOCKS, TODAY, sleep=sleeps.append, **kwargs)
    return result, sleeps


class MockRawCallTest(unittest.TestCase):

    def test_reads_status_headers_and_body_text(self):
        status, headers, body = mock_raw_call(MOCKS, "shodan")(Z)
        self.assertEqual(429, status)
        self.assertEqual("3600", headers["Retry-After"])
        self.assertIsInstance(body, str)

    def test_headers_default_to_empty(self):
        status, headers, body = mock_raw_call(MOCKS, "censys")(Y)
        self.assertEqual((200, {}), (status, headers))

    def test_missing_file_is_that_providers_no_data_reply(self):
        with tempfile.TemporaryDirectory() as tmp:
            for provider in PROVIDERS:
                with self.subTest(provider):
                    status, headers, body = mock_raw_call(tmp, provider)(X)
                    self.assertEqual(NO_DATA_REPLIES[provider], (status, body))
                    self.assertEqual({}, headers)


class LabAssetsTest(unittest.TestCase):

    def test_only_open_services_become_lab_observations(self):
        assets = lab_assets(LAB)
        self.assertIn((Y, 6379, "tcp"), assets)
        self.assertNotIn((Y, 11211, "udp"), assets)            # open|filtered is "unknown", not open
        self.assertNotIn((X, 53, "udp"), assets)

    def test_lab_observation_is_dated_from_the_scan_and_checked(self):
        obs = lab_assets(LAB)[(Y, 80, "tcp")]["observations"][0]
        self.assertEqual("lab", obs["source"])
        self.assertEqual("2026-12-03", obs["last_seen"])
        self.assertEqual("2026-12-03", obs["last_checked"])
        self.assertEqual("nginx", obs["product"])


class EnrichTest(unittest.TestCase):

    def test_hosts_in_lab_order_with_names(self):
        result, _ = run_enrich()
        self.assertEqual([X, Y, Z], [h["ip"] for h in result["hosts"]])
        self.assertEqual(["db.seclab.test", "sql.seclab.test"], result["hosts"][2]["names"])

    def test_before_and_after(self):
        result, _ = run_enrich()
        got = {h["ip"]: (h["before_penalty"], h["before"], h["after_penalty"], h["after"], h["change"])
               for h in result["hosts"]}
        self.assertEqual((20, 80, 24, 76, 4), got[X])      # + RDP seen by Shodan 3 days ago
        self.assertEqual((20, 80, 22, 78, 2), got[Y])      # + memcached UDP (14 days, 0.5); Elasticsearch faded
        self.assertEqual((4, 96, 9, 91, 5), got[Z])        # + MSSQL (4 days) + RDP (45 days, 0.25)

    def test_outside_findings(self):
        result, _ = run_enrich()
        got = [(f["ip"], f["port"], f["protocol"], f["rule"], f["trust"]) for f in result["outside_findings"]]
        self.assertEqual([
            (X, 3389, "tcp", "rdp-exposed", 1.0),
            (Y, 9200, "tcp", "elasticsearch-exposed", 0.0),
            (Y, 11211, "udp", "memcached-udp", 0.5),
            (Z, 1433, "tcp", "mssql-exposed", 1.0),
            (Z, 3389, "tcp", "rdp-exposed", 0.25),
        ], got)                                             # 21, 23, 80, 6379, 5432: covered by lab findings

    def test_lookup_outcome_per_host_and_provider(self):
        result, _ = run_enrich()
        lookups = {h["ip"]: h["lookups"] for h in result["hosts"]}
        self.assertEqual(set(PROVIDERS), set(lookups[X]))
        self.assertEqual("no_data", lookups[X]["censys"]["result"])
        self.assertEqual("error", lookups[Z]["shodan"]["result"])
        self.assertIn("3600", lookups[Z]["shodan"]["message"])          # says when to come back
        self.assertEqual(("data", 1, 2), (lookups[Y]["zoomeye"]["result"],
                                          lookups[Y]["zoomeye"]["accepted"],
                                          lookups[Y]["zoomeye"]["rejected"]))

    def test_rejected_records_are_reported(self):
        result, _ = run_enrich()
        rejected = [(r["ip"], r["provider"], r["record"]["port"]) for r in result["rejected"]]
        self.assertEqual([(Y, "zoomeye", 80), (Y, "zoomeye", 8443)], rejected)
        reasons = " ".join(r["reason"] for r in result["rejected"])
        self.assertIn("another host", reasons)
        self.assertIn("protocol", reasons)

    def test_no_real_sleeping_on_mocks(self):
        _, sleeps = run_enrich()
        self.assertEqual([], sleeps)                        # Retry-After 3600 > max wait: stop, don't sleep

    def test_result_is_plain_json(self):
        result, _ = run_enrich()
        text = json.dumps(result)                           # no tuples as keys, no sets
        self.assertEqual(TODAY, json.loads(text)["today"])
        self.assertEqual(LAB["generated_at"], result["lab_generated_at"])


class RunTest(unittest.TestCase):

    def test_run_reads_the_lab_file_and_writes_the_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab_path, out_path = Path(tmp, "lab.json"), Path(tmp, "scans", "enriched_result.json")
            lab_path.write_text(json.dumps(LAB))
            result = run(lab_path, MOCKS, out_path, TODAY, sleep=lambda s: None)
            self.assertTrue(out_path.exists())                      # creates the scans folder if needed
            self.assertEqual(result, json.loads(out_path.read_text()))
            self.assertEqual(TODAY, result["today"])

    def test_today_comes_from_enrich_today_or_the_clock(self):
        self.assertEqual("2026-12-04", today_from({"ENRICH_TODAY": "2026-12-04"}))
        self.assertRegex(today_from({}), r"^\d{4}-\d{2}-\d{2}$")
        with self.assertRaises(ValueError):
            today_from({"ENRICH_TODAY": "04/12/2026"})              # refuse a date it can't read


@unittest.skipUnless((WEEK3.parent / "week2" / "scans" / "pipeline_result.json").exists(), "no week 2 result")
class RealWeek2ResultTest(unittest.TestCase):

    def test_changes_on_the_real_scan(self):
        lab = json.loads((WEEK3.parent / "week2" / "scans" / "pipeline_result.json").read_text())
        result = enrich(lab, MOCKS, TODAY, sleep=lambda s: None)
        change = {h["ip"]: h["change"] for h in result["hosts"]}
        self.assertEqual({X: 4, Y: 2, Z: 5}, change)


if __name__ == "__main__":
    unittest.main()
