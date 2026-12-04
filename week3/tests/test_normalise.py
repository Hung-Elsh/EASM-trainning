# Step 5 tests: one adapter per provider, one schema, and a validator at the edge.
# Response shapes follow each provider's docs (see learning/phase3-enrichment/RESOURCES.md);
# the values are made up.
# Run from week3/:   python3 -m unittest discover tests
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from merge import observe, sources
from normalise import SourceAdapter, normalise, to_day, validate

# "from X import" works on modules only; a class's methods are read as attributes
from_shodan = SourceAdapter.from_shodan
from_censys = SourceAdapter.from_censys
from_zoomeye = SourceAdapter.from_zoomeye

IP = "203.0.113.10"
TODAY = "2026-12-02"

SHODAN = {
    "ip_str": IP,
    "data": [
        {"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "8.9p1",
         "timestamp": "2026-11-18T10:00:00.123456"},
        {"port": 161, "transport": "udp", "timestamp": "2026-11-19T07:30:00.000000"},
    ],
}

CENSYS = {
    "result": {"resource": {
        "ip": IP,
        "services": [
            {"port": 22, "protocol": "SSH", "transport_protocol": "TCP",
             "software": [{"vendor": "openbsd", "product": "openssh", "version": "8.9p1"}],
             "scan_time": "2026-11-25T08:12:44Z"},
            {"port": 443, "protocol": "HTTP", "transport_protocol": "tcp",
             "scan_time": "2026-11-26T01:00:00Z"},
        ],
    }},
}

ZOOMEYE = {
    "code": 60000, "message": "success", "total": 2, "query": f'ip="{IP}"',
    "data": [
        {"ip": IP, "port": 22, "protocol": "tcp", "service": "ssh",
         "product": "OpenSSH", "version": "8.9p1", "update_time": "2026-11-20T15:20:08"},
        {"ip": IP, "port": 8080, "update_time": "2026-11-21T09:00:00"},   # protocol not requested
    ],
}


def rec(port=22, protocol="tcp", seen="2026-11-30", ip=IP, product="", version=""):
    return {"ip": ip, "port": port, "protocol": protocol,
            "product": product, "version": version, "seen": seen}


class ToDayTest(unittest.TestCase):

    def test_each_provider_format_becomes_a_day(self):
        for stamp in ("2026-11-18T10:00:00.123456",     # Shodan
                      "2026-11-18T08:12:44Z",            # Censys
                      "2026-11-18T15:20:08",             # ZoomEye
                      "2026-11-18 15:20:08",             # space instead of T
                      "2026-11-18"):
            with self.subTest(stamp=stamp):
                self.assertEqual("2026-11-18", to_day(stamp))

    def test_unreadable_is_none(self):
        for stamp in ("yesterday", "2026-13-01T00:00:00", "", None, 20261118):
            with self.subTest(stamp=stamp):
                self.assertIsNone(to_day(stamp))


class AdapterTest(unittest.TestCase):

    def test_shodan(self):
        self.assertEqual(
            [rec(22, "tcp", "2026-11-18", product="OpenSSH", version="8.9p1"),
             rec(161, "udp", "2026-11-19")],                  # missing product/version -> ""
            from_shodan(SHODAN))

    def test_censys_lowercases_and_reads_software(self):
        self.assertEqual(
            [rec(22, "tcp", "2026-11-25", product="openssh", version="8.9p1"),
             rec(443, "tcp", "2026-11-26")],                  # no software -> ""
            from_censys(CENSYS))

    def test_zoomeye_missing_protocol_stays_missing(self):
        records = from_zoomeye(ZOOMEYE)
        self.assertEqual(rec(22, "tcp", "2026-11-20", product="OpenSSH", version="8.9p1"), records[0])
        self.assertIsNone(records[1]["protocol"])             # never guessed

    def test_empty_lists_give_no_records(self):
        self.assertEqual([], from_shodan({"ip_str": IP, "data": []}))
        self.assertEqual([], from_censys({"result": {"resource": {"ip": IP, "services": []}}}))
        self.assertEqual([], from_zoomeye({"code": 60000, "data": []}))


class ValidateTest(unittest.TestCase):

    def test_good_record_passes(self):
        self.assertIsNone(validate(rec(443, product="nginx"), IP, TODAY))      # check A

    def test_rejects_with_a_reason(self):
        cases = {
            "B: port out of range":  rec(port=70000),
            "port zero":             rec(port=0),
            "port as text":          rec(port="22"),
            "port as bool":          rec(port=True),           # isinstance(True, int) is True
            "C: future date":        rec(seen="2026-12-15"),
            "unreadable date":       rec(seen=None),
            "D: protocol missing":   rec(protocol=None),
            "protocol not lowered":  rec(protocol="TCP"),
            "application protocol":  rec(protocol="SSH"),
            "E: another host":       rec(ip="203.0.113.11"),
        }
        for name, record in cases.items():
            with self.subTest(name):
                reason = validate(record, IP, TODAY)
                self.assertIsInstance(reason, str)
                self.assertTrue(reason)

    def test_today_is_not_the_future(self):
        self.assertIsNone(validate(rec(seen=TODAY), IP, TODAY))


class NormaliseTest(unittest.TestCase):

    def test_splits_good_from_rejected(self):
        good, rejected = normalise("zoomeye", ZOOMEYE, IP, TODAY)
        self.assertEqual(1, len(good))
        self.assertEqual(1, len(rejected))
        record, reason = rejected[0]
        self.assertEqual(8080, record["port"])
        self.assertIn("protocol", reason)

    def test_one_broken_service_does_not_lose_the_others(self):
        broken = {"ip_str": IP, "data": [
            {"port": 22, "timestamp": "2026-11-18T10:00:00"},                    # no transport
            {"transport": "tcp", "timestamp": "2026-11-18T10:00:00"},           # no port
            {"port": 443, "transport": None, "timestamp": "2026-11-18T10:00:00"},
            {"port": 80, "transport": "tcp"},                                    # no timestamp
            {"port": 8443, "transport": "tcp", "product": None, "version": None,
             "timestamp": "2026-11-18T10:00:00"},                                # the good one
        ]}
        good, rejected = normalise("shodan", broken, IP, TODAY)
        self.assertEqual([rec(8443, "tcp", "2026-11-18")], good)               # nulls became ""
        self.assertEqual(4, len(rejected))

    def test_null_software_product_is_handled(self):
        body = {"result": {"resource": {"ip": IP, "services": [
            {"port": 22, "transport_protocol": "tcp", "scan_time": "2026-11-25T00:00:00Z",
             "software": [{"product": None, "version": None}]}]}}}
        self.assertEqual([rec(22, "tcp", "2026-11-25")], from_censys(body))

    def test_reasons_name_the_bad_value(self):
        self.assertIn("70000", validate(rec(port=70000), IP, TODAY))
        self.assertIn("2026-12-15", validate(rec(seen="2026-12-15"), IP, TODAY))
        self.assertIn("203.0.113.11", validate(rec(ip="203.0.113.11"), IP, TODAY))

    def test_unknown_source_is_refused(self):
        with self.assertRaises(ValueError):
            normalise("fofa", {}, IP, TODAY)

    def test_three_providers_merge_into_one_asset(self):
        # The point of one schema: the same service from three sources is ONE asset
        assets = {}
        for source, body in (("shodan", SHODAN), ("censys", CENSYS), ("zoomeye", ZOOMEYE)):
            good, _ = normalise(source, body, IP, TODAY)
            for r in good:
                service = {k: v for k, v in r.items() if k != "seen"}
                observe(assets, source, service, r["seen"])
        self.assertEqual(["shodan", "censys", "zoomeye"], sources(assets[(IP, 22, "tcp")]))
        self.assertEqual({(IP, 22, "tcp"), (IP, 161, "udp"), (IP, 443, "tcp")}, set(assets))


if __name__ == "__main__":
    unittest.main()
