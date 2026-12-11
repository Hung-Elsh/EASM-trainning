# Node 7 tests: discovery inside the loop. Names from the name search + live IPs from the sweep.
# Run from week4/:   python3 -m unittest discover tests
import logging
import sys
import tempfile
import unittest
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
import collector
from collector_main import SCOPE, main, make_discover, merge_discovery, sweep

NOW = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
OPEN_80 = {"state": "open", "name": "http", "product": "nginx", "version": "1.18.0"}


class MergeTest(unittest.TestCase):

    def test_names_are_sorted_and_deduplicated_per_ip(self):
        names = {"192.168.1.250": ["www.seclab.test", "admin.seclab.test", "www.seclab.test"]}
        self.assertEqual({"192.168.1.250": ["admin.seclab.test", "www.seclab.test"]},
                         merge_discovery(names, ["192.168.1.250"]))

    def test_a_live_ip_with_no_name_is_kept_with_no_names(self):
        merged = merge_discovery({"192.168.1.250": ["www.seclab.test"]}, ["192.168.1.250", "192.168.1.253"])
        self.assertEqual([], merged["192.168.1.253"])

    def test_a_named_ip_the_sweep_missed_is_still_kept(self):
        # A sweep can miss a host (a dropped ARP reply). The scan decides if it's up, down or error.
        merged = merge_discovery({"192.168.1.251": ["promo.seclab.test"]}, [])
        self.assertEqual({"192.168.1.251": ["promo.seclab.test"]}, merged)

    def test_the_full_example(self):
        names = {"192.168.1.250": ["www.seclab.test", "admin.seclab.test", "www.seclab.test"],
                 "192.168.1.251": ["promo.seclab.test"]}
        self.assertEqual({"192.168.1.250": ["admin.seclab.test", "www.seclab.test"],
                          "192.168.1.251": ["promo.seclab.test"],
                          "192.168.1.253": []},
                         merge_discovery(names, ["192.168.1.250", "192.168.1.253"]))

    def test_inputs_are_not_changed_and_the_result_is_a_plain_dict(self):
        names = defaultdict(list, {"192.168.1.250": ["www.seclab.test", "admin.seclab.test"]})
        live = ["192.168.1.253", "192.168.1.250"]
        merged = merge_discovery(names, live)
        self.assertIs(dict, type(merged))
        self.assertEqual(["www.seclab.test", "admin.seclab.test"], names["192.168.1.250"])
        self.assertEqual(["192.168.1.253", "192.168.1.250"], live)
        merged["192.168.1.250"].append("x")                     # the result's lists are its own
        self.assertEqual(2, len(names["192.168.1.250"]))


class MakeDiscoverTest(unittest.TestCase):

    def test_discover_runs_both_searches_every_call_and_sweeps_the_given_scope(self):
        calls = []

        def find_names():
            calls.append("names")
            return {"192.168.1.250": ["www.seclab.test"]}

        def fake_sweep(scope):
            calls.append(("sweep", scope))
            return ["192.168.1.250", "192.168.1.253"]

        discover = make_discover(find_names, fake_sweep, "192.168.1.248/29")
        self.assertEqual([], calls)                              # building it searches nothing yet
        self.assertEqual({"192.168.1.250": ["www.seclab.test"], "192.168.1.253": []}, discover())
        discover()
        self.assertEqual(["names", ("sweep", "192.168.1.248/29")] * 2, calls)   # fresh each run


class SweepTest(unittest.TestCase):

    def test_sweep_returns_only_hosts_that_are_up_sorted(self):
        class Host:
            def __init__(self, state):
                self._state = state

            def state(self):
                return self._state

        class FakeScanner:
            def scan(self, hosts, arguments):
                self.args = (hosts, arguments)

            def all_hosts(self):
                return ["192.168.1.253", "192.168.1.250", "192.168.1.254"]

            def __getitem__(self, ip):
                return Host("down" if ip.endswith(".254") else "up")

        self.assertEqual(["192.168.1.250", "192.168.1.253"], sweep(SCOPE, FakeScanner))


class EndToEndTest(unittest.TestCase):
    """A host only the sweep found is scanned, and the snapshot shows it with no names."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        logging.disable(logging.CRITICAL)

    def tearDown(self):
        logging.disable(logging.NOTSET)
        self.tmp.cleanup()

    def test_an_unnamed_host_from_the_sweep_reaches_the_snapshot(self):
        import json
        discover = make_discover(lambda: {"192.168.1.250": ["www.seclab.test"]},
                                 lambda scope: ["192.168.1.249", "192.168.1.250", "192.168.1.253"], SCOPE)
        scanned = []

        def scan(ips):
            scanned.extend(ips)
            return {ip: {"tcp": {80: OPEN_80}, "udp": {}} for ip in ips}

        def classify(up, names):
            return {"assets": [{"ip": ip, "names": names[ip], "services": []} for ip in sorted(up)], "findings": []}

        code = main(["--home", self.tmp.name], steps=(discover, scan, classify), own_ip="192.168.1.249", now=NOW)
        self.assertEqual(collector.EXIT_OK, code)
        self.assertEqual(["192.168.1.250", "192.168.1.253"], scanned)          # Kali's own IP is skipped
        [snap_file] = (Path(self.tmp.name) / "history").glob("*.json")
        snap = json.loads(snap_file.read_text())
        self.assertEqual({"192.168.1.250": "up", "192.168.1.253": "up"}, snap["coverage"])
        self.assertEqual([], [a for a in snap["assets"] if a["ip"] == "192.168.1.253"][0]["names"])


if __name__ == "__main__":
    unittest.main()
