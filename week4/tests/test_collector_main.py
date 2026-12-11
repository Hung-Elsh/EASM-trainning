# Wiring tests: no network, no nmap. A fake pipeline module stands in for week 2.
# Run from week4/:   python3 -m unittest discover tests
import io
import json
import logging
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
import collector
from collector_main import assets_from, keep_open, main, make_steps, nmap_args, secrets_from_env

NOW = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
OPEN_80 = {"state": "open", "name": "http", "product": "nginx", "version": "1.18.0"}


class FakeScanner:
    """Stands in for nmap.PortScanner. RESULTS maps ip -> nmap host data, or an exception to raise."""
    RESULTS = {}

    def __init__(self):
        self.data = {}

    def scan(self, ip, arguments):
        result = self.RESULTS[ip]
        if isinstance(result, Exception):
            raise result
        if result is not None:
            self.data[ip] = result

    def all_hosts(self):
        return list(self.data)

    def __getitem__(self, ip):
        return self.data[ip]


class FakePipeline:
    nmap = type("nmap", (), {"PortScanner": FakeScanner})

    @staticmethod
    def masscan_sweep(ips):
        return {}

    @staticmethod
    def add_common_ports(sweep, ips):
        return {ip: {"tcp": [80], "udp": [161]} for ip in ips}

    @staticmethod
    def run_nse(hosts):
        return {}

    @staticmethod
    def classify(hosts, nse, names):
        return [{"ip": ip, "port": 80, "protocol": "tcp", "rule": "web-version-disclosure", "severity": "low",
                 "names": names.get(ip, [])} for ip in hosts]


class HelperTest(unittest.TestCase):

    def test_secrets_come_from_secret_looking_names_only(self):
        env = {"SHODAN_API_KEY": "abcd1234", "DB_PASSWORD": "hunter22", "HOME": "/home/elliot", "X_TOKEN": "ab"}
        self.assertEqual(["abcd1234", "hunter22"], secrets_from_env(env))       # "ab" is too short to redact safely

    def test_keep_open_drops_closed_and_filtered_but_keeps_udp_open_filtered(self):
        data = {"tcp": {80: OPEN_80, 81: {"state": "closed"}, 82: {"state": "filtered"}},
                "udp": {161: {"state": "open|filtered"}, 123: {"state": "closed"}}}
        self.assertEqual({"tcp": {80: OPEN_80}, "udp": {161: {"state": "open|filtered"}}}, keep_open(data))

    def test_nmap_args_only_adds_the_protocols_that_have_ports(self):
        self.assertEqual("-Pn -sV -sS -sU -p T:22,80,U:161", nmap_args({"tcp": [22, 80], "udp": [161]}))
        self.assertEqual("-Pn -sV -sS -p T:22", nmap_args({"tcp": [22], "udp": []}))
        with self.assertRaises(ValueError):
            nmap_args({"tcp": [], "udp": []})

    def test_assets_have_the_week2_shape(self):
        assets = assets_from({"192.168.1.250": {"tcp": {80: OPEN_80}, "udp": {}}}, {"192.168.1.250": ["www"]})
        self.assertEqual([{"ip": "192.168.1.250", "names": ["www"], "services": [
            {"port": 80, "protocol": "tcp", "state": "open", "name": "http", "product": "nginx",
             "version": "1.18.0"}]}], assets)


class ScanStepTest(unittest.TestCase):

    def test_one_failing_host_is_error_and_the_others_are_still_scanned(self):
        FakeScanner.RESULTS = {"192.168.1.250": RuntimeError("nmap crashed"),
                               "192.168.1.251": {"tcp": {80: OPEN_80}},
                               "192.168.1.252": None}                       # nmap listed nothing for it
        scan, _ = make_steps(FakePipeline)
        out = scan(["192.168.1.250", "192.168.1.251", "192.168.1.252"])
        self.assertEqual({"error": "RuntimeError: nmap crashed"}, out["192.168.1.250"])
        self.assertEqual({"tcp": {80: OPEN_80}, "udp": {}}, out["192.168.1.251"])
        self.assertIn("error", out["192.168.1.252"])
        self.assertEqual("up", collector.host_status(out["192.168.1.251"]))
        self.assertEqual("error", collector.host_status(out["192.168.1.250"]))


class MainTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        logging.disable(logging.CRITICAL)

    def tearDown(self):
        logging.disable(logging.NOTSET)
        self.tmp.cleanup()

    def test_a_full_run_with_the_fake_pipeline_saves_a_snapshot(self):
        FakeScanner.RESULTS = {"192.168.1.250": {"tcp": {80: OPEN_80}}}
        steps = (lambda: {"192.168.1.250": ["www.seclab.test"]}, *make_steps(FakePipeline))
        code = main(["--home", str(self.home)], steps=steps, own_ip="192.168.1.249", now=NOW)
        self.assertEqual(collector.EXIT_OK, code)
        [snap_file] = (self.home / "history").glob("*.json")
        snap = json.loads(snap_file.read_text())
        self.assertEqual({"192.168.1.250": "up"}, snap["coverage"])
        self.assertEqual("web-version-disclosure", snap["findings"][0]["rule"])
        self.assertEqual(["www.seclab.test"], snap["assets"][0]["names"])

    def test_the_log_handler_redacts_secrets(self):
        from collector_main import setup_logging
        logging.disable(logging.NOTSET)
        root = logging.getLogger()
        saved = root.handlers[:], root.level
        try:
            setup_logging(["abcd1234"])
            stream = io.StringIO()
            root.handlers[0].setStream(stream)
            logging.getLogger("collector.child").warning("key=%s", "abcd1234")
            self.assertIn("key=***", stream.getvalue())
            self.assertNotIn("abcd1234", stream.getvalue())
        finally:
            root.handlers[:], _ = saved
            root.setLevel(saved[1])


if __name__ == "__main__":
    unittest.main()
