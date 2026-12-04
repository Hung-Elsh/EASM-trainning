# Step 1 tests: merging observations from several sources without losing any.
# Run from week3/:   python3 -m unittest discover tests
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from merge import mark_checked, observe, sources, status

IP = "192.168.1.250"


def ssh(product):
    return {"ip": IP, "port": 22, "protocol": "tcp", "product": product, "version": ""}


class MergeTest(unittest.TestCase):

    def test_second_source_does_not_overwrite_the_first(self):
        # The probe Q4 bug: shodan used to replace the lab record
        assets = {}
        observe(assets, "lab", ssh("OpenSSH"), "2026-11-30")
        observe(assets, "shodan", ssh("OpenSSH 9.5"), "2026-11-18")

        asset = assets[(IP, 22, "tcp")]
        self.assertEqual(2, len(asset["observations"]))
        self.assertEqual(["lab", "shodan"], sources(asset))

    def test_same_source_updates_its_observation(self):
        assets = {}
        observe(assets, "lab", ssh("OpenSSH"), "2026-11-20")
        observe(assets, "shodan", ssh("OpenSSH 9.5"), "2026-11-18")
        observe(assets, "lab", ssh("OpenSSH 9.6"), "2026-11-30")

        asset = assets[(IP, 22, "tcp")]
        self.assertEqual(2, len(asset["observations"]))     # one per source, not one per scan
        self.assertEqual(["lab", "shodan"], sources(asset))  # distinct, first-seen order
        lab = asset["observations"][0]
        self.assertEqual("2026-11-20", lab["first_seen"])    # kept
        self.assertEqual("2026-11-30", lab["last_seen"])     # moved forward
        self.assertEqual("OpenSSH 9.6", lab["product"])      # details are the newest

    def test_protocol_is_part_of_the_key(self):
        # 161/udp (SNMP) and 161/tcp are different services
        assets = {}
        observe(assets, "lab", {"ip": IP, "port": 161, "protocol": "udp", "product": "net-snmp"}, "2026-11-30")
        observe(assets, "lab", {"ip": IP, "port": 161, "protocol": "tcp", "product": ""}, "2026-11-30")
        self.assertEqual({(IP, 161, "udp"), (IP, 161, "tcp")}, set(assets))

    def test_status_comes_from_the_dates(self):
        assets = {}
        observe(assets, "lab", ssh("OpenSSH"), "2026-11-30")
        observe(assets, "shodan", ssh("OpenSSH 9.5"), "2026-11-18")
        mark_checked(assets, "lab", IP, "2026-11-30")
        lab, shodan = assets[(IP, 22, "tcp")]["observations"]

        self.assertEqual("open", status(lab))                 # seen at the last check
        self.assertEqual("seen 2026-11-18", status(shodan))   # outside data: only a sighting

        mark_checked(assets, "lab", IP, "2026-12-05")         # a new scan didn't see port 22
        self.assertEqual("not seen since 2026-11-30", status(lab))
        self.assertEqual("2026-11-30", lab["last_seen"])      # the sighting itself is unchanged

    def test_mark_checked_only_touches_that_source_and_ip(self):
        assets = {}
        observe(assets, "lab", ssh("OpenSSH"), "2026-11-30")
        observe(assets, "shodan", ssh("OpenSSH 9.5"), "2026-11-18")
        other = {"ip": "192.168.1.251", "port": 22, "protocol": "tcp", "product": "OpenSSH"}
        observe(assets, "lab", other, "2026-11-30")

        mark_checked(assets, "lab", IP, "2026-12-05")

        self.assertNotIn("last_checked", assets[(IP, 22, "tcp")]["observations"][1])          # shodan
        self.assertNotIn("last_checked", assets[("192.168.1.251", 22, "tcp")]["observations"][0])  # other IP


if __name__ == "__main__":
    unittest.main()
