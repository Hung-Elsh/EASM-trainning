# Node 1 tests: snapshots between runs. One JSON file per run in a history folder.
# Run from week4/:   python3 -m unittest discover tests
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from history import finding_key, latest, load_all, make_snapshot, prune, save, snapshot_name

X, Y, Z = "192.168.1.250", "192.168.1.251", "192.168.1.252"


def finding(ip, port, rule, evidence="", severity="high", protocol="tcp"):
    return {"ip": ip, "port": port, "protocol": protocol, "rule": rule, "severity": severity,
            "confidence": "confirmed", "title": rule, "evidence": evidence, "remediation": "", "names": []}


def result(generated_at="2026-12-09T03:00:00.123456+00:00", assets=None, findings=None):
    """The shape of week2/scans/pipeline_result.json."""
    return {"generated_at": generated_at,
            "assets": assets if assets is not None else [{"ip": Y, "names": ["legacy.seclab.test"], "services": []}],
            "findings": findings if findings is not None else [finding(Y, 6379, "redis-no-auth", "redis_version:6.2.14")]}


class SnapshotNameTest(unittest.TestCase):

    def test_utc_fixed_width_no_colons(self):
        self.assertEqual("2026-12-09T030000Z.json", snapshot_name("2026-12-09T03:00:00.123456+00:00"))

    def test_other_offsets_are_converted_to_utc(self):
        self.assertEqual("2026-12-09T030000Z.json", snapshot_name("2026-12-09T10:00:00+07:00"))
        self.assertEqual("2026-12-08T230000Z.json", snapshot_name("2026-12-09T06:00:00+07:00"))   # day changes

    def test_a_time_without_an_offset_is_refused(self):
        with self.assertRaises(ValueError):
            snapshot_name("2026-12-09T03:00:00")          # whose 03:00? never guess


class FindingKeyTest(unittest.TestCase):

    def test_identity_only(self):
        a = finding(Y, 6379, "redis-no-auth", "redis_version:6.2.13", severity="medium")
        b = finding(Y, 6379, "redis-no-auth", "redis_version:6.2.14", severity="high")
        self.assertEqual((Y, 6379, "tcp", "redis-no-auth"), finding_key(a))
        self.assertEqual(finding_key(a), finding_key(b))   # evidence and severity are not identity


class MakeSnapshotTest(unittest.TestCase):

    def test_adds_coverage_and_keeps_the_rest(self):
        snap = make_snapshot(result(), {Y: "up", Z: "error"})
        self.assertEqual(["generated_at", "coverage", "assets", "findings"], list(snap))
        self.assertEqual({Y: "up", Z: "error"}, snap["coverage"])
        self.assertEqual("redis-no-auth", snap["findings"][0]["rule"])

    def test_does_not_change_its_inputs(self):
        lab, coverage = result(), {Y: "up"}
        before = json.dumps([lab, coverage], sort_keys=True)
        snap = make_snapshot(lab, coverage)
        snap["coverage"]["10.0.0.1"] = "up"
        snap["findings"].clear()
        self.assertEqual(before, json.dumps([lab, coverage], sort_keys=True))

    def test_coverage_status_must_be_known(self):
        with self.assertRaises(ValueError) as ctx:
            make_snapshot(result(), {Y: "open"})
        self.assertIn("open", str(ctx.exception))

    def test_every_asset_and_finding_host_must_be_up(self):
        with self.assertRaises(ValueError) as ctx:                     # scanned results from a host marked down?
            make_snapshot(result(), {Y: "down"})
        self.assertIn(Y, str(ctx.exception))
        with self.assertRaises(ValueError):                           # a finding for a host not in coverage at all
            make_snapshot(result(findings=[finding(X, 21, "ftp-anonymous")]), {Y: "up"})


class SaveLoadTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name, "history")             # does not exist yet

    def tearDown(self):
        self.tmp.cleanup()

    def snap(self, when):
        return make_snapshot(result(generated_at=when), {Y: "up"})

    def test_save_creates_the_folder_and_names_the_file(self):
        path = save(self.dir, self.snap("2026-12-09T03:00:00+00:00"))
        self.assertEqual(self.dir / "2026-12-09T030000Z.json", Path(path))
        self.assertEqual(self.snap("2026-12-09T03:00:00+00:00"), json.loads(Path(path).read_text()))

    def test_save_leaves_no_temp_file(self):
        save(self.dir, self.snap("2026-12-09T03:00:00+00:00"))
        self.assertEqual(["2026-12-09T030000Z.json"], sorted(os.listdir(self.dir)))

    def test_save_refuses_to_overwrite_a_run(self):
        save(self.dir, self.snap("2026-12-09T03:00:00+00:00"))
        with self.assertRaises(FileExistsError):
            save(self.dir, self.snap("2026-12-09T03:00:00.999+00:00"))   # same second

    def test_load_all_oldest_first_and_skips_temp_files(self):
        for when in ["2026-12-09T03:00:00+00:00", "2026-12-07T03:00:00+00:00", "2026-12-08T03:00:00+00:00"]:
            save(self.dir, self.snap(when))
        (self.dir / "2026-12-10T030000Z.json.tmp").write_text("{half a fi")   # a crashed run
        (self.dir / "notes.txt").write_text("not a snapshot")
        got = [s["generated_at"][:10] for s in load_all(self.dir)]
        self.assertEqual(["2026-12-07", "2026-12-08", "2026-12-09"], got)

    def test_a_broken_snapshot_is_an_error_not_skipped(self):
        save(self.dir, self.snap("2026-12-09T03:00:00+00:00"))
        (self.dir / "2026-12-08T030000Z.json").write_text("{broken")
        with self.assertRaises(ValueError) as ctx:
            load_all(self.dir)
        self.assertIn("2026-12-08T030000Z.json", str(ctx.exception))   # says which file

    def test_missing_folder_is_empty_history(self):
        self.assertEqual([], load_all(self.dir))
        self.assertIsNone(latest(self.dir))

    def test_latest_is_the_newest(self):
        save(self.dir, self.snap("2026-12-08T03:00:00+00:00"))
        save(self.dir, self.snap("2026-12-09T03:00:00+00:00"))
        self.assertEqual("2026-12-09", latest(self.dir)["generated_at"][:10])

    def test_prune_keeps_the_newest(self):
        for day in range(1, 6):
            save(self.dir, self.snap(f"2026-12-0{day}T03:00:00+00:00"))
        removed = prune(self.dir, keep=2)
        self.assertEqual(["2026-12-01T030000Z.json", "2026-12-02T030000Z.json", "2026-12-03T030000Z.json"],
                         removed)
        self.assertEqual(["2026-12-04T030000Z.json", "2026-12-05T030000Z.json"], sorted(os.listdir(self.dir)))

    def test_prune_needs_keep_at_least_one(self):
        with self.assertRaises(ValueError):
            prune(self.dir, keep=0)                          # never delete the only baseline


if __name__ == "__main__":
    unittest.main()
