# Node 5 tests: acknowledging an alert from the terminal, never from the web app.
# Run from week4/:   python3 -m unittest discover tests
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from alerts_cli import main
from collector import acquire_lock

ALERT = "finding:192.168.1.252:27017:tcp:mongodb-no-auth"


def entry(status):
    return {"level": "high", "status": status, "first_sent": "2026-12-07", "last_sent": "2026-12-07",
            "closed_on": None, "flapping": False}


class AckCliTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.state_path = self.home / "alerts" / "state.json"
        self.state_path.parent.mkdir(parents=True)
        self.state_path.write_text(json.dumps({ALERT: entry("open")}))

    def tearDown(self):
        self.tmp.cleanup()

    def ack(self, alert_id=ALERT):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["ack", alert_id], home=self.home)
        return code, out.getvalue(), err.getvalue()

    def state(self):
        return json.loads(self.state_path.read_text())

    def test_ack_an_open_alert(self):
        code, out, _ = self.ack()
        self.assertEqual(0, code)
        self.assertIn(ALERT, out)
        self.assertEqual("acked", self.state()[ALERT]["status"])

    def test_unknown_or_not_open_is_an_error_and_changes_nothing(self):
        code, _, err = self.ack("finding:nope")
        self.assertEqual(1, code)
        self.assertIn("finding:nope", err)
        self.ack()
        code, _, _ = self.ack()                                  # already acked
        self.assertEqual(1, code)
        self.assertEqual("acked", self.state()[ALERT]["status"])

    def test_refuses_while_the_collector_holds_the_lock(self):
        fd = acquire_lock(self.home / "collector.lock")
        try:
            code, _, err = self.ack()
        finally:
            os.close(fd)
        self.assertEqual(3, code)
        self.assertIn("collector", err)
        self.assertEqual("open", self.state()[ALERT]["status"])  # nothing written: no lost update later

    def test_releases_the_lock_when_done(self):
        self.ack()
        fd = acquire_lock(self.home / "collector.lock")
        self.assertIsNotNone(fd)
        os.close(fd)

    def test_a_missing_command_is_a_usage_error(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            main([], home=self.home)
        self.assertEqual(2, cm.exception.code)                  # argparse's usage-error code


if __name__ == "__main__":
    unittest.main()
