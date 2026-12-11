# Node 6 tests: runbooks are served by rule id from an allow-list, as plain text. Run from week2/:
#   .venv/bin/python -m unittest discover tests
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "webapp"))
import app as webapp


def finding(rule, severity="high"):
    return {"rule": rule, "severity": severity, "title": rule, "evidence": "", "confidence": "confirmed",
            "remediation": "", "ip": "192.168.1.251", "port": 6379, "protocol": "tcp", "names": []}


class RunbookRouteTest(unittest.TestCase):

    def setUp(self):
        self.client = webapp.app.test_client()

    def test_a_runbook_is_plain_text_with_nosniff(self):
        resp = self.client.get("/runbooks/redis-no-auth")
        self.assertEqual(200, resp.status_code)
        self.assertTrue(resp.content_type.startswith("text/plain"), resp.content_type)
        self.assertEqual("nosniff", resp.headers.get("X-Content-Type-Options"))
        self.assertIn("## redis-no-auth", resp.get_data(as_text=True))
        resp.close()

    def test_an_unknown_rule_is_404_json(self):
        resp = self.client.get("/runbooks/web-sql-injection")
        self.assertEqual(404, resp.status_code)
        self.assertIn("error", resp.get_json())

    def test_file_names_and_traversal_never_reach_the_disk(self):
        for path in ("/runbooks/index.json", "/runbooks/db-exposure.md", "/runbooks/..%2f..%2fweek2%2f.env",
                     "/runbooks/..%2F.env", "/runbooks/%2e%2e%2f%2e%2e%2fweek2%2f.env"):
            resp = self.client.get(path)
            self.assertEqual(404, resp.status_code, path)
            self.assertNotIn("FLASK_SECRET_KEY", resp.get_data(as_text=True), path)

    def test_runbooks_are_read_only(self):
        self.assertEqual(405, self.client.post("/runbooks/redis-no-auth").status_code)


class FindingLinkTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = os.path.join(self.tmp.name, "result.json")
        with open(path, "w") as fh:
            json.dump({"generated_at": "2026-12-11T03:00:00+00:00", "assets": [],
                       "findings": [finding("redis-no-auth"), finding("web-sql-injection")]}, fh)
        os.environ["RESULTS_FILE"] = path
        self.client = webapp.app.test_client()

    def tearDown(self):
        del os.environ["RESULTS_FILE"]
        self.tmp.cleanup()

    def test_findings_carry_their_runbook_link_or_null(self):
        body = self.client.get("/api/findings").get_json()
        links = {f["rule"]: f["runbook"] for f in body["findings"]}
        self.assertEqual({"redis-no-auth": "/runbooks/redis-no-auth", "web-sql-injection": None}, links)

    def test_the_link_works(self):
        link = self.client.get("/api/findings").get_json()["findings"]
        target = next(f["runbook"] for f in link if f["runbook"])
        resp = self.client.get(target)
        self.assertEqual(200, resp.status_code)
        resp.close()


if __name__ == "__main__":
    unittest.main()
