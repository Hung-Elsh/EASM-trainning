# Node 5 tests: the read-only monitor endpoints over week 4's history/ and alerts/. Run from week2/:
#   .venv/bin/python -m unittest discover tests
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "webapp"))
import app as webapp

X, Y, Z = "192.168.1.250", "192.168.1.251", "192.168.1.252"
MON, TUE, WED = "2026-12-07T03:00:00+00:00", "2026-12-08T03:00:00+00:00", "2026-12-09T03:00:00+00:00"


def f(ip, port, rule, severity):
    return {"ip": ip, "port": port, "protocol": "tcp", "rule": rule, "severity": severity,
            "confidence": "confirmed", "title": rule, "evidence": "", "remediation": "", "names": []}


def asset(ip, *names):
    return {"ip": ip, "names": list(names), "services": []}


def h(score, previous=None, change=None):
    return {"score": score, "previous": previous, "change": change}


# Mon: baseline. Tue: X down. Wed: X back with Redis fixed, Z new with promo.seclab.test.
SNAPSHOTS = [
    {"generated_at": MON, "coverage": {X: "up", Y: "up"},
     "assets": [asset(X, "admin.seclab.test"), asset(Y, "staging.seclab.test")],
     "findings": [f(X, 6379, "redis-no-auth", "critical")],
     "scores": {"hosts": {X: h(75), Y: h(100)}, "total": 75}},
    {"generated_at": TUE, "coverage": {X: "down", Y: "up"},
     "assets": [asset(Y, "staging.seclab.test")],
     "findings": [f(Y, 80, "web-env-exposed", "high")],
     "scores": {"hosts": {X: h(None, 75), Y: h(90, 100, -10)}, "total": None}},
    {"generated_at": WED, "coverage": {X: "up", Y: "up", Z: "up"},
     "assets": [asset(X, "admin.seclab.test"), asset(Y, "staging.seclab.test"), asset(Z, "promo.seclab.test")],
     "findings": [f(Y, 80, "web-env-exposed", "high")],
     "scores": {"hosts": {X: h(100, 75, 25), Y: h(90, 90, 0), Z: h(100)}, "total": 90}},
]


def entry(level, status, last_sent):
    return {"level": level, "status": status, "first_sent": "2026-12-07", "last_sent": last_sent,
            "closed_on": "2026-12-09" if status == "closed" else None, "flapping": False}


STATE = {
    f"finding:{X}:6379:tcp:redis-no-auth": entry("high", "closed", "2026-12-09"),
    f"host:{X}:unreachable": entry("info", "closed", "2026-12-08"),
    f"host:{Z}:new": entry("medium", "open", "2026-12-09"),
    "name:promo.seclab.test": entry("medium", "open", "2026-12-09"),
    f"name:legacy.seclab.test:{Z}": entry("high", "open", "2026-12-08"),
    f"finding:{Y}:443:tcp:tls-cert-expired": entry("medium", "acked", "2026-12-08"),
}
SENT = [{"id": f"line-{i}", "type": "x", "rule": "r", "level": "info", "summary": f"line {i}"} for i in range(1, 6)]


class MonitorApiTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        os.environ["MONITOR_HOME"] = str(self.home)
        self.client = webapp.app.test_client()

    def tearDown(self):
        del os.environ["MONITOR_HOME"]
        self.tmp.cleanup()

    def write_history(self, snapshots=SNAPSHOTS):
        hist = self.home / "history"
        hist.mkdir(parents=True, exist_ok=True)
        for s in snapshots:
            name = s["generated_at"][:10] + "T030000Z.json"
            (hist / name).write_text(json.dumps(s))

    def write_alerts(self):
        d = self.home / "alerts"
        d.mkdir(parents=True, exist_ok=True)
        (d / "state.json").write_text(json.dumps(STATE))
        (d / "sent.jsonl").write_text("".join(json.dumps(a) + "\n" for a in SENT))

    # ---------- /api/scores ----------

    def test_scores_over_time_keep_unknown_as_null(self):
        self.write_history()
        body = self.client.get("/api/scores").get_json()
        self.assertEqual([MON, TUE, WED], [p["generated_at"] for p in body["points"]])
        self.assertEqual([75, None, 90], [p["total"] for p in body["points"]])
        self.assertEqual({X: None, Y: 90}, body["points"][1]["hosts"])            # null, never 0 or 100

    def test_scores_for_one_host_say_why_a_point_is_missing(self):
        self.write_history()
        body = self.client.get(f"/api/scores?ip={X}").get_json()
        self.assertEqual(X, body["ip"])
        self.assertEqual([(75, "up"), (None, "down"), (100, "up")],
                         [(p["score"], p["status"]) for p in body["points"]])

    def test_a_host_not_yet_seen_is_not_scanned_on_earlier_runs(self):
        self.write_history()
        body = self.client.get(f"/api/scores?ip={Z}").get_json()
        self.assertEqual([(None, "not scanned"), (None, "not scanned"), (100, "up")],
                         [(p["score"], p["status"]) for p in body["points"]])

    def test_scores_bad_and_unknown_ip(self):
        self.write_history()
        self.assertEqual(400, self.client.get("/api/scores?ip=abc").status_code)
        resp = self.client.get("/api/scores?ip=192.168.1.253")
        self.assertEqual(404, resp.status_code)
        self.assertIn("error", resp.get_json())

    # ---------- /api/changes ----------

    def test_changes_compare_the_latest_run_with_its_baseline(self):
        self.write_history()
        body = self.client.get("/api/changes").get_json()
        self.assertFalse(body["baseline_only"])
        self.assertEqual(WED, body["compared"]["current"])
        self.assertEqual({X: MON, Y: TUE}, body["compared"]["baseline"])      # X's baseline skips Tue (down)
        self.assertEqual(["redis-no-auth"], [x["rule"] for x in body["findings"]["resolved"]])
        self.assertEqual([Z], body["hosts"]["new"])
        self.assertEqual([{"name": "promo.seclab.test", "ip": Z}], body["names"]["new"])

    def test_one_run_is_baseline_only_not_an_error(self):
        self.write_history(SNAPSHOTS[:1])
        resp = self.client.get("/api/changes")
        self.assertEqual(200, resp.status_code)
        self.assertEqual({"baseline_only": True, "current": MON}, resp.get_json())

    # ---------- /api/alerts ----------

    def test_alerts_are_sorted_open_first_then_level_then_newest(self):
        self.write_history()
        self.write_alerts()
        body = self.client.get("/api/alerts").get_json()
        self.assertEqual([
            f"name:legacy.seclab.test:{Z}",                 # open, high
            f"host:{Z}:new",                                # open, medium, Wed (id breaks the tie)
            "name:promo.seclab.test",                       # open, medium, Wed
            f"finding:{Y}:443:tcp:tls-cert-expired",        # acked
            f"finding:{X}:6379:tcp:redis-no-auth",          # closed, high
            f"host:{X}:unreachable",                        # closed, info
        ], [a["id"] for a in body["alerts"]])
        self.assertEqual("open", body["alerts"][0]["status"])

    def test_alerts_filter_by_status(self):
        self.write_history()
        self.write_alerts()
        body = self.client.get("/api/alerts?status=acked").get_json()
        self.assertEqual([f"finding:{Y}:443:tcp:tls-cert-expired"], [a["id"] for a in body["alerts"]])
        self.assertEqual(400, self.client.get("/api/alerts?status=snoozed").status_code)

    def test_recent_sent_alerts_newest_first_with_a_limit(self):
        self.write_history()
        self.write_alerts()
        self.assertEqual(["line-5", "line-4"],
                         [a["id"] for a in self.client.get("/api/alerts?limit=2").get_json()["recent"]])
        self.assertEqual(5, len(self.client.get("/api/alerts").get_json()["recent"]))     # default 20
        for bad in ("0", "201", "ten"):
            self.assertEqual(400, self.client.get(f"/api/alerts?limit={bad}").status_code, bad)

    def test_a_cut_off_last_line_in_sent_jsonl_is_skipped(self):
        self.write_history()
        self.write_alerts()
        with open(self.home / "alerts" / "sent.jsonl", "a") as fh:
            fh.write('{"id": "line-6", "summ')                # the collector was killed mid-append
        resp = self.client.get("/api/alerts?limit=2")
        self.assertEqual(200, resp.status_code)
        self.assertEqual(["line-5"], [a["id"] for a in resp.get_json()["recent"]])

    def test_no_alert_files_yet_is_empty_not_an_error(self):
        self.write_history(SNAPSHOTS[:1])                    # baseline run: no alerts written
        resp = self.client.get("/api/alerts")
        self.assertEqual(200, resp.status_code)
        self.assertEqual({"alerts": [], "recent": []}, resp.get_json())

    # ---------- errors and safety ----------

    def test_no_history_is_503_on_every_monitor_route(self):
        for route in ("/api/scores", "/api/changes", "/api/alerts"):
            resp = self.client.get(route)
            self.assertEqual(503, resp.status_code, route)
            self.assertIn("collector", resp.get_json()["error"])

    def test_a_half_written_snapshot_is_never_read(self):
        self.write_history()
        (self.home / "history" / "2026-12-10T030000Z.json.tmp").write_text('{"generated_at": "2026-12-10T0')
        self.assertEqual(WED, self.client.get("/api/changes").get_json()["compared"]["current"])

    def test_the_monitor_api_is_read_only(self):
        self.write_history()
        self.write_alerts()
        for route in ("/api/scores", "/api/changes", "/api/alerts"):
            self.assertEqual(405, self.client.post(route).status_code, route)
        self.assertEqual(STATE, json.loads((self.home / "alerts" / "state.json").read_text()))


if __name__ == "__main__":
    unittest.main()
