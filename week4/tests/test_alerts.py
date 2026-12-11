# Node 3 tests: alerts from diff events, first matching rule wins, with memory of what was sent.
# Run from week4/:   python3 -m unittest discover tests
import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from alerts import acknowledge, alerts_for, decide, events, load_config, match

X, Y, Z, W = "192.168.1.250", "192.168.1.251", "192.168.1.252", "192.168.1.253"
CONFIG = load_config()
MON, TUE, WED, THU, MON2, SAT2 = "2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10", "2026-12-14", "2026-12-19"


def f(ip, port, rule, severity="high", evidence="", confidence="confirmed", protocol="tcp"):
    return {"ip": ip, "port": port, "protocol": protocol, "rule": rule, "severity": severity,
            "confidence": confidence, "title": rule, "evidence": evidence, "remediation": "", "names": []}


def empty_diff():
    return {"compared": {"current": "2026-12-09T03:00:00+00:00", "baseline": {}},
            "findings": {k: [] for k in ("new", "unchanged", "escalated", "lowered", "resolved", "unknown")},
            "hosts": {"new": [], "unreachable": []},
            "names": {"new": [], "moved": [], "removed": []}}


def check_question_diff():
    """The step 1 check question, a-f."""
    d = empty_diff()
    d["findings"]["unchanged"] = [f(Y, 6379, "redis-no-auth")]                                        # a
    d["findings"]["new"] = [f(W, 443, "tls-cert-expired", "medium", "notAfter: 2025-01-01")]          # b
    d["findings"]["unchanged"].append(f(W, 443, "admin-panel-no-login", evidence="Joomla! Administrator Login"))
    d["names"]["new"] = [{"name": "promo.seclab.test", "ip": Y}]                                        # c
    d["names"]["moved"] = [{"name": "legacy.seclab.test", "from": Y, "to": Z}]                         # d
    d["findings"]["resolved"] = [f(Y, 80, "web-env-exposed")]                                          # e
    d["findings"]["lowered"] = [{**f(Z, 5432, "postgres-exposed", "medium", confidence="likely"),
                                 "previous": {"severity": "medium", "confidence": "confirmed"}}]       # f
    return d


def candidate(alert_id, level, rule="r", kind="finding.new"):
    return {"id": alert_id, "type": kind, "rule": rule, "level": level}


MONGO = f"finding:{Z}:27017:tcp:mongodb-no-auth"


class EventsTest(unittest.TestCase):

    def test_ids_and_types(self):
        got = [(e["type"], e["id"]) for e in events(check_question_diff())]
        self.assertEqual([
            ("finding.new", f"finding:{W}:443:tcp:tls-cert-expired"),
            ("finding.resolved", f"finding:{Y}:80:tcp:web-env-exposed"),
            ("name.new", "name:promo.seclab.test"),
            ("name.moved", f"name:legacy.seclab.test:{Z}"),       # the id names the destination
        ], got)                                  # unchanged, lowered and unknown are not events

    def test_event_fields(self):
        d = empty_diff()
        d["findings"]["escalated"] = [{**f(Z, 5432, "postgres-exposed"), "previous": {"severity": "medium", "confidence": "likely"}}]
        d["hosts"] = {"new": [W], "unreachable": [X]}
        d["names"]["removed"] = [{"name": "beta.seclab.test", "ip": Y}]
        evs = {e["type"]: e for e in events(d)}
        self.assertEqual("postgres-exposed", evs["finding.escalated"]["finding"]["rule"])
        self.assertEqual({"type": "host.new", "id": f"host:{W}:new", "ip": W}, evs["host.new"])
        self.assertEqual({"type": "host.unreachable", "id": f"host:{X}:unreachable", "ip": X}, evs["host.unreachable"])
        self.assertEqual({"type": "name.removed", "id": "name:beta.seclab.test", "name": "beta.seclab.test", "ip": Y},
                         evs["name.removed"])
        self.assertEqual(["finding.escalated", "host.new", "host.unreachable", "name.removed"], [e["type"] for e in events(d)])


class MatchTest(unittest.TestCase):

    def rule_for(self, d, event_type):
        ev = next(e for e in events(d) if e["type"] == event_type)
        rule = match(ev, CONFIG, d)
        return rule["id"] if rule else None

    def test_check_question(self):
        d = check_question_diff()
        self.assertEqual("expired-tls-sensitive", self.rule_for(d, "finding.new"))     # b: Joomla login next to it
        self.assertEqual("new-asset", self.rule_for(d, "name.new"))                   # c
        self.assertEqual("name-moved", self.rule_for(d, "name.moved"))                # d: high
        self.assertEqual("finding-resolved", self.rule_for(d, "finding.resolved"))    # e

    def test_expired_tls_without_a_sensitive_banner_is_medium(self):
        d = empty_diff()
        d["findings"]["new"] = [f(W, 443, "tls-cert-expired", "medium")]
        d["findings"]["unchanged"] = [f(W, 80, "admin-panel-no-login", evidence="Admin login")]   # other port
        self.assertEqual("expired-tls", self.rule_for(d, "finding.new"))

    def test_banner_match_ignores_case(self):
        d = empty_diff()
        d["findings"]["new"] = [f(W, 443, "tls-cert-expired", "medium"),
                                f(W, 443, "web-default-login", evidence="OpenVPN Access Server SIGN IN")]
        ev = next(e for e in events(d) if e["id"].endswith("tls-cert-expired"))
        self.assertEqual("expired-tls-sensitive", match(ev, CONFIG, d)["id"])

    def test_unauth_db_new_or_escalated(self):
        d = empty_diff()
        d["findings"]["escalated"] = [{**f(Y, 6379, "redis-no-auth"), "previous": {"severity": "high", "confidence": "likely"}}]
        self.assertEqual("unauth-db", self.rule_for(d, "finding.escalated"))

    def test_high_finding_on_a_new_host(self):
        d = empty_diff()
        d["hosts"]["new"] = [W]
        d["findings"]["new"] = [f(W, 22, "ssh-weak-password", "high"), f(Y, 22, "ssh-weak-password", "high"),
                                f(W, 80, "web-missing-security-headers", "low")]
        by_id = {e["id"]: match(e, CONFIG, d) for e in events(d) if e["type"] == "finding.new"}
        self.assertEqual("new-host-high-finding", by_id[f"finding:{W}:22:tcp:ssh-weak-password"]["id"])
        self.assertIsNone(by_id[f"finding:{Y}:22:tcp:ssh-weak-password"])        # old host: no rule
        self.assertIsNone(by_id[f"finding:{W}:80:tcp:web-missing-security-headers"])   # new host, but low

    def test_first_match_wins(self):
        d = empty_diff()
        d["hosts"]["new"] = [W]
        d["findings"]["new"] = [f(W, 6379, "redis-no-auth")]        # matches unauth-db AND new-host-high-finding
        self.assertEqual("unauth-db", self.rule_for(d, "finding.new"))

    def test_order_matters_for_a_catch_all(self):
        cfg = copy.deepcopy(CONFIG)
        ids = [r["id"] for r in cfg["rules"]]
        i, j = ids.index("expired-tls-sensitive"), ids.index("expired-tls")
        cfg["rules"][i], cfg["rules"][j] = cfg["rules"][j], cfg["rules"][i]
        d = check_question_diff()
        ev = events(d)[0]
        self.assertEqual("expired-tls", match(ev, cfg, d)["id"])    # the catch-all now shadows the sensitive rule

    def test_no_rule_means_no_match(self):
        d = empty_diff()
        d["names"]["removed"] = [{"name": "beta.seclab.test", "ip": Y}]
        self.assertIsNone(match(events(d)[0], CONFIG, d))


class DecideTest(unittest.TestCase):
    """The step 2 check question, run by run."""

    def test_the_mongodb_week(self):
        state = {}
        sent, state = decide([candidate(MONGO, "high", "unauth-db")], state, MON, 3)
        self.assertEqual([MONGO], [a["id"] for a in sent])
        self.assertEqual(("open", "high", MON), (state[MONGO]["status"], state[MONGO]["level"], state[MONGO]["first_sent"]))

        state = acknowledge(state, MONGO)                                          # Tue
        self.assertEqual("acked", state[MONGO]["status"])

        sent, state = decide([candidate(MONGO, "info", "finding-resolved", "finding.resolved")], state, WED, 3)
        self.assertEqual([("info", "finding-resolved")], [(a["level"], a["rule"]) for a in sent])
        self.assertEqual(("closed", WED), (state[MONGO]["status"], state[MONGO]["closed_on"]))

        sent, state = decide([candidate(MONGO, "high", "unauth-db")], state, THU, 3)   # 1 day after closing
        self.assertEqual([], sent)
        self.assertEqual(("open", True), (state[MONGO]["status"], state[MONGO]["flapping"]))

        sent, state = decide([candidate(MONGO, "info", "finding-resolved", "finding.resolved")], state, MON2, 3)
        self.assertEqual(1, len(sent))
        self.assertEqual("closed", state[MONGO]["status"])

        sent, state = decide([candidate(MONGO, "high", "unauth-db")], state, SAT2, 3)  # 5 days: a real comeback
        self.assertEqual([MONGO], [a["id"] for a in sent])
        self.assertEqual(("open", False, SAT2), (state[MONGO]["status"], state[MONGO]["flapping"], state[MONGO]["last_sent"]))

    def test_same_or_lower_level_is_not_sent_again(self):
        sent, state = decide([candidate(MONGO, "high")], {}, MON, 3)
        for level in ("high", "medium"):
            sent, state = decide([candidate(MONGO, level)], state, TUE, 3)
            self.assertEqual([], sent)

    def test_escalation_breaks_through_acked(self):
        _, state = decide([candidate("host:" + W, "medium", "new-asset", "host.new")], {}, MON, 3)
        state = acknowledge(state, "host:" + W)
        sent, state = decide([candidate("host:" + W, "high", "x")], state, TUE, 3)
        self.assertEqual(["high"], [a["level"] for a in sent])
        self.assertEqual(("open", "high"), (state["host:" + W]["status"], state["host:" + W]["level"]))

    def test_resolved_without_an_earlier_alert_is_silent(self):
        sent, state = decide([candidate("finding:x", "info", "finding-resolved", "finding.resolved")], {}, MON, 3)
        self.assertEqual(([], {}), (sent, state))

    def test_does_not_change_the_given_state(self):
        _, state = decide([candidate(MONGO, "high")], {}, MON, 3)
        before = json.dumps(state, sort_keys=True)
        decide([candidate(MONGO, "info", "finding-resolved", "finding.resolved")], state, WED, 3)
        acknowledge(state, MONGO)
        self.assertEqual(before, json.dumps(state, sort_keys=True))


class AcknowledgeTest(unittest.TestCase):

    def test_only_an_open_alert_can_be_acked(self):
        with self.assertRaises(ValueError):
            acknowledge({}, MONGO)                                                 # unknown id
        _, state = decide([candidate(MONGO, "high")], {}, MON, 3)
        _, state = decide([candidate(MONGO, "info", "finding-resolved", "finding.resolved")], state, TUE, 3)
        with self.assertRaises(ValueError):
            acknowledge(state, MONGO)                                              # closed


class AlertsForTest(unittest.TestCase):

    def test_check_question_end_to_end(self):
        sent, state = alerts_for(check_question_diff(), {}, WED, CONFIG)
        got = [(a["id"], a["level"], a["rule"]) for a in sent]
        self.assertEqual([
            (f"finding:{W}:443:tcp:tls-cert-expired", "high", "expired-tls-sensitive"),
            ("name:promo.seclab.test", "medium", "new-asset"),
            (f"name:legacy.seclab.test:{Z}", "high", "name-moved"),
        ], got)                    # e: resolved, but never alerted before, so silent; a and f: no event or no rule
        self.assertEqual({"open"}, {s["status"] for s in state.values()})

    def test_sent_alerts_say_what_happened(self):
        sent, _ = alerts_for(check_question_diff(), {}, WED, CONFIG)
        moved = next(a for a in sent if a["rule"] == "name-moved")
        self.assertEqual("name.moved", moved["type"])
        self.assertIn("legacy.seclab.test", moved["summary"])
        self.assertIn(Z, moved["summary"])

    def test_running_twice_sends_once(self):
        sent1, state = alerts_for(check_question_diff(), {}, WED, CONFIG)
        sent2, _ = alerts_for(check_question_diff(), state, WED, CONFIG)        # re-run after a crash
        self.assertEqual(3, len(sent1))
        self.assertEqual([], sent2)

    def test_result_is_plain_json(self):
        sent, state = alerts_for(check_question_diff(), {}, WED, CONFIG)
        self.assertEqual([sent, state], json.loads(json.dumps([sent, state])))


class EdgeCaseTest(unittest.TestCase):
    """Gaps found in the node 3 review: ids must name the thing that can happen again."""

    def test_a_second_move_to_another_ip_alerts_again(self):
        d = empty_diff()
        d["names"]["moved"] = [{"name": "legacy.seclab.test", "from": Y, "to": Z}]
        sent1, state = alerts_for(d, {}, MON, CONFIG)
        d = empty_diff()
        d["names"]["moved"] = [{"name": "legacy.seclab.test", "from": Z, "to": "203.0.113.9"}]
        sent2, state = alerts_for(d, state, TUE, CONFIG)
        self.assertEqual([1, 1], [len(sent1), len(sent2)])
        self.assertIn("203.0.113.9", sent2[0]["summary"])

    def test_unreachable_closes_when_the_host_is_back_and_alerts_on_a_later_outage(self):
        down = empty_diff()
        down["hosts"]["unreachable"] = [W]
        sent, state = alerts_for(down, {}, MON, CONFIG)
        self.assertEqual(["host-unreachable"], [a["rule"] for a in sent])

        sent, state = alerts_for(down, state, TUE, CONFIG)                    # still down: silent
        self.assertEqual([], sent)

        sent, state = alerts_for(empty_diff(), state, WED, CONFIG)            # back up
        self.assertEqual(["host-recovered"], [a["rule"] for a in sent])
        self.assertEqual("closed", state[f"host:{W}:unreachable"]["status"])

        sent, state = alerts_for(empty_diff(), state, THU, CONFIG)            # recovered only once
        self.assertEqual([], sent)

        sent, state = alerts_for(down, state, SAT2, CONFIG)                   # down again 10 days later
        self.assertEqual(["host-unreachable"], [a["rule"] for a in sent])

    def test_a_short_outage_after_recovery_is_flapping(self):
        down = empty_diff()
        down["hosts"]["unreachable"] = [W]
        _, state = alerts_for(down, {}, MON, CONFIG)
        _, state = alerts_for(empty_diff(), state, TUE, CONFIG)
        sent, state = alerts_for(down, state, WED, CONFIG)                     # 1 day after recovery
        self.assertEqual([], sent)
        self.assertTrue(state[f"host:{W}:unreachable"]["flapping"])

    def test_an_open_new_asset_alert_does_not_hide_an_outage(self):
        d = empty_diff()
        d["hosts"]["new"] = [W]
        _, state = alerts_for(d, {}, MON, CONFIG)                              # medium, open
        d = empty_diff()
        d["hosts"]["unreachable"] = [W]
        sent, _ = alerts_for(d, state, TUE, CONFIG)                            # info, but a different id
        self.assertEqual(["host-unreachable"], [a["rule"] for a in sent])

    def test_banner_words_start_at_a_word_boundary(self):
        d = empty_diff()
        d["findings"]["new"] = [f(W, 443, "tls-cert-expired", "medium")]
        d["findings"]["unchanged"] = [f(W, 443, "http-title", evidence="Badminton club")]
        self.assertEqual("expired-tls", match(events(d)[0], CONFIG, d)["id"])
        d["findings"]["unchanged"] = [f(W, 443, "http-title", evidence="Site Administrator")]
        self.assertEqual("expired-tls-sensitive", match(events(d)[0], CONFIG, d)["id"])


if __name__ == "__main__":
    unittest.main()
