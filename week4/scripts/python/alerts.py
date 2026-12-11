"""Node 3: alerts from diff events, with a memory of what was already sent.

Flow: diff -> events -> match (first rule wins) -> candidates -> decide (dedupe, ack, flapping).

Alert ids name the thing that can happen again:
    finding:<ip>:<port>:<protocol>:<rule>   closed by finding.resolved
    host:<ip>:new                           a new host, reported once
    host:<ip>:unreachable                   closed by host.recovered, so a later outage alerts again
    name:<name>                             a new name
    name:<name>:<to>                        a move to <to>, so a second move to another IP alerts again
"""
import copy
import json
import re
from datetime import date
from pathlib import Path

from diff import SEVERITY


ALERT_RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "alerts.json"

# Event order: findings, then hosts, then names. Within a type, the diff's order.
ORDER = [("findings", "new"), ("findings", "escalated"), ("findings", "resolved"),
         ("hosts", "new"), ("hosts", "unreachable"),
         ("names", "new"), ("names", "moved"), ("names", "removed")]
CURRENT_FINDINGS = ("new", "unchanged", "escalated", "lowered")    # resolved and unknown are not there now
CLOSING_EVENTS = ("finding.resolved", "host.recovered")
LEVELS = {"info": 0, "medium": 1, "high": 2, "critical": 3}


def load_config(path=ALERT_RULES_PATH):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


# ---------- events ----------

def _event(section, kind, item):
    """One diff entry as an event dict."""
    if section == "findings":
        f = item
        return {"type": f"finding.{kind}",
                "id": f"finding:{f['ip']}:{f['port']}:{f['protocol']}:{f['rule']}",
                "finding": f}
    if section == "hosts":
        return {"type": f"host.{kind}", "id": f"host:{item}:{kind}", "ip": item}
    name_id = f"name:{item['name']}:{item['to']}" if kind == "moved" else f"name:{item['name']}"
    return {"type": f"name.{kind}", "id": name_id, **item}


def events(d):
    """Turn a diff into a flat list of events. Unchanged, lowered and unknown findings are not events."""
    return [_event(section, kind, item) for section, kind in ORDER for item in d[section][kind]]


def recovered(d, state):
    """host.recovered events for unreachable alerts still open or acked whose host is up again.

    Every host that was ever up stays in the diff's baseline, so a host that is not
    unreachable this run is up.
    """
    down_now = set(d["hosts"]["unreachable"])
    evs = []
    for alert_id in sorted(state):
        if not alert_id.endswith(":unreachable") or state[alert_id]["status"] == "closed":
            continue
        ip = alert_id.split(":")[1]
        if ip not in down_now:
            evs.append({"type": "host.recovered", "id": alert_id, "ip": ip})
    return evs


# ---------- match ----------

def _has_sensitive_banner(finding, config, d):
    """True if another current finding on the same ip/port/protocol shows a sensitive banner word.

    A word must start at a word boundary: "admin" matches "Administrator" but not "badminton".
    """
    patterns = [re.compile(r"\b" + re.escape(w.lower())) for w in config["sensitive_banners"]]
    service = (finding["ip"], finding["port"], finding["protocol"])
    for kind in CURRENT_FINDINGS:
        for other in d["findings"][kind]:
            if (other["ip"], other["port"], other["protocol"]) != service or other["rule"] == finding["rule"]:
                continue
            text = f"{other.get('evidence', '')} {other.get('title', '')}".lower()
            if any(p.search(text) for p in patterns):
                return True
    return False


def match(event, config, d):
    """Return the first rule whose every condition passes, or None. A missing key means no check."""
    finding = event.get("finding")          # only finding.* events have one
    for rule in config["rules"]:
        if event["type"] not in rule["events"]:
            continue
        # Rules for name/host events never carry the finding keys below, so `finding` is set whenever they are read.
        if "finding_rules" in rule and finding["rule"] not in rule["finding_rules"]:
            continue
        if "min_severity" in rule and SEVERITY[finding["severity"]] < SEVERITY[rule["min_severity"]]:
            continue
        if rule.get("on_new_host") and finding["ip"] not in d["hosts"]["new"]:
            continue
        if rule.get("sensitive_banner") and not _has_sensitive_banner(finding, config, d):
            continue
        return rule
    return None


# ---------- decide ----------

def _days(a, b):
    return (date.fromisoformat(b) - date.fromisoformat(a)).days


def decide(candidates, state, today, flap_days):
    """Apply the alert memory. Returns (sent, new_state); the given state is not changed.

    1. closing event (resolved, recovered): send and close, only if the alert is open or acked
    2. never seen, or closed flap_days or more ago: send, fresh open entry
    3. closed within flap_days: reopen quietly as flapping (still send if the level is higher)
    4. open or acked, higher level: send and reopen (escalation breaks through acked)
    5. otherwise: silent
    """
    state = copy.deepcopy(state)
    sent = []
    for c in candidates:
        s = state.get(c["id"])
        higher = s is not None and LEVELS[c["level"]] > LEVELS[s["level"]]

        if c["type"] in CLOSING_EVENTS:
            if s and s["status"] != "closed":
                sent.append(dict(c))
                s.update(status="closed", closed_on=today, last_sent=today)
        elif s is None or (s["status"] == "closed" and _days(s["closed_on"], today) >= flap_days):
            sent.append(dict(c))
            state[c["id"]] = {"level": c["level"], "status": "open",
                              "first_sent": s["first_sent"] if s else today, "last_sent": today,
                              "closed_on": None, "flapping": False}
        elif s["status"] == "closed":
            s.update(status="open", flapping=True, closed_on=None)
            if higher:
                sent.append(dict(c))
                s.update(level=c["level"], last_sent=today)
        elif higher:
            sent.append(dict(c))
            s.update(level=c["level"], status="open", last_sent=today)
    return sent, state


def acknowledge(state, alert_id):
    """Return a new state with that alert acked. Only an open alert can be acked."""
    if state.get(alert_id, {}).get("status") != "open":
        raise ValueError(f"{alert_id} is not an open alert")
    state = copy.deepcopy(state)
    state[alert_id]["status"] = "acked"
    return state


# ---------- alerts_for ----------

def _summary(ev):
    """One short sentence saying what happened, for the alert message."""
    kind = ev["type"].split(".", 1)[1]          # "finding.new" -> "new"
    if ev["type"].startswith("finding."):
        f = ev["finding"]
        text = f"{kind} finding {f['rule']} on {f['ip']}:{f['port']}/{f['protocol']} ({f['severity']})"
        if kind == "escalated" and "previous" in f:
            text += f", was {f['previous']['severity']}/{f['previous']['confidence']}"
        return text
    if ev["type"].startswith("host."):
        return f"host {ev['ip']} is {kind}"
    if kind == "moved":
        return f"{ev['name']} moved from {ev['from']} to {ev['to']}"
    return f"{kind} name {ev['name']} ({ev['ip']})"


def alerts_for(d, state, today, config):
    """events -> match -> candidates -> decide. Returns (sent, new_state)."""
    candidates = []
    for ev in events(d) + recovered(d, state):
        rule = match(ev, config, d)
        if rule is not None:
            candidates.append({"id": ev["id"], "type": ev["type"], "rule": rule["id"],
                               "level": rule["level"], "summary": _summary(ev)})
    return decide(candidates, state, today, config["flap_days"])
