"""Outside sightings -> outside findings -> before and after scores per host.

Outside data (Shodan, Censys, ZoomEye) only shows that a port was reachable, so outside
findings come from port-based exposure rules and are always "likely".

Three rules (node 6.2):
1. Confidence is always "likely".
2. Outside rule ids reuse week 2's id when the meaning is the same (one exposure, one name).
3. An outside finding only counts when the lab has NO finding on that service (ip, port, protocol):
   a stronger lab finding already covers that door.

Inputs:
- assets: the dict built by merge.observe(), keyed (ip, port, protocol)
- lab_findings: week 2's "findings" list (pipeline_result.json)
"""
import ipaddress
import json
from pathlib import Path

from score import weight

RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "outside_rules.json"

# Week 2's severity points (week2/webapp/results.py), copied so week 3 doesn't import Flask code
WEIGHTS = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}


def load_rules(path=RULES_PATH):
    with open(path, encoding="utf-8") as f:
        return json.load(f)["rules"]


def match_rule(port, protocol, rules):
    """The exposure rule for this port and protocol, or None."""
    return next((r for r in rules if r["port"] == port and r["protocol"] == protocol), None)


def _evidence(asset, today):
    """One entry per OUTSIDE observation. The lab's verdict is its finding list, not its sightings.
    Dates are trusted as valid and not in the future: normalise.validate() checked them at the edge."""
    return [{"source": ob["source"], "last_seen": ob["last_seen"], "trust": weight(ob, today)}
            for ob in asset["observations"] if ob["source"] != "lab"]


def _finding(key, rule, evidence):
    ip, port, protocol = key
    trust = max(e["trust"] for e in evidence)               # count once, at the highest trust
    return {
        "ip": ip, "port": port, "protocol": protocol,
        "rule": rule["id"], "severity": rule["severity"], "confidence": "likely",
        "title": rule["title"], "remediation": rule["remediation"],
        "trust": trust,
        "penalty": WEIGHTS.get(rule["severity"], 0) * trust,
        "evidence": evidence,                                # a faded sighting stays, with penalty 0
    }


def outside_findings(assets, lab_findings, rules, today):
    """The outside findings that count, sorted by IP then port."""
    covered = {(f["ip"], f["port"], f["protocol"]) for f in lab_findings}
    findings = []
    for key, asset in assets.items():
        if key in covered:                                   # rule 3
            continue
        rule = match_rule(key[1], key[2], rules)
        evidence = _evidence(asset, today)
        if rule is not None and evidence:
            findings.append(_finding(key, rule, evidence))
    findings.sort(key=lambda f: (ipaddress.ip_address(f["ip"]), f["port"]))
    return findings


def finding_penalty(finding):
    """Week 2's rule: severity points, halved for version-only findings."""
    penalty = WEIGHTS.get(finding.get("severity"), 0)
    return penalty / 2 if finding.get("confidence") == "version-only" else penalty


def _score(penalty):
    """Week 2's formula. It floors at 0, so a host with a big penalty can't show a change:
    that's why host_scores also returns the penalties."""
    return max(0, round(100 - penalty))


def host_scores(lab_findings, outside, ips):
    """One entry per IP, in the order given: the lab-only score (before) and with outside findings (after)."""
    hosts = []
    for ip in ips:
        before = sum(finding_penalty(f) for f in lab_findings if f["ip"] == ip)
        after = before + sum(f["penalty"] for f in outside if f["ip"] == ip)
        hosts.append({"ip": ip,
                      "before_penalty": before, "before": _score(before),
                      "after_penalty": after, "after": _score(after)})
    return hosts
