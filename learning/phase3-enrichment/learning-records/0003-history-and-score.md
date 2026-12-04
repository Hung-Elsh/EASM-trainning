# Outside evidence adds to the score, fades with age, and counts once

The user can explain why a result depends on its vantage point (source address, firewall rules, NAT without hairpin), and can tell a vantage-point difference from a time difference. They score a finding as `points × max(weights)`, with outside weights from an age step table (7/30/90 days → 1.0/0.5/0.25/0), and keep faded sightings so that `first_seen` still shows a long-lived exposure.

Misconception corrected: probe Q7 ("older outside data lowers the score"). The explain-back (1 Dec 2026) says both views count and a closed lab scan doesn't cancel an outside sighting.

**Evidence:**
- 2.1: first answer "inbound allow, outbound block" was wrong; after the repair (stateful firewalls, rules by source), the A–D check was all right.
- 2.2: decay sum right; the reason for keeping history was fragile, then completed.
- 2.3: max scores right; the sum scores were left out, and the rule behind the ranking wasn't named.
- Explain-back: all three points covered. Two gaps: "both inside and outside fade" left out the lab's extra zero rule (we looked and it wasn't there), and the reason for fading named only fixes, not IP reuse.

**Implications:** the build is `week3/scripts/python/score.py` with `week3/rules/decay.json`, tests in `week3/tests/test_score.py`. Node 3 (empty results vs errors) can start after it passes.
