# Node 3: alerts

The user built `week4/scripts/python/alerts.py`:
- `events`: a diff turned into flat events in a fixed `ORDER`
- `decide`: alert memory (open/acked/closed, escalation breaks ack, silent resolved when never alerted, 3-day flapping window)
- `acknowledge`, `alerts_for`, `load_config`

Claude wrote, on request: `match` with `_has_sensitive_banner`, `_summary`, and `rules/alerts.json`.
55/55 tests pass (9 Dec 2026).

**Checks:**
- 3.1: b, c and e were right. d should be high (a moved name). f gets no alert (no rule). Q2 was held.
- 3.2: the run-by-run table (Mon to Mon+5) was held. Why the flapping window exists was fragile: the main reason is avoiding a repeat high alert when masscan over Wi-Fi misses a port for one run (alert fatigue, and the ack is lost). Showing unstable findings on the dashboard is the second reason.

**Build slips:**
- `events` indexed a list with a key (`d[ev][et]["ip"]`); returned tuples instead of dicts; treated host IP strings as dicts
- relied on the key order of `d` (fixed with an explicit `ORDER`)
- `load_config` returned only `rules`
- `match`: joined every condition with `and`; the `finding_rules` test was the wrong way round; used `level` as a condition. Asked Claude to write it ("not sure of the shape")
- `acknowledge` first lacked the status check
- `decide`: built `new_entry` but never stored it; the flapping-escalation branch didn't save the new level

**Spec gaps fixed by Claude on request (9 Dec 2026):**
- second move of a name was silent: the moved id is now `name:<name>:<to>`
- a host going down again was silent, and an open `new-asset` alert hid an outage: host ids are now `host:<ip>:new` and `host:<ip>:unreachable`; a new `host.recovered` event (rule `host-recovered`, info) closes the unreachable alert when the host is up again
- banner words matched as substrings: now they must start at a word boundary ("admin" matches "Administrator", not "badminton")
- Claude then refactored `alerts.py` (`_event` helper, constants, `s.update`, docstrings). 5 new tests, 60 in all.

Rule learned: an alert id must name the thing that can happen again, and every id needs an event that closes it.
