# Node 6: runbooks linked from findings

11 Dec 2026: week 4 has 102/102 tests, week 2 has 35/35.

**What the user built:**
- `week4/runbooks/index.json`: 18 entries, rule id → `file.md#rule-id`
- `week4/scripts/python/runbooks.py`: `load_index`, `runbook_file` (allow-list lookup, then resolve + `is_relative_to` + `is_file`), `runbook_link`
- `week2/webapp/app.py`: `GET /runbooks/<rule>` (`send_file` as `text/plain` + `nosniff`, 404 JSON) and a `runbook` field on every `/api/findings` item

**Done by Claude:**
- all 18 runbook sections in `headers.md` (5), `tls.md` (4), `db-exposure.md` (9). Redis was the user's part; Claude wrote it on request.
- tests: `week4/tests/test_runbooks.py` (11), `week2/tests/test_runbook_routes.py` (6)
- a Runbook column in the dashboard findings table (only a `/runbooks/` path becomes a link)

**Checks:**
- 6.1 Q1: held (named the four missing headings).
- 6.1 Q2: held on the outcome (can't verify while the host is down), unsure about the alert. The alert stays open: resolved needs the host up.
- 6.1 Q3: held (fixing is not cleaning up: verify and check for compromise).
- 6.2 Q1: held. Traversal needs two levels and encoding (`..%2f..%2fweek2%2f.env`); B only uses the value as a dict key.
- 6.2 Q2: fragile. Saw that a renamed rule fails the build, but not why that matters: without the test the link vanishes silently and someone finds out during an incident.
- 6.2 Q3: held (attacker-controlled banners → stored XSS; nosniff stops type guessing).

**Build slips:**
- `runbook_link` first returned the index value (a file path) instead of the URL. Then it built the URL from the anchor: an entry with no `#` gave `IndexError` (500 on the whole findings list), and the user's `ttls-weak-ciphers` typo would have shipped a dead link. Caught by the "anchor = rule id" test. Fixed to `f"/runbooks/{rule}"`.
- Didn't know the shape of `index.json` (a lookup table: key = what the URL carries, value = where the data lives).

**Probes run in review:** `index.json`, `%2e%2e`, `..%2f..%2f`, upper case, `%00` and `__proto__` all give 404. All 18 live finding links return 200.

**Left for the week 4 test:** `..%2f` gets Flask's HTML 404 because the router rejects it before any route runs. A global 404 handler would make every 404 JSON.
