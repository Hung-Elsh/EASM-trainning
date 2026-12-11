# Plan: Phase 3 enrichment

**Goal:** be able to build and explain, without help, a week 3 enrichment module. It takes the week 2 findings, adds Shodan, Censys and ZoomEye data (mocked for lab IPs) through a safe client that retries correctly, merges everything into one asset schema without losing sources, re-scores the risk, and shows the before and after on `/enriched-findings`.

**Starting point:** probe 0001 and learning record 0001. Already held, so not taught: why private IPs have no outside data, mapping a Shodan record onto the schema, cert fingerprints, keys leaking through URLs.

**Foundations** (accepted as given, not derived):
- Each provider's response shape, taken from its own docs.
- The RFC1918 private ranges.
- The week 2 scoring weights (critical 25, high 10, medium 4, low 1, version-only halved).

## Route
| # | Node | Status |
|---|---|---|
| 1 | Merging sources: identity (key) vs evidence (observations); `sources[]` comes from the observations | **done** 30 Nov: `merge.py` built, 5/5 tests pass. Open point: an older sighting arriving late moves `last_seen` backwards |
| 2 | History and the score: outside evidence counts, fades with age, and depends on vantage point | **done** 1 Dec: `score.py` + `rules/decay.json`, 13/13 tests pass. Open points for node 5: dates must be normalised to `YYYY-MM-DD` (Shodan timestamps raise ValueError and break the string compare); a future `last_seen` silently gets 1.0 |
| 3 | Empty results vs errors; mock files with the real response shapes | **done** 1 Dec: `lookup.py` (user's gates, messages and refactor by Claude), 24/24 tests pass |
| 4 | Safe client: retry only what can recover; Retry-After; backoff + jitter + cap; keys out of URLs and logs | **done** 2 Dec: `client.py` + `lookup()` catches `LookupFailed`, 48/48 tests pass after Claude's refactor (case-insensitive headers, `-0000` dates, attempts guard) |
| 5 | Normalising Shodan, Censys and ZoomEye into one schema | **done** 2 Dec: `normalise.py`, 63/63 tests pass after Claude's fixes and refactor (missing/null fields rejected per record, reasons name the value) |
| 6 | `/enriched-findings`: before and after for 3 hosts | **done** 4 Dec: `GET /api/enriched-findings` in week 2's app (week 2 + week 3 tests pass; end to end on the real scan: .250 0→0 (+4), .251 56→54, .252 75→70). History: 3 hosts: option C, extra IPs .251/.252 on the Windows Wi-Fi adapter, files in `week3/lab/` (user deploys). Lab deployed and firewalled (3 Dec, phone test passed). 6a **done**: `outside.py`, 78/78 tests. Open: .250's week 2 penalty is 531, so its score is stuck at 0 before and after; the endpoint must show penalties too. Scan done 3 Dec (SecLists top-5000 found legacy/beta/db/sql): 3 assets, 115 findings; week 2 scores .250 = 0 (penalty 532), .251 = 56 (44.5), .252 = 75 (25). 6b: per-provider `classify` **done** (94/94; open: Censys host without `services` raises KeyError); mocks written by Claude (`week3/mocks/`); `enrich.py` **done** (107/107; real scan: .250 0→0 (+4), .251 56→54, .252 75→70). Last piece: user building `run`/`today_from` in `enrich.py` (writes `week3/scans/enriched_result.json`) + `/api/enriched-findings` in week 2's app (tests `week2/tests/test_enriched_api.py`) |
| 7 | Mitigation quiz: expired TLS, unauthenticated database, missing headers | **done** 4 Dec: quiz only (no code). Five-step order (contain, fix, harden, assume used, prove); expired cert = forgotten asset + `verify=False` MITM; headers = defence in depth. Optional: "fix and prove" lab build (Redis password + rescan) |

**Test:** passed 8 Dec 2026, learning record 0009.

After each node, the user builds that piece in `week3/`.
