# Plan: Phase 4 capstone

**Goal:** see MISSION.md.

**Already built (not taught again):** discovery (week 1), the scan, classify and score pipeline and the Flask API with dashboard (week 2), enrichment with before/after scores (week 3).

**Gaps found in the training plan (8 Dec 2026):**
- nothing compares one run with the last
- no alerts
- no history or trends
- no timer
- no logging
- only one-line remediation
- no "new during the phase" lab event

**Pace:** 2–3 nodes per day. To keep that pace:
- each node has about 2 taught steps with checks
- tests are ready before you build
- system steps (timer, sudo, Windows) are listed early so you can run them

## Route
| Day | # | Node | You build | Status |
|---|---|---|---|---|
| 1 | 0 | Week 3 test phase (separate from the week 3 teaching) | the test | **done** 8 Dec: passed, week 3 record 0009 |
| 1 | – | Week 4 survey: short probe on state, diffs and alerting | probe | **done** 8 Dec: probe 0001, record 0001 |
| 1 | 1 | State between runs: one snapshot per run; keys that identify an asset and a finding over time | `history.py` | **done** 8 Dec: 17/17 tests (user's code; Claude added the "must be up" check on request) |
| 2 | 2 | Change detection: new or gone asset, new port, new or resolved finding, score change. "Not seen this run" is not "gone": a failed scan is not a fix | `diff.py` (pure function) | **done** 9 Dec: 18/18 diff tests, 35 in all (user's code; Claude fixed the unreachable gap on request). Score change moved to node 4 |
| 2 | 3 | Alert rules as data: unauthenticated DB, expired TLS plus a sensitive banner, a new asset with a high finding; dedupe and acknowledge | `alerts.py` + `alerts.json` | **done** 9 Dec: 20/20 alert tests, 55 in all (user's code; Claude wrote `match` and `_summary` on request, and `rules/alerts.json`). Then Claude fixed the id gaps and refactored on request: 60 tests (record 0004) |
| 3 | 4 | One pipeline on a timer: logging with no secrets, a lock, exit codes, cron or a systemd timer, the scope check kept | `collector.py` | **done** 10 Dec: 26/26 collector tests, 86 in all (user's code; record 0005). 11 Dec: Claude wrote `collector_main.py` (week 2 wiring, 7 tests) and `week4/systemd/` units (runs as elliot with CAP_NET_RAW/CAP_NET_ADMIN). Real service run on request: baseline 113 findings, all 3 hosts up, exit 0. Timer not enabled yet |
| 3 | 5 | API and dashboard: `/api/scores` (per host, over time), `/api/alerts`, `/api/changes`; panels for new assets, risk by host, a trend | week 2 app | **done** 10 Dec: week 2 29/29, week 4 91/91 (API + CLI by the user, record 0006). Claude added the sent.jsonl torn-line fix + test, and the 3 dashboard panels on request |
| 4 | 6 | Runbooks for headers, TLS and DB exposure, linked from finding ids | `runbooks/` | **done** 11 Dec: week 4 102/102, week 2 35/35 (record 0007). The user wrote `index.json`, `runbooks.py`, the `/runbooks/<rule>` route and the finding links; Claude wrote all 18 runbook sections (Redis on request) and the dashboard Runbook column |
| 4 | 7 | Capstone demo: baseline run → add `promo.seclab.test` + a legacy CMS, fix `staging-redis` → the next run reports 2 new assets, alerts, 1 resolved finding; self-grade against the plan's rubric | lab change + demo | Taught 11 Dec (discovery inside the loop: names + owned-range sweep; a demo is an experiment: predict, then compare). Building: the user writes `merge_discovery` + `make_discover`; Claude wrote `find_names`/`sweep`, rule `web-cms-outdated` + probe, `week4/lab/`, tests `test_discovery.py` (8). Then lab changes + demo run |
| 5 | – | Week 4 test phase | the test | |
| 6 | – | Final EASM test: weeks 1–4 mixed (recon, scan and classify, enrichment, monitoring); closes the EASM training | the test | |

**Optional:**
- Phase 3 polish: `fqdn` and `cert` in the asset schema, banner matching.
- Grafana or ELK; Chart.js already covers the dashboard.

**Decided (node 1):** JSON snapshot per run for the lab and the Java port; PostgreSQL if it grows into a real product.

**Steps the user runs:**
- the timer setup (node 4)
- the Windows lab changes (node 7), unless SSH is allowed for that action
