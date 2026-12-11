# Probe 0001: monitoring basics (8 Dec 2026)

**For each question, write:** your answer · your confidence · one line of your thinking.

**Q1. Identity (pick one).** Each run produces a list of findings. Which key should identify "the same finding" from one run to the next?
A. its position in the list
B. `(ip, port, protocol, rule)`
C. its `title` text
D. the whole finding dict
Also say why D is a bad choice.

**Q2. Predict the output.**
```python
run1 = {("192.168.1.251", 6379, "tcp", "redis-no-auth"),
        ("192.168.1.251", 80, "tcp", "web-env-exposed"),
        ("192.168.1.252", 5432, "tcp", "postgres-exposed")}
run2 = {("192.168.1.251", 80, "tcp", "web-env-exposed"),
        ("192.168.1.252", 5432, "tcp", "postgres-exposed"),
        ("192.168.1.252", 27017, "tcp", "mongodb-no-auth")}
print(sorted(run2 - run1))
print(sorted(run1 - run2))
print(len(run1 & run2))
```
Then name each printed line in monitoring words.

**Q3. Explain.** On Tuesday's run, nmap reports host .252 as down: the scan timed out over Wi-Fi. The diff then says "4 findings resolved on .252". What is wrong, and what must the code know to avoid it?

**Q4. Spot the problem.** This runs every hour:
```python
for f in findings:
    if f["severity"] == "high":
        send_alert(f)
```
Redis on .251 stays open all day. What happens, why is that bad, and what should trigger an alert instead?

**Q5. Explain.** A full run takes 70 minutes and cron starts one every hour. Name two things that go wrong, and one fix for each.

**Q6. Pick the safe log lines** (mark each OK or not OK, and say why):
a. `log.info("lookup %s via %s", ip, url)` where `url` is `https://api.shodan.io/shodan/host/1.2.3.4?key=...`
b. `log.info("shodan %s: %s", ip, kind)` where `kind` is "data", "no_data" or "error"
c. `log.debug("request headers: %s", response.request.headers)`
d. `log.error("lookup failed: %s", exc)` where `exc` is a `requests` exception
e. `log.info("new asset %s (%s)", fqdn, ip)`

**Q7. Design.** A new name `promo.seclab.test` appears in discovery and resolves to 192.168.1.251, an IP you already scan. Is it a "new asset"? What should the diff report, and why does it matter for EASM and bug bounty?

## Answers and verdict (8 Dec 2026)

| Q | User's answer | Verdict |
|---|---|---|
| 1 | B; D compares every field, different sources report the same finding | **Fragile.** B is right. The real problem with D: evidence, banners and timestamps change every run, so the same finding looks "resolved + new" each time |
| 2 | Right output; new, no longer open, still open | **Held.** "No longer open" is only true if run 2 really scanned it (see Q3) |
| 3 | A failed scan can't mean resolved; log errors, mark results from failed scans | **Fragile.** The idea is right. Missing: the snapshot must record scan coverage per host (up / down / error), and the diff may only resolve findings on hosts that were scanned successfully |
| 4 | Alerts all day; unsure why; alert on new findings | **Fragile.** Missing why: alert fatigue, people mute the channel and miss the real one. Trigger on change (new, escalated), remembering what was already alerted |
| 5 | Interval too short, duplicates; check that the last run finished | **Fragile.** The lock is right. Missing: two runs writing the same file give a half-written file that Flask or the diff reads; fix with a temp file + rename |
| 6 | a not OK, b OK, c not OK, d not OK (unsure), e OK | **Held** (d fragile: `requests` exceptions include the URL, so the key) |
| 7 | No, same target; show the new domain; a new entry point | **Misconception.** A new name on a known IP is a new asset: virtual hosts serve a different site per name, maybe with a different certificate. The reason (a new entry point) was right |

**Bracket:** holds set-difference diffs, secret-safe logging. Fragile: finding identity vs evidence, scan coverage, alert fatigue, overlapping runs. Misconception: same IP = same asset.
