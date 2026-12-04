# Probe 0001: enrichment basics (survey)

**For each question, write:** your answer · your confidence · one line of your thinking.
A guess with low confidence is useful information, so don't skip questions.

---

**Q1. Private IPs.** Your enrichment code calls the Shodan host lookup for `192.168.1.250`. What comes back, and why? What should your code do with that?

**Q2. Reading a Shodan host record.** Here's a cut-down record shaped like Shodan's host view:
```json
{"ip_str": "203.0.113.10", "ports": [22, 443], "last_update": "2026-11-20T08:00:00",
 "data": [
   {"port": 22,  "transport": "tcp", "product": "OpenSSH", "version": "8.9p1",
    "timestamp": "2026-11-18T10:00:00"},
   {"port": 443, "transport": "tcp", "product": "nginx",
    "timestamp": "2026-11-20T08:00:00",
    "ssl": {"cert": {"expires": "20260101000000Z", "subject": {"CN": "shop.example.com"}}}}
 ]}
```
- (a) Which field fills your schema's `services[]`, and which field gives each service's `last_seen`?
- (b) Today is 30 Nov 2026. Is there a finding in this record? Which one, and what severity would your week 2 rules give it?

**Q3. Certificates across hosts.** You want every host that serves *the same certificate* as `shop.example.com`. Which field identifies one certificate reliably?
A. Common Name (CN)  B. Serial number  C. SHA-256 fingerprint  D. Expiry date

**Q4. Merging sources (spot the bug).** What does this print, and what's wrong with it for an EASM product?
```python
def merge(assets, record, source):
    key = (record["ip"], record["port"])
    assets[key] = {**record, "sources": [source]}
    return assets

assets = {}
merge(assets, {"ip": "192.168.1.250", "port": 22, "product": "OpenSSH"}, "lab")
merge(assets, {"ip": "192.168.1.250", "port": 22, "product": "OpenSSH 9.5"}, "shodan")
print(assets[("192.168.1.250", 22)])
```

**Q5. Retry (spot the bugs).** `call()` returns `(status, body)`. Name as many problems as you can when the API answers **401**, and when it answers **429 with the header `Retry-After: 60`**.
```python
import time
def fetch(call, retries=5):
    for attempt in range(retries):
        status, body = call()
        if status == 200:
            return body
        time.sleep(2 ** attempt)
    raise RuntimeError("gave up")
```

**Q6. API keys.** Shodan takes the key as a URL parameter: `https://api.shodan.io/shodan/host/1.2.3.4?key=XXXX`. Which **two** of these leak the key? (Choose two.)
A. Key in `week3/.env`, which `.gitignore` lists
B. `logging.debug(f"GET {url}")`, where `url` is the full URL
C. Key read with `os.environ["SHODAN_API_KEY"]`
D. An exception message that includes the request URL, saved in a findings JSON file
E. Passing the key with `requests.get(base, params={"key": key})`

**Q7. Scoring with history (open question).** Your lab scan today shows port 3389 (RDP) **closed** on a host. Censys data says it saw RDP open on that host **10 days ago**. Should the risk score change? Up, down or the same, and why? What extra field would you want before deciding?

**Q8. Mitigation (open question).** Your scan finds Redis on port 6379 answering commands without a password, reachable from outside. List the fixes you would recommend, in priority order.

---
*(Marking and verdict go below this line after you answer.)*

## Answers and verdict (30 Nov 2026)

| Q | User's answer (confidence) | Verdict |
|---|---|---|
| 1 | Nothing comes back: Shodan only indexes public IPs; send only public IPs | **Held** on why. **Fragile** on handling: Shodan answers 404 "No information available", which the code must treat as an empty result (not a failure), and the plan says to mock private IPs |
| 2a | `data[]` → services, `transport` → protocol, `timestamp` → last_seen | **Held** |
| 2b | Expired cert; "low, about 3–4 points" | Expired cert: **held**. Severity: **fragile**. The rules say `tls-cert-expired` = **medium** (4 points); the points were right but the label was wrong |
| 3 | C | **Held** |
| 4 | Output right; bug = "source is a string, not a list" | Output **held**. Bug: **missing**. `["shodan"]` is a list. The real bug: the second call **overwrites** the first, so the lab source and its product are lost |
| 5 | 401 gives up after 5 tries with no detail; 429 ignores Retry-After | **Fragile**. Retry-After and lost detail were right. Missed: 401 should **never** be retried (31 s wasted), it sleeps after the last try, no jitter, all non-200 codes treated alike |
| 6 | B, D | **Held** |
| 7 | Score goes down; want to know if the key was rotated | **Misconception** (medium confidence). A recent outside observation is evidence of exposure; today's inside scan doesn't cancel it. Needed: when the source last saw it, the vantage point, and whether the IP still belongs to the asset |
| 8 | Close access, add auth, rotate keys | **Fragile**. The first two are the right order. Missing: protected mode / bind to localhost, disable dangerous commands, and treat it as possibly compromised (check for written files and keys, rotate stored secrets) |

**Bracket:** holds the private-IP reason, Shodan record → schema mapping, expired-cert detection, cert fingerprint identity, URL-key leaks, Retry-After. Fragile: "no data" handling and mocks, severity labels, retry classification, mitigation depth. Missing: merging sources without losing data. Misconception: older outside data lowers the score.
