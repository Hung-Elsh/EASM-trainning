# Outside findings, per-provider classify, and the before/after endpoint

The user built the whole node 6 chain:
- `outside.py`: port-based exposure rules; a lab finding on the same service blocks the outside one; trust is the maximum over sources
- per-provider `classify` with a `PROFILES` dict
- `enrich.py`: mock raw calls → `with_retries` → `lookup` → `normalise` → `observe` → outside findings → host scores, written to `week3/scans/enriched_result.json`
- `GET /api/enriched-findings` in week 2's Flask app

On the real 3-host scan it shows .250 0→0 (+4: the score is saturated, so the penalty change carries the signal), .251 56→54 and .252 75→70.

**Evidence (3–4 Dec 2026):**
- **6.1:** before held. After was miscalculated (gave a 23-day sighting trust 1.0); "points" vs "trust" were taught as two separate numbers.
- **6.2:**
  - B held.
  - A and C had the right totals but missed "adds nothing".
  - D was a misconception: they thought a rule's id sets its severity. Claude's own D question was flawed: under rule 3 the answer is "unchanged".
  - The repair check was held.
- **6.3:** a Censys 404 with its error body was called an error (misconception), and a Censys-shaped body through the Shodan door was called data (missing). The repair (F1, F2, G) was held. They now know the provider is a fact from the request, never guessed from the body.
- **Build slips that recurred:** `list.sort()` returns None; `{a, b, c}` is a set; a function default value vs a function; a Flask route vs the query string; an error handler with no `exc` argument; `ipaddress` raises rather than returning False.

**Lab work this node:**
- three hosts on one laptop (extra IPs, pinned Docker ports, per-address firewall)
- discovery needed a real wordlist (SecLists)
- Windows' own services appear on every IP, and `open|filtered` isn't open

**Implications:** node 7 (mitigation quiz) next, then the test phase. The test should include a saturated score, a provider door mix-up, and route vs query string.
