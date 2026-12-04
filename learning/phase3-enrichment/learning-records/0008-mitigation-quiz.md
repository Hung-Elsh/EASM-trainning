# Mitigation quiz (node 7): the train phase is complete

The user answered the node 7 quiz in chat; there was no code.

**Taught:** the five-step order for fixes:
1. contain
2. fix the weakness
3. harden
4. assume it was used (start early; save the logs before changing anything)
5. prove it with an outside rescan

Also taught:
- An expired certificate often means a forgotten asset, and `verify=False` lets a man-in-the-middle read the traffic.
- Security headers are defence in depth. In bug bounty, report the impact (for example clickjacking with a PoC), not "missing header".
- HSTS is ignored over plain HTTP.
- Redis protected mode only acts when there is no password and no bind line, and the Docker image turns it off.
- Severity is not the same as urgency: outside data moves urgency.

**Evidence (4 Dec 2026):**
- **7.1:** the order was held (B, A, E, C, D). "Seen 2 days ago = all data compromised" overstated it (fragile): exposed means investigate; breached only when the evidence shows it. The 8-month-old sighting was held.
- **7.2:**
  - The forgotten asset and containment were held; finding an owner first was missing.
  - The `verify=False` reasons were vague (fragile). Repair R1 (MITM reads the key) was held.
  - Proof: `nmap ssl-cert` held; Shodan given as proof (wrong, the data is old); checks besides the dates were missing. Repair R2 (name mismatch, self-signed) was held.
- **7.3:**
  - HSTS over HTTP: "not fixed" was held, but the reason was wrong (said it downgrades; actually ignored).
  - Clickjacking report and finding priority were held. The severity label slipped again (said high/critical for a high).
- **Explain-back (staging-redis):** dropped "assume it was used" **again** (same gap as probe Q8), and merged two harden steps. Protected mode was not understood (now taught). The urgency case (a newly seen old basic-auth portal with an expired certificate) was held.

**Implications for the test:**
- Ask for full fix plans, checking "assume it was used" and "find an owner".
- Include a severity vs urgency case, HSTS over HTTP, and Shodan as (non-)proof.
- Include dangling DNS when shutting down an asset.
- Also the earlier items: a saturated score, a provider door mix-up, a route vs the query string.
