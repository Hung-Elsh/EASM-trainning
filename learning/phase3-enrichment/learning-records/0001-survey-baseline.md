# Survey baseline for Phase 3 enrichment

The user already maps Shodan host records onto the week 2 schema, knows why private IPs have no outside data, identifies certificates by SHA-256 fingerprint, and spots API keys leaking through URLs in logs and errors. Don't re-teach these.

Teach first: merging sources without overwriting (missing), and how outside history affects the score (misconception: "seen 10 days ago but closed today → lower score"). Then firm up: no-data vs error handling with mocks, which HTTP errors to retry, severity labels, and full mitigation steps.

**Evidence:** probe 0001 (30 Nov 2026).
