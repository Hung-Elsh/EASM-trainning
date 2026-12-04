# Mission: External enrichment for EASM (Phase 3)

## Why
I'm training myself to build EASM products. A real EASM platform doesn't stop at its own scans: it adds what internet-wide scanners (Shodan, Censys, ZoomEye) have seen, and uses that to rank risk. I want to build that layer on top of my week 2 pipeline, and understand it well enough to design it for a product.

## Success looks like
- My week 2 findings for the lab hosts are enriched with Shodan, Censys and ZoomEye data, mocked for private IPs, with the same request and response handling as the real APIs.
- Every source maps into one asset schema: `{fqdn, ip, asn?, ports[], services[], cert, last_seen, sources[]}`.
- The risk score uses enrichment (for example, RDP seen in the past by an external source raises the score), and I can explain each rule.
- A `/enriched-findings` endpoint shows the before and after for at least three hosts.
- The enrichment client handles rate limits (retry with backoff) and keeps API keys out of code and logs.
- I can name the mitigation steps for an expired certificate, an unauthenticated database, and missing security headers.

## Constraints
- Self-training, about one week, Python (week 2 stack: Flask, JSON rules). Keep logic portable for a later Java port.
- Lab rules from `training/CLAUDE.md`: private IPs only, no public scanning, keys in `.env`.
- English is my second language: short explanations, then examples.

## Out of scope
- Phase 4 work: alerting, monitoring for new assets, the capstone.
- Paid API tiers, and testing real public hosts.
