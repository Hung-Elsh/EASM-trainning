# One adapter per provider, one schema, and a validator that rejects visibly

The user can map Shodan, Censys and ZoomEye service records onto `{ip, port, protocol, product, version, seen}`, cutting timestamps to `YYYY-MM-DD`. They know a key field that differs in case or is missing makes a second, fake asset. They refuse to guess a missing transport protocol (DNS runs on both 53/udp and 53/tcp). They applied the four edge checks (port range, tcp/udp, real and not-future date, the asked IP) correctly to all five check records.

**Evidence:** node 5 checks (2 Dec 2026).
- Slip: wrote Censys `"TCP"` unlowered in (a) while explaining in (b) why that breaks the merge. Knowing the rule didn't yet mean applying it.
- Used `None` for ZoomEye's missing protocol without seeing that it becomes a key part.
- Missing: why rejected records must be counted (no example). Taught: a provider renames a field, every record is rejected, and silence would look like "clean from outside".

**Implications:** build `week3/scripts/python/normalise.py` (tests: `week3/tests/test_normalise.py`). In the test phase, ask for a concrete failure caused by dropping data silently. Node 6 needs per-provider shape and no-data rules in `classify` (it's Shodan-only today).
