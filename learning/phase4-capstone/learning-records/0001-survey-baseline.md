# Survey baseline (Phase 4)

Probe 0001 (8 Dec 2026), the day the week 3 test was passed.

**Holds:**
- diffs via set difference (new, resolved, unchanged)
- keeping secrets out of logs

**Fragile:**
- why a whole finding dict can't be its identity
- recording scan coverage so a failed scan isn't read as a fix
- alert fatigue and alerting on change
- overlapping cron runs (lock, plus atomic writes)

**Misconception:** a new name on a known IP isn't a new asset. Taught at node 1 (the name is part of asset identity) and checked again at node 2.

**Implications for the route:**
- node 1 adds coverage and names to the snapshot
- node 3 covers alert fatigue
- node 4 covers the lock and atomic writes
