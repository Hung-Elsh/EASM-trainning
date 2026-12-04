# Assets are a key plus per-source observations; outside data only records sightings

The user now separates identity (the key) from evidence (one observation per source, with `first_seen`, `last_seen` and, for sources they control, `last_checked`), and derives `sources[]` from the observations instead of storing it.

Misconception corrected: the user first believed that a port missing from Shodan's data means it's closed. They now see that outside sources only store sightings, on their own schedule, so their silence is "no news". Only a scan the user runs can show a port is gone.

**Evidence:** check questions in Step 1 (30 Nov 2026). The final check (Shodan dropped 3389) was answered C, with the right reasoning.

**Implications:** Step 2 (history and scoring) can build on "the age of an outside sighting" directly.
