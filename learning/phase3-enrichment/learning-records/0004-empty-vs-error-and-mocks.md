# A lookup has three outcomes, and mocks replace only the network

The user classifies provider responses as data, no data or error, using gates in order: status, parses as JSON, expected shape, then empty list means no data. They know Shodan's 404 "No information available" is no data while other 404s are errors, and that an error shown as "no data" claims coverage you don't have. They mock only `call()`, return the body as text, and can write mock files whose body is broken while the file stays valid JSON.

Misconception corrected: "200 with an HTML page is data". Repaired with the captive-portal case (right address, wrong machine answering) and the four gates; the repair check (F, G, H) was right. Also explained: on HTTPS a portal causes an `SSLError` instead, which is another reason never to use `verify=False`.

**Evidence:** checks in node 3 (1 Dec 2026). Fragile: an empty `data` list was called "data" (same action, worse label); "text vs dict" was answered with the right principle but no conclusion until the mock-file exercise.

**Implications:** build `week3/scripts/python/lookup.py` (tests: `week3/tests/test_lookup.py`). Node 4 plugs the real client in as another `call`. The future-date check moves to node 5, with date normalisation, because it is about one service, not the whole response.
