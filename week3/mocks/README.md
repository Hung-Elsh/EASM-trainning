# Mock outside data for the week 3 lab

Lab IPs are private, so Shodan, Censys and ZoomEye have nothing real for them. These files stand in
for **the network only**: each one is what a provider's API would send back, and the real code
(`classify`, `normalise`, `with_retries`) runs on it unchanged.

`mocks/<provider>/<ip>.json`:
```json
{"status": 200, "headers": {"Retry-After": "3600"}, "body": "<the response body as TEXT>"}
```
- `body` is a string, exactly as the network sends it, so broken or non-JSON bodies can be mocked too.
- `headers` is optional.
- **No file** means that provider's own "no data" answer (`lookup.NO_DATA_REPLIES`).

Shapes follow each provider's docs (`learning/phase3-enrichment/RESOURCES.md`); the values are made up.
The dates are fixed, so results depend on the "today" you pass in.
