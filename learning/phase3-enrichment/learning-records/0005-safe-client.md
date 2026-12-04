# Retry only what waiting can fix; the client's limits beat the server's hints; keys never get copied

The user sorts errors into temporary (408, 429, 5xx, timeouts: retry) and permanent (400, 401, 403, wrong shape: fail fast), and knows "no data" is never retried. They can compute a backoff schedule with a cap and max attempts (no sleep after the last try) and explain jitter as spreading retries out.

Misconception corrected: "obey Retry-After whatever it says". Repaired with max wait: your scan has other work, and the header comes from outside, so it can lie (the same weakness Unit 42 suggests defenders exploit in ARTEX). The repair check was right for A–C. D (an unreadable Retry-After) was first answered "stop with an error". The right answer is to ignore only the bad hint and back off as normal. Also taught: Retry-After can be an HTTP date.

Keys: found the DEBUG, `log.info` and `log.error` leaks and `raise_for_status()` building a message with the URL. Missed `return None, str(e)` passing the key to the caller, and gave no fixes until shown.

**Evidence:** node 4 checks (2 Dec 2026). Probe Q5 is now repaired. The parts still fragile are what an error message must contain (when to retry) and turning a found leak into a fix.

**Implications:** build `week3/scripts/python/client.py` (tests: `week3/tests/test_client.py`); `lookup()` must catch `LookupFailed`. In the test phase, include an "unreadable header" case and a "write the fix" leak question.
