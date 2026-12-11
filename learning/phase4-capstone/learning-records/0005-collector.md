# Node 4: the collector

The user built `week4/scripts/python/collector.py`: the scope check and split, coverage from evidence, `score_report` (unknown is None), redaction (`redact`, `RedactFilter`), the `flock` lock, alert state I/O, and `run()` with exit codes 0/1/2/3/4 (10 Dec 2026). 85/85 tests pass. Claude then added a 26th run test (classify must get the scan data of up hosts), which caught step 6 passing a list of IPs. The user fixed it: 86/86.

**Checks:**
- 4.1 Q1: statuses held (said "open" for up). What gets recorded was fragile: coverage drives unknown versus resolved and the unreachable alert, and the collector must log errors itself.
- 4.1 Q2: fragile. "No recompute, no change" was right, but carrying Monday's score forward was wrong. Unknown is None; show the last known score with its date.
- 4.1 Q3: missing. With -Pn, nmap lists every target (reason user-set). Only a port in state `open` is evidence; UDP `open|filtered` is not.
- 4.2 Q1: picked order B, but thought B re-sends. It doesn't: decide() remembers. Order A loses the alert.
- 4.2 Q2: held (a stale lock file versus flock released by the kernel).
- 4.2 Q3: a, b and c held. d was a misconception: all hosts down at once means Kali's network. That's a failed run (1), nothing saved.

**Build slips:**
- `dict + dict` (twice), `str.replace` with a list, `fd.close()` on an int
- `coverage_from` ignored `host_status` (the -Pn trap again)
- `save_state` copied from `history.save` (made a folder, refused to overwrite)
- `all(x != "up")` on a bool; missing `.items()`; `json.dumps` used as if it writes; a relative `alerts/` path and mode "w" for a log; step 11 missing
- step 6 passed only the IPs to classify (the fakes didn't notice; the new test does)

**Open:** the week 2 glue (real discover/scan/classify, `main()` with logging and `RedactFilter`) and the systemd service and timer. Claude writes them; the user runs the sudo steps.
