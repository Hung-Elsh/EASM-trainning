# Node 1: state between runs

The user built `week4/scripts/python/history.py`:
- `snapshot_name`: UTC, fixed width, no colons
- `finding_key`
- `make_snapshot`: coverage statuses checked; results only from hosts marked up
- atomic `save`: tmp file + `os.replace`; refuses to overwrite
- `load_all`: oldest first, skips `.tmp`, a broken file is an error naming the file
- `latest` and `prune`, where `keep` must be at least 1

17/17 tests pass (8 Dec 2026).

**Checks:**
- 1.1: identity vs evidence was held. The diff for three findings was mostly held (first called a version change "new"). The new name on a known IP was held, which repairs the survey Q7 misconception.
- 1.2: the filename scheme, the atomic write and choosing JSON storage were held (PostgreSQL for a real product). What a reader sees during a plain write was fragile (the file is emptied at once).

**Build slips:**
- `Path.mkdir()` returns None; the same slip as `list.sort()`.
- `str.join` used to add a suffix.
- `.parent` on a folder path; it was right in week 3, where it got a file path.
- Filtering bad input instead of refusing it, which breaks the "never drop silently" rule from week 3. The user understood the rule when asked; Claude wrote that check on request.
- Asked for help with `os` and `pathlib` for `load_all` and `prune`.

**Next:** node 2 (`diff.py`). Its coverage rule builds on `make_snapshot`'s check.
