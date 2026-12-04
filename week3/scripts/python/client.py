"""A safe client wrapper: retry only what waiting can fix, wait the right time, never leak the key.

A raw call is any function `raw_call(ip) -> (status, headers, body_text)` that raises
`TransportError` when no response arrived. `with_retries(raw_call)` turns it into the
`call(ip) -> (status, body_text)` that `lookup()` takes, raising `LookupFailed` when it
gives up without a response to hand back.
"""
import random
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

# Temporary failures: the same request may succeed later
RETRYABLE = {408, 429, 500, 502, 503, 504}


class TransportError(Exception):
    """No response arrived (timeout, connection refused or reset)."""


class LookupFailed(Exception):
    """Gave up without a response. `retry_after` is seconds to wait, if the server said."""

    def __init__(self, message, retry_after=None):
        super().__init__(message)
        self.retry_after = retry_after


def is_retryable(status):
    return status in RETRYABLE


def _full_jitter(limit):
    return random.uniform(0, limit)


def _utc_now():
    return datetime.now(timezone.utc)


def backoff(attempt, base=1, cap=8, jitter=_full_jitter):
    """Exponential backoff with a cap; `jitter` picks the actual wait inside [0, limit]."""
    return jitter(min(cap, base * 2 ** attempt))


def retry_after_seconds(value, now):
    """Seconds to wait from a Retry-After value (seconds or an HTTP date), or None if unreadable."""
    if not value:
        return None
    try:
        seconds = int(value)
        return seconds if seconds >= 0 else None
    except ValueError:
        pass                                    # not a number: maybe a date
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:                     # "-0000" means UTC with no local offset
        when = when.replace(tzinfo=timezone.utc)
    return max(0, int((when - now).total_seconds()))   # a past date means "now"


def redact(text, key):
    """Replace the key with a fixed mask, so not even its length shows."""
    return text.replace(key, "***") if key else text


def _header(headers, name):
    """Header lookup that ignores case (HTTP/2 sends names in lowercase)."""
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


def with_retries(raw_call, *, attempts=5, base=1, cap=8, max_wait=20,
                 sleep=time.sleep, jitter=_full_jitter, now=_utc_now):
    """Wrap `raw_call` so temporary failures are retried; see the module docstring."""
    if attempts < 1:
        raise ValueError("attempts must be at least 1")

    def call(ip):
        for attempt in range(attempts):
            last = attempt == attempts - 1

            try:
                status, headers, body = raw_call(ip)
            except TransportError:
                if last:
                    # Own words only: the exception text may hold the URL, and the URL holds the key
                    raise LookupFailed(f"network error after {attempts} attempts") from None
                sleep(backoff(attempt, base, cap, jitter))
                continue

            if not is_retryable(status) or last:
                return status, body

            wait = retry_after_seconds(_header(headers, "Retry-After"), now())
            if wait is not None and wait > max_wait:
                raise LookupFailed(
                    f"HTTP {status}: retry after {wait} s (over the {max_wait} s limit)",
                    retry_after=wait)
            sleep(wait if wait is not None else backoff(attempt, base, cap, jitter))

    return call
