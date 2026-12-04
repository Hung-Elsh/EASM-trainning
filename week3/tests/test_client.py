# Step 4 tests: a safe client. Retry only what can recover, wait the right time, never leak the key.
# Run from week3/:   python3 -m unittest discover tests
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from client import (LookupFailed, TransportError, backoff, is_retryable, redact,
                    retry_after_seconds, with_retries)
from lookup import lookup

NOW = datetime(2026, 12, 2, 15, 0, 0, tzinfo=timezone.utc)
KEY = "SECRET123"
NO_INFO = '{"error": "No information available for that IP."}'
HOST = '{"ip_str": "203.0.113.10", "data": [{"port": 22}]}'


class Script:
    """A fake raw call: gives back the scripted answers in order and counts the calls.
    An answer is (status, headers, body_text), or an exception to raise."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = 0

    def __call__(self, ip):
        self.calls += 1
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def retrying(script, **settings):
    """with_retries with no randomness, no real sleeping, and a fixed clock."""
    sleeps = []
    settings.setdefault("jitter", lambda limit: limit)      # always the top of the window
    call = with_retries(script, sleep=sleeps.append, now=lambda: NOW, **settings)
    return call, sleeps


def status(code, retry_after=None, body="{}"):
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    return code, headers, body


class RetryableTest(unittest.TestCase):

    def test_temporary_codes_are_retried(self):
        for code in (408, 429, 500, 502, 503, 504):
            with self.subTest(code=code):
                self.assertTrue(is_retryable(code))

    def test_permanent_codes_and_answers_are_not(self):
        for code in (200, 400, 401, 403, 404):
            with self.subTest(code=code):
                self.assertFalse(is_retryable(code))


class BackoffTest(unittest.TestCase):

    def test_doubles_up_to_the_cap(self):
        waits = [backoff(attempt, base=1, cap=8, jitter=lambda limit: limit) for attempt in range(6)]
        self.assertEqual([1, 2, 4, 8, 8, 8], waits)

    def test_default_jitter_stays_inside_the_window(self):
        for _ in range(200):
            self.assertTrue(0 <= backoff(3, base=1, cap=8) <= 8)


class RetryAfterTest(unittest.TestCase):

    def test_seconds(self):
        self.assertEqual(30, retry_after_seconds("30", NOW))

    def test_http_date(self):
        self.assertEqual(60, retry_after_seconds("Wed, 02 Dec 2026 15:01:00 GMT", NOW))

    def test_date_in_the_past_means_now(self):
        self.assertEqual(0, retry_after_seconds("Wed, 02 Dec 2026 14:00:00 GMT", NOW))

    def test_date_without_timezone_is_utc(self):
        self.assertEqual(60, retry_after_seconds("Wed, 02 Dec 2026 15:01:00 -0000", NOW))

    def test_unreadable_or_missing_is_none(self):
        for value in ("soon", "", "-5", None):
            with self.subTest(value=value):
                self.assertIsNone(retry_after_seconds(value, NOW))


class WithRetriesTest(unittest.TestCase):

    def test_five_503s_sleep_1_2_4_8_and_return_the_last_answer(self):
        script = Script(*[status(503)] * 5)
        call, sleeps = retrying(script)
        self.assertEqual((503, "{}"), call("1.2.3.4"))      # classify turns it into "HTTP 503"
        self.assertEqual([1, 2, 4, 8], sleeps)               # no sleep after the last try
        self.assertEqual(5, script.calls)

    def test_recovers_after_one_503(self):
        call, sleeps = retrying(Script(status(503), status(200, body=HOST)))
        self.assertEqual((200, HOST), call("1.2.3.4"))
        self.assertEqual([1], sleeps)

    def test_permanent_errors_and_no_data_are_not_retried(self):
        for code, body in ((401, '{"error": "Please provide a valid API key"}'), (400, "{}"), (404, NO_INFO)):
            with self.subTest(code=code):
                script = Script(status(code, body=body))
                call, sleeps = retrying(script)
                self.assertEqual((code, body), call("1.2.3.4"))
                self.assertEqual(1, script.calls)
                self.assertEqual([], sleeps)

    def test_retry_after_within_max_wait_is_obeyed(self):
        for header, expected in (("5", [5]), ("20", [20])):
            with self.subTest(header=header):
                call, sleeps = retrying(Script(status(429, header), status(200, body=HOST)), max_wait=20)
                self.assertEqual((200, HOST), call("1.2.3.4"))
                self.assertEqual(expected, sleeps)

    def test_retry_after_over_max_wait_stops_and_says_when(self):
        script = Script(status(429, "3600"))
        call, sleeps = retrying(script, max_wait=20)
        with self.assertRaises(LookupFailed) as caught:
            call("1.2.3.4")
        self.assertIn("3600", str(caught.exception))
        self.assertEqual(3600, caught.exception.retry_after)
        self.assertEqual([], sleeps)
        self.assertEqual(1, script.calls)

    def test_header_name_case_does_not_matter(self):
        # HTTP/2 sends header names in lowercase
        answer = (429, {"retry-after": "5"}, "{}")
        call, sleeps = retrying(Script(answer, status(200, body=HOST)))
        self.assertEqual((200, HOST), call("1.2.3.4"))
        self.assertEqual([5], sleeps)

    def test_attempts_below_one_is_refused(self):
        with self.assertRaises(ValueError):
            with_retries(Script(), attempts=0)

    def test_unreadable_retry_after_falls_back_to_backoff(self):
        call, sleeps = retrying(Script(status(429, "soon"), status(200, body=HOST)))
        self.assertEqual((200, HOST), call("1.2.3.4"))
        self.assertEqual([1], sleeps)

    def test_network_errors_are_retried_then_reported(self):
        script = Script(*[TransportError("timeout")] * 5)
        call, sleeps = retrying(script)
        with self.assertRaises(LookupFailed) as caught:
            call("1.2.3.4")
        self.assertEqual([1, 2, 4, 8], sleeps)
        self.assertIsNone(caught.exception.retry_after)

    def test_network_error_then_success(self):
        call, sleeps = retrying(Script(TransportError("reset"), status(200, body=HOST)))
        self.assertEqual((200, HOST), call("1.2.3.4"))

    def test_failure_message_never_copies_the_exception_text(self):
        leaky = TransportError(f"timeout for https://api.shodan.io/shodan/host/1.2.3.4?key={KEY}")
        call, _ = retrying(Script(*[leaky] * 5))
        with self.assertRaises(LookupFailed) as caught:
            call("1.2.3.4")
        self.assertNotIn(KEY, str(caught.exception))


class LookupIntegrationTest(unittest.TestCase):

    def test_lookup_turns_a_failed_call_into_an_error(self):
        call, _ = retrying(Script(*[TransportError("timeout")] * 5))
        kind, message = lookup("1.2.3.4", call)
        self.assertEqual("error", kind)
        self.assertIsInstance(message, str)

    def test_lookup_through_retries_still_finds_data(self):
        call, _ = retrying(Script(status(503), status(200, body=HOST)))
        self.assertEqual("data", lookup("1.2.3.4", call)[0])


class RedactTest(unittest.TestCase):

    def test_replaces_the_key(self):
        self.assertEqual("GET /host/1.2.3.4?key=***", redact(f"GET /host/1.2.3.4?key={KEY}", KEY))

    def test_empty_key_changes_nothing(self):
        # "".replace("", "***") would put *** between every character
        self.assertEqual("abc", redact("abc", ""))
        self.assertEqual("abc", redact("abc", None))


if __name__ == "__main__":
    unittest.main()
