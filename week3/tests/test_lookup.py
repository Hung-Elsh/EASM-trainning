# Step 3 tests: data / no data / error, and a mock that replaces only the network.
# Run from week3/:   python3 -m unittest discover tests
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from lookup import classify, lookup, mock_call

NO_INFO = '{"error": "No information available for that IP."}'
HOST = '{"ip_str": "203.0.113.10", "data": [{"port": 22, "transport": "tcp", "product": "OpenSSH"}]}'


class ClassifyTest(unittest.TestCase):

    def test_a_and_f_host_with_services_is_data(self):
        kind, value = classify(200, HOST)
        self.assertEqual("data", kind)
        self.assertEqual(22, value["data"][0]["port"])        # value is the parsed dict

    def test_b_shodan_no_information_is_no_data(self):
        self.assertEqual(("no_data", None), classify(404, NO_INFO))

    def test_i_right_shape_but_no_services_is_no_data(self):
        self.assertEqual(("no_data", None), classify(200, '{"ip_str": "203.0.113.10", "data": []}'))

    def test_errors(self):
        cases = {
            "C: bad key":            (401, '{"error": "Please provide a valid API key"}'),
            "rate limit":            (429, '{"error": "Rate limit reached"}'),
            "server error":          (500, "Internal Server Error"),
            "404 from a wrong path": (404, "<html><h1>Not Found</h1></html>"),
            "D: hotel Wi-Fi page":   (200, "<html><title>Sign in to hotel Wi-Fi</title></html>"),
            "H: cut-off body":       (200, '{"ip_str": "203.0.113.10", "da'),
            "G: search endpoint":    (200, '{"matches": [], "total": 0}'),
            "JSON but not a dict":   (200, '["203.0.113.10"]'),
            "data is not a list":    (200, '{"ip_str": "203.0.113.10", "data": "none"}'),
        }
        for name, (status, body) in cases.items():
            with self.subTest(name):
                kind, message = classify(status, body)
                self.assertEqual("error", kind)
                self.assertIsInstance(message, str)

    def test_error_message_names_the_status(self):
        for status in (401, 429, 500):              # more than one, so a hard-coded code fails
            with self.subTest(status=status):
                kind, message = classify(status, '{"error": "something"}')
                self.assertIn(str(status), message)

    def test_error_message_never_copies_the_body(self):
        # A body can echo the request URL, and the URL holds the key (probe Q6)
        kind, message = classify(500, "error at /shodan/host/1.2.3.4?key=SECRET123")
        self.assertEqual("error", kind)
        self.assertNotIn("SECRET123", message)


class MockCallTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, ip, status, body):
        (self.dir / f"{ip}.json").write_text(json.dumps({"status": status, "body": body}))

    def test_returns_status_and_body_text_from_the_file(self):
        self.write("192.168.1.250", 200, HOST)
        status, body = mock_call(self.dir, "192.168.1.250")
        self.assertEqual(200, status)
        self.assertIsInstance(body, str)                       # text, not a dict
        self.assertEqual(HOST, body)

    def test_broken_body_comes_back_unchanged(self):
        self.write("192.168.1.253", 200, '{"ip_str": "203.0.113.10", "da')
        self.assertEqual((200, '{"ip_str": "203.0.113.10", "da'), mock_call(self.dir, "192.168.1.253"))

    def test_missing_file_answers_like_shodan(self):
        self.assertEqual((404, NO_INFO), mock_call(self.dir, "192.168.1.252"))


class LookupTest(unittest.TestCase):

    def test_lookup_runs_the_gates_on_what_call_returns(self):
        # call is any function ip -> (status, body_text): the mock now, the real client in node 4
        asked = []

        def fake_call(ip):
            asked.append(ip)
            return 200, '{"ip_str": "203.0.113.10", "da'

        self.assertEqual("error", lookup("192.168.1.253", fake_call)[0])
        self.assertEqual(["192.168.1.253"], asked)

    def test_lookup_with_the_mock(self):
        with tempfile.TemporaryDirectory() as tmp:
            call = lambda ip: mock_call(Path(tmp), ip)
            self.assertEqual(("no_data", None), lookup("192.168.1.252", call))


if __name__ == "__main__":
    unittest.main()
