# Step 6b tests: classify per provider. Each provider has its own "no data" answer and its own shape.
# The provider is a fact from YOUR request, never guessed from the body.
# Run from week3/:   python3 -m unittest discover tests
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from lookup import NO_DATA_REPLIES, classify, lookup, mock_call

SHODAN_DATA = '{"ip_str": "192.168.1.252", "data": [{"port": 5432, "transport": "tcp"}]}'
CENSYS_DATA = '{"result": {"resource": {"ip": "192.168.1.251", "services": [{"port": 80}]}}}'
ZOOMEYE_DATA = '{"code": 60000, "message": "success", "total": 1, "data": [{"ip": "192.168.1.252", "port": 5432}]}'


class CensysTest(unittest.TestCase):

    def test_data(self):
        kind, body = classify(200, CENSYS_DATA, "censys")
        self.assertEqual("data", kind)
        self.assertEqual(80, body["result"]["resource"]["services"][0]["port"])

    def test_a_empty_services_is_no_data(self):
        body = '{"result": {"resource": {"ip": "192.168.1.251", "services": []}}}'
        self.assertEqual(("no_data", None), classify(200, body, "censys"))

    def test_f1_404_with_its_error_body_is_no_data(self):
        body = '{"title": "Not Found", "status": 404, "detail": "host not found"}'
        self.assertEqual(("no_data", None), classify(404, body, "censys"))

    def test_errors(self):
        cases = {
            "F2: 404 from a wrong path": (404, "<html><h1>404 Not Found</h1></html>"),
            "401":                       (401, '{"title": "Unauthorized", "status": 401}'),
            "Shodan-shaped body":        (200, SHODAN_DATA),
            "services not a list":       (200, '{"result": {"resource": {"services": "none"}}}'),
        }
        for name, (status, body) in cases.items():
            with self.subTest(name):
                self.assertEqual("error", classify(status, body, "censys")[0])


class ZoomEyeTest(unittest.TestCase):

    def test_data(self):
        kind, body = classify(200, ZOOMEYE_DATA, "zoomeye")
        self.assertEqual("data", kind)
        self.assertEqual(5432, body["data"][0]["port"])

    def test_b_success_with_empty_data_is_no_data(self):
        body = '{"code": 60000, "message": "success", "total": 0, "data": []}'
        self.assertEqual(("no_data", None), classify(200, body, "zoomeye"))

    def test_c_200_with_another_code_is_an_error(self):
        kind, message = classify(200, '{"code": 60010, "message": "invalid api key"}', "zoomeye")
        self.assertEqual("error", kind)
        self.assertNotIn("invalid api key", message)          # own words only, never the body

    def test_errors(self):
        cases = {
            "G: Shodan-shaped body": (200, SHODAN_DATA),
            "401":                   (401, '{"code": 60001, "message": "unauthorized"}'),
            "404 is not no-data":    (404, '{"code": 60000, "data": []}'),   # ZoomEye's no-data is a 200
            "code missing":          (200, '{"data": []}'),
        }
        for name, (status, body) in cases.items():
            with self.subTest(name):
                self.assertEqual("error", classify(status, body, "zoomeye")[0])


class ShodanStillWorksTest(unittest.TestCase):

    def test_explicit_shodan(self):
        self.assertEqual("data", classify(200, SHODAN_DATA, "shodan")[0])

    def test_e_censys_shaped_body_is_an_error_for_shodan(self):
        self.assertEqual("error", classify(200, CENSYS_DATA, "shodan")[0])

    def test_default_provider_is_shodan(self):
        # keeps node 3's tests (which call classify(status, body)) working
        self.assertEqual("data", classify(200, SHODAN_DATA)[0])


class ProviderArgumentTest(unittest.TestCase):

    def test_unknown_provider_is_refused(self):
        with self.assertRaises(ValueError):
            classify(200, "{}", "fofa")


class MockAndLookupTest(unittest.TestCase):

    def test_each_provider_has_a_no_data_reply(self):
        self.assertEqual({"shodan", "censys", "zoomeye"}, set(NO_DATA_REPLIES))

    def test_missing_mock_file_answers_like_that_provider(self):
        with tempfile.TemporaryDirectory() as tmp:
            for provider in ("shodan", "censys", "zoomeye"):
                with self.subTest(provider):
                    status, body = mock_call(tmp, "192.168.1.253", provider)
                    self.assertEqual(NO_DATA_REPLIES[provider], (status, body))
                    self.assertIsInstance(body, str)
                    # and that reply really classifies as no data for the same provider
                    self.assertEqual(("no_data", None), classify(status, body, provider))

    def test_mock_file_is_read_as_before(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "192.168.1.251.json").write_text(json.dumps({"status": 200, "body": CENSYS_DATA}))
            self.assertEqual((200, CENSYS_DATA), mock_call(tmp, "192.168.1.251", "censys"))

    def test_lookup_passes_the_provider_on(self):
        call = lambda ip: (200, ZOOMEYE_DATA)
        self.assertEqual("data", lookup("192.168.1.252", call, "zoomeye")[0])
        self.assertEqual("error", lookup("192.168.1.252", call, "shodan")[0])   # same body, other door


if __name__ == "__main__":
    unittest.main()
