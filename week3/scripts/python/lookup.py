"""Look up one IP at an outside source and classify the answer as data, no data or error.

The network is a plain function `call(ip) -> (status, body_text)`, so the mock
(below) and the real client (node 4) plug into `lookup()` the same way.
"""
import json
from pathlib import Path

from client import LookupFailed

# What Shodan's host endpoint sends for an IP it has never indexed
NO_INFO_TEXT = "No information available"
NO_INFO_BODY = '{"error": "No information available for that IP."}'


NO_DATA_REPLIES = {
    "shodan": (404, NO_INFO_BODY),
    "censys": (404, '{"title": "Not Found", "status": 404, "detail": "host not found"}'),
    "zoomeye": (200, '{"code": 60000, "message": "success", "total": 0, "data": []}')
}

def mock_call(mock_dir, ip, provider="shodan"):
    """Stand-in for the network: return the saved status and body text, unchanged."""
    path = Path(mock_dir) / f"{ip}.json"
    if not path.exists():
        # return 404, NO_INFO_BODY - old code for shodan
        return NO_DATA_REPLIES[provider]
    saved = json.loads(path.read_text(encoding="utf-8"))
    return saved["status"], saved["body"]


def classify(status, body_text, provider="shodan"):
    """Return ("data", parsed), ("no_data", None) or ("error", message).

    Gates run in order; each assumes the ones before it passed.
    Error messages never copy the body: it may echo the URL, and the URL holds the key.
    """
    if provider not in PROFILES:
        raise ValueError(f"unknown provider {provider!r}")
    is_no_data, items_of = PROFILES[provider] 

    body = _parse(body_text)
    if is_no_data(status, body):
        return "no_data", None
    if status != 200:
        return "error", f"HTTP {status}"
    if body is None:
        return "error", "body is not valid JSON"
    
    items = items_of(body)                         # question 2
    if not isinstance(items, list):                # shape gate
        return "error", f"unexpected {provider} response shape"
    if not items:                                  # empty gate
        return "no_data", None
    return "data", body


def lookup(ip, call, provider="shodan"):
    try:
        return classify(*call(ip), provider=provider)
    except LookupFailed as e:
        return "error", str(e)


def _parse(body_text):
    """The parsed JSON value, or None if the text is not JSON."""
    try:
        return json.loads(body_text)
    except ValueError:
        return None


def _is_no_info(body):
    return isinstance(body, dict) and NO_INFO_TEXT in str(body.get("error", ""))


def _shodan_no_data(status, body):
    return status == 404 and _is_no_info(body)


def _shodan_items(body):
    if isinstance(body, dict) and "ip_str" in body:
        return body.get("data")          # the list, or None if "data" is missing
    return None


def _censys_no_data(status, body):
    return status == 404 and isinstance(body, dict) and body.get("status") == 404


def _censys_items(body):
    if isinstance(body, dict) and isinstance(body.get("result"), dict) and isinstance(body["result"].get("resource"), dict):
        return body["result"]["resource"].get("services")
    return None


def _zoomeye_no_data(status, body):
    return False


def _zoomeye_items(body):
    if isinstance(body, dict) and body.get("code") == 60000:
        return body.get("data")
    return None


PROFILES = {
    "shodan":  (_shodan_no_data, _shodan_items),
    "censys":  (_censys_no_data, _censys_items),
    "zoomeye": (_zoomeye_no_data, _zoomeye_items),
}