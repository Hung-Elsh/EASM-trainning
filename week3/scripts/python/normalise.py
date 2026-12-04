"""Turn each provider's response into one service schema, then check every record at the edge.

Record: {ip, port, protocol, product, version, seen}
- protocol is "tcp"/"udp" in lowercase (part of the asset key), or None if the provider didn't say
- product/version are kept as the provider sent them; missing means ""
- seen is "YYYY-MM-DD", or None if unreadable

Adapters only copy fields and never raise on a missing or null one; validate() judges.
So one broken service is rejected on its own instead of losing the whole response.
Response shapes: learning/phase3-enrichment/RESOURCES.md
"""
from datetime import date

ALLOWED_PROTOCOLS = {"tcp", "udp"}


def to_day(stamp):
    """Any provider timestamp -> "YYYY-MM-DD", or None if unreadable."""
    if not isinstance(stamp, str) or len(stamp) < 10:
        return None
    try:
        return date.fromisoformat(stamp[:10]).isoformat()
    except ValueError:
        return None


def _text(item, key):
    """A string field; missing or null becomes ""."""
    return item.get(key) or ""


def _protocol(item, key):
    """The transport protocol in lowercase; missing, null or empty becomes None (never guessed)."""
    value = item.get(key)
    return value.lower() if isinstance(value, str) and value else None


def _record(ip, port, protocol, product, version, stamp):
    return {"ip": ip, "port": port, "protocol": protocol,
            "product": product, "version": version, "seen": to_day(stamp)}


class SourceAdapter:
    """One adapter per provider: find the service list, map five fields per item."""

    @staticmethod
    def from_shodan(body):
        ip = body.get("ip_str")                       # on the host, not on each banner
        return [_record(ip, banner.get("port"), _protocol(banner, "transport"),
                        _text(banner, "product"), _text(banner, "version"),
                        banner.get("timestamp"))
                for banner in body.get("data") or []]

    @staticmethod
    def from_censys(body):
        host = (body.get("result") or {}).get("resource") or {}
        records = []
        for service in host.get("services") or []:
            software = (service.get("software") or [{}])[0] or {}
            records.append(_record(host.get("ip"), service.get("port"),
                                   _protocol(service, "transport_protocol"),   # not "protocol": that's SSH/HTTP
                                   _text(software, "product"), _text(software, "version"),
                                   service.get("scan_time")))
        return records

    @staticmethod
    def from_zoomeye(body):
        return [_record(item.get("ip"), item.get("port"),
                        _protocol(item, "protocol"),                         # not "service": that's ssh/http
                        _text(item, "product"), _text(item, "version"),
                        item.get("update_time"))
                for item in body.get("data") or []]


def validate(record, asked_ip, today):
    """None if the record may enter the data, otherwise a reason naming the bad value."""
    port, protocol, seen = record.get("port"), record.get("protocol"), record.get("seen")
    if record.get("ip") != asked_ip:
        return f"record is for another host: {record.get('ip')!r}"
    if type(port) is not int or not 1 <= port <= 65535:     # type(): True is an int in Python
        return f"bad port: {port!r}"
    if protocol not in ALLOWED_PROTOCOLS:
        return f"protocol missing or not tcp/udp: {protocol!r}"
    if seen is None:
        return "unreadable date"
    if seen > today:
        return f"date in the future: {seen}"
    return None


def normalise(source, body, asked_ip, today):
    """Return (good records, [(rejected record, reason), ...]) for one provider's response."""
    adapter = getattr(SourceAdapter, f"from_{source}", None)
    if adapter is None:
        raise ValueError(f"no adapter for source {source!r}")
    good, rejected = [], []
    for record in adapter(body):
        reason = validate(record, asked_ip, today)
        if reason:
            rejected.append((record, reason))
        else:
            good.append(record)
    return good, rejected
