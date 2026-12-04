# Resources: Phase 3 enrichment

## Provider response shapes (node 5 foundations)
Mocks and normalisers must follow these, not guesses. Confirm exact field names here before writing a mock.

| Provider | Source | Notes (checked 2 Dec 2026) |
|---|---|---|
| Shodan | [API reference](https://developer.shodan.io/api), [Shodan book: REST API](https://book.shodan.io/developer-apis/shodan-api/) | `GET /shodan/host/{ip}`: host fields plus a `data[]` list of banners, one per service. Many banner properties are optional. `minify=true` drops the banners; `history=true` adds old ones |
| Censys (Platform) | [Platform Host Dataset](https://docs.censys.com/docs/platform-host-dataset), [Hosts](https://docs.censys.com/docs/ls-hosts), [Legacy vs Platform](https://docs.censys.com/docs/dataset-differences-legacy-search-censys-platform) | Lookup `GET https://api.platform.censys.io/v3/global/asset/host/{ip}`, host under `result.resource`. `services[]` has `port`, `protocol` (application: SSH, HTTP), `transport_protocol` (casing differs between examples), `software[]` (CPE-style) and `scan_time`. Legacy Search used `service_name` instead of `protocol`. **No data (assumption):** the [host reference](https://docs.censys.com/reference/v3-globaldata-asset-host) and SDK docs list a `404` with an `application/problem+json` ErrorModel (`title`, `status`, `detail`), but show no host-specific example. The week 3 profile treats `404` + a JSON body with `status: 404` as no data; check it against a real response before trusting it |
| ZoomEye (v2) | [API doc](https://www.zoomeye.ai/doc) (Asset Search), [zoomeye-python](https://github.com/zoomeye-ai/ZoomEye-python) | `POST https://api.zoomeye.ai/v2/search` with an `API-KEY` header; query as `qbase64` (e.g. `ip="203.0.113.10"`). Envelope `code` (60000 = success), `message`, `total`, `query`, `data[]`. Item fields: `ip`, `port` (int), `protocol` (transport: "tcp"/"udp"), `service` (application: http, ssh), `product`, `version`, `update_time` (example `"2024-07-03T14:34:10"`, timezone not stated). Default `fields` is only `ip,port,domain,update_time`, so **ask for** `protocol,product,version` explicitly. It's a search, so items may be for other IPs |

## Retry and HTTP
- RFC 9110: `Retry-After` (seconds or an HTTP date); `408` may be repeated; `503` may carry `Retry-After`.
- RFC 6585: `429 Too Many Requests`.
