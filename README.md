# EASM training lab

A self-directed project on **External Attack Surface Management (EASM)**: find what an organisation exposes, check it for risky misconfigurations, and report it as a risk score. I built it from scratch in a private home lab. It covers subdomain discovery, port and service scanning, a data-driven classification engine, and a small web dashboard.

![Dashboard](docs/img/dashboard.png)

## What it does
```
 DNS + wordlists ──► gobuster ──► masscan sweep ──► nmap -sV ──► NSE scripts + HTTP probes
                                                                         │
                                         rules.json (57 rules) ──► rule engine
                                                                         │
                                         pipeline_result.json ──► Flask API ──► Chart.js dashboard
```
1. **Discovery:** collects names from DNS records, mutates a wordlist, and brute-forces subdomains with gobuster against the lab DNS server.
2. **Scope check:** every resolved IP is checked against the authorised range before anything is scanned.
3. **Scanning:** a fast masscan sweep, plus a fixed list of common ports (masscan misses ports over Wi-Fi). Then nmap service detection and NSE scripts run per port, in parallel.
4. **Classification:** a JSON rule engine turns raw script output into findings, each with a severity, a confidence level (confirmed, likely, version-only), evidence and remediation advice.
5. **Reporting:** a read-only Flask API and dashboard show a risk score, findings by severity, top services and the riskiest ports.

## The lab
| Machine | Role |
|---|---|
| Kali Linux | Attacker: runs the scanners and the lab DNS server (dnsmasq), behind an nftables guard that stops traffic leaving the scope |
| Windows laptop | Target: 25 deliberately misconfigured Docker services, plus its own real services |

- **Planted problems** include unauthenticated Redis, MongoDB, Elasticsearch and memcached, MySQL root with no password, Tomcat with default credentials, an exposed `.git`, open WebDAV, an expired certificate, anonymous FTP, an open DNS resolver with zone transfer, and SNMP `public`. The Docker API, Kubernetes, kubelet and etcd are mocked.
- **A hardened control site** on 8443 checks that the classifier stays quiet when it should.
- **Network isolation:** Windows Firewall lets only the Kali machine reach the targets. Everything stays inside a private /29 and the made-up domain `seclab.test`.

## Design decisions
- **Rules are data, not code.** `week2/rules/rules.json` holds 57 rules built from 16 condition types, validated by a JSON Schema. The same file can drive another implementation (a Java 21 port is in progress), and new checks don't need code changes.
- **Structured evidence over text matching.** NSE results are read from nmap's XML tables where possible, so rules check fields such as `validity.notAfter` instead of searching free text.
- **Honest confidence.** A finding based only on a version banner is marked *version-only* and counts half in the score. A crashed script never counts as evidence, for or against.
- **Tested against an answer key.** A saved real scan is a test fixture: the rule tests must reproduce the expected 90 findings exactly, with no network access.
- **Safe dashboard.** It's read-only, binds to `127.0.0.1` by default, takes secrets from `.env`, and inserts all scanned text with `textContent`, because banners come from untrusted hosts.

## Repository
| Path | Contents |
|---|---|
| `week1/` | Lab DNS and firewall guard, the first scanner (DNS → gobuster → nmap), nmap JSON schema, inventory reports |
| `week2/lab/targets/` | Docker Compose targets, the Kali-only firewall script, and the answer key (`EXPECTED.md`) |
| `week2/scripts/python/` | `dummy_pipeline.py` (the scan pipeline) and `rule_engine.py` |
| `week2/rules/` | Rules, their JSON Schema, and the scan profile |
| `week2/webapp/` | Flask API (`/api/summary`, `/api/assets`, `/api/findings`, `/api/score`) and dashboard |
| `week2/tests/` | Rule tests on a saved scan, and web app tests |
| `week2/reports/` | Notes, including NSE scripts by port and protocol |

Setup and run steps are in [`week2/README.md`](week2/README.md).

## Tech
Python 3 (python-nmap, dnspython, jsonschema, Flask), nmap and NSE, masscan, gobuster, dnsmasq, nftables, Docker Compose, Windows Firewall (PowerShell), Chart.js.

## Next
- **Java 21 port** of the rule engine and API, as practice for the Java SE 21 certification.
- **Enrichment** from Shodan, Censys and ZoomEye (mocked for private IPs).
- **New-asset detection and alerts** between scans.

## Safety
All scanning in this project targets machines I own, inside an isolated lab range. The vulnerable containers are for training only and must never be exposed to a real network.
