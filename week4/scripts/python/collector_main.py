"""Entry point for the systemd service: wires the week 2 scanner into collector.run().

    discover()          -> {ip: [names]}                    name search + IP sweep, every run (node 7)
    scan(ips)           -> {ip: {"tcp": {port: info}, "udp": {port: info}}}  open ports only
                           or {ip: {"error": "why"}}        one host failing doesn't stop the others
    classify(up, names) -> {"assets": [...], "findings": [...]}             run() adds generated_at

Run from week4/ with the week 2 venv (it has nmap, dnspython, jsonschema, requests):
    ../week2/.venv/bin/python scripts/python/collector_main.py
Raw scans need CAP_NET_RAW + CAP_NET_ADMIN (the unit grants them) or root.
"""
import argparse
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import collector

WEEK4 = Path(__file__).resolve().parents[2]
DEFAULT_HOME = WEEK4 / "data"
SCOPE = "192.168.1.248/29"
PIPELINE_DIR = WEEK4.parent / "week2" / "scripts" / "python"
WEEK1_DIR = WEEK4.parent / "week1" / "scripts" / "python"
SECRET_WORDS = ("KEY", "TOKEN", "SECRET", "PASSWORD")
log = logging.getLogger("collector")


def load_pipeline():
    """Imported late: the module scans nothing on import, but it needs nmap and the network set up."""
    sys.path.insert(0, str(PIPELINE_DIR))
    import dummy_pipeline
    return dummy_pipeline


def find_names():
    """Name search, every run: labels from the lab's MX/TXT records plus the wordlist (with -2024..-2026
    mutations), brute-forced through gobuster against the lab DNS.  -> {ip: [names]}

    week1's gobuster helper prints an error and returns nothing when it fails. "No names" would then
    look like every name was removed, so treat it as a failed run instead."""
    sys.path.insert(0, str(WEEK1_DIR))
    import scanner_easm
    found = dict(scanner_easm.brute_force_subdomains(scanner_easm.fetch_dns_records()))
    if not found:
        raise RuntimeError("the name search found nothing: is the lab DNS up and gobuster installed?")
    return found


def sweep(scope, port_scanner):
    """IP sweep of the scope: hosts that answer nmap's host discovery, named or not.
    On the local network nmap uses ARP, which the Windows firewall doesn't block.  -> ["192.168.1.250", ...]"""
    scanner = port_scanner()
    scanner.scan(hosts=scope, arguments="-sn -n")
    return sorted(ip for ip in scanner.all_hosts() if scanner[ip].state() == "up")


def secrets_from_env(env):
    """Values of variables whose name looks secret, e.g. SHODAN_API_KEY, so logs can hide them."""
    return [value for name, value in env.items()
            if any(word in name.upper() for word in SECRET_WORDS) and len(value) >= 4]


def keep_open(scan_data):
    """Same states the week 2 pipeline keeps. host_status() later counts only exactly "open" as up."""
    return {
        "tcp": {port: info for port, info in scan_data.get("tcp", {}).items() if info.get("state") == "open"},
        "udp": {port: info for port, info in scan_data.get("udp", {}).items()
                if info.get("state") in ("open", "open|filtered")},
    }


def nmap_args(ports):
    """{"tcp": [22, 80], "udp": [161]} -> "-Pn -sV -sS -sU -p T:22,80,U:161" (like validate_with_nmap)."""
    args, specs = ["-Pn", "-sV"], []
    if ports.get("tcp"):
        args.append("-sS")
        specs.append("T:" + ",".join(str(p) for p in ports["tcp"]))
    if ports.get("udp"):
        args.append("-sU")
        specs.append("U:" + ",".join(str(p) for p in ports["udp"]))
    if not specs:
        raise ValueError("no ports to scan")
    return " ".join(args) + " -p " + ",".join(specs)


def assets_from(hosts, names_by_ip):
    """Same asset shape as save_results() in the week 2 pipeline, without writing a file."""
    assets = []
    for ip, protocols in sorted(hosts.items()):
        services = [{"port": port, "protocol": proto, "state": info.get("state"), "name": info.get("name"),
                     "product": info.get("product"), "version": info.get("version")}
                    for proto, ports in protocols.items() for port, info in sorted(ports.items())]
        assets.append({"ip": ip, "names": names_by_ip.get(ip, []), "services": services})
    return assets


def merge_discovery(names_by_ip, live_ips):
    res = { ip: sorted(set(names)) for ip, names in names_by_ip.items()}
    for ip in live_ips:
        res.setdefault(ip, [])
    return res

def make_discover(find_names, sweep, scope):
    def discover():
        return merge_discovery(find_names(), sweep(scope))
    return discover

def make_steps(pipeline):
    """scan and classify for run(), built on the week 2 pipeline module. discover comes from make_discover()."""

    def scan_host(ip, ports):
        scanner = pipeline.nmap.PortScanner()
        scanner.scan(ip, arguments=nmap_args(ports))
        if ip not in scanner.all_hosts():
            raise RuntimeError("nmap returned no result")
        return keep_open(scanner[ip])

    def scan(ips):
        # Masscan misses ports on Wi-Fi, so the common ports are always checked too.
        ports_by_ip = pipeline.add_common_ports(pipeline.masscan_sweep(ips), ips)
        out = {}
        for ip in ips:
            try:
                out[ip] = scan_host(ip, ports_by_ip.get(ip, {}))
            except Exception as e:                       # one host failing is "error", not "down"
                out[ip] = {"error": f"{type(e).__name__}: {e}"}
        return out

    def classify(up, names_by_ip):
        nse = pipeline.run_nse(up)
        return {"assets": assets_from(up, names_by_ip), "findings": pipeline.classify(up, nse, names_by_ip)}

    return scan, classify


def setup_logging(secrets):
    """One stderr handler (journald stores it and adds the time). The filter sits on the handler,
    so it also covers records from child loggers."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    handler.addFilter(collector.RedactFilter(secrets))
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)


def main(argv=None, steps=None, own_ip=None, now=None):
    parser = argparse.ArgumentParser(description="Scan the lab, save a snapshot, send alerts.")
    parser.add_argument("--home", type=Path, default=DEFAULT_HOME, help="data folder (history/, alerts/)")
    parser.add_argument("--keep", type=int, default=30, help="snapshots to keep")
    args = parser.parse_args(argv)

    if steps is None:
        pipeline = load_pipeline()
        discover = make_discover(find_names, lambda scope: sweep(scope, pipeline.nmap.PortScanner), SCOPE)
        steps, own_ip = (discover, *make_steps(pipeline)), pipeline.IPADDR
    discover, scan, classify = steps
    code = collector.run(args.home, discover, scan, classify, now or datetime.now(timezone.utc),
                         scope=SCOPE, own_ip=own_ip, keep=args.keep)
    log.info("finished with exit code %d", code)
    return code


if __name__ == "__main__":
    setup_logging(secrets_from_env(os.environ))
    sys.exit(main())
