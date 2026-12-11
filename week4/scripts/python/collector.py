import fcntl
import json
import ipaddress
import logging
import os
import sys

from pathlib import Path

from alerts import alerts_for, load_config
from diff import baseline, diff
from history import load_all, make_snapshot, prune, save

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "week2" / "webapp"))
import results


LAB_SCOPE = ipaddress.ip_network("192.168.1.248/29")
EXIT_OK, EXIT_FAILED, EXIT_PARTIAL, EXIT_SKIPPED, EXIT_REFUSED = 0, 1, 2, 3, 4
log = logging.getLogger("collector")


def check_scope(scope):
    if not ipaddress.ip_network(scope).subnet_of(LAB_SCOPE):
        raise ValueError(f"{scope} is not subnet of {LAB_SCOPE}")


def split_scope(names_by_ip, scope, own_ip=None):
    inside, outside = {}, {}
    for ip in names_by_ip:
        if ip == own_ip:
            continue
        if ipaddress.ip_address(ip) in ipaddress.ip_network(scope):
            inside[ip] = names_by_ip[ip]
        else:
            outside[ip] = names_by_ip[ip]
    return inside, outside


def host_status(scan):
    if "error" in scan:
        return "error"
    for proto in ("tcp", "udp"):
        if any(info.get("state") == "open" for info in scan.get(proto, {}).values()):
            return "up"
    return "down"


def coverage_from(scans, ips):
    res = {}
    for ip in ips:
        if ip in scans:
            res[ip] = host_status(scans[ip])
        else:
            res[ip] = "error"
    return res


def _score(findings, ip):
    return results.score_from_penalty(sum(results.finding_penalty(f) for f in findings if f["ip"] == ip))


def score_report(snap, base):
    hosts = {}
    for ip in (sorted(set(snap["coverage"]) | set(base["from"]))):
        status = snap["coverage"].get(ip)
        
        score = _score(snap["findings"], ip) if status == "up" else None
        previous = _score(base["findings"], ip) if ip in base["from"] else None
        change = score - previous if score is not None and previous is not None else None

        hosts[ip] = {
            "score": score,
            "previous": previous,
            "change": change
        }
    if all(v["score"] is not None for v in hosts.values()):
        total = results.score_from_penalty(sum(results.finding_penalty(f) for f in snap["findings"]))
    else:
        total = None
    return {"hosts": hosts, "total": total}


def redact(text, secrets):
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    return text


class RedactFilter(logging.Filter):
    def __init__(self, secrets):
        super().__init__()
        self.secrets = secrets

    def filter(self, record):
        record.msg = redact(record.getMessage(), self.secrets)
        record.args = ()
        return True


def acquire_lock(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_state(state, path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
    os.replace(tmp, p)
    return path



def run(home, discover, scan, classify, now, scope="192.168.1.248/29", own_ip=None, config=None, keep=30):
    home = Path(home)
    fd = acquire_lock(home / "collector.lock")
    if fd is None:
        log.warning("another run holds the lock: skipping")
        return EXIT_SKIPPED
    try:
        try:
            check_scope(scope)
        except ValueError as e:
            log.error("refusing to run: %s", e)
            return EXIT_REFUSED
        try:
            # --- step 3 ---
            inside, outside = split_scope(discover(), scope, own_ip)
            for ip, names in sorted(outside.items()):
                log.warning("%s resolves to %s, outside the scope: not scanned", ", ".join(names), ip)
            # --- step 4 ---
            scans = scan(sorted(inside))
            coverage = coverage_from(scans, inside)
            for ip, status in sorted(coverage.items()):
                if status == "error":
                    log.error("scan of %s failed: %s", ip, scans.get(ip, {}).get("error", "no result"))
            # --- step 5 ---
            if "up" not in coverage.values():
                log.error("no host is up: check Kali's network. Nothing saved")
                return EXIT_FAILED
            # --- step 6 ---
            up = {ip: scans[ip] for ip, status in coverage.items() if status == "up"}
            result = classify(up, {ip: inside[ip] for ip in up})
            result["generated_at"] = now.isoformat()
            snap = make_snapshot(result, coverage)
            # --- step 7 ---
            previous = load_all(home / "history")
            base = baseline(previous)
            snap["scores"] = score_report(snap, base)
            # --- step 8 ---
            if not previous:
                log.info("baseline only")
            else:
                # --- step 9 ---
                alerts_dir = home / "alerts"
                alerts_dir.mkdir(parents=True, exist_ok=True)
                sent, state = alerts_for(diff(base, snap), load_state(alerts_dir / "state.json"), now.date().isoformat(), config or load_config())
                with open(alerts_dir / "sent.jsonl", "a", encoding="utf-8") as fh:
                    for alert in sent:
                        fh.write(json.dumps(alert) + "\n")
                save_state(state, alerts_dir / "state.json")
            # --- step 10 ---
            save(home / "history", snap)
            prune(home / "history", keep)
        except Exception:
            log.exception("run failed")
            return EXIT_FAILED
        # --- step 11 ---
        return EXIT_PARTIAL if "error" in coverage.values() else EXIT_OK
    finally:
        os.close(fd)
