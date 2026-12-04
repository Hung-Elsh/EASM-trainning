import json
import time
import os

from datetime import date
from pathlib import Path

from client import with_retries
from lookup import lookup, NO_DATA_REPLIES
from merge import observe, mark_checked
from normalise import normalise, to_day
from outside import load_rules, outside_findings, host_scores


PROVIDERS = ("shodan", "censys", "zoomeye")


SCRIPT_DIR = Path(__file__).resolve().parent


def mock_raw_call(mock_root, provider):
    def raw(ip):
        try:
            with open(f"{mock_root}/{provider}/{ip}.json", encoding="utf-8") as f:
                data = json.load(f)
            return data["status"], data.get("headers", {}), data["body"]
        except FileNotFoundError as e:
            status, body = NO_DATA_REPLIES[provider]
            return status, {}, body
    return raw

def lab_assets(lab):
    assets = {}
    scan_day = to_day(lab["generated_at"])
    for host in lab["assets"]:
        for s in host["services"]:
            if s["state"] != "open":
                continue
            service = {
                "ip": host["ip"],
                "port": s["port"],
                "protocol": s["protocol"],
                "product": s.get("product") or "",
                "version": s.get("version") or ""
            }
            observe(assets, "lab", service, scan_day)
        mark_checked(assets, "lab", host["ip"], scan_day)
    return assets


def enrich(lab, mock_root, today, rules=None, sleep=time.sleep):
    assets = lab_assets(lab)
    rules = rules or load_rules()
    rejected_all = []                 # every rejected record, for the report
    lookups = {}

    for asset in lab["assets"]:
        ip = asset["ip"]
        lookups[ip] = {}
        for provider in PROVIDERS:
            call = with_retries(mock_raw_call(mock_root, provider), sleep=sleep)
            kind, value = lookup(ip, call, provider)
            entry = {
                "result": kind,
                "message": value if kind == "error" else None,
                "accepted": 0,
                "rejected": 0}
            if kind == "data":
                good, rejected = normalise(provider, value, ip, today)
                for record in good:
                    service = {k: v for k, v in record.items() if k != "seen"}
                    observe(assets, provider, service, record["seen"])
                for (record, reason) in rejected:
                    rejected_all.append({
                        "ip": ip,
                        "provider": provider,
                        "record": record,
                        "reason": reason,
                    })
                entry["accepted"] = len(good)
                entry["rejected"] = len(rejected)
            lookups[ip][provider] = entry
    outside = outside_findings(assets, lab["findings"], rules, today)
    ips = [host["ip"] for host in lab["assets"]]
    hosts = host_scores(lab["findings"], outside, ips)
    for host, lab_host in zip(hosts, lab["assets"]):
        host["names"] = lab_host.get("names", [])
        host["change"] = host["after_penalty"] - host["before_penalty"]
        host["lookups"] = lookups[host["ip"]]

    return {"today": today, "lab_generated_at": lab["generated_at"],
            "hosts": hosts, "outside_findings": outside, "rejected": rejected_all}


def today_from(env):
    if "ENRICH_TODAY" in env:
        date.fromisoformat(env["ENRICH_TODAY"])
        return env["ENRICH_TODAY"]
    return date.today().isoformat()

def run(lab_path, mock_root, out_path, today, sleep=time.sleep):
    with open(lab_path, encoding="utf-8") as f:
        pipeline_result = json.load(f)
    enriched = enrich(pipeline_result, mock_root, today, sleep=sleep)
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(enriched, f, indent=4)
    return enriched

if __name__ == "__main__":
    WEEK3 = Path(__file__).resolve().parents[2]
    run(WEEK3.parent / "week2" / "scans" / "pipeline_result.json",
        WEEK3 / "mocks",
        WEEK3 / "scans" / "enriched_result.json",
        today_from(os.environ))