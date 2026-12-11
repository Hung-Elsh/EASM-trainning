import copy
import json
import os

from datetime import datetime, timezone
from pathlib import Path


def snapshot_name(generated_at):
    dt = datetime.fromisoformat(generated_at)
    if dt.tzinfo is None:
        raise ValueError("No timezone was provided")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ.json")


def finding_key(f):
    return (f["ip"], f["port"], f["protocol"], f["rule"])

def make_snapshot(result, coverage):
    cp_result = copy.deepcopy(result)
    cp_coverage = copy.deepcopy(coverage)

    bad_status = [status for status in cp_coverage.values() if status not in ("up", "down", "error")]
    if bad_status:
        raise ValueError(f"Bad coverage's status value: {bad_status}")

    # Results can only come from a host this run scanned successfully.
    # A result for a host marked down/error (or missing) means coverage is wrong upstream: refuse, don't drop it.
    result_ips = {a["ip"] for a in cp_result["assets"]} | {f["ip"] for f in cp_result["findings"]}
    not_up = sorted(ip for ip in result_ips if cp_coverage.get(ip) != "up")
    if not_up:
        raise ValueError(f"Results for hosts not marked up in coverage: {not_up}")

    return {
        "generated_at": cp_result["generated_at"],
        "coverage": cp_coverage,
        "assets": cp_result["assets"],
        "findings": cp_result["findings"]
    }

def save(history_dir, snapshot):
    out_path = Path(history_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    snap_name = snapshot_name(snapshot["generated_at"])
    snap_path = out_path / snap_name

    tmp_name = snap_name + ".tmp"
    tmp_path = out_path / tmp_name
    
    if snap_path.exists():
        raise FileExistsError(f"Snapshot {snap_path.name} existed")

    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=4)
    
    os.replace(tmp_path, snap_path)
    return snap_path

def load_all(history_dir):
    snapshots = []

    for path in _files(history_dir):
        try:
            with path.open("r", encoding="utf-8") as f:
                snapshots.append(json.load(f))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Failed to load JSON snapshot '{path.name}': {exc}") from exc
    return snapshots


def latest(history_dir):
    history = load_all(history_dir)
    return history[-1] if history else None

def prune(history_dir, keep):
    if keep < 1:
        raise ValueError("Must retain at least one snapshot")
    history_files = _files(history_dir)
    to_delete = history_files[:-keep]
    deleted = []
    for path in to_delete:
        os.unlink(path)
        deleted.append(path.name)
    return deleted

def _files(history_dir):
    root = Path(history_dir)
    if not root.is_dir():
        return []
    return sorted(
        (p for p in root.iterdir() if p.is_file() and p.suffix == ".json"),
        key=lambda p: p.name,
    )