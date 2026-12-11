import json
import os
import sys


from pathlib import Path


WEEK4 = Path(__file__).resolve().parents[2] / "week4"
sys.path.insert(0, str(WEEK4 / "scripts" / "python"))
from history import load_all
from diff import baseline, diff
from alerts import LEVELS
DEFAULT_HOME = WEEK4 / "data"          # the collector's home in production
STATUSES = ("open", "acked", "closed")


class NoHistoryError(Exception):
    pass

def home():
    return Path(os.environ.get("MONITOR_HOME") or DEFAULT_HOME)


def load_history():
    try:
        history = load_all(home() / "history")
        if not history:
            raise NoHistoryError("no snapshots")
    except ValueError as e:
        raise NoHistoryError(e)
    return history

def score_series(snaps, ip=None):
    if ip is None:
        return {
            "points": [{
                "generated_at": snap["generated_at"],
                "total": snap["scores"]["total"],
                "hosts": {
                    s_ip: s["score"] for s_ip, s in snap["scores"]["hosts"].items()
                }
            } for snap in snaps
        ]}
    if not any(ip in snap["coverage"] for snap in snaps):
        return None
    return {"ip": ip, "points": [{
                "generated_at": snap["generated_at"],
                "score": snap["scores"]["hosts"].get(ip, {}).get("score"),
                "status": snap["coverage"].get(ip, "not scanned")
            } for snap in snaps
    ]}


def changes(snaps):
    if len(snaps) == 1:
        return {"baseline_only": True, "current": snaps[0]["generated_at"]}
    return {"baseline_only": False, **diff(baseline(snaps[:-1]), snaps[-1])}


def alerts_view(status=None, limit=20):
    alerts_dir = home() / "alerts"
    try:
        with open(alerts_dir / "state.json", encoding="utf-8") as f:
            state = json.load(f)
    except FileNotFoundError:
        state = {}

    items = [{"id": i, **e} for i, e in state.items() if status is None or e["status"] == status]
    items.sort(key=lambda a: a["id"])                                 # tie-break
    items.sort(key=lambda a: a["last_sent"], reverse=True)            # newest first
    items.sort(key=lambda a: (STATUSES.index(a["status"]), -LEVELS[a["level"]]))

    try:
        lines = (alerts_dir / "sent.jsonl").read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        lines = []
    # sent.jsonl is appended, and an append is not atomic: a run killed mid-write leaves a cut-off line.
    # Skip it instead of failing; the alert is still in state.json, so nothing is lost or resent.
    recent = []
    for line in lines[-limit:]:
        try:
            recent.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    recent.reverse()

    return {"alerts": items, "recent": recent}
