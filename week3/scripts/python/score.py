import json

from datetime import date
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DECAY_DIR = SCRIPT_DIR.parents[1] / "rules"

with open(DECAY_DIR / "decay.json", encoding="utf-8") as f:
    decay_json = json.load(f)

def age_days(last_seen, today):
    return (date.fromisoformat(today) - date.fromisoformat(last_seen)).days

def weight(obs, today):
    if "last_checked" in obs and obs["last_checked"] > obs["last_seen"]:
        return 0.0
    age = age_days(obs["last_seen"], today)
    for step in decay_json["steps"]:
        if age <= step["max_age_days"]:
            return step["weight"]
    return decay_json["otherwise"]

def finding_score(points, observations, today):
    return points * max((weight(ob, today) for ob in observations), default=0.0)
