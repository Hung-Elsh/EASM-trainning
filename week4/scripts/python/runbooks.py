import json

from pathlib import Path


RUNBOOK_DIR = Path(__file__).resolve().parents[2] / "runbooks"


def load_index(path=RUNBOOK_DIR / "index.json"):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def runbook_file(rule, index, root=RUNBOOK_DIR):
    target = index.get(rule)
    if target is None:
        return None
    file_name = target.split("#", 1)[0]
    root = Path(root).resolve()
    path = (root / file_name).resolve()
    if not path.is_relative_to(root):
        return None
    if not path.is_file():
        return None
    return path


def runbook_link(rule, index):
    if rule not in index:
        return None
    return f"/runbooks/{rule}"