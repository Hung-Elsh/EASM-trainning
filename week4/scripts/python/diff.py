import copy

from history import finding_key


SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE = {"version-only": 1, "likely": 2, "confirmed": 3}


def baseline(snapshots):
    best = {}
    cp_snapshots = copy.deepcopy(snapshots)
    for snap in cp_snapshots:
        for (ip, status) in snap["coverage"].items():
            if status == "up":
                best[ip] = snap

    _from = {}
    assets = []
    findings = []
    for ip, snap in best.items():
        _from[ip] = snap["generated_at"]
        assets.extend(a for a in snap["assets"] if a["ip"] == ip)
        findings.extend(f for f in snap["findings"] if f["ip"] == ip)
    return {
        "from": _from,
        "assets": assets,
        "findings": findings
    }


def _rank(f):
    return (SEVERITY[f["severity"]], CONFIDENCE[f["confidence"]])


def _names(assets):
    res = {}
    for a in assets:
        for name in a["names"]:
            res[name] = a["ip"]
    return res


def diff(base, current):
    old = {finding_key(f): f  for f in base["findings"]}
    new = {finding_key(f): f  for f in current["findings"]}

    findings = {k: [] for k in ("new", "unchanged", "escalated", "lowered", "resolved", "unknown")}
    for key in sorted(new):
        if key not in old:
            findings["new"].append(new[key])
        elif _rank(new[key]) == _rank(old[key]):
            findings["unchanged"].append(new[key])
        elif _rank(new[key]) >  _rank(old[key]):
            findings["escalated"].append({**new[key], "previous": {k: i for k, i in old[key].items() if k in ("severity", "confidence")}})
        else:
            findings["lowered"].append({**new[key], "previous": {k: i for k, i in old[key].items() if k in ("severity", "confidence")}})
    is_up = lambda ip: current["coverage"].get(ip) == "up"
    for key in sorted(old):
        if key not in new:
            if is_up(key[0]):
                findings["resolved"].append(old[key])
            else:
                findings["unknown"].append(old[key])

    hosts = {k: [] for k in ("new", "unreachable")}
    for ip in sorted(current["coverage"]):
        if is_up(ip) and ip not in base["from"]:
            hosts["new"].append(ip)
    # Loop over the baseline, not the current coverage: a host missing from this run entirely is not up either.
    for ip in sorted(base["from"]):
        if not is_up(ip):
            hosts["unreachable"].append(ip)

    names = {k: [] for k in ("new", "moved", "removed")}
    old_names = _names(base["assets"])
    new_names = _names(current["assets"])

    for name in sorted(new_names):
        if name not in old_names:
            names["new"].append({"name": name, "ip": new_names[name]})
        elif new_names[name] != old_names[name]:
            names["moved"].append({"name": name, "from": old_names[name], "to": new_names[name]})

    for name in sorted(old_names):
        if name not in new_names and is_up(old_names[name]):
            names["removed"].append({"name": name, "ip": old_names[name]})

    return {
        "compared": {
            "current": current["generated_at"],
            "baseline": dict(base["from"])
        },
        "findings": findings,
        "hosts": hosts,
        "names": names
    }
