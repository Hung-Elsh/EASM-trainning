
def observe(assets, source, service, seen):
    key = (service["ip"], service["port"], service["protocol"])
    assets.setdefault(key, {**dict(zip(("ip", "port", "protocol"), key))}) 
    found = False
    details = {"source": source, **{k: v for k, v in service.items() if k not in ("ip", "port", "protocol")}, "last_seen": seen}
    for ob in assets[key].setdefault("observations", []):
        if ob["source"] == source:
            ob.update(details)
            found = True
            break
    if not found:
        assets[key]["observations"].append(
            {**details, "first_seen": seen}
        )
    return assets

def mark_checked(assets, source, ip, checked):
    for asset in assets.values():
        if asset["ip"] == ip:
            for ob in asset["observations"]:
                if ob["source"] == source:
                    ob["last_checked"] = checked
                    break
    return assets

def sources(asset):
    res = []
    for ob in asset["observations"]:
        if ob["source"] not in res:
            res.append(ob["source"])
    return res

def status(observation):
    if not observation.get("last_checked", False):
        return f"seen {observation['last_seen']}"
    elif observation["last_checked"] <= observation["last_seen"]:
        return "open"
    else:
        return f"not seen since {observation["last_seen"]}"