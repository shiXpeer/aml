import re
def publicaml_details(evidence, network=None):
    risk = evidence.get("risk") or {}
    breakdown = risk.get("breakdown") if isinstance(risk, dict) else None
    breakdown = breakdown if isinstance(breakdown, dict) else {}
    values = {
        "score": evidence.get("score"),
        "direct": breakdown.get("direct_exposure"),
        "indirect": breakdown.get("indirect_exposure"),
    }
    details = {key: value for key, value in values.items() if type(value) in (int, float) and 0 <= value <= 100}
    allowed = {"sanction", "issuer-freeze", "phishing", "hack", "mixer"}
    if isinstance(evidence.get("fundFlow"), dict):
        details["fundFlow"] = evidence["fundFlow"]
    origins = {}
    routes = []
    excluded = 0
    band = risk.get("level") if isinstance(risk, dict) else None
    if band in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        details["band"] = band
    def public_address(value):
        return normalize_address(network, value) if network and isinstance(value, str) else None

    def label(value):
        return value.strip()[:120] if isinstance(value, str) else None
    rows = breakdown.get("propagated_sources")
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        if row.get("scored") is False or row.get("excluded_reason"):
            excluded += 1
            continue
        category = row.get("category")
        hops = row.get("hops")
        key = (category if isinstance(category, str) and category in allowed else "other",
               hops if type(hops) is int and 0 <= hops <= 32 else None)
        origins[key] = origins.get(key, 0) + 1
        address = public_address(row.get("src"))
        if address:
            source = row.get("source")
            routes.append({
                "src": address, "src_label": label(row.get("src_label")),
                "via": public_address(row.get("via")), "via_label": label(row.get("via_label")),
                "source": source if isinstance(source, str) and re.fullmatch(r"[a-z0-9:_-]{1,64}", source) else "publicaml",
                "category": key[0], "hops": key[1],
                "direction": row["direction"] if row.get("direction") in ("inbound", "outbound") else None,
            })
    if routes:
        details["origins"] = routes
    if excluded:
        details["excludedCount"] = excluded
    if origins:
        details["signals"] = [
            {"category": category, "hops": hops, "count": count}
            for (category, hops), count in origins.items()
        ]
    return details

def public_indicator(row, network=None):
    result = {key: row[key] for key in ("category", "source", "confidence", "fresh", "lastUpdated") if key in row}
    if row["source"] == "publicaml":
        details = publicaml_details(row.get("evidence") or {}, network)
        if details:
            result["providerDetails"] = details
    return result

def public_check(row,network):
    result={key:row[key] for key in ('id','title','sourceIds','status','historyEvents','historyMatch','resultLabel','informational','lookupCompleted','coverageComplete','displayStatus','providerTier') if key in row}
    if row.get('id')=='publicaml' and row.get('providerDetails'):
        result['providerDetails']=[publicaml_details(d,network) for d in row['providerDetails']]
    return result
