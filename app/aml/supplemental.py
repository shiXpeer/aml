"""Backend source registry. Existing clients render arbitrary checks/sources unchanged.

New integrations implement this common report contract, not an iOS source enum.
"""

from sqlalchemy import select
from app.aml.domain import aware, fingerprint
from app.aml.models import AMLIndicator, AMLSource
from app.aml import wallet_attribution as wa
from app.timeutil import utcnow, iso

# Future bulk datasets are registered here; no client release is needed.
BULK_SOURCES = ((wa.KEY, wa.NAME, wa.URL, "aml_wallet_attribution_enabled"),
    ("eu_fsf", "EU Financial Sanctions", "https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions", "aml_eu_enabled"))


def bulk_enabled(settings, identity):
    return any(
        key == identity and getattr(settings, flag, False)
        for key, _, _, flag in BULK_SOURCES
    )


def checks(
    session,
    service,
    network,
    addresses,
    source_info,
    indicators,
    *,
    requested=False,
    progress=None,
):
    result = []
    for key, name, url, flag in BULK_SOURCES:
        if not getattr(service.settings, flag, False):
            continue
        if progress:
            progress.start(key)
        source = session.get(AMLSource, key)
        current = bool(
            source
            and source.status == "current"
            and source.expires_at
            and aware(source.expires_at) > utcnow()
        )
        if key == wa.KEY:
            current = wa.snapshot_current(session, network)
        for item in source_info:
            if item["id"] == key:
                item["status"] = "current" if current else "unavailable"
                if key == wa.KEY: item.update(wa.snapshot_info(session, network))
        if not any(s["id"] == key for s in source_info):
            source_info.append(
                {
                    "id": key,
                    "name": name,
                    "reference": url,
                    "version": source.version if source else "unavailable",
                    "lastUpdated": iso(source.verified_at) if source else None,
                    "status": "current"
                    if current
                    else "stale"
                    if source
                    else "unavailable",
                }
            )
        if key == wa.KEY:
            next(item for item in source_info if item["id"] == key).update(wa.snapshot_info(session, network))
        rows = list(
            session.scalars(
                select(AMLIndicator).where(
                    AMLIndicator.source_id == key,
                    AMLIndicator.network == network,
                    AMLIndicator.address.in_(addresses),
                    AMLIndicator.active == True,
                )
            )
        )
        if key == wa.KEY:
            current = wa.snapshot_current(session, network)
        risky = [r for r in rows if r.evidence.get("riskSignal")]
        if key == "eu_fsf":
            matching = [r for r in risky if r.verified and current]
            result.append({"id":key,"title":name,"sourceIds":[key],"status":"match" if matching else "review" if risky and current else "clear" if current and addresses else "unavailable",
                "summary":f"{len(matching)} exact identifier(s) in the official EU publication." if matching else "An identifier needs blockchain-scope confirmation." if risky and current else "No exact crypto identifier in the current EU publication; coverage is partial." if current else "The official EU publication is unavailable or stale."})
            if progress:
                progress.outcome(result[-1])
            continue
        summary = "; ".join(
            dict.fromkeys(r.evidence.get("summary", r.category) for r in risky)
        )[:1600]
        result.append(
            {
                "id": key,
                "title": name,
                "status": "review"
                if current and risky
                else "clear"
                if current and addresses
                else "unavailable",
                "summary": (
                    summary
                    + ". Aggregated labels require review; not an independent sanctions designation."
                )
                if current and risky
                else "No matching risk label in the admitted network snapshot; coverage is partial and licensed upstreams only."
                if current and addresses
                else "Attribution snapshot is unavailable or stale; previous evidence is retained.",
            }
        )
        if progress:
            progress.outcome(result[-1])
    providers = (
        service.bewary,
    )  # Future on-demand adapters use the same output contract.
    for provider in providers:
        if not provider.enabled:
            continue
        if progress:
            progress.start(provider.key)
        observations = {
            a: provider.get(session, network, a, requested=requested)
            for a in sorted(set(addresses))[:2]
        }
        current = [
            r for r in observations.values() if r and aware(r.expires_at) > utcnow()
        ]
        complete = bool(addresses) and len(current) == len(addresses)
        flagged = [r for r in current if r.payload.get("flags")]
        source_info.append(
            {
                "id": provider.key,
                "name": "Bewary",
                "reference": "https://bewary.app/docs/wallet",
                "version": fingerprint(
                    [(a, r.payload if r else None) for a, r in observations.items()]
                ),
                "lastUpdated": iso(max((r.verified_at for r in current), default=None)),
                "status": "current" if complete else "unavailable",
            }
        )
        for a, r in observations.items():
            if r and r.payload.get("flags"):
                indicators.append(
                    {
                        "address": a,
                        "category": "provider_reported_list_match",
                        "source": provider.key,
                        "verified": False,
                        "fresh": aware(r.expires_at) > utcnow(),
                        "evidence": r.payload,
                        "lastUpdated": iso(r.verified_at),
                    }
                )
        result.append(
            {
                "id": provider.key,
                "title": "Bewary · scam and sanctions lists",
                "status": "review"
                if flagged
                else "clear"
                if complete
                else "unavailable",
                "summary": "; ".join(
                    dict.fromkeys(r.payload["summary"] for r in flagged)
                )
                if flagged
                else "No matching scam or sanctions-list entry returned; not a safety guarantee."
                if complete
                else "Bewary is not connected: an API key is required."
                if not provider.configured
                else "Bewary data is unavailable, incomplete or its request budget is exhausted; no clean conclusion is possible.",
            }
        )
    if progress:
        for c in result:
            progress.outcome(c)
    from app.aml.eagle_virtual import checks as eagle_checks, enabled as eagle_enabled
    if eagle_enabled(service.settings):
        result += eagle_checks(session, service.eagle_virtual, network, addresses, source_info, indicators, requested=requested, progress=progress)
    from app.aml.achivx import append_checks as achivx_checks
    if getattr(service.settings, "aml_achivx_enabled", False):
        result += achivx_checks(session, service, network, addresses, source_info, indicators, requested=requested, progress=progress)
    from app.aml.issuers import append_check
    result += append_check(session, service, network, addresses, source_info, indicators, requested=requested, progress=progress)
    from app.aml.bulk_feeds import append_checks, group_findings
    result += append_checks(session, service.settings, network, addresses, source_info, indicators, progress)
    if getattr(service.settings, 'aml_trustsniffer_freezes_enabled', False) and network in ('tronMainnet','ethereum','polygon'):
        from app.aml.trustsniffer import check as trustsniffer_check
        if progress: progress.start('trustsniffer_freezes')
        c=trustsniffer_check(session,service,network,addresses,source_info,progress,requested=requested)
        result.append(c)
        if progress: progress.outcome(c)
    group_findings(network, indicators)
    return result
