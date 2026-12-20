"""Screen verified transaction parties through the same first-party evidence ledger."""

from datetime import timedelta
from sqlalchemy import select, or_
from app.aml.collectors import lock
from app.aml.domain import target, fingerprint
from app.aml.models import AMLCheck, AMLReport
from app.aml.transactions import resolve
from app.models import NormalizedTransaction
from app.services import ServiceError
from app.timeutil import utcnow, iso
from .service import POLICY


def check(service, session, owner, network, identity, key):
    service.require_enabled()
    identity = target(network, "transaction", identity)
    lock(session, "aml-intel-check:" + str(owner) + ":" + key)
    request_hash = fingerprint([network, "transaction", identity, POLICY])
    old = session.scalar(
        select(AMLCheck).where(
            AMLCheck.owner_id == owner, AMLCheck.idempotency_key == key
        )
    )
    if old:
        report = session.get(AMLReport, old.report_id)
        if report is None or report.payload.get("requestHash") != request_hash:
            raise ServiceError(
                409, "aml_idempotency", "Idempotency key belongs to another request."
            )
        return {
            **report.payload["intelligence"],
            "reportId": str(report.id),
            "checkId": str(old.id),
        }
    facts = resolve(service.issuer.adapters[network], identity)
    parties = facts["addresses"]
    if not parties:
        rows = session.scalars(
            select(NormalizedTransaction)
            .where(
                NormalizedTransaction.network_id == network,
                NormalizedTransaction.tx_id == identity,
                NormalizedTransaction.status == "confirmed",
                NormalizedTransaction.success == True,
                or_(
                    NormalizedTransaction.finalized == True,
                    NormalizedTransaction.confirmation_count >= 19,
                ),
            )
            .limit(500)
        ).all()
        parties = list(
            dict.fromkeys(
                a
                for r in rows
                if int(r.amount) > 0
                for a in (r.from_address, r.to_address)
                if a
            )
        )
        if parties:
            facts = {
                **facts,
                "status": "indexed",
                "addresses": parties,
                "detail": "Confirmed indexed parties; current solidified-node facts unavailable.",
            }
    children = [
        service.check(
            session, owner, network, address, key=key + ":" + str(i), persist=False
        )
        for i, address in enumerate(parties[:8])
    ]
    rank = {"critical": 4, "high": 3, "medium": 2, "unknown": 1, "low": 0}
    level = max(
        (c["riskLevel"] for c in children),
        key=lambda x: rank.get(x, 1),
        default="unknown",
    )
    status = (
        "known_risk_detected"
        if level in ("critical", "high")
        else "caution"
        if level == "medium"
        else "insufficient_data"
        if level == "unknown" or len(parties) > 8
        else "no_known_risks"
    )
    if status == "insufficient_data":
        level = "unknown"
    sources = {}
    for child in children:
        for source in child["_basic"]["sources"]:
            old = sources.get(source["id"])
            if old is None or source["status"] != "current":
                sources[source["id"]] = source
    coverage = {
        "summary": "Verified/indexed transaction parties, at most eight screened; not full-chain tracing.",
        "scope": "Transaction participants only",
        "complete": False,
        "sourcesChecked": sum(s["status"] == "current" for s in sources.values()),
        "sourcesExpected": len(sources),
        "partiesScreened": min(len(parties), 8),
        "partiesResolved": len(parties),
        "truncated": len(parties) > 8,
    }
    direct = list({x["id"]: x for c in children for x in c["directMatches"]}.values())
    issuer = [x for c in children for x in c["issuerStatus"]]
    exposure = [x for c in children for x in c["exposure"]]
    result = {
        "status": status,
        "riskLevel": level,
        "coverage": coverage,
        "directMatches": direct,
        "pendingReviewMatches": [
            x for c in children for x in c.get("pendingReviewMatches", [])
        ],
        "issuerStatus": issuer,
        "exposure": exposure,
        "checkedSources": [s for s in sources.values() if s["status"] == "current"],
        "staleSources": [s for s in sources.values() if s["status"] != "current"],
        "updatedAt": iso(utcnow()),
        "policyVersion": POLICY,
        "transaction": facts,
    }
    cache = fingerprint([request_hash, children, facts])
    lock(session, "aml-intel-report:" + cache)
    now = utcnow()
    report = session.scalar(
        select(AMLReport).where(
            AMLReport.cache_key == cache, AMLReport.expires_at > now
        )
    )
    if report is None:
        basic = {
            "riskLevel": level,
            "riskScore": None,
            "methodology": POLICY,
            "scoreExplanation": "No cleanliness percentage is calculated.",
            "indicators": list(
                {
                    x["address"] + "|" + x["source"] + "|" + x["category"]: x
                    for c in children
                    for x in c["_basic"]["indicators"]
                }.values()
            ),
            "sources": list(sources.values()),
            "coverage": coverage,
            "limitations": [
                "Only resolved parties are screened. No arbitrary taint propagation or dirty-funds percentage."
            ],
            "relationshipCountAnalyzed": sum(
                c["_basic"]["relationshipCountAnalyzed"] for c in children
            ),
            "checks": [x for c in children for x in c["_basic"]["checks"]],
            "analyzedAddresses": parties[:8],
            "transaction": facts,
            "exposure": exposure,
        }
        combined = {}
        priority = {"match": 4, "review": 3, "unavailable": 2, "clear": 1}
        for outcome in basic["checks"]:
            old = combined.get(outcome["id"])
            if old is None or priority.get(outcome["status"], 0) > priority.get(
                old["status"], 0
            ):
                combined[outcome["id"]] = outcome
        basic["checks"] = [
            {
                **x,
                "summary": x["summary"]
                + " Screened "
                + str(len(children))
                + " transaction participant(s).",
            }
            for x in combined.values()
        ]
        report = AMLReport(
            cache_key=cache,
            network=network,
            target_type="transaction",
            target=identity,
            mode="basic",
            created_at=now,
            expires_at=now + timedelta(minutes=5),
            payload={
                **result,
                "intelligence": result,
                "basic": basic,
                "requestHash": request_hash,
                "assessment": {
                    "riskLevel": level,
                    "explanation": status.replace("_", " "),
                },
            },
        )
        session.add(report)
        session.flush()
    row = AMLCheck(
        owner_id=owner,
        idempotency_key=key,
        network=network,
        target_type="transaction",
        target=identity,
        mode="basic",
        status="complete",
        report_id=report.id,
        created_at=now,
        price_units=0,
        payment_status="free",
        pricing={},
    )
    session.add(row)
    session.flush()
    session.commit()
    return {
        **report.payload["intelligence"],
        "reportId": str(report.id),
        "checkId": str(row.id),
    }
