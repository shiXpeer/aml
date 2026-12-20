"""Read-only upstream smoke checks; writes only AML evidence in an operator-selected QA database."""

import re
from sqlalchemy import select, func
from app.aml.models import AMLSource
from app.timeutil import iso
from .registry import load
from .ingestion import ingest
from .models import Assertion, Address, ManualReview, IssuerStatus
from .tether import (
    IssuerClient,
    sync,
    reconcile,
    daily_reconcile,
    reconciliation_coverage,
)


def run(session, settings, adapters):
    if settings.production:
        raise ValueError("Live smoke must use an isolated non-production database")
    client = IssuerClient(settings, adapters)
    out = []
    for key in (
        "ofac",
        "uk",
        "nbctf",
        "japan",
        "fbi",
        "ransomwhere",
        "tether-ethereum",
        "tether-tron",
    ):
        try:
            if key.startswith("tether-"):
                result = sync(session, key, client)
                p = load(settings)[key]
                addr = p["contract"]
                frozen, height = reconcile(session, client, p["networks"][0], addr)
                direct = client.state(p["networks"][0], addr)
                if frozen != direct[0]:
                    raise ValueError("issuer_state_disagreement")
                session.commit()
                daily_reconcile(session, client, key)
                coverage = reconciliation_coverage(session, key)
                result["sampleStateAgrees"] = True
                result["currentStateAgrees"] = coverage["complete"]
                result["reconciliation"] = coverage
                result["checkedBlock"] = height
            else:
                result = ingest(session, key, settings)
        except Exception as e:
            session.rollback()
            code = getattr(e, "code", str(e))
            safe_code = (
                code
                if isinstance(code, str) and re.fullmatch(r"[a-z_]{1,80}", code)
                else type(e).__name__
            )
            result = {"source": key, "status": "failed", "error": safe_code}
        source = session.get(AMLSource, key)
        result["lastSuccessfulUpdate"] = iso(source.verified_at) if source else None
        out.append(result)
        print(__import__("json").dumps(result, default=str), flush=True)
    grouped = session.execute(
        select(
            Assertion.source_id,
            Address.network,
            Assertion.category,
            Assertion.state,
            func.count(),
        )
        .join(Address, Assertion.address_id == Address.id)
        .group_by(
            Assertion.source_id, Address.network, Assertion.category, Assertion.state
        )
    ).all()
    return {
        "sourceResults": out,
        "assertionCounts": [
            dict(source=s, network=n, category=c, state=state, count=count)
            for s, n, c, state, count in grouped
        ],
        "issuerEvents": session.scalar(select(func.count()).select_from(IssuerStatus)),
        "manualReviewItems": session.scalar(
            select(func.count())
            .select_from(ManualReview)
            .where(ManualReview.status == "pending")
        ),
        "readyForProduction": all(
            x["status"] in ("success", "current")
            and (not x["source"].startswith("tether-") or x.get("currentStateAgrees"))
            for x in out
        ),
    }
