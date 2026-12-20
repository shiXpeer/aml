"""Protected source diagnostics and durable, deduplicated operational alerts. No wallet addresses in alerts."""

from sqlalchemy import select, func
from app.aml.models import AMLSource, AMLSyncState
from app.aml.domain import aware, fingerprint
from app.timeutil import utcnow, iso
from .models import IngestionRun, Assertion, ManualReview
from .registry import load


def health(session, settings):
    if not settings.aml_intelligence_v2_enabled:
        return {"enabled": False}
    now = utcnow()
    result = []
    alerts = []
    for key, p in load(settings).items():
        if not p["enabled"]:
            continue
        source = session.get(AMLSource, key)
        runs = session.scalars(
            select(IngestionRun)
            .where(IngestionRun.source_id == key)
            .order_by(IngestionRun.started_at.desc())
            .limit(3)
        ).all()
        total = session.scalar(
            select(func.count())
            .select_from(Assertion)
            .where(Assertion.source_id == key)
        )
        active = session.scalar(
            select(func.count())
            .select_from(Assertion)
            .where(
                Assertion.source_id == key,
                Assertion.state == "active",
                (Assertion.valid_until == None) | (Assertion.valid_until > now),
            )
        )
        state = session.get(AMLSyncState, "intel:" + key)
        daily = session.get(AMLSyncState, "intel:reconcile:" + key)
        stale = (
            not source
            or not source.expires_at
            or aware(source.expires_at) <= now
            or source.status != "current"
        )
        row = {
            "source": key,
            "enabled": True,
            "stale": stale,
            "lastSuccessfulIngestion": iso(source.verified_at) if source else None,
            "assertions": total,
            "activeAssertions": active,
            "parserErrors": [r.error for r in runs if r.error],
            "lastRunStats": runs[0].stats if runs else None,
            "eventCheckpoint": state.cursor if state else None,
            "watcherLastSuccess": iso(state.last_success) if state else None,
            "reconciliationLastSuccess": iso(daily.last_success) if daily else None,
            "scheduleSeconds": p["schedule_seconds"],
            "license": p["license"],
            "commercialUse": p["commercial_use"],
        }
        if p["parser"] == "tether":
            from .tether import reconciliation_coverage
            row["reconciliationCoverage"] = reconciliation_coverage(session, key)
        result.append(row)
        if stale:
            alerts.append({"source": key, "code": "source_stale"})
        if runs and runs[0].status == "quarantined":
            alerts.append({"source": key, "code": "record_count_drop"})
        if len(runs) >= 3 and all(
            r.status == "failed" and not r.stats.get("transient") for r in runs
        ):
            alerts.append({"source": key, "code": "repeated_parser_failure"})
        if p["parser"] == "tether":
            if (
                not state
                or not state.last_success
                or (now - aware(state.last_success)).total_seconds() > 300
            ):
                alerts.append({"source": key, "code": "tether_watcher_lag"})
            if (
                not daily
                or not daily.last_success
                or (now - aware(daily.last_success)).total_seconds() > 86400 + 3600
                or daily.error
            ):
                alerts.append(
                    {"source": key, "code": "issuer_daily_reconciliation_failed"}
                )
    worker = session.get(AMLSyncState, "intel:worker")
    if (
        not worker
        or not worker.checked_at
        or (now - aware(worker.checked_at)).total_seconds() > 300
    ):
        alerts.append({"source": "worker", "code": "intelligence_worker_lag"})
    return {
        "enabled": True,
        "workerAlive": bool(
            worker
            and worker.checked_at
            and (now - aware(worker.checked_at)).total_seconds() < 300
        ),
        "workerLastSuccess": iso(worker.last_success) if worker else None,
        "sources": result,
        "manualReviewQueueSize": session.scalar(
            select(func.count())
            .select_from(ManualReview)
            .where(ManualReview.status == "pending")
        ),
        "alerts": alerts,
        "checkedAt": iso(now),
    }


def audit(session, settings):
    import logging

    from .ingestion import transition

    for row in session.scalars(
        select(Assertion).where(
            Assertion.state == "active",
            Assertion.valid_until != None,
            Assertion.valid_until <= utcnow(),
        )
    ):
        transition(row, "historical", utcnow(), "assertion_validity_expired")
    session.flush()
    report = health(session, settings)
    state = session.get(AMLSyncState, "intel:source-health")
    if state is None:
        state = AMLSyncState(source_id="intel:source-health", cursor={})
        session.add(state)
    signature = fingerprint(report.get("alerts", []))
    if signature != (state.cursor or {}).get("signature"):
        for alert in report.get("alerts", []):
            logging.getLogger("shixpeer.aml.intelligence").warning(
                "AML source health alert", extra={"props": alert}
            )
        # Deployment may route these structured logs to its alerting service. No automatic external messaging.
    state.cursor = {"signature": signature, "alerts": report.get("alerts", [])}
    state.checked_at = utcnow()
    state.last_success = utcnow()
    session.commit()
    return report
