"""Separate collector/provider worker. Billable requests are never retried after dispatch."""

from datetime import timedelta
import logging
import time
from sqlalchemy import select
from app.aml.models import (
    AMLAddressIntelligence,
    AMLCheck,
    AMLPaymentIntent,
    AMLProviderRequest,
    AMLReport,
    AMLSyncState,
)
from app.aml.collectors import (
    import_ofac,
    fetch_ofac,
    collect_indexed_relationships,
    tether_status,
    lock,
    note_failure,
)
from app.aml.domain import fingerprint
from app.aml.providers import ProviderUnavailable
from app.aml.payments import AMLPaymentService
from app.timeutil import utcnow

logger = logging.getLogger("shixpeer.aml")


def process_one(session, service):
    if service.paid_reason() is not None:
        return False
    job = session.scalar(
        select(AMLProviderRequest)
        .where(AMLProviderRequest.status == "queued")
        .order_by(AMLProviderRequest.created_at)
        .with_for_update(skip_locked=True)
        .limit(1)
    )
    if job is None:
        return False
    check = session.get(AMLCheck, job.check_id)
    # Preserve Basic's independent timestamp before the billable request.
    basic = (
        service.basic_payload(session, check.network, check.target_type, check.target)[
            0
        ]
        if check.mode == "combined"
        else None
    )
    job.audit = {
        "basic": basic,
        "policy": "One dispatch only; ambiguous outcomes require reconciliation.",
    }
    job.status = "executing"
    job.updated_at = utcnow()
    check.status = "processing"
    session.commit()
    try:
        result = service.providers.get(job.provider).execute(
            check.network, check.target_type, check.target
        )
    except ProviderUnavailable:
        lock(session, "aml-check:" + str(check.id))
        session.refresh(check)
        session.refresh(job)
        job.status = "refused"
        job.updated_at = utcnow()
        check.status = "credited"
        payments = AMLPaymentService(service)
        balance = payments.balance(session, check.owner_id)
        if check.payment_status == "credit_reserved":
            balance.reserved -= 1
        balance.available += 1
        check.payment_status = "credited"
        payments.event(
            session,
            check.owner_id,
            check.id,
            "provider_refusal_credit",
            1,
            check.pricing,
        )
        session.commit()
        return True
    except Exception:
        # Includes transport/invalid 200s and unexpected provider errors: a charge may have occurred.
        session.rollback()
        job = session.get(AMLProviderRequest, job.id)
        check = session.get(AMLCheck, job.check_id)
        job.status = "unknown"
        job.updated_at = utcnow()
        check.status = "reconciliation"
        session.commit()
        return True
    # If persistence fails, executing remains durable and MUST NOT be dispatched again.
    lock(session, "aml-check:" + str(check.id))
    session.refresh(check)
    session.refresh(job)
    now = utcnow()
    report = AMLReport(
        cache_key=fingerprint(
            [
                check.network,
                check.target_type,
                check.target,
                check.mode,
                job.provider,
                result.get("schemaVersion"),
                str(check.id),
            ]
        ),
        network=check.network,
        target_type=check.target_type,
        target=check.target,
        mode=check.mode,
        created_at=now,
        expires_at=now + timedelta(minutes=5 if basic else 1440),
        payload={
            "basic": basic,
            "external": {**result, "checkedAt": now.isoformat()},
            "assessment": {
                "riskLevel": basic["riskLevel"]
                if basic and basic["riskLevel"] in ("high", "critical")
                else (
                    "high"
                    if result["originalBand"] in ("high", "very high")
                    else result["originalBand"]
                ),
                "explanation": "Independent Basic findings and GetBlock bands are shown separately. Scores are not averaged; the displayed alert follows direct Basic high/critical findings, otherwise the provider band (very high displayed as high).",
            },
        },
    )
    session.add(report)
    session.flush()
    check.report_id = report.id
    check.status = "complete"
    job.status = "complete"
    job.provider_reference = result.get("reference")
    job.updated_at = now
    if check.payment_status == "credit_reserved":
        payments = AMLPaymentService(service)
        balance = payments.balance(session, check.owner_id)
        balance.reserved -= 1
        payments.event(session, check.owner_id, check.id, "consume", 0, check.pricing)
        check.payment_status = "prepaid"
    AMLPaymentService(service).event(
        session,
        check.owner_id,
        check.id,
        "provider_complete",
        0,
        {
            **check.pricing,
            "costStatus": "quoted_until_invoice_settlement",
            "actualGrossMarginUSDT": None,
        },
    )
    session.commit()
    return True


def reconcile_credit(session, service, check_id):
    """Operator-only explicit remedy after provider/account reconciliation. No public client route."""
    lock(session, "aml-check:" + str(check_id))
    check = session.get(AMLCheck, check_id)
    if check is None or check.status != "reconciliation":
        raise ValueError("Check is not awaiting reconciliation")
    job = session.scalar(
        select(AMLProviderRequest)
        .where(AMLProviderRequest.check_id == check_id)
        .with_for_update()
    )
    if job is None or job.status != "unknown":
        raise ValueError("No ambiguous provider request")
    payments = AMLPaymentService(service)
    balance = payments.balance(session, check.owner_id)
    if check.payment_status == "credit_reserved":
        balance.reserved -= 1
    balance.available += 1
    payments.event(
        session, check.owner_id, check.id, "reconciliation_credit", 1, check.pricing
    )
    check.status = "credited"
    check.payment_status = "credited"
    job.status = "reconciled_credit"
    job.updated_at = utcnow()
    session.commit()


def run_forever(stop, settings, service):
    from app import db
    import threading
    from app.aml.source_retry import run_forever as retry_sources
    threading.Thread(target=retry_sources,args=(stop,service),name="aml-source-retries",daemon=True).start()

    last_bulk = float("-inf")
    last_request_ip_cleanup = float("-inf")
    last_ofac = float("-inf")
    last_edges = float("-inf")
    last_tether = float("-inf")
    last_uk = float("-inf")
    last_france = float("-inf")
    last_attribution = float("-inf")
    last_eu = float("-inf")
    last_intelligence = float("-inf")
    while not stop.is_set():
        try:
            with db.SessionLocal() as heartbeat_session:
                lock(heartbeat_session, "aml-worker-heartbeat")
                heartbeat = heartbeat_session.get(AMLSyncState, "worker")
                if heartbeat is None:
                    heartbeat = AMLSyncState(source_id="worker", cursor={})
                    heartbeat_session.add(heartbeat)
                heartbeat.checked_at = utcnow()
                heartbeat_session.commit()
            if time.monotonic() - last_request_ip_cleanup > 3600:
                from sqlalchemy import update
                with db.SessionLocal() as metadata_session:
                    metadata_session.execute(update(AMLCheck).where(AMLCheck.created_at < utcnow()-timedelta(days=30), AMLCheck.request_ip.is_not(None)).values(request_ip=None))
                    metadata_session.commit()
                last_request_ip_cleanup = time.monotonic()
            from app.aml.chain_shares import process_pending as process_chain_shares
            for _ in range(8):
                if stop.is_set():break
                with db.SessionLocal() as flow_session:
                    worked=process_chain_shares(flow_session, service)
                    flow_session.commit()
                if not worked:break
            if settings.aml_branch_scan_enabled:
                from app.aml.branches import step as branch_step
                for _ in range(settings.aml_branch_work_quanta):
                    if stop.is_set(): break
                    with db.SessionLocal() as branch_session:
                        worked = branch_step(branch_session, service)
                        branch_session.commit()
                    if not worked: break
            if time.monotonic() - last_bulk > 60:
                last_bulk = time.monotonic()
                from app.aml.bulk_feeds import run_due
                run_due(db.SessionLocal, settings)
            if settings.aml_ofac_enabled and time.monotonic() - last_ofac > 21600:
                last_ofac = time.monotonic()
                try:
                    data = fetch_ofac()
                    with db.SessionLocal() as session:
                        import_ofac(session, data)
                        session.commit()
                except Exception:
                    last_ofac = time.monotonic() - 21600 + 300
                    with db.SessionLocal() as session:
                        note_failure(session, "ofac-sdn", "download_failed")
                    logger.warning(
                        "AML OFAC refresh failed; previous dataset retained; retry in 5 minutes"
                    )
            if settings.aml_uk_enabled and time.monotonic() - last_uk > 21600:
                from app.aml.uk_sanctions import fetch as fetch_uk, import_data

                last_uk = time.monotonic()
                try:
                    data = fetch_uk()
                    with db.SessionLocal() as session:
                        import_data(session, data)
                        session.commit()
                except Exception:
                    last_uk = time.monotonic() - 21600 + 300
                    with db.SessionLocal() as session:
                        note_failure(session, "uk-sanctions", "download_failed")
                    logger.warning(
                        "AML UK refresh failed; previous dataset retained; retry in 5 minutes"
                    )
            if settings.aml_wallet_attribution_enabled and time.monotonic() - last_attribution > 300:
                from app.aml.wallet_attribution import fetch as fetch_attribution, import_data as import_attribution, NETWORK_FILES, state_key, refresh_due
                last_attribution = time.monotonic()
                for network in NETWORK_FILES:
                    with db.SessionLocal() as due_session:
                        prior = due_session.get(AMLSyncState, state_key(network))
                        if not refresh_due(prior):
                            continue
                    try:
                        data = fetch_attribution(network)
                        with db.SessionLocal() as session:
                            import_attribution(session, data, network); session.commit()
                    except Exception:
                        with db.SessionLocal() as session: note_failure(session, state_key(network), "download_or_validation_failed")
                        logger.warning("AML network attribution refresh failed; previous snapshot retained")
            if settings.aml_eu_enabled and time.monotonic() - last_eu > 86400:
                from app.aml.official import fetch_eu, import_eu
                last_eu = time.monotonic()
                try:
                    data = fetch_eu()
                    with db.SessionLocal() as session: import_eu(session, data); session.commit()
                except Exception:
                    last_eu = time.monotonic() - 86400 + 300
                    with db.SessionLocal() as session: note_failure(session, "eu_fsf", "download_or_validation_failed")
            if settings.aml_france_enabled and time.monotonic() - last_france > 21600:
                from app.aml.france import fetch as fetch_france, import_data as import_france
                last_france = time.monotonic()
                try:
                    data = fetch_france()
                    with db.SessionLocal() as session:
                        import_france(session, data)
                        session.commit()
                except Exception:
                    last_france = time.monotonic() - 21600 + 300
                    with db.SessionLocal() as session:
                        note_failure(session, "france_dg_tresor", "download_failed")
                    logger.warning("AML France refresh failed; previous dataset retained")
            # Provider APIs are user-request only. Bulk official snapshots above are independent.
            if time.monotonic() - last_edges > 60:
                last_edges = time.monotonic()
                with db.SessionLocal() as session:
                    collect_indexed_relationships(session)
                    session.commit()
            with db.SessionLocal() as session:
                state = session.get(AMLSyncState, "worker")
                state.last_success = utcnow()
                state.error = None
                session.commit()
        except Exception:
            logger.exception("AML worker iteration failed")
            try:
                with db.SessionLocal() as session:
                    note_failure(session, "worker", "iteration_failed")
            except Exception:
                logger.warning(
                    "AML heartbeat database unavailable; the worker will retry"
                )
        stop.wait(5)
