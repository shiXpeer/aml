"""Existing Docker worker thread, PostgreSQL source locks and durable due times."""

import logging
from sqlalchemy import select
from app.aml.models import AMLSyncState
from app.aml.domain import aware
from app.timeutil import utcnow
from .registry import load
from .models import IngestionRun
from .ingestion import ingest, source_lock
from .parsers import VERSION
from .tether import IssuerClient, sync, daily_reconcile, reconciliation_due
from .ops import audit


def due(session, key, policy):
    last = session.scalar(
        select(IngestionRun)
        .where(IngestionRun.source_id == key)
        .order_by(IngestionRun.started_at.desc())
        .limit(1)
    )
    if last is None:
        return True
    if (
        last.stats.get("failureKind") in ("parser", "quarantine")
        and last.parser_version == VERSION
    ):
        return False  # Explicit operator retry or a reviewed parser version change is required.
    delay = (
        min(policy["schedule_seconds"], 300)
        if last.status == "failed" and last.stats.get("transient")
        else policy["schedule_seconds"]
    )
    return (
        utcnow() - aware(last.finished_at or last.started_at)
    ).total_seconds() >= delay


def run_forever(stop, settings, adapters):
    from app import db

    client = IssuerClient(settings, adapters)
    logger = logging.getLogger("shixpeer.aml.intelligence")
    while not stop.is_set():
        try:
            with db.SessionLocal() as session:
                state = session.get(AMLSyncState, "intel:worker")
                if state is None:
                    state = AMLSyncState(source_id="intel:worker", cursor={})
                    session.add(state)
                state.checked_at = utcnow()
                session.commit()
            for key, p in load(settings).items():
                if stop.is_set():
                    break
                if not p["enabled"] or p.get("managed_by") == "bulk_feeds" or p["update_mode"] in ("on-demand", "cross-check"):
                    continue
                try:
                    with db.SessionLocal() as session:
                        if p["parser"] == "tether":
                            state = session.get(AMLSyncState, "intel:" + key)
                            if (
                                not state
                                or not state.checked_at
                                or (utcnow() - aware(state.checked_at)).total_seconds()
                                >= 60
                            ):
                                result = sync(session, key, client)
                                if key == "tether-ethereum":
                                    for _ in range(
                                        settings.aml_intel_eth_backfill_batches - 1
                                    ):
                                        if (
                                            stop.is_set()
                                            or result["status"] != "catching_up"
                                        ):
                                            break
                                        result = sync(session, key, client)
                        elif source_lock(session, key) and due(session, key, p):
                            ingest(session, key, settings)
                    if p["parser"] == "tether":
                        with db.SessionLocal() as session:
                            if reconciliation_due(session, key):
                                try:
                                    daily_reconcile(session, client, key, limit=10)
                                except Exception:
                                    session.rollback()
                                    state = session.get(
                                        AMLSyncState, "intel:reconcile:" + key
                                    )
                                    if state is None:
                                        state = AMLSyncState(
                                            source_id="intel:reconcile:" + key,
                                            cursor={},
                                        )
                                        session.add(state)
                                    state.checked_at = utcnow()
                                    state.error = "daily_reconciliation_failed"
                                    session.commit()
                                    raise
                except Exception:
                    logger.warning(
                        "AML source iteration failed",
                        extra={"props": {"source": key, "code": "iteration_failed"}},
                    )
            with db.SessionLocal() as session:
                state = session.get(AMLSyncState, "intel:source-health")
                if (
                    state is None
                    or not state.checked_at
                    or (utcnow() - aware(state.checked_at)).total_seconds() >= 86400
                ):
                    audit(session, settings)
            with db.SessionLocal() as session:
                state = session.get(AMLSyncState, "intel:worker")
                state.last_success = utcnow()
                state.error = None
                session.commit()
        except Exception:
            logger.warning(
                "AML intelligence loop failed; retrying",
                extra={"props": {"code": "worker_iteration_failed"}},
            )
        stop.wait(5)
