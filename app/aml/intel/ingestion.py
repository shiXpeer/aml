"""Atomic full refreshes, immutable snapshots, retained assertion history, and quarantine gates."""

import hashlib, uuid
from datetime import timedelta
from sqlalchemy import select, text
from app.aml.models import AMLSource
from app.aml.domain import fingerprint, aware
from app.timeutil import utcnow
from .models import (
    IngestionRun,
    SourceSnapshot,
    Entity,
    Address,
    Assertion,
    ManualReview,
)
from .registry import load
from .normalize import normalize
from .fetch import Fetcher, FetchError, parse_artifact, allowed
from .parsers import VERSION


class IngestError(Exception):
    pass


def ensure_sources(session, settings=None):
    policies = load(settings)
    for p in policies.values():
        if session.bind.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert

            session.execute(
                insert(AMLSource)
                .values(
                    id=p["key"],
                    name=p["display_name"],
                    url=p.get("url", ""),
                    license=p["license"],
                    version="unavailable",
                    status="unavailable",
                )
                .on_conflict_do_nothing(index_elements=["id"])
            )
        elif session.get(AMLSource, p["key"]) is None:
            session.add(
                AMLSource(
                    id=p["key"],
                    name=p["display_name"],
                    url=p.get("url", ""),
                    license=p["license"],
                )
            )
    session.flush()
    return policies


def source_lock(session, key):
    if session.bind.dialect.name != "postgresql":
        return True
    value = int.from_bytes(
        hashlib.sha256(("aml-intel:" + key).encode()).digest()[:8], "big", signed=True
    )
    return session.scalar(
        text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": value}
    )


def address_row(session, network, value):
    i = normalize(network, value)
    if session.bind.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert

        session.execute(
            insert(Address)
            .values(
                id=uuid.uuid4(),
                network=i.network,
                canonical=i.canonical,
                display=i.display,
            )
            .on_conflict_do_nothing(index_elements=["network", "canonical"])
        )
    row = session.scalar(
        select(Address).where(
            Address.network == i.network, Address.canonical == i.canonical
        )
    )
    if row is None:
        row = Address(network=i.network, canonical=i.canonical, display=i.display)
        session.add(row)
        session.flush()
    return row


def transition(row, state, now, reason):
    if row.state == state:
        return
    row.history = [
        *row.history,
        {
            "at": now.isoformat(),
            "previousState": row.state,
            "evidence": row.evidence,
            "snapshotId": str(row.snapshot_id),
            "reason": reason,
        },
    ]
    row.state = state


def queue(session, source, snapshot, reason, candidate):
    digest = fingerprint([source, reason, candidate])
    if session.scalar(
        select(ManualReview.id).where(
            ManualReview.source_id == source, ManualReview.fingerprint == digest
        )
    ):
        return
    session.add(
        ManualReview(
            source_id=source,
            snapshot_id=snapshot.id,
            fingerprint=digest,
            reason=reason,
            candidate=candidate,
            created_at=utcnow(),
        )
    )


def ingest(session, key, settings=None, fetcher=None, artifacts=None, commit=True):
    policies = ensure_sources(session, settings)
    policy = policies.get(key)
    if policy is None:
        raise IngestError("unknown_source")
    if not policy["enabled"]:
        raise IngestError("source_disabled")
    if policy["parser"] == "tether":
        raise IngestError("use_issuer_sync")
    if not source_lock(session, key):
        return {"source": key, "status": "already_running"}
    now = utcnow()
    run = IngestionRun(
        source_id=key,
        started_at=now,
        status="running",
        parser_version=VERSION,
        stats={"policyVersion": policy["policy_version"]},
    )
    session.add(run)
    session.flush()
    stored = []
    stats = {
        "rows": 0,
        "accepted": 0,
        "rejected": 0,
        "review": 0,
        "removed": 0,
        "policyVersion": policy["policy_version"],
    }
    try:
        docs = (
            artifacts
            if artifacts is not None
            else (fetcher or Fetcher()).collect(policy)
        )
        if not docs:
            raise IngestError("empty_source_result")
        for doc in docs:
            allowed(doc.url, policy)
            digest = hashlib.sha256(doc.body).hexdigest()
            expected = policy.get("published_sha256")
            if expected and digest != expected:
                raise IngestError("published_hash_mismatch")
            snapshot = session.scalar(
                select(SourceSnapshot).where(
                    SourceSnapshot.source_id == key, SourceSnapshot.sha256 == digest
                )
            )
            if snapshot is None:
                snapshot = SourceSnapshot(
                    source_id=key,
                    sha256=digest,
                    fetched_at=now,
                    url=doc.url,
                    media_type=doc.media_type,
                    body=doc.body,
                    metadata_={
                        "policyVersion": policy["policy_version"],
                        "publisherHashVerified": bool(expected),
                    },
                )
                session.add(snapshot)
                session.flush()
            stored.append((snapshot, doc))
        # Snapshot persistence survives a failed parse, while assertion reconciliation is a savepoint.
        with session.begin_nested():
            parsed = []
            for snapshot, doc in stored:
                result = doc.parsed or parse_artifact(doc, policy)
                stats["rows"] += result.rows
                if result.metadata.get("incomplete"):
                    stats["incomplete"] = True
                for rejected in result.rejected:
                    stats["rejected"] += 1
                    queue(
                        session,
                        key,
                        snapshot,
                        rejected.get("reason", "parser_rejection"),
                        rejected,
                    )
                for record in result.records:
                    try:
                        normalize(record.network, record.address)
                        if record.network not in policy["networks"]:
                            raise ValueError("network_outside_source_scope")
                    except ValueError:
                        stats["rejected"] += 1
                        queue(
                            session,
                            key,
                            snapshot,
                            "invalid_extracted_address",
                            {"recordId": record.external_id, "network": record.network},
                        )
                        continue
                    record.evidence = {
                        **record.evidence,
                        "sourceUrl": doc.url,
                        "parserVersion": VERSION,
                        "license": policy["license"],
                    }
                    parsed.append((snapshot, record))
            if not stats["rows"]:
                raise IngestError("no_recognized_source_rows")
            previous = session.scalar(
                select(IngestionRun)
                .where(IngestionRun.source_id == key, IngestionRun.status == "success")
                .order_by(IngestionRun.finished_at.desc())
                .limit(1)
            )
            accepted_keys = {
                (r.network, r.address, r.external_id, r.category)
                for _, r in parsed
                if not r.review
            }
            stats["accepted"] = len(accepted_keys)
            if policy["update_mode"] == "full" and previous:
                old = previous.stats
                if (
                    old.get("accepted", 0) > 0
                    and stats["accepted"] < old["accepted"] * 0.5
                ) or (old.get("rows", 0) > 0 and stats["rows"] < old["rows"] * 0.5):
                    raise IngestError("unexpected_record_count_drop")
            seen = set()
            for snapshot, record in parsed:
                if record.review:
                    stats["review"] += 1
                    queue(
                        session,
                        key,
                        snapshot,
                        "candidate_requires_validation",
                        {
                            "network": record.network,
                            "address": record.address,
                            "externalId": record.external_id,
                            "category": record.category,
                            "entity": record.entity,
                            "validUntil": record.valid_until.isoformat()
                            if record.valid_until
                            else None,
                            "evidence": record.evidence,
                        },
                    )
                    continue
                addr = address_row(session, record.network, record.address)
                entity = None
                if record.entity:
                    entity = session.scalar(
                        select(Entity).where(
                            Entity.source_id == key,
                            Entity.external_id == record.external_id,
                        )
                    )
                    if entity is None:
                        entity = Entity(
                            source_id=key,
                            external_id=record.external_id,
                            name=record.entity,
                        )
                        session.add(entity)
                        session.flush()
                row = session.scalar(
                    select(Assertion).where(
                        Assertion.source_id == key,
                        Assertion.address_id == addr.id,
                        Assertion.external_id == record.external_id,
                        Assertion.category == record.category,
                    )
                )
                if row is None:
                    row = Assertion(
                        source_id=key,
                        external_id=record.external_id,
                        address_id=addr.id,
                        entity_id=entity.id if entity else None,
                        snapshot_id=snapshot.id,
                        category=record.category,
                        state="historical"
                        if record.valid_until and aware(record.valid_until) <= now
                        else "active",
                        trust_tier=policy["trust_tier"],
                        automatic_enforcement=policy["automatic_enforcement"],
                        confidence="official"
                        if policy["trust_tier"] == "official"
                        else "reported",
                        evidence=record.evidence,
                        history=[],
                        first_seen=now,
                        last_seen=now,
                        valid_until=record.valid_until,
                    )
                    session.add(row)
                    session.flush()
                else:
                    if row.state != "disputed":
                        transition(
                            row,
                            "historical"
                            if record.valid_until and aware(record.valid_until) <= now
                            else "active",
                            now,
                            "source_observed_again",
                        )
                    if row.snapshot_id != snapshot.id:
                        row.history = [
                            *row.history,
                            {
                                "at": now.isoformat(),
                                "previousState": row.state,
                                "snapshotId": str(row.snapshot_id),
                                "evidence": row.evidence,
                                "reason": "source_revision",
                            },
                        ]
                    row.snapshot_id = snapshot.id
                    row.evidence = record.evidence
                    row.last_seen = now
                    row.valid_until = record.valid_until
                seen.add(row.id)
            if policy["update_mode"] == "full":
                for row in session.scalars(
                    select(Assertion).where(
                        Assertion.source_id == key, Assertion.state == "active"
                    )
                ):
                    if row.id not in seen:
                        transition(
                            row, "removed", now, "successful_full_refresh_missing"
                        )
                        stats["removed"] += 1
            source = session.get(AMLSource, key)
            source.version = fingerprint([s.sha256 for s, _ in stored])
            source.status = "partial" if stats.get("incomplete") else "current"
            source.verified_at = now
            source.expires_at = now + timedelta(
                seconds=max(policy["schedule_seconds"] * 2, 3600)
            )
            session.flush()
        run.status = "partial" if stats.get("incomplete") else "success"
    except Exception as e:
        code = (
            e.code
            if isinstance(e, FetchError)
            else str(e)
            if isinstance(e, (ValueError, IngestError))
            else "ingestion_internal_error"
        )
        run.status = (
            "quarantined" if code == "unexpected_record_count_drop" else "failed"
        )
        run.error = code[:128]
        if run.status == "quarantined":
            session.get(AMLSource, key).status = "quarantined"
        stats["transient"] = bool(isinstance(e, FetchError) and e.transient)
        stats["failureKind"] = (
            "transport"
            if isinstance(e, FetchError)
            else "parser"
            if isinstance(e, ValueError)
            else "quarantine"
            if isinstance(e, IngestError)
            else "storage"
        )
        if stored:
            queue(
                session,
                key,
                stored[0][0],
                run.error,
                {"runId": str(run.id), "stats": stats},
            )
    run.finished_at = utcnow()
    run.stats = stats
    if commit:
        session.commit()
    else:
        session.flush()
    return {
        "runId": str(run.id),
        "source": key,
        "status": run.status,
        "error": run.error,
        "stats": stats,
    }
