"""Local operator action; there is deliberately no unauthenticated/public approval endpoint."""

from datetime import datetime
from sqlalchemy import select
from app.timeutil import utcnow
from app.aml.domain import fingerprint
from app.aml.models import AMLSource
from .models import ManualReview, Assertion
from .ingestion import address_row, transition, source_lock
from .registry import load


def review(
    session, identity, decision, reviewer, note, settings=None, valid_until=None
):
    if (
        not reviewer.strip()
        or not note.strip()
        or decision not in ("approve", "reject", "dispute")
    ):
        raise ValueError("reviewer_decision_and_reason_required")
    row = session.get(ManualReview, identity)
    if row is None or row.status != "pending":
        raise ValueError("review_not_pending")
    if not source_lock(session, row.source_id):
        raise ValueError("source_ingestion_in_progress")
    if decision == "approve":
        c = row.candidate
        p = load(settings)[row.source_id]
        if not {"network", "address", "category", "externalId"} <= set(c):
            raise ValueError("candidate_needs_structured_address_evidence")
        expiry = (
            datetime.fromisoformat(valid_until)
            if valid_until
            else datetime.fromisoformat(c["validUntil"])
            if c.get("validUntil")
            else None
        )
        if c["category"] == "government_seizure" and (
            expiry is None or expiry.tzinfo is None or expiry <= utcnow()
        ):
            raise ValueError("current_verified_order_validity_required")
        a = address_row(session, c["network"], c["address"])
        existing = session.scalar(
            select(Assertion).where(
                Assertion.source_id == row.source_id,
                Assertion.address_id == a.id,
                Assertion.external_id == c["externalId"],
                Assertion.category == c["category"],
            )
        )
        if existing is None:
            existing = Assertion(
                source_id=row.source_id,
                address_id=a.id,
                external_id=c["externalId"],
                snapshot_id=row.snapshot_id,
                category=c["category"],
                trust_tier=p["trust_tier"],
                automatic_enforcement=p["automatic_enforcement"],
                confidence="reviewed",
                evidence={
                    **c.get("evidence", {}),
                    "reviewId": str(row.id),
                    "manualValidation": True,
                },
                history=[],
                first_seen=utcnow(),
                last_seen=utcnow(),
                valid_until=expiry,
            )
            session.add(existing)
        elif existing.state != "disputed":
            transition(existing, "active", utcnow(), "operator_validated")
    if decision == "dispute" and {
        "network",
        "address",
        "externalId",
        "category",
    } <= set(row.candidate):
        c = row.candidate
        a = address_row(session, c["network"], c["address"])
        existing = session.scalar(
            select(Assertion).where(
                Assertion.source_id == row.source_id,
                Assertion.address_id == a.id,
                Assertion.external_id == c["externalId"],
                Assertion.category == c["category"],
            )
        )
        if existing:
            transition(existing, "disputed", utcnow(), "operator_disputed: " + note)
    row.status = "approved" if decision == "approve" else decision
    row.reviewed_at = utcnow()
    row.reviewer = reviewer
    row.decision = {"note": note, "validUntil": valid_until}
    source = session.get(AMLSource, row.source_id)
    source.version = fingerprint([source.version, str(row.id), decision, note])
    session.commit()
    return {"reviewId": str(row.id), "status": row.status}


def assertion_state(session, identity, state, reviewer, note):
    if (
        state not in ("active", "removed", "historical", "disputed")
        or not reviewer.strip()
        or not note.strip()
    ):
        raise ValueError("state_reviewer_and_reason_required")
    row = session.get(Assertion, identity)
    if row is None:
        raise ValueError("assertion_not_found")
    if not source_lock(session, row.source_id):
        raise ValueError("source_ingestion_in_progress")
    if state == "active" and row.valid_until and row.valid_until <= utcnow():
        raise ValueError("expired_assertion_cannot_be_activated")
    now = utcnow()
    previous = row.state
    transition(row, state, now, "operator_state_review")
    session.add(
        ManualReview(
            source_id=row.source_id,
            snapshot_id=row.snapshot_id,
            fingerprint=fingerprint([str(row.id), state, str(now)]),
            status="approved",
            reason="operator_state_transition",
            candidate={"assertionId": str(row.id), "previousState": previous},
            created_at=now,
            reviewed_at=now,
            reviewer=reviewer,
            decision={"state": state, "note": note},
        )
    )
    source = session.get(AMLSource, row.source_id)
    source.version = fingerprint([source.version, str(row.id), state, str(now)])
    session.commit()
    return {"assertionId": str(row.id), "state": row.state}
