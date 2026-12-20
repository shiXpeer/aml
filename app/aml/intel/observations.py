"""Reuse the existing bounded GoPlus client; preserve attributed observations in the new evidence ledger."""

import json
from sqlalchemy import select
from app.aml.domain import aware
from app.timeutil import utcnow
from .ingestion import ingest, address_row, transition
from .models import Assertion
from .fetch import Artifact
from .parsers import Parsed, Record


def public_labels(session, settings, client, address):
    observation = client.get(session, address)
    if observation is None or aware(observation.expires_at) <= utcnow():
        return
    flags = observation.payload.get("flags", [])
    result = Parsed(
        rows=1,
        metadata={
            "coverage": "Provider labels only; no finding is not proof of safety."
        },
    )
    if flags:
        result.records.append(
            Record(
                "tronMainnet",
                address,
                address,
                "reported_security_flags",
                evidence=observation.payload,
                valid_until=observation.expires_at,
            )
        )
    body = json.dumps(
        {
            "address": address,
            "observedAt": observation.verified_at.isoformat(),
            "data": observation.payload,
        },
        sort_keys=True,
    ).encode()
    artifact = Artifact(
        "https://docs.gopluslabs.io/reference/addresscontractusingget_1",
        body,
        "application/json",
        result,
    )
    outcome = ingest(session, "goplus", settings, artifacts=[artifact], commit=False)
    if outcome["status"] == "success" and not flags:
        addr = address_row(session, "tronMainnet", address)
        for row in session.scalars(
            select(Assertion).where(
                Assertion.source_id == "goplus",
                Assertion.address_id == addr.id,
                Assertion.state == "active",
            )
        ):
            transition(row, "removed", utcnow(), "provider_no_longer_reports_label")


def publicaml_labels(session, settings, client, network, address):
    from app.aml.publicaml import KEY, URL

    row = client.get(session, network, address)
    if row is None or aware(row.expires_at) <= utcnow():
        return
    result = Parsed(rows=1, metadata={"coverage": row.payload["availability"]})
    if row.payload.get("flags"):
        result.records.append(
            Record(
                network,
                address,
                address,
                "external_aml_exposure",
                evidence=row.payload,
                valid_until=row.expires_at,
            )
        )
    artifact = Artifact(
        URL,
        json.dumps(
            {
                "network": network,
                "address": address,
                "observedAt": row.verified_at.isoformat(),
                "data": row.payload,
            },
            sort_keys=True,
        ).encode(),
        "application/json",
        result,
    )
    outcome = ingest(session, KEY, settings, artifacts=[artifact], commit=False)
    if (
        outcome["status"] == "success"
        and not row.payload.get("flags")
        and row.payload["availability"] == "scored"
    ):
        addr = address_row(session, network, address)
        for assertion in session.scalars(
            select(Assertion).where(
                Assertion.source_id == KEY,
                Assertion.address_id == addr.id,
                Assertion.state == "active",
            )
        ):
            transition(
                assertion, "removed", utcnow(), "provider_no_longer_reports_label"
            )
