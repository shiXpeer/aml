from __future__ import annotations
import hashlib
import xml.etree.ElementTree as ET
from datetime import timedelta
from sqlalchemy import select, text
import httpx
from app.addresses import normalize_tron, tron_evm_hex
from app.chains import MAINNET_USDT
from app.aml.models import (
    AMLSource,
    AMLIndicator,
    AMLAddressIntelligence,
    AMLRelationship,
    AMLSyncState,
)
from app.aml.domain import aware
from app.timeutil import utcnow

OFAC_URL = "https://sanctionslistservice.ofac.treas.gov/api/download/SDN.XML"


def lock(session, key):
    if session.bind.dialect.name == "postgresql":
        digest = int.from_bytes(
            hashlib.sha256(key.encode()).digest()[:8], "big", signed=True
        )
        session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": digest})


def sources(session):
    definitions = [
        (
            "ofac-sdn",
            "OFAC SDN",
            "https://ofac.treasury.gov/sanctions-list-service",
            "Official US Treasury public sanctions data; non-exhaustive crypto identifiers.",
        ),
        (
            "tether-tron",
            "Tether USDT TRON restriction state",
            "https://tether.to/en/transparency/",
            "Public blockchain state, official USDT contract.",
        ),
        (
            "shixpeer",
            "Shixpeer reviewed intelligence",
            "",
            "Shixpeer-owned curated evidence; no imported proprietary reports.",
        ),
    ]
    definitions.extend(
        [
            (
                "uk-sanctions",
                "UK Sanctions List",
                "https://www.gov.uk/government/publications/the-uk-sanctions-list",
                "Contains public sector information licensed under the Open Government Licence v3.0.",
            ),
            (
                "goplus",
                "GoPlus Security",
                "https://docs.gopluslabs.io/reference/addresscontractusingget_1",
                "Public API for wallet integration. Attributed derived labels; no bulk data redistribution.",
            ),
        ]
    )
    if session.bind.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert

        session.execute(
            insert(AMLSource)
            .values(
                [
                    dict(
                        id=k,
                        name=n,
                        url=u,
                        license=l,
                        version="unavailable",
                        status="unavailable",
                    )
                    for k, n, u, l in definitions
                ]
            )
            .on_conflict_do_nothing(index_elements=["id"])
        )
        return
    for key, name, url, license in definitions:
        if session.get(AMLSource, key) is None:
            session.add(
                AMLSource(
                    id=key,
                    name=name,
                    url=url,
                    license=license,
                    version="unavailable",
                    status="unavailable",
                )
            )
    session.flush()


def parse_ofac(data):
    from app.aml.official import ofac
    return ofac(data)


def import_ofac(session, data):
    from app.aml.official import import_snapshot
    return import_snapshot(session, "ofac-sdn", "OFAC SDN", "https://ofac.treasury.gov/sanctions-list-service", "Official US Treasury public sanctions identifiers; retain attribution.", data, parse_ofac(data))


def fetch_ofac():
    # OFAC currently redirects to its published GovCloud bucket. Resolve one verified host only.
    from urllib.parse import urlsplit

    with httpx.Client(timeout=30, follow_redirects=False) as client:
        url = OFAC_URL
        response = client.get(
            url, headers={"User-Agent": "ShixpeerWallet AML dataset sync/1.0"}
        )
        if response.status_code in (301, 302, 303, 307, 308):
            url = response.headers.get("location", "")
            parsed = urlsplit(url)
            if (
                parsed.scheme != "https"
                or parsed.hostname
                != "wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com"
                or parsed.port not in (None, 443)
                or parsed.username
                or parsed.password
                or not parsed.path.startswith("/Published/")
                or not parsed.path.endswith("/SDN.XML")
            ):
                raise ValueError("Unverified OFAC download redirect")
        else:
            response.raise_for_status()
            if len(response.content) > 30_000_000:
                raise ValueError("Dataset too large")
            return response.content
        with client.stream("GET", url) as downloaded:
            downloaded.raise_for_status()
            data = bytearray()
            for chunk in downloaded.iter_bytes():
                data.extend(chunk)
                if len(data) > 30_000_000:
                    raise ValueError("Dataset too large")
            return bytes(data)


def tether_status(session, address, adapter, *, cached_only=False):
    if not cached_only:
        lock(session, "aml-tether:" + address)
    row = session.scalar(
        select(AMLAddressIntelligence).where(
            AMLAddressIntelligence.network == "tronMainnet",
            AMLAddressIntelligence.address == address,
            AMLAddressIntelligence.source_id == "tether-tron",
        )
    )
    now = utcnow()
    if cached_only or (row and aware(row.expires_at) > now):
        return row
    try:
        body = adapter._post(
            "/walletsolidity/triggerconstantcontract",
            {
                "owner_address": MAINNET_USDT,
                "contract_address": MAINNET_USDT,
                "visible": True,
                "function_selector": "isBlackListed(address)",
                "parameter": tron_evm_hex(address)[2:].rjust(64, "0"),
            },
        )
        value = body.get("constant_result")
        if (
            not isinstance(body.get("result"), dict)
            or body["result"].get("result") is not True
            or not isinstance(value, list)
            or len(value) != 1
        ):
            raise ValueError("Unverified contract result")
        if value[0] not in ["0" * 64, "0" * 63 + "1"]:
            raise ValueError("Invalid boolean")
        if row is None:
            row = AMLAddressIntelligence(
                network="tronMainnet", address=address, source_id="tether-tron"
            )
            session.add(row)
        row.payload = {
            "blacklisted": value[0].endswith("1"),
            "contract": MAINNET_USDT,
            "reference": "TRON walletsolidity/triggerconstantcontract isBlackListed(address)",
        }
        row.verified_at = now
        row.expires_at = now + timedelta(minutes=5)
        session.flush()
    except Exception:
        # Preserve an older observation, and explicitly show its staleness. Never fabricate false.
        pass
    return row


def collect_indexed_relationships(session, limit=500):
    from app.models import NormalizedTransaction

    lock(session, "aml-relationship-sync")
    state = session.get(AMLSyncState, "relationships")
    if state is None:
        state = AMLSyncState(source_id="relationships", cursor={})
        session.add(state)
        session.flush()
    # Anti-join catches late historical backfills and pending -> confirmed updates,
    # which a block-height watermark permanently misses. Only missing edges are read.
    indexed = (
        select(AMLRelationship.id)
        .where(
            AMLRelationship.network == NormalizedTransaction.network_id,
            AMLRelationship.tx_id == NormalizedTransaction.tx_id,
            AMLRelationship.event_index == NormalizedTransaction.event_index,
        )
        .exists()
    )
    query = select(NormalizedTransaction).where(
        NormalizedTransaction.network_id == "tronMainnet",
        NormalizedTransaction.status == "confirmed",
        (NormalizedTransaction.finalized == True)
        | (NormalizedTransaction.confirmation_count >= 19),
        NormalizedTransaction.success == True,
        NormalizedTransaction.from_address != "",
        NormalizedTransaction.to_address != "",
        ~indexed,
    )
    rows = session.scalars(
        query.order_by(
            NormalizedTransaction.block_height, NormalizedTransaction.id
        ).limit(limit)
    ).all()
    for tx in rows:
        if not normalize_tron(tx.from_address) or not normalize_tron(tx.to_address):
            continue
        if (
            session.scalar(
                select(AMLRelationship.id).where(
                    AMLRelationship.network == tx.network_id,
                    AMLRelationship.tx_id == tx.tx_id,
                    AMLRelationship.event_index == tx.event_index,
                )
            )
            is None
        ):
            session.add(
                AMLRelationship(
                    network=tx.network_id,
                    tx_id=tx.tx_id,
                    event_index=tx.event_index,
                    sender=tx.from_address,
                    recipient=tx.to_address,
                    verified_at=utcnow(),
                    evidence={
                        "blockHeight": tx.block_height,
                        "asset": tx.asset_id,
                        "amount": tx.amount,
                        "reference": tx.tx_id,
                    },
                )
            )
    if rows:
        state.cursor = {"height": rows[-1].block_height, "id": str(rows[-1].id)}
    state.checked_at = utcnow()
    state.last_success = utcnow()
    session.flush()


def note_failure(session, source_id, code):
    row = session.get(AMLSyncState, source_id)
    if row is None:
        row = AMLSyncState(source_id=source_id, cursor={})
        session.add(row)
    row.checked_at = utcnow()
    row.error = code[:128]
    session.commit()
