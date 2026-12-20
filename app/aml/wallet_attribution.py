"""Versioned bulk attribution, not an independent sanctions authority.

Only reviewed upstream provenance is admitted, with separate network snapshots.
No cross-chain address inference is made.
"""

import csv
import hashlib
import io
from datetime import date, timedelta

import httpx
from sqlalchemy import select

from app.addresses import normalize_tron
from app.aml.identity import normalize
from app.aml.domain import aware
import gzip, uuid
from sqlalchemy import update, func
from sqlalchemy.dialects.postgresql import insert
from app.aml.collectors import lock
from app.aml.models import AMLIndicator, AMLSource, AMLSyncState
from app.timeutil import utcnow

KEY = "wallet_attribution"
NAME = "Wallet Attribution"
URL = "https://github.com/prettydeath/wallet-attribution"
DATA_URL = "https://raw.githubusercontent.com/prettydeath/wallet-attribution/main/data/tron.csv"
LICENSE = "Per-upstream: GraphSense/Forta MIT notices retained; OFAC public records; issuer on-chain facts. Other provenance excluded."
ALLOWED = {"graphsense", "forta", "ofac-sdn", "tether-blacklist", "circle-blacklist"}
RISK = {
    "sanctioned",
    "terrorism",
    "ransomware",
    "hack",
    "scam",
    "darknet",
    "extremism",
    "frozen",
    "mixer",
}
CATEGORIES = RISK | {
    "exchange",
    "mining",
    "service",
    "bridge",
    "gambling",
    "mev",
    "defi",
    "entity",
}
MAX_BYTES = 250_000_000
NETWORK_FILES = {"tronMainnet":"tron.csv", "ethereum":"ethereum.csv", "polygon":"polygon.csv", "bitcoin":"bitcoin.csv.gz", "solana":"solana.csv"}


def fetch(network="tronMainnet"):
    with httpx.Client(timeout=120, follow_redirects=False) as client:
        with client.stream("GET", "https://raw.githubusercontent.com/prettydeath/wallet-attribution/main/data/" + NETWORK_FILES[network]) as response:
            response.raise_for_status()
            out = bytearray()
            for chunk in response.iter_bytes():
                out.extend(chunk)
                if len(out) > MAX_BYTES:
                    raise ValueError("wallet_attribution_size")
            data = bytes(out)
            if NETWORK_FILES[network].endswith(".gz"):
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed: data = compressed.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES: raise ValueError("wallet_attribution_expanded_size")
            return data


def parse(data, network="tronMainnet"):
    if not data or len(data) > MAX_BYTES:
        raise ValueError("wallet_attribution_size")
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
    required = {
        "address",
        "network",
        "category",
        "source",
        "source_url",
        "last_updated",
        "categories",
        "tags",
        "method",
        "entity",
        "label",
    }
    if not required.issubset(reader.fieldnames or []):
        raise ValueError("wallet_attribution_schema")
    entries, seen, dates = [], set(), set()
    excluded, total, invalid = 0, 0, 0
    quarantined = []
    for row in reader:
        total += 1
        if total > 1_000_000 or row["network"] != ("tron" if network == "tronMainnet" else network) or None in row:
            raise ValueError("wallet_attribution_network_or_shape")
        try: address = normalize(network, row["address"]).canonical
        except ValueError: invalid += 1; continue
        published = date.fromisoformat(row["last_updated"])
        if not address or published > utcnow().date() or address in seen:
            raise ValueError("wallet_attribution_identity_or_date")
        seen.add(address)
        dates.add(published.isoformat())
        if any(len(v or "") > 4096 for v in row.values()):
            raise ValueError("wallet_attribution_field_size")
        provenance = set(row["source"].split("+"))
        # Unadmitted upstreams (including forum leaks) cannot break the entire
        # licensed snapshot merely by introducing a new category.
        if not provenance or not provenance <= ALLOWED or row["method"] not in {"official", "onchain-event", "curated"}:
            excluded += 1
            continue
        if row["category"] not in CATEGORIES or not set(row["categories"].split(";")) <= CATEGORIES:
            quarantined.append(address)
            continue
        entries.append({**row, "address": address})
    if not entries or len(dates) != 1 or invalid > max(5, total * 0.01):
        raise ValueError("wallet_attribution_empty_or_mixed_publication")
    return entries, {
        "rows": total,
        "admitted": len(entries),
        "excludedLicense": excluded,
        "publicationDate": next(iter(dates)),
        "network": network,
        "invalidAddresses": invalid,
        "quarantinedAddresses": quarantined,
        "quarantinedCount": len(quarantined),
    }


def state_key(network):
    return KEY if network == "tronMainnet" else KEY + "-" + network


def refresh_due(state, now=None):
    now = now or utcnow()
    delay = 300 if state and state.error else 86400
    return not state or not state.checked_at or aware(state.checked_at) + timedelta(seconds=delay) <= now


def snapshot_info(session, network):
    row = session.get(AMLSyncState, state_key(network))
    meta = row.cursor or {} if row else {}
    try:
        publication = date.fromisoformat(meta.get("publicationDate", ""))
        recent_publication = timedelta(0) <= utcnow().date() - publication <= timedelta(days=10)
    except (ValueError, TypeError):
        recent_publication = False
    current = bool(row and row.last_success and aware(row.last_success) + timedelta(hours=48) > utcnow()
                   and recent_publication and not meta.get("quarantinedCount"))
    return {"status": "current" if current else "unavailable", "network": network,
            "version": meta.get("version", "unavailable"),
            "lastUpdated": meta["publicationDate"] + "T00:00:00Z" if meta.get("publicationDate") else None, "publicationDate": meta.get("publicationDate"),
            "lastSuccessfulFetch": row.last_success.isoformat() if row and row.last_success else None,
            "lastAttempt": row.checked_at.isoformat() if row and row.checked_at else None,
            "refreshError": row.error if row else None, "quarantinedCount": meta.get("quarantinedCount", 0)}


def snapshot_current(session, network):
    return snapshot_info(session, network)["status"] == "current"


def import_data(session, data, network="tronMainnet"):
    entries, metadata = parse(data, network)
    lock(session, "aml-source:" + state_key(network))
    state = session.get(AMLSyncState, state_key(network))
    previous = (state.cursor or {}) if state else {}
    if previous.get("publicationDate", "") > metadata["publicationDate"]: raise ValueError("wallet_attribution_rollback")
    if previous.get("admitted", 0) > len(entries) * 2: raise ValueError("wallet_attribution_unexpected_drop")
    now, version = utcnow(), hashlib.sha256(data).hexdigest()
    source = session.get(AMLSource, KEY)
    if source is None:
        source = AMLSource(id=KEY, name=NAME, url=URL, license=LICENSE); session.add(source); session.flush()
    session.execute(update(AMLIndicator).where(AMLIndicator.source_id == KEY, AMLIndicator.network == network, AMLIndicator.address.not_in(metadata["quarantinedAddresses"])).values(active=False), execution_options={"synchronize_session":False})
    payloads=[]
    for e in entries:
        evidence={"reference":URL,"upstreamReference":e["source_url"],"sourceName":NAME,
            "summary":f'{e["label"] or e["entity"] or e["category"]} · {e["source"]} · snapshot {e["last_updated"]}',
            "entity":e["entity"],"label":e["label"],"category":e["category"],"categories":e["categories"].split(";"),"tags":e["tags"].split(";"),
            "upstreamSources":sorted(e["source"].split("+")),"independentCorroboration":False,"method":e["method"],"publicationDate":e["last_updated"],"license":LICENSE,
            "riskSignal":bool(set(e["categories"].split(";")) & RISK),"coverage":"Aggregated label snapshot; not current on-chain verification or an independent legal designation."}
        payloads.append(dict(id=uuid.uuid4(),source_id=KEY,network=network,address=e["address"],category="attribution_"+e["category"],active=True,verified=False,confidence="unverified",first_observed=now,last_verified=now,dataset_version=version,evidence=evidence))
        if len(payloads)>=500: _upsert(session,payloads);payloads=[]
    if payloads:_upsert(session,payloads)
    source.status,source.version,source.verified_at,source.expires_at="current",version,now,now+timedelta(hours=48)
    if state is None:state=AMLSyncState(source_id=state_key(network),cursor={});session.add(state)
    state.checked_at,state.last_success,state.error,state.cursor=now,now,None,{**metadata,"version":version}
    session.flush();session.expire_all();return metadata


def _upsert(session, rows):
    statement=insert(AMLIndicator).values(rows)
    update_values={k:getattr(statement.excluded,k) for k in ("active","verified","confidence","last_verified","dataset_version","evidence")}
    session.execute(statement.on_conflict_do_update(constraint="uq_aml_indicator",set_=update_values))
