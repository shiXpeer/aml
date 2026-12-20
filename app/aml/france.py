"""DG Trésor official publication. Typed crypto and identification fields; legal provenance and chain scope retained."""

import hashlib
import json
import re
from datetime import datetime, timedelta

import httpx
from sqlalchemy import select

from app.aml.identity import normalize
from app.aml.collectors import lock
from app.aml.models import AMLIndicator, AMLSource, AMLSyncState
from app.timeutil import utcnow

KEY = "france_dg_tresor"
URL = "https://gels-avoirs.dgtresor.gouv.fr/ApiPublic/api/v1/publication/derniere-publication-flux-json"
LICENSE = "DG Trésor, Registre national des gels; Licence Ouverte / Open Licence 2.0; retain attribution and publication date."
MAX_BYTES = 30_000_000


# Do not split concatenated identifiers or interpret BSC as Ethereum.
_LABEL = re.compile(r"\b(ETHEREUM|ETH|TRON|TRX|BITCOIN|BTC|XBT|BSC|SOLANA|SOL|POLYGON)\s*:", re.I)
_TOKEN = re.compile(r"(?<!\w)(?:0x[0-9a-fA-F]+|bc1[a-z0-9]{11,150}|[1-9A-HJ-NP-Za-km-z]{26,150})(?!\w)")
_SCOPES = {"ETH": "ethereum", "ETHEREUM": "ethereum", "TRON": "tronMainnet", "TRX": "tronMainnet", "BTC": "bitcoin", "XBT": "bitcoin", "BITCOIN": "bitcoin", "SOL": "solana", "SOLANA": "solana", "POLYGON": "polygon", "BSC": "unsupported"}

def identifiers(raw, kind):
    labels = list(_LABEL.finditer(raw))
    segments = [(raw[m.end():labels[i+1].start() if i+1 < len(labels) else len(raw)], _SCOPES[m.group(1).upper()]) for i,m in enumerate(labels)]
    if labels and raw[:labels[0].start()].strip():
        segments.insert(0, (raw[:labels[0].start()], None))
    if not labels:
        segments = [(raw, None)]
    seen = set()
    for text, scope in segments:
        if scope == "unsupported":
            continue
        for token in _TOKEN.findall(text):
            # Unlabelled IDENTIFICATION can be a passport or arbitrary identifier.
            # Only self-identifying TRON/BTC or 0x identifiers are admitted.
            networks = [scope] if scope else (["evm"] if token.startswith("0x") else ["tronMainnet", "bitcoin"])
            for network in networks:
                try:
                    item = normalize(network, token)
                except ValueError:
                    continue
                identity = (item.network, item.canonical)
                if identity not in seen:
                    seen.add(identity)
                    yield identity
                break


def parse(data):
    if not data or len(data) > MAX_BYTES:
        raise ValueError("france_size")
    publication = json.loads(data)["Publications"]
    date = publication["DatePublication"]
    published = datetime.fromisoformat(date)
    if published.tzinfo is None or published > utcnow() + timedelta(days=1):
        raise ValueError("france_publication_date")
    rows = publication["PublicationDetail"]
    if not isinstance(rows, list) or not rows or len(rows) > 100000:
        raise ValueError("france_schema")
    entries = []
    fields = 0
    for row in rows:
        if not isinstance(row.get("IdRegistre"), int) or not isinstance(
            row.get("RegistreDetail"), list
        ):
            raise ValueError("france_record_schema")
        legal = [v for f in row["RegistreDetail"] if f.get("TypeChamp") == "FONDEMENT_JURIDIQUE" for v in f.get("Valeur", [])]
        eu = [v for f in row["RegistreDetail"] if f.get("TypeChamp") == "REFERENCE_UE" for v in f.get("Valeur", [])]
        for field in row["RegistreDetail"]:
            kind = field.get("TypeChamp")
            if kind not in ("CRYPTOMONNAIE", "IDENTIFICATION"):
                continue
            fields += 1
            if not isinstance(field.get("Valeur"), list):
                raise ValueError("france_crypto_schema")
            for value in field["Valeur"]:
                raw = value.get("Cryptomonnaie" if kind == "CRYPTOMONNAIE" else "Identification")
                if not isinstance(raw, str):
                    raise ValueError("france_crypto_value")
                for network, address in identifiers(raw, kind):
                    entries.append({"network": network, "address": address,
                        "recordId": row["IdRegistre"], "entity": row.get("Nom", ""),
                        "originalValue": raw, "originalField": kind,
                        "reference": "https://gels-avoirs.dgtresor.gouv.fr/Gels/RegistreDetail?idRegistre=" + str(row["IdRegistre"]),
                        "legalBasis": legal, "euReference": eu})
    return entries, {
        "publicationDate": date,
        "rows": len(rows),
        "cryptoFields": fields,
        "coverage": "Typed crypto/identification fields; explicit chain labels and checksum validation. BSC excluded; ambiguous EVM identifiers remain candidates.",
    }


def fetch():
    with httpx.Client(
        timeout=45,
        follow_redirects=False,
        headers={"User-Agent": "ShixpeerWallet AML/1.0", "Accept": "application/json"},
    ) as client, client.stream("GET", URL) as response:
        response.raise_for_status()
        out = bytearray()
        for chunk in response.iter_bytes():
            out.extend(chunk)
            if len(out) > MAX_BYTES:
                raise ValueError("france_size")
        return bytes(out)


def import_data(session, data):
    entries, metadata = parse(data)
    lock(session, "aml-source:" + KEY)
    source = session.get(AMLSource, KEY)
    if source is None:
        source = AMLSource(id=KEY, name="France DG Trésor", url=URL, license=LICENSE)
        session.add(source)
        session.flush()
    state = session.get(AMLSyncState, KEY)
    if state is None:
        state = AMLSyncState(source_id=KEY, cursor={})
        session.add(state)
    existing = list(
        session.scalars(select(AMLIndicator).where(AMLIndicator.source_id == KEY))
    )
    grouped = {}
    for entry in entries:
        grouped.setdefault((entry["network"], entry["address"]), []).append(entry)
    previous = state.cursor or {}
    if previous.get("rows", 0) and metadata["rows"] < previous["rows"] * 0.5:
        raise ValueError("france_unexpected_drop")
    if previous.get("addresses", 0) and len(grouped) < previous["addresses"] * 0.5:
        raise ValueError("france_address_drop")
    if previous.get("publicationDate", "") > metadata["publicationDate"]:
        raise ValueError("france_publication_rollback")
    now = utcnow()
    version = hashlib.sha256(data).hexdigest()
    indexed = {(r.network, r.address): r for r in existing}
    for row in existing:
        row.active = False
    for (network, address), evidence in grouped.items():
        row = indexed.get((network, address))
        if row is None:
            row = AMLIndicator(
                source_id=KEY,
                network=network,
                address=address,
                category="sanctions",
                first_observed=now,
            )
            session.add(row)
        row.active = True
        row.verified = network != "evm"
        row.confidence = "verified" if row.verified else "unverified"
        row.last_verified = now
        row.dataset_version = version
        row.evidence = {
            "reference": URL,
            "license": LICENSE,
            **metadata,
            "designations": evidence,
        }
    source.status = "current"
    source.version = version
    source.verified_at = now
    source.expires_at = now + timedelta(hours=30)
    state.checked_at = state.last_success = now
    state.error = None
    state.cursor = {**metadata, "addresses": len(grouped), "version": version}
    session.flush()
    return state.cursor


def retry_saved(session, network, addresses, sources, indicators):
    """Re-screen only original addresses against the refreshed shared publication.

    The collector owns downloads/retries; a report never starts another download.
    """
    from app.aml.domain import aware
    from app.timeutil import iso
    source = session.get(AMLSource, KEY)
    current = bool(source and source.status == 'current' and source.expires_at and aware(source.expires_at) > utcnow())
    if not current or not addresses:return []
    sources.append({'id':KEY,'name':source.name,'reference':source.url,'version':source.version,
                    'lastUpdated':iso(source.verified_at),'status':'current'})
    scopes = [network] + (['evm'] if network in ('ethereum','polygon') else [])
    rows = session.scalars(select(AMLIndicator).where(AMLIndicator.source_id == KEY,
        AMLIndicator.network.in_(scopes), AMLIndicator.address.in_(addresses), AMLIndicator.active == True)).all()
    for row in rows:
        indicators.append({'address':row.address,'source':KEY,'category':row.category,
            'verified':row.verified and row.network == network,'fresh':True,
            'matchType':'candidate' if row.network == 'evm' else 'direct',
            'lastUpdated':iso(row.last_verified),'evidence':row.evidence})
    certain = any(i['verified'] for i in indicators)
    return [{'id':KEY,'title':'France DG Trésor sanctions','sourceIds':[KEY],
        'status':'match' if certain else 'review' if indicators else 'clear',
        'summary':'Official wallet identifier found.' if certain else 'An identifier is listed without a confirmed blockchain.' if indicators else 'No matching wallet identifier in the official publication.'}]
