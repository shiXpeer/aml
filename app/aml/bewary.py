"""On-demand list-check opinions, bounded by a backend-only free-credit budget."""

from datetime import datetime, timedelta
import json

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.addresses import normalize_address
from app.aml.collectors import lock
from app.aml.domain import aware, fingerprint
from app.aml.models import AMLAddressIntelligence, AMLSource, AMLSyncState
from app.timeutil import utcnow

KEY, NAME = "bewary", "Bewary"
URL = "https://bewary.app/docs/wallet"
API = "https://api.bewary.app/v1/wallet"
CHAINS = {"tronMainnet":"trx", "ethereum":"eth", "polygon":"eth", "bitcoin":"btc", "solana":"sol"}
LICENSE = "Bewary product-use terms: attributed verdicts only, no resale or republishing as a data feed."


def parse(body, network, address):
    if not isinstance(body, dict) or body.get("degraded") is not False:
        raise ValueError("bewary_degraded")
    checked = aware(datetime.fromisoformat(body["checked_at"].replace("Z", "+00:00")))
    if datetime.fromisoformat(body["checked_at"].replace("Z", "+00:00")).tzinfo is None:
        raise ValueError("bewary_timestamp_timezone")
    if checked > utcnow() + timedelta(minutes=5) or checked < utcnow() - timedelta(
        days=1
    ):
        raise ValueError("bewary_timestamp")
    entities = body["entities"]
    matching = [
        e
        for e in entities
        if e.get("type") == "wallet"
        and normalize_address(network, e.get("normalized") or e.get("value")) == address
        and (e.get("facts") or {}).get("chain") == CHAINS[network]
    ]
    if len(matching) != 1:
        raise ValueError("bewary_identity")
    entity = matching[0]
    facts = entity["facts"]
    if any(type(facts.get(k)) is not bool for k in ("listed", "sanctioned")):
        raise ValueError("bewary_unknown_facts")
    coverage = {
        d.get("dataset")
        for d in entity.get("datasets", [])
        if d.get("in_coverage") is True
    }
    if not {"wallet_reports", "sanctions"} <= coverage:
        raise ValueError("bewary_partial_coverage")
    flags = [k for k in ("listed", "sanctioned") if facts[k]]
    frozen = facts.get("frozen_by_issuer")
    if frozen is not None:
        if not isinstance(frozen, list) or any(
            v not in ("tether", "circle") for v in frozen
        ):
            raise ValueError("bewary_issuer_schema")
        flags += ["issuer_freeze_" + v for v in sorted(set(frozen))]
    codes = entity.get("reason_codes", [])
    if (
        not isinstance(codes, list)
        or len(codes) > 100
        or any(not isinstance(c, str) or len(c) > 128 for c in codes)
    ):
        raise ValueError("bewary_reason_schema")
    return {
        "availability": "checked",
        "flags": flags,
        "facts": {
            **{k: facts[k] for k in ("listed", "sanctioned", "chain")},
            "frozen_by_issuer": frozen,
        },
        "reasonCodes": codes,
        "networkScope": "Generic EVM address list; does not prove a Polygon-specific designation." if network == "polygon" else "Provider-reported chain",
        "checkedAt": checked.isoformat(),
        "reference": URL,
        "sourceName": NAME,
        "summary": "Bewary reports: "
        + (
            ", ".join(f.replace("_", " ") for f in flags)
            if flags
            else "no matching scam or sanctions-list entry"
        )
        + ". List checks only; not fund tracing or a safety guarantee.",
        "coverage": "Provider-reported list facts. Probability scores are not used or treated as legal designations.",
    }


class BewaryIntelligence:
    key = KEY

    def __init__(self, settings, client=None):
        configured = settings.aml_bewary_api_key.get_secret_value().strip()
        self.enabled = settings.aml_bewary_enabled
        self.configured = bool(configured)
        self.scope = "bewary-" + fingerprint(configured)[:12]
        self.client = client or httpx.Client(timeout=5, follow_redirects=False)
        if configured:
            self.client.headers["Authorization"] = "Bearer " + configured

    def reserve(self, session):
        # Independent committed reservation survives a report rollback/crash; no automatic retries.
        now = utcnow()
        with Session(bind=session.get_bind()) as budget:
            lock(budget, "aml-budget:" + self.scope)
            row = budget.get(AMLSyncState, self.scope)
            if row is None:
                row = AMLSyncState(source_id=self.scope, cursor={})
                budget.add(row)
            data = row.cursor or {}
            month = now.strftime("%Y-%m")
            if data.get("month") != month:
                data = {"month": month, "used": 0}
            if (
                data.get("retryAt")
                and aware(datetime.fromisoformat(data["retryAt"])) > now
            ):
                return False
            if data.get("used", 0) >= 900:
                return False
            row.cursor = {**data, "used": data.get("used", 0) + 1}
            row.checked_at = now
            budget.commit()
            return True

    def pause(self, session, seconds):
        with Session(bind=session.get_bind()) as budget:
            lock(budget, "aml-budget:" + self.scope)
            row = budget.get(AMLSyncState, self.scope)
            if row:
                row.cursor = {
                    **row.cursor,
                    "retryAt": (utcnow() + timedelta(seconds=seconds)).isoformat(),
                }
                budget.commit()

    def get(self, session, network, address, *, requested=False):
        if (
            not self.enabled
            or network not in CHAINS
            or normalize_address(network, address) != address
        ):
            return None
        lock(session, "aml-bewary:" + network + ":" + address)
        row = session.scalar(
            select(AMLAddressIntelligence).where(
                AMLAddressIntelligence.source_id == KEY,
                AMLAddressIntelligence.network == network,
                AMLAddressIntelligence.address == address,
            )
        )
        if row and aware(row.expires_at) > utcnow():
            return row
        if not requested or not self.configured or not self.reserve(session):
            return row
        try:
            with self.client.stream(
                "GET", f"{API}/{CHAINS[network]}/{address}"
            ) as response:
                if response.status_code in (401, 403, 402, 429):
                    try:
                        seconds = int(response.headers.get("Retry-After", "3600"))
                    except ValueError:
                        seconds = 3600
                    self.pause(session, max(60, min(seconds, 86400)))
                response.raise_for_status()
                data = bytearray()
                for chunk in response.iter_bytes():
                    data.extend(chunk)
                    if len(data) > 200000:
                        raise ValueError("bewary_size")
            payload = parse(json.loads(data), network, address)
        except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError):
            return row
        if session.get(AMLSource, KEY) is None:
            session.add(AMLSource(id=KEY, name=NAME, url=URL, license=LICENSE))
            session.flush()
        if row is None:
            row = AMLAddressIntelligence(
                source_id=KEY, network=network, address=address
            )
            session.add(row)
        row.payload, row.verified_at, row.expires_at = (
            payload,
            utcnow(),
            utcnow() + timedelta(hours=24),
        )
        session.flush()
        return row
