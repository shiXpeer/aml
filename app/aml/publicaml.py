"""Bounded PublicAML on-demand observations. Provider claims never become official designations."""

import logging
import math
import threading
import time
from datetime import timedelta

import httpx
from sqlalchemy import select

from app.addresses import normalize_address
from app.aml.collectors import lock
from app.aml.domain import aware
from app.aml.models import AMLAddressIntelligence, AMLSource
from app.timeutil import utcnow

logger = logging.getLogger(__name__)
KEY = "publicaml"
URL = "https://intelapi.publicaml.org/v2/enrich"
CHAINS = {
    "tronMainnet": "tron",
    "ethereum": "ethereum",
    "bitcoin": "bitcoin",
    "solana": "solana",
}


def provider_chain(value):
    if not isinstance(value, str):
        return None
    return {
        "trx": "tron",
        "eth": "ethereum",
        "btc": "bitcoin",
        "sol": "solana",
        "bnb": "bsc",
    }.get(value.lower(), value.lower())


def parse(body, network, address):
    if (
        not isinstance(body, dict)
        or not isinstance(body.get("entities"), list)
        or not isinstance(body.get("not_found"), list)
    ):
        raise ValueError("publicaml_schema")
    matching = [
        e
        for e in body["entities"]
        if provider_chain(e.get("chain")) == CHAINS[network]
        and normalize_address(network, e.get("wallet_address")) == address
    ]
    if not matching:
        absent = [e for e in body["not_found"]
                  if provider_chain(e.get("chain")) == CHAINS[network]
                  and normalize_address(network, e.get("wallet_address")) == address]
        if len(absent) == 1:
            # Missing records are successful lookups; explicit per-address errors are not.
            reason = absent[0].get("reason")
            if reason not in (None, "address_not_found", "not_found", "not_indexed"):
                raise ValueError("publicaml_not_found_error")
            return {"availability": "not_found", "flags": [], "reference": URL}
        raise ValueError("publicaml_identity_mismatch")
    if len(matching) != 1:
        raise ValueError("publicaml_duplicate_identity")
    e = matching[0]
    risk = e.get("risk")
    if not isinstance(risk, dict) or not isinstance(e.get("axes"), dict):
        raise ValueError("publicaml_risk_schema")
    score = risk.get("score")
    if score is not None and (
        isinstance(score, bool)
        or not isinstance(score, (float, int))
        or not math.isfinite(score)
        or not 0 <= score <= 100
    ):
        raise ValueError("publicaml_invalid_score")
    scored = risk.get("scored", score is not None) is True
    flags = []
    legal = e["axes"].get("legal_status") or {}
    if legal.get("category") == "sanction":
        flags.append("provider_reported_sanctions")
    if (e["axes"].get("asset_control") or {}).get("category") == "issuer-freeze":
        flags.append("provider_reported_freeze")
    if scored and score is not None and score >= 25:
        flags.append("provider_risk_exposure")
    return {
        "availability": "scored" if scored and score is not None else "unscored",
        "score": score if scored else None,
        "flags": flags,
        "axes": e["axes"],
        "risk": risk,
        "label": e.get("label"),
        "reference": URL,
        "attribution": "PublicAML",
        "coverage": "Provider opinion; direct and indirect exposure are distinct. No finding is not proof of safety.",
    }


class PublicAMLIntelligence:
    def __init__(self, settings, limiter=None, client=None):
        self.settings, self.limiter = settings, limiter
        configured = getattr(settings, "aml_publicaml_api_key", "")
        key = (
            configured.get_secret_value()
            if hasattr(configured, "get_secret_value")
            else str(configured)
        ).strip()
        self.authenticated = bool(key)
        from app.aml.domain import fingerprint

        self.quota_scope = fingerprint(key)[:12] if key else "anonymous"
        self.client = client or httpx.Client(timeout=5, follow_redirects=False)
        if key:
            self.client.headers["X-API-Key"] = key
        self.calls, self.mutex = [], threading.Lock()

    def allow(self):
        # Local conservative budget; not a claim about the provider's current limits.
        if self.limiter:
            return self.limiter.allow(
                "aml:publicaml:standard:" + self.quota_scope,
                1000 if self.authenticated else 90,
                3600,
            )
        with self.mutex:
            now = time.monotonic()
            self.calls = [t for t in self.calls if t > now - 3600]
            if len(self.calls) >= (1000 if self.authenticated else 90):
                return False
            self.calls.append(now)
            return True

    def get(self, session, network, address, *, allow_network=False):
        return self.get_many(
            session, network, [address], allow_network=allow_network
        ).get(address)

    def get_many(self, session, network, addresses, *, allow_network=False):
        # Network access is explicitly granted only by a user check. Stable locking
        # also coalesces concurrent checks for the same addresses across installations.
        if not self.settings.aml_publicaml_enabled or network not in CHAINS:
            return {}
        addresses = sorted(
            {a for a in addresses if normalize_address(network, a) == a}
        )[:2]
        rows = {}
        for address in addresses:
            lock(session, "aml-publicaml:" + network + ":" + address)
            rows[address] = session.scalar(
                select(AMLAddressIntelligence).where(
                    AMLAddressIntelligence.network == network,
                    AMLAddressIntelligence.address == address,
                    AMLAddressIntelligence.source_id == KEY,
                )
            )
        now = utcnow()
        missing = [
            a for a, r in rows.items() if r is None or aware(r.expires_at) <= now
        ]
        if not allow_network or not missing:
            return rows
        if not self.allow():
            logger.warning("publicaml_request_skipped reason=local_hourly_budget authenticated=%s", self.authenticated)
            return rows
        try:
            with self.client.stream(
                "POST",
                URL,
                json={
                    "addresses": [
                        {"wallet_address": a, "chain": CHAINS[network]} for a in missing
                    ],
                    "include": ["risk", "axes"],
                },
            ) as response:
                response.raise_for_status()
                data = bytearray()
                for chunk in response.iter_bytes():
                    data.extend(chunk)
                    if len(data) > 400000:
                        raise ValueError("publicaml_size")
            import json

            body = json.loads(data)
            payloads = {a: parse(body, network, a) for a in missing}
        except httpx.HTTPStatusError as error:
            logger.warning("publicaml_request_failed status=%s authenticated=%s", error.response.status_code, self.authenticated)
            return rows  # Never freshen evidence after failure.
        except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError) as error:
            logger.warning("publicaml_request_failed reason=%s authenticated=%s", type(error).__name__, self.authenticated)
            return rows
        if session.get(AMLSource, KEY) is None:
            session.add(
                AMLSource(
                    id=KEY,
                    name="PublicAML",
                    url=URL,
                    license="PublicAML API production integration; attributed derived findings only; no bulk redistribution.",
                )
            )
            session.flush()
        for address, payload in payloads.items():
            row = rows[address]
            if row is None:
                row = AMLAddressIntelligence(
                    network=network, address=address, source_id=KEY
                )
                session.add(row)
            row.payload, row.verified_at, row.expires_at = (
                payload,
                now,
                now + timedelta(minutes=10),
            )
            rows[address] = row
        session.flush()
        return rows


def enrich_basic(
    session, client, network, addresses, sources, indicators, *, allow_network=False
):
    now = utcnow()
    observations = client.get_many(
        session, network, addresses, allow_network=allow_network
    )
    current = [r for r in observations.values() if r and aware(r.expires_at) > now]
    complete = (
        bool(addresses)
        and len(current) == len(addresses)
        and all(r.payload["availability"] in {"scored", "not_found"} for r in current)
    )
    from app.aml.domain import fingerprint
    from app.timeutil import iso

    sources.append(
        {
            "id": KEY,
            "name": "PublicAML",
            "reference": URL,
            "version": fingerprint(
                [(a, r.payload if r else None) for a, r in observations.items()]
            ),
            "status": "current" if complete else "unavailable",
            "lastUpdated": iso(max((r.verified_at for r in current), default=None)),
        }
    )
    from app.aml.presentation import publicaml_kind
    flagged = []
    for address, observation in observations.items():
        if observation and observation.payload.get("flags"):
            fresh = aware(observation.expires_at) > now
            indicators.append(
                {
                    "address": address,
                    "category": "external_aml_exposure",
                    "source": KEY,
                    "verified": False,
                    "fresh": fresh,
                    "evidence": observation.payload,
                    "lastUpdated": iso(observation.verified_at),
                }
            )
            if fresh:
                flagged.append(observation)
    missing_profile = bool(current) and len(current) == len(addresses) and all(r.payload.get("availability") == "not_found" for r in current)
    unscored_profile = bool(current) and any(r.payload.get("availability") == "unscored" for r in current)
    return [
        {
            "id": KEY,
            "providerDetails": [{"address": a, **r.payload} for a,r in observations.items() if r and aware(r.expires_at)>now],
            "title": "PublicAML risk and exposure",
            "informational": bool(flagged) and all(publicaml_kind(r.payload) == 'indirect' for r in flagged),
            "status": "review" if flagged else "clear" if complete else "unavailable",
            "summary": "PublicAML reports risk signals. Direct attribution and indirect exposure require independent review."
            if flagged
            else "Lookup completed: no profile or listed matches for this address."
            if missing_profile
            else "No provider risk signals within its coverage; this does not prove safety."
            if complete
            else "PublicAML has not assigned a risk assessment to this address."
            if unscored_profile
            else "PublicAML assessment is not available. Other source results are shown separately.",
        }
    ]
