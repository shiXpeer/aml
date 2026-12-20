"""GoPlus public malicious-address API. Attributed derived labels, not a bulk database mirror."""

from datetime import timedelta
import time
import threading
import httpx
from sqlalchemy import select
from app.aml.collectors import lock, sources
from app.aml.models import AMLAddressIntelligence, AMLSyncState, AMLSource
from app.aml.domain import aware
from app.timeutil import utcnow
from app.addresses import normalize_tron, normalize_address

REFERENCE = "https://docs.gopluslabs.io/reference/addresscontractusingget_1"
FLAGS = (
    "cybercrime",
    "money_laundering",
    "financial_crime",
    "darkweb_transactions",
    "phishing_activities",
    "fake_kyc",
    "blacklist_doubt",
    "stealing_attack",
    "blackmail_activities",
    "sanctioned",
    "malicious_mining_activities",
    "mixer",
    "fake_token",
    "honeypot_related_address",
)


class GoPlusIntelligence:
    def __init__(self, settings, limiter=None, client=None):
        self.settings = settings
        self.limiter = limiter
        self.client = client or httpx.Client(timeout=6, follow_redirects=False)
        self.lock = threading.Lock()
        self.calls = []

    def allow(self):
        # Documented public limit is 30/min. Reserve headroom, shared across API/worker through Redis.
        if self.limiter:
            return self.limiter.allow("aml:goplus:global", 25, 60)
        with self.lock:
            now = time.monotonic()
            self.calls = [t for t in self.calls if t > now - 60]
            if len(self.calls) >= 10:
                return False
            self.calls.append(now)
            return True

    def get(self, session, address, *, network="tronMainnet", requested=True):
        address = normalize_address(network, address) if network in ("tronMainnet", "ethereum", "polygon", "solana") else None
        if not address:
            return None
        if not self.settings.aml_goplus_enabled:
            return None
        sources(session)
        lock(session, "aml-goplus:" + network + ":" + address)
        row = session.scalar(
            select(AMLAddressIntelligence).where(
                AMLAddressIntelligence.network == network,
                AMLAddressIntelligence.address == address,
                AMLAddressIntelligence.source_id == "goplus",
            )
        )
        now = utcnow()
        if row and aware(row.expires_at) > now:
            return row
        if not requested or not self.allow():
            return row
        if session.bind.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert

            session.execute(
                insert(AMLSyncState)
                .values(source_id="goplus", cursor={})
                .on_conflict_do_nothing(index_elements=["source_id"])
            )
        state = session.get(AMLSyncState, "goplus")
        if state is None:
            state = AMLSyncState(source_id="goplus", cursor={})
            session.add(state)
        state.checked_at = now
        try:
            response = self.client.get(
                "https://api.gopluslabs.io/api/v1/address_security/" + address,
                params={"chain_id": {"tronMainnet":"tron", "ethereum":"1", "polygon":"137", "solana":"solana"}[network]},
            )
            response.raise_for_status()
            if len(response.content) > 100000:
                raise ValueError("Oversized intelligence result")
            body = response.json()
            data = body.get("result")
            if (
                body.get("code") != 1
                or not isinstance(data, dict)
                or not {"phishing_activities", "sanctioned", "stealing_attack"}
                <= set(data)
            ):
                raise ValueError("Unverified intelligence schema")
            if any(data[k] not in ("0", "1") for k in FLAGS if k in data):
                raise ValueError("Invalid flag value")
            flags = [k for k in FLAGS if data.get(k) == "1"]
        except Exception:
            state.error = "lookup_unavailable"
            return row
        if row is None:
            row = AMLAddressIntelligence(
                network=network, address=address, source_id="goplus"
            )
            session.add(row)
        row.payload = {
            "flags": flags,
            "reference": REFERENCE,
            "attribution": "GoPlus Security public malicious-address API",
            "coverage": "A zero flag means no provider finding, not proof of safety.",
        }
        row.verified_at = now
        row.expires_at = now + timedelta(minutes=10)
        source = session.get(AMLSource, "goplus")
        source.status = "current"
        source.version = "address-security-v1"
        source.verified_at = now
        source.expires_at = row.expires_at
        state.last_success = now
        state.error = None
        state.cursor = {"schema": "address_security", "cacheMinutes": 10}
        session.flush()
        return row
