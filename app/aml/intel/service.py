"""Basic decisions from attributable direct assertions and bounded one-hop indexed exposure."""

import uuid
from datetime import timedelta
from sqlalchemy import select, or_, func
from app.aml.models import AMLSource, AMLReport, AMLCheck
from app.aml.domain import aware, fingerprint
from app.timeutil import utcnow, iso
from app.services import ServiceError
from app.models import NormalizedTransaction
from app.chains import CHAINS
from .models import Assertion, Address, IssuerStatus, IngestionRun, ManualReview
from .ingestion import ensure_sources, address_row
from .normalize import normalize
from .registry import load
from .tether import IssuerClient, reconcile

POLICY = "shixpeer-basic-intelligence-1"
NEUTRAL = {"exchange", "service", "attribution", "neutral", "custodian"}


def decide(direct, issuer, exposure, required_current):
    relevant = [x for x in direct if x["category"] not in NEUTRAL and x["current"]]
    official = [
        x
        for x in relevant
        if x["trustTier"] == "official" and x["automaticEnforcement"]
    ]
    if any(
        x["category"] in ("sanctions", "government_seizure", "terrorist_financing")
        for x in official
    ) or any(x["current"] and x["frozen"] for x in issuer):
        return "known_risk_detected", "critical"
    strong = [
        x
        for x in relevant
        if x["trustTier"] in ("official", "reputable-public")
        and x["confidence"] in ("official", "reviewed", "confirmed")
        and x["category"] in ("official_stolen_funds_alert", "ransomware", "hack")
    ]
    if strong or any(
        x.get("officialDesignation") and x["direction"] == "outgoing" for x in exposure
    ):
        return "known_risk_detected", "high"
    if (
        relevant
        or exposure
        or any(
            x.get("state") == "disputed" and x["category"] not in NEUTRAL
            for x in direct
        )
    ):
        return "caution", "medium"
    if not required_current:
        return "insufficient_data", "unknown"
    return "no_known_risks", "low"


def check_outcomes(sources, direct, proofs):
    outcomes = []
    for source in sources:
        key = source["id"]
        matches = [
            m
            for m in direct
            if m["source"] == key and m["current"] and m["category"] not in NEUTRAL
        ]
        disputed = any(
            m["source"] == key
            and m.get("state") == "disputed"
            and m["category"] not in NEUTRAL
            for m in direct
        )
        if key.startswith("tether-"):
            evidence = [p for p in proofs if p["source"] == key and p["current"]]
            frozen = any(p["frozen"] for p in evidence)
            state = "match" if frozen else "clear" if evidence else "unavailable"
            summary = (
                "Current issuer freeze detected."
                if frozen
                else "No current issuer freeze in the verified contract state."
                if evidence
                else "Current contract state could not be verified."
            )
        else:
            state = (
                "match"
                if matches and any(m["trustTier"] == "official" for m in matches)
                else "review"
                if matches
                else "clear"
                if source["status"] == "current"
                else "unavailable"
            )
            summary = (
                "Direct listed-address evidence found."
                if matches
                else "No direct address match within this source's coverage."
                if state == "clear"
                else "Source is unavailable or stale."
            )
        if disputed and state != "match":
            state = "review"
            summary = "A disputed claim is retained for review; it is not an active designation."
        outcomes.append(
            {"id": key, "title": source["name"], "status": state, "summary": summary}
        )
    return outcomes


class IntelligenceService:
    def __init__(self, settings, adapters, issuer=None):
        self.settings = settings
        self.issuer = issuer or IssuerClient(settings, adapters)
        from app.aml.intelligence import GoPlusIntelligence

        self.labels = GoPlusIntelligence(settings)
        from app.aml.publicaml import PublicAMLIntelligence
        self.publicaml = PublicAMLIntelligence(settings)

    def require_enabled(self):
        if (
            not self.settings.aml_enabled
            or not self.settings.aml_intelligence_v2_enabled
        ):
            raise ServiceError(
                503,
                "aml_intelligence_unavailable",
                "Basic intelligence is awaiting source validation.",
            )

    def sources(self, session, network):
        now = utcnow()
        policies = ensure_sources(session, self.settings)
        rows = []
        for key, p in policies.items():
            if not p["enabled"] or (
                network not in p["networks"]
                and not (network in ("ethereum", "polygon") and "evm" in p["networks"])
            ):
                continue
            source = session.get(AMLSource, key)
            run = session.scalar(
                select(IngestionRun)
                .where(
                    IngestionRun.source_id == key,
                    IngestionRun.status.in_(["success", "partial"]),
                )
                .order_by(IngestionRun.finished_at.desc())
                .limit(1)
            )
            current = bool(
                source.status == "current"
                and source.expires_at
                and aware(source.expires_at) > now
                and (run is not None or p["parser"] == "tether")
            )
            rows.append(
                {
                    "id": key,
                    "name": source.name,
                    "reference": source.url,
                    "version": source.version,
                    "status": "partial"
                    if source.status == "partial"
                    and source.expires_at
                    and aware(source.expires_at) > now
                    and run
                    else "current"
                    if current
                    else "stale"
                    if source.verified_at
                    else "unavailable",
                    "lastUpdated": iso(source.verified_at),
                    "required": p.get("required", False),
                    "trustTier": p["trust_tier"],
                    "license": p["license"],
                    "expiresAt": iso(source.expires_at),
                }
            )
        return rows

    def matches(self, session, network, canonical, source_states):
        nets = [network] + (["evm"] if network in ("ethereum", "polygon") else [])
        rows = session.execute(
            select(Assertion, Address)
            .join(Address, Assertion.address_id == Address.id)
            .where(Address.network.in_(nets), Address.canonical == canonical)
        ).all()
        out = []
        now = utcnow()
        for a, addr in rows:
            current = (
                a.state == "active"
                and (not a.valid_until or aware(a.valid_until) > now)
                and source_states.get(a.source_id) in ("current", "partial")
            )
            out.append(
                {
                    "id": str(a.id),
                    "source": a.source_id,
                    "address": addr.display,
                    "network": addr.network,
                    "category": a.category,
                    "state": a.state,
                    "trustTier": a.trust_tier,
                    "automaticEnforcement": a.automatic_enforcement,
                    "confidence": a.confidence,
                    "current": current,
                    "firstSeen": iso(a.first_seen),
                    "lastSeen": iso(a.last_seen),
                    "validUntil": iso(a.valid_until),
                    "evidence": a.evidence,
                }
            )
        return out

    def exposure(self, session, identity, states, asset=None):
        spec = CHAINS.get(identity.network)
        if spec is None:
            return [], {
                "scope": "Shixpeer indexed history only",
                "depth": 1,
                "eventsAnalyzed": 0,
                "complete": False,
            }
        query = select(NormalizedTransaction).where(
            NormalizedTransaction.network_id == identity.network,
            NormalizedTransaction.status == "confirmed",
            NormalizedTransaction.success == True,
            or_(
                NormalizedTransaction.finalized == True,
                NormalizedTransaction.confirmation_count >= spec.finality_blocks,
            ),
            or_(
                NormalizedTransaction.from_address == identity.canonical,
                NormalizedTransaction.to_address == identity.canonical,
            ),
        )
        if asset:
            query = query.where(NormalizedTransaction.asset_id == asset)
        rows = session.scalars(
            query.order_by(
                NormalizedTransaction.block_timestamp.desc(), NormalizedTransaction.id
            ).limit(1001)
        ).all()
        coverage = {
            "scope": "Shixpeer indexed history only; not complete blockchain history",
            "depth": 1,
            "eventsAnalyzed": min(len(rows), 1000),
            "truncated": len(rows) > 1000,
            "complete": False,
        }
        grouped = {}
        for row in rows[:1000]:
            try:
                amount = int(row.amount)
            except (TypeError, ValueError):
                continue
            if amount <= 0:
                continue
            incoming = row.to_address == identity.canonical
            other = row.from_address if incoming else row.to_address
            hits = [
                m
                for m in self.matches(session, identity.network, other, states)
                if m["current"] and m["category"] not in NEUTRAL
            ]
            dedup = {(m["source"], m["category"]): m for m in hits}
            for hit in dedup.values():
                key = (other, hit["source"], hit["category"], row.asset_id, incoming)
                g = grouped.setdefault(
                    key,
                    {
                        "counterparty": other,
                        "source": hit["source"],
                        "category": hit["category"],
                        "officialDesignation": hit["trustTier"] == "official"
                        and hit["automaticEnforcement"]
                        and hit["category"]
                        in ("sanctions", "government_seizure", "terrorist_financing"),
                        "direction": "incoming" if incoming else "outgoing",
                        "asset": row.asset_id,
                        "rawAmount": "0",
                        "firstInteraction": iso(row.block_timestamp),
                        "lastInteraction": iso(row.block_timestamp),
                        "eventCount": 0,
                        "matchType": "direct_counterparty_exposure",
                        "depth": 1,
                        "indexedHistoryCoverage": coverage,
                        "evidence": hit["evidence"],
                        "address": identity.canonical,
                    },
                )
                g["eventCount"] += 1
                g["rawAmount"] = str(int(g["rawAmount"]) + amount)
                stamp = iso(row.block_timestamp)
                if stamp:
                    g["firstInteraction"] = min(g["firstInteraction"] or stamp, stamp)
                    g["lastInteraction"] = max(g["lastInteraction"] or stamp, stamp)
        return list(grouped.values()), coverage

    def check(
        self,
        session,
        owner,
        network,
        address,
        asset=None,
        transaction_id=None,
        key=None,
        persist=True,
    ):
        self.require_enabled()
        try:
            identity = normalize(network, address)
        except ValueError as e:
            raise ServiceError(422, "aml_address", str(e)) from None
        if network not in CHAINS:
            raise ServiceError(422, "aml_network", "Unsupported mainnet network.")
        if asset is not None and (
            not isinstance(asset, str)
            or not (
                CHAINS[network].asset(asset)
                or (network == "ethereum" and asset == "usdt")
            )
        ):
            raise ServiceError(422, "aml_asset", "Unsupported asset on this network.")
        if transaction_id and (
            len(transaction_id) > 128 or any(c.isspace() for c in transaction_id)
        ):
            raise ServiceError(
                422, "aml_transaction", "Invalid public transaction identifier."
            )
        key = key or str(uuid.uuid4())
        from app.aml.collectors import lock

        lock(session, "aml-intel-check:" + str(owner) + ":" + key)
        old = session.scalar(
            select(AMLCheck).where(
                AMLCheck.owner_id == owner, AMLCheck.idempotency_key == key
            )
        )
        request_hash = fingerprint(
            [network, identity.canonical, asset, transaction_id, POLICY]
        )
        if old and persist:
            report = session.get(AMLReport, old.report_id)
            if report is None or report.payload.get("requestHash") != request_hash:
                raise ServiceError(
                    409,
                    "aml_idempotency",
                    "Idempotency key belongs to another request.",
                )
            return {
                **report.payload["intelligence"],
                "reportId": str(report.id),
                "checkId": str(old.id),
            }
        ensure_sources(session, self.settings)
        addr = address_row(session, network, identity.canonical)
        proofs = []
        if network in ("tronMainnet", "ethereum") and asset in (None, "usdt"):
            latest = session.scalar(
                select(IssuerStatus)
                .where(
                    IssuerStatus.address_id == addr.id,
                    IssuerStatus.event == "ReconciledState",
                )
                .order_by(IssuerStatus.block_height.desc())
                .limit(1)
            )
            event_height = (
                session.scalar(
                    select(func.max(IssuerStatus.block_height)).where(
                        IssuerStatus.address_id == addr.id,
                        IssuerStatus.event != "ReconciledState",
                    )
                )
                or 0
            )
            current = bool(
                latest
                and latest.block_height >= event_height
                and (utcnow() - aware(latest.observed_at)).total_seconds() < 300
            )
            if not current:
                try:
                    reconcile(session, self.issuer, network, identity.canonical)
                except Exception:
                    pass
                latest = session.scalar(
                    select(IssuerStatus)
                    .where(
                        IssuerStatus.address_id == addr.id,
                        IssuerStatus.event == "ReconciledState",
                    )
                    .order_by(IssuerStatus.block_height.desc())
                    .limit(1)
                )
                current = bool(
                    latest
                    and latest.block_height >= event_height
                    and (utcnow() - aware(latest.observed_at)).total_seconds() < 300
                )
            if latest:
                proofs = [
                    {
                        "source": latest.source_id,
                        "address": identity.display,
                        "contract": latest.contract,
                        "frozen": latest.frozen,
                        "current": current,
                        "observedAt": iso(latest.observed_at),
                        "blockHeight": latest.block_height,
                        "evidence": latest.evidence,
                    }
                ]
        if self.settings.aml_publicaml_enabled:
            from .observations import publicaml_labels
            publicaml_labels(session, self.settings, self.publicaml, network, identity.canonical)
        if self.settings.aml_goplus_enabled and network == "tronMainnet":
            from .observations import public_labels

            public_labels(session, self.settings, self.labels, identity.canonical)
        sources = self.sources(session, network)
        if self.settings.aml_publicaml_enabled:
            from app.aml.models import AMLAddressIntelligence
            observation = session.scalar(select(AMLAddressIntelligence).where(AMLAddressIntelligence.source_id == "publicaml", AMLAddressIntelligence.network == network, AMLAddressIntelligence.address == identity.canonical))
            for source in sources:
                if source["id"] == "publicaml" and (observation is None or aware(observation.expires_at) <= utcnow() or observation.payload.get("availability") != "scored"):
                    source["status"] = "unavailable"
        states = {s["id"]: s["status"] for s in sources}
        direct = self.matches(session, network, identity.canonical, states)
        pending = [
            {
                "source": r.source_id,
                "address": identity.display,
                "category": "unreviewed_source_candidate",
                "evidence": r.candidate.get("evidence", {}),
                "reviewId": str(r.id),
            }
            for r in session.scalars(
                select(ManualReview).where(
                    ManualReview.status == "pending",
                    ManualReview.candidate["address"].as_string() == identity.canonical,
                    ManualReview.candidate["network"]
                    .as_string()
                    .in_(
                        [network]
                        + (["evm"] if network in ("ethereum", "polygon") else [])
                    ),
                )
            )
            if states.get(r.source_id) in ("current", "partial")
        ]

        exposure, history = self.exposure(session, identity, states, asset)
        required = [
            s
            for s in sources
            if s["required"]
            and not (s["id"].startswith("tether-") and asset not in (None, "usdt"))
        ]
        required_current = bool(required) and all(
            s["status"] == "current" for s in required
        )
        if (
            network in ("tronMainnet", "ethereum")
            and asset in (None, "usdt")
            and not any(p["current"] for p in proofs)
        ):
            required_current = False
        status, level = decide(direct, proofs, exposure, required_current)
        if pending and status not in ("known_risk_detected",):
            status, level = "caution", "medium"
        now = utcnow()
        vector = [(s["id"], s["version"], s["status"]) for s in sources]
        coverage = {
            "scope": "Authoritative lists, current issuer state and Shixpeer indexed history",
            "complete": False,
            "requiredSourcesCurrent": required_current,
            "sourcesChecked": sum(s["status"] == "current" for s in sources),
            "sourcesExpected": len(sources),
            "indexedHistory": history,
            "limitations": [
                "No full-chain tracing; exposure is at most one indexed counterparty hop.",
                "No match is not proof that an address is safe.",
                "Optional community/legacy data cannot establish a critical decision.",
            ],
        }
        result = {
            "status": status,
            "riskLevel": level,
            "coverage": coverage,
            "directMatches": direct,
            "pendingReviewMatches": pending,
            "issuerStatus": proofs,
            "exposure": exposure,
            "checkedSources": [s for s in sources if s["status"] == "current"],
            "staleSources": [s for s in sources if s["status"] != "current"],
            "updatedAt": iso(now),
            "policyVersion": POLICY,
            "network": network,
            "address": identity.display,
            "asset": asset,
            "transactionId": transaction_id,
        }
        # Indexed transaction context is explicit; an arbitrary public ID never becomes an on-chain fact.
        if transaction_id:
            tx = session.scalar(
                select(NormalizedTransaction)
                .where(
                    NormalizedTransaction.network_id == network,
                    NormalizedTransaction.tx_id == transaction_id,
                    or_(
                        NormalizedTransaction.from_address == identity.canonical,
                        NormalizedTransaction.to_address == identity.canonical,
                    ),
                )
                .limit(1)
            )
            result["transactionVerified"] = bool(
                tx
                and tx.status == "confirmed"
                and tx.success is True
                and (
                    tx.finalized
                    or tx.confirmation_count >= CHAINS[network].finality_blocks
                )
            )
        cache = fingerprint(
            [
                POLICY,
                fingerprint(load(self.settings)),
                request_hash,
                vector,
                direct,
                pending,
                proofs,
                exposure,
                history,
            ]
        )
        lock(session, "aml-intel-report:" + cache)
        report = session.scalar(
            select(AMLReport).where(
                AMLReport.cache_key == cache, AMLReport.expires_at > now
            )
        )
        if report is None:
            # Reuse immutable report/account-scoped access infrastructure and existing iOS DTOs.
            basic = {
                "riskLevel": level,
                "riskScore": None,
                "methodology": POLICY,
                "scoreExplanation": "No cleanliness probability is calculated.",
                "indicators": [
                    {
                        "address": m["address"],
                        "category": m["category"],
                        "source": m["source"],
                        "matchType": "direct" if m["current"] else "disputed",
                        "confidence": m["confidence"] if m["current"] else "unverified",
                        "evidence": m["evidence"],
                    }
                    for m in direct
                    if (m["current"] or m.get("state") == "disputed")
                    and m["category"] not in NEUTRAL
                ],
                "sources": sources,
                "coverage": {**coverage, "summary": coverage["scope"]},
                "limitations": coverage["limitations"],
                "relationshipCountAnalyzed": history["eventsAnalyzed"],
                "summary": status.replace("_", " ").capitalize(),
                "checks": check_outcomes(sources, direct, proofs),
                "analyzedAddresses": [identity.canonical],
                "exposure": exposure,
            }
            for candidate in pending:
                basic["indicators"].append(
                    {
                        "address": candidate["address"],
                        "category": candidate["category"],
                        "source": candidate["source"],
                        "matchType": "candidate",
                        "confidence": "unverified",
                        "evidence": candidate["evidence"],
                    }
                )
                for outcome in basic["checks"]:
                    if (
                        outcome["id"] == candidate["source"]
                        and outcome["status"] != "match"
                    ):
                        outcome.update(
                            status="review",
                            summary="Unreviewed address candidate; no designation is inferred before validation.",
                        )
            report = AMLReport(
                cache_key=cache,
                network=network,
                target_type="address",
                target=identity.canonical,
                mode="basic",
                created_at=now,
                expires_at=now + timedelta(minutes=5),
                payload={
                    **result,
                    "requestHash": request_hash,
                    "intelligence": result,
                    "basic": basic,
                    "assessment": {
                        "riskLevel": level,
                        "explanation": status.replace("_", " "),
                    },
                },
            )
            session.add(report)
            session.flush()
        if not persist:
            return {
                **report.payload["intelligence"],
                "reportId": str(report.id),
                "_basic": report.payload["basic"],
            }
        check = AMLCheck(
            owner_id=owner,
            idempotency_key=key,
            network=network,
            target_type="address",
            target=identity.canonical,
            mode="basic",
            status="complete",
            report_id=report.id,
            created_at=now,
            price_units=0,
            payment_status="free",
            pricing={},
        )
        session.add(check)
        session.flush()
        session.commit()
        return {
            **report.payload["intelligence"],
            "reportId": str(report.id),
            "checkId": str(check.id),
        }
