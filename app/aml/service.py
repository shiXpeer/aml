from __future__ import annotations
import uuid
from datetime import timedelta, datetime
from sqlalchemy import select, or_
from app.aml.models import (
    AMLAddressIntelligence,
    AMLCheck,
    AMLCreditBalance,
    AMLIndicator,
    AMLPackage,
    AMLPaymentIntent,
    AMLRelationship,
    AMLReport,
    AMLSyncState,
    AMLSource,
)
from app.aml.domain import AMLRiskEngine, target, aware, fingerprint
from app.aml.collectors import sources, tether_status, lock
from app.aml.providers import AMLProviderRegistry, ProviderUnavailable
from app.services import ServiceError
from app.timeutil import utcnow, iso
from app.aml.presentation import enrich as enrich_report


class AMLService:
    def __init__(self, settings, adapters, providers=None, limiter=None, *, public=False, indexed_relationships=False):
        self.public = public
        self.indexed_relationships = indexed_relationships or not public
        self.settings = settings
        self.adapters = adapters
        self.providers = providers or AMLProviderRegistry(settings)
        from app.aml.intelligence import GoPlusIntelligence

        self.intelligence = GoPlusIntelligence(settings, limiter=limiter)
        from app.aml.publicaml import PublicAMLIntelligence
        self.publicaml = PublicAMLIntelligence(settings, limiter=limiter)
        from app.aml.bewary import BewaryIntelligence
        self.bewary = BewaryIntelligence(settings)
        from app.aml.eagle_virtual import EagleVirtual
        self.eagle_virtual = EagleVirtual(settings, public=self.public)
        from app.aml.achivx import ACHIVX
        self.achivx = ACHIVX(settings)
        from app.aml.issuers import IssuerReader
        self.issuers = IssuerReader(settings, adapters)

    def health(self, session):
        if not self.settings.aml_enabled:
            return {"enabled": False}
        now = utcnow()
        heartbeat = session.get(AMLSyncState, "worker")
        rows = []
        for key, enabled, seconds in [
            ("ofac-sdn", self.settings.aml_ofac_enabled, 21600),
            ("uk-sanctions", self.settings.aml_uk_enabled, 21600),
            ("goplus", self.settings.aml_goplus_enabled, 60),
            ("france_dg_tresor", self.settings.aml_france_enabled, 21600),
            ("switzerland_seco", self.settings.aml_switzerland_seco_enabled, 86400),
            ("relationships", True, 60),
        ]:
            state = session.get(AMLSyncState, key)
            source = session.get(AMLSource, key)
            rows.append(
                {
                    "id": key,
                    "enabled": enabled,
                    "intervalSeconds": seconds,
                    "lastCheckedAt": iso(state.checked_at) if state else None,
                    "lastSuccessAt": iso(state.last_success) if state else None,
                    "error": state.error if state else None,
                    "datasetVersion": source.version if source else None,
                    "expiresAt": iso(source.expires_at) if source else None,
                }
            )
        from app.aml.achivx import KEY as achivx_key
        state = session.get(AMLSyncState, achivx_key)
        rows.append({"id": achivx_key, "enabled": self.settings.aml_achivx_enabled, "updateMode": "on_demand", "lastCheckedAt": iso(state.checked_at) if state else None, "lastSuccessAt": iso(state.last_success) if state else None, "error": state.error if state else None})
        from app.aml import wallet_attribution as wa
        if self.settings.aml_wallet_attribution_enabled:
            for network in wa.NETWORK_FILES:
                rows.append({"id": wa.state_key(network), **wa.snapshot_info(session, network), "enabled": True, "intervalSeconds": 86400})
        from app.aml.bulk_feeds import POLICIES, enabled as feed_enabled, info as feed_info
        for key, policy in POLICIES.items():
            if not feed_enabled(self.settings, key): continue
            job = session.get(AMLSyncState, key + ":job")
            for network in policy["networks"]:
                rows.append({**feed_info(session, key, network), "enabled": True, "intervalSeconds": policy["seconds"], "jobError": job.error if job else None})
        queue = session.get(AMLSyncState, "doj_cases:discovery")
        if queue:
            rows.append({"id": "doj_cases:discovery", "lastCheckedAt": iso(queue.checked_at), "error": queue.error, "pendingReviewCount": len((queue.cursor or {}).get("candidates", []))})
        return {
            "enabled": True,
            "workerAlive": bool(
                heartbeat
                and heartbeat.checked_at
                and (now - aware(heartbeat.checked_at)).total_seconds() < 180
            ),
            "workerLastSuccessAt": iso(heartbeat.last_success) if heartbeat else None,
            "workerError": heartbeat.error if heartbeat else None,
            "sources": rows,
        }

    def require_enabled(self):
        if not self.settings.aml_enabled:
            raise ServiceError(
                503, "aml_unavailable", "AML screening is not available yet."
            )

    def paid_reason(self):
        s = self.settings
        if not (
            s.aml_paid_enabled
            and s.aml_provider_license_approved
            and s.aml_payment_policy_approved
        ):
            return "Professional checks are not available for purchase yet."
        if not s.aml_getblock_api_key:
            return "Professional screening is temporarily unavailable."
        from app.addresses import normalize_tron

        if not normalize_tron(s.aml_payment_address):
            return "Professional check payments are unavailable."
        try:
            self.providers.get("getblock").pricing()
        except (ProviderUnavailable, ServiceError):
            return "Current pricing is unavailable."
        return None

    def cached_external(self, session, owner, network, kind, value):
        if not self.settings.aml_provider_license_approved:
            return None
        rows = session.scalars(
            select(AMLReport)
            .join(AMLCheck, AMLCheck.report_id == AMLReport.id)
            .where(
                AMLCheck.owner_id == owner,
                AMLCheck.network == network,
                AMLCheck.target_type == kind,
                AMLCheck.target == value,
                AMLCheck.status == "complete",
                AMLCheck.mode.in_(["external", "combined"]),
            )
            .order_by(AMLReport.created_at.desc())
            .limit(20)
        ).all()
        for report in rows:
            external = report.payload.get("external")
            if (
                external
                and aware(datetime.fromisoformat(external["checkedAt"]))
                + timedelta(hours=24)
                > utcnow()
            ):
                return report
        return None

    def reuse_external(self, session, owner, network, kind, value, mode, key):
        self.require_enabled()
        canonical = target(network, kind, value)
        if mode not in ("external", "combined"):
            return None
        lock(session, "aml-request:" + str(owner) + ":" + key)
        existing = session.scalar(
            select(AMLCheck).where(
                AMLCheck.owner_id == owner, AMLCheck.idempotency_key == key
            )
        )
        if existing:
            if (
                existing.network,
                existing.target_type,
                existing.target,
                existing.mode,
            ) != (network, kind, canonical, mode):
                raise ServiceError(
                    409, "aml_key_reused", "Request key is already used."
                )
            return self.check_json(session, existing)
        source = self.cached_external(session, owner, network, kind, canonical)
        if source is None:
            return None
        external = source.payload["external"]
        now = utcnow()
        basic = (
            self.basic_payload(session, network, kind, canonical)[0]
            if mode == "combined"
            else None
        )
        level = (
            basic["riskLevel"]
            if basic and basic["riskLevel"] in ("high", "critical")
            else "high"
            if external["originalBand"] == "very high"
            else external["originalBand"]
        )
        report = AMLReport(
            cache_key=fingerprint(
                [
                    network,
                    kind,
                    canonical,
                    mode,
                    str(owner),
                    key,
                    str(source.id),
                    "licensed-reuse",
                ]
            ),
            network=network,
            target_type=kind,
            target=canonical,
            mode=mode,
            created_at=now,
            expires_at=min(
                now + timedelta(minutes=5 if basic else 1440),
                aware(datetime.fromisoformat(external["checkedAt"]))
                + timedelta(hours=24),
            ),
            payload={
                "basic": basic,
                "external": external,
                "externalSourceReportId": str(source.id),
                "assessment": {
                    "riskLevel": level,
                    "explanation": "The owned professional report is reused without another provider request or charge. Basic is freshly evaluated for Combined; scores remain independent.",
                },
            },
        )
        session.add(report)
        session.flush()
        check = AMLCheck(
            owner_id=owner,
            idempotency_key=key,
            network=network,
            target_type=kind,
            target=canonical,
            mode=mode,
            status="complete",
            report_id=report.id,
            created_at=now,
            price_units=0,
            payment_status="reused",
            provider="getblock",
            pricing={
                "billing": "licensed_report_reuse",
                "sourceReportId": str(source.id),
            },
        )
        session.add(check)
        session.commit()
        return self.check_json(session, check)

    def catalog(self, session, owner, network, kind, value):
        self.require_enabled()
        canonical = target(network, kind, value)
        reason = self.paid_reason()
        price = None
        if reason is None:
            price = self.providers.get("getblock").pricing()
        balance = session.get(AMLCreditBalance, owner)
        # Current reports are explicitly offered without another charge.
        cached = session.scalars(
            select(AMLCheck)
            .where(
                AMLCheck.owner_id == owner,
                AMLCheck.network == network,
                AMLCheck.target_type == kind,
                AMLCheck.target == canonical,
                AMLCheck.status == "complete",
            )
            .order_by(AMLCheck.created_at.desc())
            .limit(10)
        ).all()
        reusable = self.cached_external(session, owner, network, kind, canonical)
        options = []
        for mode, title, description in [
            ("basic", "Basic Check", "Shixpeer risk intelligence"),
            ("external", "Advanced Check", "Professional AML analysis"),
            ("combined", "Combined Check", "Shixpeer + professional analysis"),
        ]:
            previous = (
                next(
                    (
                        c
                        for c in cached
                        if c.mode == mode
                        and c.report_id
                        and aware(session.get(AMLReport, c.report_id).expires_at)
                        > utcnow()
                    ),
                    None,
                )
                if mode != "basic"
                else None
            )
            options.append(
                {
                    "mode": mode,
                    "title": title,
                    "description": description,
                    "available": mode == "basic"
                    or reason is None
                    or reusable is not None,
                    "priceUnits": "0"
                    if mode == "basic"
                    else (str(price["userUnits"]) if price else None),
                    "reason": None if mode == "basic" else reason,
                    "existingReportId": str(previous.report_id) if previous else None,
                    "reuseSourceReportId": str(reusable.id)
                    if reusable and mode != "basic" and previous is None
                    else None,
                }
            )
        return {
            "network": network,
            "targetType": kind,
            "target": canonical,
            "options": options,
            "credits": balance.available if balance else 0,
            "paymentAddress": self.settings.aml_payment_address
            if reason is None
            else None,
            "packages": self.packages(session, price)
            if price and reason is None
            else [],
        }

    def packages(self, session, single):
        from app.aml.domain import user_price
        from decimal import Decimal

        results = []
        for package in session.scalars(
            select(AMLPackage).where(AMLPackage.active == True)
        ):
            if (
                package.provider_units_available < package.quantity
                or aware(package.verified_until) <= utcnow()
            ):
                continue
            cost = user_price(
                package.provider_cost_usd, package.rate_usdt_per_usd, package.quantity
            )
            baseline = single["userUnits"] * package.quantity
            if cost >= baseline:
                continue
            results.append(
                {
                    "id": str(package.id),
                    "name": package.name,
                    "quantity": package.quantity,
                    "priceUnits": str(cost),
                    "perCheckUnits": str(
                        (cost + package.quantity - 1) // package.quantity
                    ),
                    "savingsPercent": str(
                        ((Decimal(baseline - cost) / baseline) * 100).quantize(
                            Decimal(".01")
                        )
                    ),
                }
            )
        return sorted(results, key=lambda p: p["quantity"])

    def basic_payload(self, session, network, kind, value, *, publicaml_requested=False, progress=None, live_issuer=False):
        if network != "tronMainnet":
            from app.aml.multichain import screen
            return screen(session, self, network, kind, value, requested=publicaml_requested, progress=progress)
        sources(session)
        addresses = [value] if kind == "address" else []
        edges = []
        transaction = None
        if kind == "transaction":
            from app.aml.transactions import resolve

            transaction = resolve(self.adapters[network], value)
            addresses = transaction["addresses"]
            if transaction["status"] == "confirmed":
                for transfer in transaction["transfers"]:
                    if (
                        not transfer["recognizedAsset"]
                        or int(transfer["rawAmount"]) <= 0
                    ):
                        continue
                    lock(
                        session, "aml-edge:" + value + ":" + str(transfer["eventIndex"])
                    )
                    previous = session.scalar(
                        select(AMLRelationship.id).where(
                            AMLRelationship.network == network,
                            AMLRelationship.tx_id == value,
                            AMLRelationship.event_index == transfer["eventIndex"],
                        )
                    )
                    if previous is None:
                        session.add(
                            AMLRelationship(
                                network=network,
                                tx_id=value,
                                event_index=transfer["eventIndex"],
                                sender=transfer["sender"],
                                recipient=transfer["recipient"],
                                verified_at=utcnow(),
                                evidence={
                                    "blockHeight": transaction["blockHeight"],
                                    "asset": transfer["asset"],
                                    "amount": transfer["rawAmount"],
                                    "reference": value,
                                    "proof": "solidified-receipt",
                                },
                            )
                        )
                session.flush()
            elif transaction["status"] == "unavailable":
                matches = session.scalars(
                    select(AMLRelationship)
                    .where(
                        AMLRelationship.network == network,
                        AMLRelationship.tx_id == value,
                    )
                    .order_by(AMLRelationship.event_index)
                    .limit(500)
                ).all()
                addresses = list(
                    dict.fromkeys(v for e in matches for v in (e.sender, e.recipient))
                )[:20]
                if addresses:
                    transaction = {
                        **transaction,
                        "status": "indexed",
                        "addresses": addresses,
                        "detail": "Using previously confirmed indexed counterparties; current solidified-node verification is unavailable.",
                    }
        if progress: progress.start("usdt-restrictions")
        observations = {}
        for address in sorted(addresses[:20]):
            observations[address] = tether_status(
                session, address, self.adapters[network], cached_only=not (live_issuer or publicaml_requested)
            )
        if progress: progress.ready("usdt-restrictions")
        from app.aml.supplemental import bulk_enabled
        if progress: progress.start("sanctions")
        all_sources = session.scalars(select(AMLSource)).all()
        now = utcnow()
        source_info = [
            {
                "id": s.id,
                "name": s.name,
                "reference": s.url,
                "version": s.version,
                "lastUpdated": iso(s.verified_at),
                "status": "current"
                if s.status == "current" and s.expires_at and aware(s.expires_at) > now
                else "unavailable"
                if s.verified_at is None
                else "stale",
            }
            for s in all_sources
            if (s.id in ("ofac-sdn", "uk-sanctions", "france_dg_tresor") or (s.id == "shixpeer" and not self.public) or bulk_enabled(self.settings, s.id))
            and (s.id != "ofac-sdn" or not self.public or self.settings.aml_ofac_enabled)
            and (s.id != "uk-sanctions" or self.settings.aml_uk_enabled)
            and (s.id != "france_dg_tresor" or self.settings.aml_france_enabled)
        ]
        from app.aml.wallet_attribution import snapshot_current
        for source in source_info:
            if source["id"] == "wallet_attribution":
                from app.aml.wallet_attribution import snapshot_info
                source.update(snapshot_info(session, network))
        current_proofs = [
            p for p in observations.values() if p and aware(p.expires_at) > now
        ]
        source_info.append(
            {
                "id": "tether-tron",
                "name": "Tether USDT restriction state",
                "reference": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
                "version": fingerprint(
                    [
                        (a, p.payload if p else None, iso(p.verified_at) if p else None)
                        for a, p in observations.items()
                    ]
                ),
                "status": "current"
                if addresses and len(current_proofs) == len(addresses)
                else "unavailable",
                "lastUpdated": iso(
                    max((p.verified_at for p in current_proofs), default=None)
                ),
            }
        )
        intelligence = {}
        if self.settings.aml_goplus_enabled:
            if progress: progress.start("security-intelligence")
            for address in sorted(addresses[:2]):
                intelligence[address] = self.intelligence.get(session, address, requested=publicaml_requested)
            current = [
                p for p in intelligence.values() if p and aware(p.expires_at) > now
            ]
            source_info.append(
                {
                    "id": "goplus",
                    "name": "GoPlus Security",
                    "reference": "https://docs.gopluslabs.io/reference/addresscontractusingget_1",
                    "version": fingerprint(
                        [
                            (
                                a,
                                p.payload if p else None,
                                iso(p.verified_at) if p else None,
                            )
                            for a, p in intelligence.items()
                        ]
                    ),
                    "status": "current"
                    if addresses and len(current) == len(addresses)
                    else "unavailable",
                    "lastUpdated": iso(
                        max((p.verified_at for p in current), default=None)
                    ),
                }
            )
        if progress and self.settings.aml_goplus_enabled: progress.ready("security-intelligence")
        indicators = []
        if progress and hasattr(progress, "bind_findings"):
            progress.bind_findings(network, indicators, relationships=edges)
        entity = None
        fresh_sources = {s["id"] for s in source_info if s["status"] == "current"}
        admitted = {s["id"] for s in source_info}
        for address in addresses:
            for row in session.scalars(
                select(AMLIndicator).where(
                    AMLIndicator.network == network,
                    AMLIndicator.address == address,
                    AMLIndicator.active == True,
                )
            ):
                from app.aml.bulk_feeds import POLICIES as evidence_feeds
                if row.source_id in evidence_feeds:
                    continue  # Appended once with network freshness and historical-state semantics.
                if self.public and row.source_id not in admitted:
                    continue
                if row.source_id == "wallet_attribution" and (not bulk_enabled(self.settings, row.source_id) or not row.evidence.get("riskSignal")):
                    continue
                indicators.append(
                    {
                        "address": address,
                        "category": row.category,
                        "source": row.source_id,
                        "verified": row.verified,
                        "fresh": row.source_id in fresh_sources,
                        "evidence": row.evidence,
                        "lastUpdated": iso(row.last_verified),
                    }
                )
            proof = observations.get(address)
            if proof and proof.payload.get("blacklisted") is True:
                indicators.append(
                    {
                        "address": address,
                        "category": "tether_blacklist",
                        "source": "tether-tron",
                        "verified": True,
                        "fresh": aware(proof.expires_at) > now,
                        "evidence": proof.payload,
                        "lastUpdated": iso(proof.verified_at),
                    }
                )
            attribution = None if self.public else session.scalar(
                select(AMLAddressIntelligence).where(
                    AMLAddressIntelligence.network == network,
                    AMLAddressIntelligence.address == address,
                    AMLAddressIntelligence.source_id == "shixpeer",
                )
            )
            if (
                kind == "address"
                and attribution
                and attribution.entity
                and aware(attribution.expires_at) > now
            ):
                entity = {
                    "name": attribution.entity,
                    "verified": attribution.payload.get("verified") is True,
                    "source": "shixpeer",
                    "lastUpdated": iso(attribution.verified_at),
                }
        for address, observation in intelligence.items():
            if observation and observation.payload.get("flags"):
                indicators.append(
                    {
                        "address": address,
                        "category": "reported_security_flags",
                        "source": "goplus",
                        "verified": False,
                        "fresh": aware(observation.expires_at) > now,
                        "evidence": observation.payload,
                        "lastUpdated": iso(observation.verified_at),
                    }
                )
        if progress: progress.start("relationships")
        related = (
            session.scalars(
                select(AMLRelationship)
                .where(
                    AMLRelationship.network == network,
                    or_(
                        AMLRelationship.sender.in_(addresses),
                        AMLRelationship.recipient.in_(addresses),
                    ),
                )
                .order_by(AMLRelationship.verified_at.desc())
                .limit(100)
            ).all()
            if addresses and self.indexed_relationships
            else []
        )
        for edge in related:
            other = edge.recipient if edge.sender in addresses else edge.sender
            risky = session.scalar(
                select(AMLIndicator).where(
                    AMLIndicator.network == network,
                    AMLIndicator.address == other,
                    AMLIndicator.active == True,
                    AMLIndicator.verified == True,
                    AMLIndicator.category.in_(["sanctions", "scam", "fraud"]),
                )
            )
            if risky and risky.source_id in fresh_sources:
                edges.append(
                    {
                        "category": "risk_relationship",
                        "address": other,
                        "source": risky.source_id,
                        "txId": edge.tx_id,
                        "evidence": edge.evidence,
                        "lastUpdated": iso(edge.verified_at),
                    }
                )
        if progress:
            for identity in ("sanctions", "uk-sanctions", "france_dg_tresor", "relationships"):
                progress.ready(identity)
        publicaml_checks = []
        if self.settings.aml_publicaml_enabled:
            if progress: progress.start("publicaml")
            from app.aml.publicaml import enrich_basic
            publicaml_checks = enrich_basic(session, self.publicaml, network, addresses, source_info, indicators, allow_network=publicaml_requested)
        if progress:
            for c in publicaml_checks: progress.outcome(c)
        from app.aml.supplemental import checks as supplemental_checks
        publicaml_checks += supplemental_checks(session, self, network, addresses, source_info, indicators, requested=publicaml_requested, progress=progress)
        result = AMLRiskEngine().analyze(indicators, source_info, edges, entity)
        checks = publicaml_checks
        if self.settings.aml_france_enabled:
            fr = next((s for s in source_info if s["id"] == "france_dg_tresor"), {})
            matched = any(i["source"] == "france_dg_tresor" and i.get("fresh") for i in indicators)
            checks.append({"id": "france_dg_tresor", "title": "France DG Trésor sanctions", "status": "match" if matched else "clear" if addresses and fr.get("status") == "current" else "unavailable",
                "summary": "Exact official crypto identifier found." if matched else "No exact TRON identifier in the published crypto fields; the register is not exhaustive." if fr.get("status") == "current" else "Official publication is unavailable or stale."})
        ofac_status = next(
            (s["status"] for s in source_info if s["id"] == "ofac-sdn"), "unavailable"
        )
        sanctions = [
            i
            for i in indicators
            if i["source"] == "ofac-sdn" and i.get("verified") and i.get("fresh")
        ]
        checks.append(
            {
                "id": "sanctions",
                "title": "OFAC sanctions",
                "status": "match"
                if sanctions
                else "clear"
                if addresses and ofac_status == "current"
                else "unavailable",
                "summary": f"{len(sanctions)} exact listed-address match(es)"
                if sanctions
                else f"No exact match for {len(addresses)} screened address(es)"
                if addresses and ofac_status == "current"
                else "No current address screening result available.",
            }
        )
        restricted = [
            a
            for a, p in observations.items()
            if p and aware(p.expires_at) > now and p.payload.get("blacklisted") is True
        ]
        checks.append(
            {
                "id": "usdt-restrictions",
                "title": "USDT restrictions",
                "status": "match"
                if restricted
                else "clear"
                if addresses and len(current_proofs) == len(addresses)
                else "unavailable",
                "summary": f"{len(restricted)} address(es) restricted by the official USDT contract"
                if restricted
                else f"No current USDT restriction on {len(current_proofs)} screened address(es)"
                if addresses and len(current_proofs) == len(addresses)
                else f"Current restriction state available for {len(current_proofs)} of {len(addresses)} address(es).",
            }
        )
        checks.append(
            {
                "id": "relationships",
                "title": "Indexed relationships",
                "status": "match" if edges else "clear",
                "summary": f"{len(edges)} confirmed link(s) to reviewed risky addresses"
                if edges
                else f"No reviewed risky-address link among {len(related)} indexed transfer(s)"
                if related
                else "No matching links in available indexed history; full-chain tracing was not performed.",
            }
        )
        if self.settings.aml_uk_enabled:
            uk_status = next(
                (s["status"] for s in source_info if s["id"] == "uk-sanctions"),
                "unavailable",
            )
            matches = [
                i
                for i in indicators
                if i["source"] == "uk-sanctions"
                and i.get("verified")
                and i.get("fresh")
            ]
            checks.append(
                {
                    "id": "uk-sanctions",
                    "title": "UK sanctions",
                    "status": "match"
                    if matches
                    else "clear"
                    if addresses and uk_status == "current"
                    else "unavailable",
                    "summary": f"{len(matches)} exact listed-address matches"
                    if matches
                    else "No exact match in the current UK cryptoasset designations"
                    if addresses and uk_status == "current"
                    else "Current UK address screening is unavailable.",
                }
            )
        if self.settings.aml_goplus_enabled:
            current = [
                p for p in intelligence.values() if p and aware(p.expires_at) > now
            ]
            flagged = sum(bool(p.payload.get("flags")) for p in current)
            flag_names = sorted(
                {
                    flag.replace("_", " ")
                    for p in current
                    for flag in p.payload.get("flags", [])
                }
            )
            checks.append(
                {
                    "id": "security-intelligence",
                    "title": "Scam and phishing reports",
                    "status": "review"
                    if flagged
                    else "clear"
                    if addresses and len(current) == len(addresses)
                    else "unavailable",
                    "summary": f"GoPlus reports {', '.join(flag_names)} for {flagged} address(es). Independent review is needed."
                    if flagged
                    else "No malicious labels returned by GoPlus; provider coverage is limited."
                    if addresses and len(current) == len(addresses)
                    else "External security-label data is temporarily unavailable.",
                }
            )
        if transaction and transaction["status"] == "confirmed":
            unrecognized = sum(
                not t["recognizedAsset"] for t in transaction["transfers"]
            )
            zeros = sum(int(t["rawAmount"]) == 0 for t in transaction["transfers"])
            checks.append(
                {
                    "id": "token-authenticity",
                    "title": "Token authenticity",
                    "status": "review"
                    if unrecognized
                    else "clear"
                    if transaction["transfers"]
                    else "unavailable",
                    "summary": "Contains token events outside verified TRX/USDT; token names do not prove authenticity."
                    if unrecognized
                    else "Transfer uses native TRX or the official USDT contract."
                    if transaction["transfers"]
                    else "No recognized transfer event was found.",
                }
            )
            if zeros:
                checks.append(
                    {
                        "id": "zero-value",
                        "title": "Zero-value activity",
                        "status": "review",
                        "summary": "Zero-value transfers detected. These can be address-poisoning noise and do not establish funds exposure.",
                    }
                )
        source_ids = {"sanctions": ["ofac-sdn"], "security-intelligence": ["goplus"], "usdt-restrictions": ["tether-tron"]}
        for c in checks: c.setdefault("sourceIds", source_ids.get(c["id"], [c["id"]]))
        if progress:
            for c in checks: progress.outcome(c)
        result["checks"] = checks
        result["analyzedAddresses"] = addresses
        if transaction:
            result["transaction"] = transaction
            result["limitations"].append(
                "Unrecognized token events do not establish official USDT payments or verified financial relationships. Transaction screening is bounded to 500 receipt events and 20 indexed endpoints."
            )
            if not addresses:
                result["limitations"].append(
                    "No transaction counterparties could be resolved; sanctions and restriction screening could not be completed."
                )
        completed = sum(c["status"] in ("match", "clear") for c in checks)
        result["summary"] = (
            "Known indicators found; review the evidence below."
            if indicators or edges
            else f"{completed} check(s) completed for {len(addresses)} address(es). No listed indicators found within this limited coverage."
            if completed
            else "Insufficient transaction/address data to complete screening. Try again when the data source is available."
        )
        if publicaml_requested and kind == "address":
            from app.aml.chain_shares import collect as collect_chain_shares
            from app.aml.chain_share_api import observations
            for data,address in observations({'basic':result,'target':value,'network':network}):
                flow=collect_chain_shares(session,self,network,address,data)
                if flow:data['fundFlow']=flow
        result["relationshipCountAnalyzed"] = len(related)
        version = fingerprint(
            {
                "result": result,
                "sources": source_info,
                "indicators": indicators,
                "relationships": [(e.tx_id, e.event_index) for e in related],
                "engine": AMLRiskEngine.version,
            }
        )
        return result, version

    def basic(self, session, owner, network, kind, value, key, *, progress=None):
        self.require_enabled()
        canonical = target(network, kind, value)
        if progress:
            progress.value.update(status="running", label="Resolving transaction" if kind == "transaction" else "Preparing address screening")
            progress.save()
        lock(session, "aml-request:" + str(owner) + ":" + key)
        existing = session.scalar(
            select(AMLCheck).where(
                AMLCheck.owner_id == owner, AMLCheck.idempotency_key == key
            )
        )
        if existing:
            if (
                existing.network,
                existing.target_type,
                existing.target,
                existing.mode,
            ) != (network, kind, canonical, "basic"):
                raise ServiceError(
                    409, "aml_key_reused", "Request key is already used."
                )
            return self.check_json(session, existing)
        payload, version = self.basic_payload(session, network, kind, canonical, publicaml_requested=True, progress=progress)
        now = utcnow()
        cache_key = fingerprint(
            [network, kind, canonical, "basic", version, int(now.timestamp()) // 300]
        )
        lock(session, "aml-report:" + cache_key)
        report = session.scalar(
            select(AMLReport).where(AMLReport.cache_key == cache_key)
        )
        now = utcnow()
        if report is None:
            report = AMLReport(
                cache_key=cache_key,
                network=network,
                target_type=kind,
                target=canonical,
                mode="basic",
                created_at=now,
                expires_at=now + timedelta(minutes=5),
                payload={
                    "basic": payload,
                    "external": None,
                    "assessment": {
                        "riskLevel": payload["riskLevel"],
                        "explanation": "Basic exact-evidence policy only.",
                    },
                },
            )
            session.add(report)
            session.flush()
        check = AMLCheck(
            owner_id=owner,
            idempotency_key=key,
            network=network,
            target_type=kind,
            target=canonical,
            mode="basic",
            status="complete",
            report_id=report.id,
            created_at=now,
            price_units=0,
            payment_status="free",
            pricing={},
        )
        session.add(check)
        session.commit()
        from app.aml.source_retry import ensure
        ensure(session, report)
        return self.check_json(session, check)

    def history(self, session, owner, network=None, kind=None, value=None, cursor=None):
        query = select(AMLCheck).where(AMLCheck.owner_id == owner)
        if value is not None:
            canonical = target(network, kind, value)
            query = query.where(
                AMLCheck.network == network,
                AMLCheck.target_type == kind,
                AMLCheck.target == canonical,
            )
        if cursor:
            try:
                import base64, json
                from datetime import datetime

                decoded = json.loads(
                    base64.urlsafe_b64decode(cursor + "=" * ((-len(cursor)) % 4))
                )
                stamp = aware(datetime.fromisoformat(decoded["at"]))
                identity = uuid.UUID(decoded["id"])
                query = query.where(
                    or_(
                        AMLCheck.created_at < stamp,
                        (AMLCheck.created_at == stamp) & (AMLCheck.id < identity),
                    )
                )
            except Exception as error:
                raise ServiceError(
                    422, "aml_cursor", "History cursor is invalid."
                ) from error
        rows = session.scalars(
            query.order_by(AMLCheck.created_at.desc(), AMLCheck.id.desc()).limit(50)
        ).all()
        pending = session.scalars(
            select(AMLPaymentIntent)
            .where(
                AMLPaymentIntent.owner_id == owner,
                AMLPaymentIntent.status == "authorized",
            )
            .order_by(AMLPaymentIntent.created_at.desc())
            .limit(50)
        ).all()
        if value is not None:
            pending = [
                p
                for p in pending
                if p.pricing.get("request", {}).get("target") == canonical
                and p.network == network
                and p.pricing.get("request", {}).get("targetType") == kind
            ]
        from app.aml.payments import AMLPaymentService

        import base64, json

        next_cursor = (
            base64.urlsafe_b64encode(
                json.dumps(
                    {"at": iso(rows[-1].created_at), "id": str(rows[-1].id)}
                ).encode()
            )
            .decode()
            .rstrip("=")
            if len(rows) == 50
            else None
        )
        return {
            "nextCursor": next_cursor,
            "checks": [self.check_json(session, row) for row in rows],
            "payments": [AMLPaymentService(self).json(row) for row in pending],
        }

    def live_report_payload(self, session, payload, network=None, target=None):
        from app.aml.branches import refresh_report
        from app.aml.presentation import interpret
        value = enrich_report(payload, session=session)
        from app.aml.chain_share_api import refresh as refresh_shares
        value = refresh_shares(session, {**value, "network": network, "target": target})
        value["presentation"] = interpret(value)
        return value

    def report(self, session, owner, identity):
        report = session.get(AMLReport, identity)
        allowed = session.scalar(
            select(AMLCheck.id).where(
                AMLCheck.owner_id == owner, AMLCheck.report_id == identity
            )
        )
        if report is None or allowed is None:
            raise ServiceError(404, "aml_report", "Report not found.")
        from app.aml.source_retry import ensure
        retry = ensure(session, report)
        return {
            "sourceRetry": retry,
            "id": str(report.id),
            "reportId": str(report.id),
            "network": report.network,
            "targetType": report.target_type,
            "target": report.target,
            "mode": report.mode,
            "createdAt": iso(report.created_at),
            "expiresAt": iso(report.expires_at),
            "stale": aware(report.expires_at) <= utcnow(),
            **self.live_report_payload(session, report.payload, report.network, report.target),
            "sourceRetry": retry,
        }

    def check_json(self, session, row):
        report = session.get(AMLReport, row.report_id) if row.report_id else None
        from app.aml.presentation import interpret
        return {
            "presentation": interpret(report.payload) if report else None,
            "id": str(row.id),
            "network": row.network,
            "targetType": row.target_type,
            "target": row.target,
            "mode": row.mode,
            "status": row.status,
            "reportId": str(row.report_id) if row.report_id else None,
            "createdAt": iso(row.created_at),
            "priceUnits": str(row.price_units),
            "paymentStatus": row.payment_status,
            "paymentTxId": row.payment_tx_id,
            "provider": row.provider,
            "chargeType": "prepaid"
            if row.pricing.get("billing") == "one_prepaid_credit"
            else "payment"
            if row.price_units
            else "free",
            "riskLevel": report.payload.get("assessment", {}).get(
                "riskLevel", "unknown"
            )
            if report
            else "unknown",
        }
