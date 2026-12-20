"""Ephemeral owner-scoped progress; reads never dispatch provider calls."""

import json
import uuid
import threading
import time
from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from app.aml.domain import fingerprint

_local, _lock = {}, threading.Lock()


def plan(settings, network="tronMainnet"):
    from app.aml.eagle_virtual import enabled as eagle_enabled
    rows = [
        ("sanctions", "OFAC sanctions", True),
        ("uk-sanctions", "UK sanctions", settings.aml_uk_enabled),
        ("france_dg_tresor", "France DG Trésor sanctions", settings.aml_france_enabled),
        (
            "wallet_attribution",
            "Wallet Attribution",
            settings.aml_wallet_attribution_enabled,
        ),
        ("usdt-restrictions", "USDT restrictions", network == "tronMainnet"),
        ("eu_fsf", "EU Financial Sanctions", settings.aml_eu_enabled),
        ("circle-usdc", "USDC issuer restrictions", settings.aml_circle_enabled and network != "bitcoin"),
        ("relationships", "Indexed relationships", True),
        (
            "security-intelligence",
            "Scam and phishing reports",
            settings.aml_goplus_enabled and network != "bitcoin",
        ),
        ("publicaml", "PublicAML risk and exposure", settings.aml_publicaml_enabled and network != "polygon"),
        ("bewary", "Bewary · scam and sanctions lists", settings.aml_bewary_enabled),
        ("eagle_virtual", "Eagle Virtual", eagle_enabled(settings)),
        ("achivx_stablescan", "ACHIVX Stablecoin Scanner", settings.aml_achivx_enabled and network in ("tronMainnet", "ethereum", "solana")),
    ]
    # Use the same registry as execution, including new backend-only sources.
    from app.aml.bulk_feeds import POLICIES, enabled
    known = {key for key, _, _ in rows}
    rows += [(key, policy['name'], enabled(settings, key) and network in policy['networks'])
             for key, policy in POLICIES.items() if key not in known]
    return [
        {"id": k, "title": n, "status": "waiting", "summary": "Waiting"}
        for k, n, e in rows
        if e
    ]


class Progress:
    def __init__(self, rt, owner, key, network="tronMainnet"):
        self.network = network
        self._finding_indicators = None
        self._finding_relationships = None
        self.redis = rt.redis
        self.key = "aml:progress:" + fingerprint([str(owner), key])
        self.value = {
            "status": "waiting",
            "label": "Preparing checks",
            "checks": plan(rt.settings, network),
            "findingCount": 0,
        }

    def bind_findings(self, network, indicators, *, relationships=None):
        # Shared in-request list only; addresses/evidence never enter progress storage.
        self.network = network
        self._finding_indicators = indicators
        self._finding_relationships = relationships
        self.refresh_finding_count()

    def refresh_finding_count(self):
        if self._finding_indicators is None:
            return
        from app.aml.bulk_feeds import group_findings
        from app.aml.presentation import interpret, informational_check
        grouped = [dict(item) for item in self._finding_indicators]
        group_findings(self.network, grouped)
        grouped += [{**edge, "matchType": "confirmed_relationship"} for edge in (self._finding_relationships or [])]
        result = interpret({'basic': {'checks': self.value['checks'], 'indicators': grouped}})
        self.value['findingCount'] = result['findingCount'] or 0
        for check in self.value['checks']:
            check['informational'] = informational_check(check, grouped)

    def save(self):
        self.refresh_finding_count()
        self.value["updatedAt"] = time.time()
        if self.redis is not None:
            try:
                self.redis.setex(self.key, 300, json.dumps(self.value))
                return
            except Exception:
                pass  # Telemetry must never fail or replay the check.
        with _lock:
            expired = [k for k, (t, _) in _local.items() if time.monotonic() - t > 300]
            for k in expired:
                _local.pop(k, None)
            if len(_local) >= 256:
                _local.pop(next(iter(_local)))
            _local[self.key] = (time.monotonic(), json.loads(json.dumps(self.value)))

    def read(self):
        if self.redis is not None:
            try:
                raw = self.redis.get(self.key)
                if raw:
                    return json.loads(raw)
            except Exception:
                pass
        with _lock:
            entry = _local.get(self.key)
            if entry and time.monotonic() - entry[0] < 300:
                return entry[1]
        return self.value

    def start(self, identity):
        self.value["status"] = "running"
        for c in self.value["checks"]:
            if c["id"] == identity:
                c.update(status="running", summary="Checking…")
                self.value["label"] = c["title"]
        self.save()

    def ready(self, identity):
        for c in self.value["checks"]:
            if c["id"] == identity:
                c.update(
                    status="processing",
                    summary="Source data checked · preparing findings",
                )
        self.save()

    def outcome(self, check):
        from app.aml.check_status import decorate
        check = decorate(dict(check), [])
        for i, c in enumerate(self.value["checks"]):
            if c["id"] == check["id"]:
                self.value["checks"][i] = dict(check)
                break
        else:
            self.value["checks"].append(dict(check))
        self.save()

    def finish(self, checks, *, indicators=None):
        if indicators is not None:
            self._finding_indicators = indicators
            self._finding_relationships = None
        from app.aml.check_status import decorate
        checks = [decorate(dict(check), []) for check in checks]
        order = {c["id"]: i for i, c in enumerate(self.value["checks"])}
        checks = sorted(checks, key=lambda c: order.get(c["id"], 999))
        self.value.update(status="complete", label="Check complete", checks=checks)
        self.save()

    def fail(self):
        self.value.update(status="failed", label="Check interrupted")
        for c in self.value["checks"]:
            if c["status"] in ("running", "processing"):
                c.update(
                    status="unavailable",
                    summary="Check interrupted; no result confirmed",
                )
        self.save()


class LiveBody(BaseModel):
    network: str = Field(max_length=64)
    targetType: str = Field(max_length=32)
    target: str = Field(min_length=1, max_length=128)
    idempotencyKey: str = Field(min_length=8, max_length=96)
