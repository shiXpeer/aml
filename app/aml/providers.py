"""Verified GetBlock public AML API. No automatic retry of billable POSTs."""

from __future__ import annotations
from typing import Protocol
import math
import json
from pathlib import Path
from jsonschema import Draft202012Validator
import httpx
from app.aml.domain import user_price, aware
from app.timeutil import utcnow


class AMLProvider(Protocol):
    id: str

    def supports(self, network, kind): ...
    def pricing(self): ...
    def execute(self, network, kind, target): ...


class ProviderUnavailable(Exception):
    pass


class ProviderUnknown(Exception):
    pass


class InvalidProviderReport(Exception):
    pass


class GetBlockAML:
    id = "getblock"
    schema_version = "1.0"

    def __init__(self, settings, client=None):
        schema = json.loads(
            Path(__file__).with_name("getblock_schema.json").read_text()
        )
        self.validators = {
            kind: Draft202012Validator(
                {**schema, "$ref": "#/components/schemas/" + name}
            )
            for kind, name in [
                ("address", "AMLAddressReport"),
                ("transaction", "AMLTransactionReport"),
            ]
        }
        self.settings = settings
        self.client = client or httpx.Client(timeout=35, follow_redirects=False)

    def supports(self, network, kind):
        return network == "tronMainnet" and kind in {"address", "transaction"}

    def pricing(self):
        s = self.settings
        if (
            not s.aml_getblock_cost_usd
            or not s.aml_usdt_per_usd
            or not s.aml_pricing_valid_until
            or aware(s.aml_pricing_valid_until) <= utcnow()
        ):
            raise ProviderUnavailable(
                "A current account-specific provider price and conversion quote are required."
            )
        units = user_price(s.aml_getblock_cost_usd, s.aml_usdt_per_usd)
        return {
            "providerCostUSD": str(s.aml_getblock_cost_usd),
            "usdtPerUSD": str(s.aml_usdt_per_usd),
            "markup": "0.10",
            "userUnits": units,
            "version": s.aml_pricing_version,
            "validUntil": s.aml_pricing_valid_until.isoformat(),
        }

    def execute(self, network, kind, target):
        s = self.settings
        if (
            not self.supports(network, kind)
            or not s.aml_getblock_api_key
            or not s.aml_provider_license_approved
        ):
            raise ProviderUnavailable("Professional screening is unavailable.")
        path = "wallet-check" if kind == "address" else "tx-check"
        body = {"network": "trx", "address" if kind == "address" else "tx": target}
        if kind == "transaction":
            body["asset"] = "usdt"
        # The documented API has no public idempotency or report-retrieval contract.
        # A timeout/5xx/invalid result is financially ambiguous and must never trigger an automatic POST retry.
        try:
            response = self.client.post(
                "https://services.getblock.io/v1/aml/" + path,
                headers={"Authorization": "Bearer " + s.aml_getblock_api_key},
                json=body,
            )
        except httpx.HTTPError as error:
            raise ProviderUnknown("Provider outcome is unknown.") from error
        if response.status_code >= 500:
            raise ProviderUnknown("Provider outcome is unknown.")
        if response.status_code != 200:
            raise ProviderUnavailable("Provider refused the request.")
        if len(response.content) > 2_000_000:
            raise ProviderUnknown("Provider report exceeds the verified limit.")
        try:
            return self.normalize(response.json(), kind)
        except (ValueError, TypeError, KeyError, InvalidProviderReport) as error:
            raise ProviderUnknown("Provider result needs reconciliation.") from error

    def normalize(self, envelope, kind):
        data = envelope.get("data") if isinstance(envelope, dict) else None
        if (
            not isinstance(data, dict)
            or envelope.get("error")
            or data.get("schemaVersion") != "1.0"
        ):
            raise InvalidProviderReport()
        if kind not in self.validators or not self.validators[kind].is_valid(data):
            raise InvalidProviderReport()
        key = "overallRiskScore" if kind == "address" else "riskScore"
        score = data.get(key)
        if (
            isinstance(score, bool)
            or not isinstance(score, (int, float))
            or not math.isfinite(score)
            or not 0 <= score <= 100
        ):
            raise InvalidProviderReport()
        required = (
            ["breakdown", "attribution"]
            if kind == "address"
            else [
                "counterparties",
                "activityExposure",
                "complianceExposure",
                "counterpartyExposure",
            ]
        )
        if any(k not in data for k in required):
            raise InvalidProviderReport()
        # Keep the provider's scale, band and original payload; never average it with Basic.
        band = (
            "low"
            if score < 25
            else "medium"
            if score < 50
            else "high"
            if score < 75
            else "very high"
        )
        return {
            "provider": self.id,
            "schemaVersion": "1.0",
            "originalScore": score,
            "originalBand": band,
            "methodology": "GetBlock AML 1.0: provider composite risk scale 0–100. Very high is the provider band, not a Shixpeer sanctions determination.",
            "evidence": data,
            "reference": data.get("reportId"),
        }


class AMLProviderRegistry:
    def __init__(self, settings):
        self.providers = {"getblock": GetBlockAML(settings)}

    def get(self, key):
        if key not in self.providers:
            raise ProviderUnavailable("Provider is unavailable.")
        return self.providers[key]
