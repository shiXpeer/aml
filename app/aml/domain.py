from __future__ import annotations
import hashlib
import json
import re
from datetime import timezone
from decimal import Decimal, ROUND_CEILING, InvalidOperation
from app.addresses import normalize_tron
from app.services import ServiceError

MODES = ("basic", "external", "combined")
LIMITATION = "Absence of known indicators does not establish that an address is safe. This is limited screening, not a legal or compliance determination."


def aware(value):
    return (
        value.replace(tzinfo=timezone.utc)
        if value is not None and value.tzinfo is None
        else value
    )


def target(network, kind, value):
    from app.aml.identity import normalize, _decode58
    if network not in ("tronMainnet", "ethereum", "polygon", "bitcoin", "solana"):
        raise ServiceError(422, "aml_network", "AML supports mainnet TRON, Ethereum, Polygon, Bitcoin and Solana.")
    try:
        if not isinstance(value, str) or len(value) > 128: raise ValueError()
        if kind == "address": return normalize(network, value).canonical
        if kind != "transaction": raise ValueError()
        if network == "solana":
            if len(_decode58(value)) != 64: raise ValueError()
            return value
        raw = value.removeprefix("0x").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", raw): raise ValueError()
        return "0x" + raw if network in ("ethereum", "polygon") else raw
    except (ValueError, TypeError):
        raise ServiceError(422, "aml_target", "Enter a valid address or transaction ID for the selected network.") from None


def fingerprint(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()


def user_price(cost_usd, rate, quantity=1):
    try:
        cost, conversion = Decimal(str(cost_usd)), Decimal(str(rate))
        if (
            not cost.is_finite()
            or not conversion.is_finite()
            or cost <= 0
            or conversion <= 0
            or not 1 <= quantity <= 10000
        ):
            raise ValueError()
        result = int(
            (
                cost * conversion * quantity * Decimal("1.10") * 1_000_000
            ).to_integral_value(rounding=ROUND_CEILING)
        )
        if not 0 < result <= 1_000_000_000_000:
            raise ValueError()
        return result
    except (InvalidOperation, ValueError, OverflowError):
        raise ServiceError(503, "aml_price", "A verified price is unavailable.")


class AMLRiskEngine:
    version = "shixpeer-basic-3"

    def analyze(self, indicators, sources, relationships, entity=None):
        findings = []
        for item in indicators:
            verified = bool(item.get("verified")) and bool(item.get("fresh"))
            findings.append(
                {
                    **item,
                    "matchType": item.get("matchType", "direct"),
                    "confidence": "high" if verified else "unverified",
                }
            )
        # Relationship exposure never inherits the direct match's certainty or legal conclusion.
        for edge in relationships:
            findings.append(
                {**edge, "matchType": "confirmed_relationship", "confidence": "medium"}
            )
        direct = [
            v
            for v in findings
            if v["matchType"] == "direct" and v.get("verified") and v.get("fresh")
        ]
        if any(v["category"] == "sanctions" for v in direct):
            level, score = "critical", 100
        elif any(v["category"] in {"tether_blacklist", "circle_blacklist"} for v in direct):
            level, score = "high", 90
        elif any(v["category"] in {"scam", "fraud"} for v in direct):
            level, score = "high", 80
        elif relationships:
            level, score = "medium", None
        elif findings:
            level, score = "unknown", None
        elif (
            entity
            and entity.get("verified")
            and all(v.get("status") == "current" for v in sources)
            and len(sources) >= 2
        ):
            level, score = "low", 0
        else:
            level, score = "unknown", None
        return {
            "riskLevel": level,
            "riskScore": score,
            "methodology": self.version,
            "scoreExplanation": "Rule-based direct-evidence severity; not a probability."
            if score is not None
            else "Insufficient evidence for a numerical score.",
            "indicators": findings,
            "sources": sources,
            "entity": entity,
            "coverage": {
                "summary": "Partial: exact-list matches, current USDT restriction status when available, and indexed direct relationships only.",
                "complete": False,
                "sourcesChecked": sum(v.get("status") == "current" for v in sources),
                "sourcesExpected": len(sources),
            },
            "limitations": [
                LIMITATION,
                "Indexed relationships cover only transfers already indexed by Shixpeer; they are not complete chain tracing.",
            ],
        }
