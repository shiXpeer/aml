"""Versioned allow-listed source policies; registry edits are code review, not remote configuration."""

from pathlib import Path
import yaml
from app.aml.domain import fingerprint

REQUIRED = {
    "key",
    "display_name",
    "authority_level",
    "trust_tier",
    "source_type",
    "networks",
    "parser",
    "update_mode",
    "schedule_seconds",
    "license",
    "commercial_use",
    "automatic_enforcement",
    "evidence_hosts",
    "enabled",
}


def load(settings=None):
    paths = [
        Path(__file__).resolve().parents[3] / "config/aml_sources.yaml",
        Path("/app/config/aml_sources.yaml"),
        Path.cwd() / "config/aml_sources.yaml",
    ]
    path = next((p for p in paths if p.is_file()), None)
    if path is None:
        raise ValueError("AML source registry missing")
    doc = yaml.safe_load(path.read_text())
    if doc.get("version") != 1:
        raise ValueError("Unsupported registry version")
    out = {}
    for raw in doc["sources"]:
        row = dict(raw)
        if not REQUIRED <= row.keys() or row["key"] in out:
            raise ValueError("Invalid source registry")
        if (
            row["trust_tier"] in ("community", "legacy", "deprecated", "licensed-only")
            and row["automatic_enforcement"]
        ):
            raise ValueError("Untrusted automatic enforcement")
        if row["source_type"] == "deprecated" and row["enabled"]:
            raise ValueError("Deprecated source enabled")
        optional = set(settings.aml_optional_sources.split(",")) if settings else set()
        if row["key"] in optional and row["source_type"] != "deprecated":
            row["enabled"] = True
        if row.get("status") == "evaluate":
            row["enabled"] = False  # Optional sources cannot bypass evaluation.
        row["policy_version"] = fingerprint(row)
        if row["key"] == "publicaml":
            row["enabled"] = bool(settings and settings.aml_publicaml_enabled)
        if row["key"] == "france_dg_tresor":
            row["enabled"] = bool(settings and settings.aml_france_enabled)
        if row["key"] == "goplus":
            row["enabled"] = bool(settings and settings.aml_goplus_enabled)
        if row["key"] == "eagle_virtual":
            from app.aml.eagle_virtual import enabled as eagle_enabled
            row["enabled"] = bool(settings and eagle_enabled(settings))
        if row["key"] == "achivx_stablescan":
            row["enabled"] = bool(settings and settings.aml_achivx_enabled)
        if row["key"] == "shixpeer_branches":
            row["enabled"] = bool(settings and settings.aml_branch_scan_enabled)
        if row["key"] == "trustsniffer_freezes":
            row["enabled"] = bool(settings and settings.aml_trustsniffer_freezes_enabled)
        if row["key"] == "opensanctions":
            row["enabled"] = bool(
                settings
                and (settings.aml_opensanctions_noncommercial or (settings.aml_opensanctions_commercial_approved
                and settings.aml_opensanctions_token))
            )
        row["policy_version"] = fingerprint(
            {k: v for k, v in row.items() if k != "policy_version"}
        )
        out[row["key"]] = row
    return out
