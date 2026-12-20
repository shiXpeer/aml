"""Environment configuration. Secrets come from the process environment, never from source."""

from __future__ import annotations

import os
from datetime import datetime
from uuid import UUID
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


def _alias(name: str, legacy: str, default: str = "") -> str:
    value = os.environ.get(name)
    if value:
        return value
    return os.environ.get(legacy, default)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", populate_by_name=True)

    environment: str = Field(default="development", alias="ENVIRONMENT")
    database_url: str = Field(
        default="postgresql+psycopg://wallet:wallet@localhost:5432/wallet",
        alias="DATABASE_URL",
    )
    redis_url: str = Field(default="redis://localhost:6379/0", alias="REDIS_URL")
    http_host: str = Field(default="0.0.0.0", alias="HTTP_HOST")
    http_port: int = Field(default=8787, alias="HTTP_PORT")

    aml_branch_scan_enabled: bool = Field(default=False, alias="AML_BRANCH_SCAN_ENABLED")
    aml_branch_depth: int = Field(default=3, ge=1, le=6, alias="AML_BRANCH_DEPTH")
    aml_branch_work_quanta: int = Field(default=4, ge=1, le=16, alias="AML_BRANCH_WORK_QUANTA")
    aml_trustsniffer_freezes_enabled: bool = Field(default=False, alias="AML_TRUSTSNIFFER_FREEZES_ENABLED")
    aml_intelligence_v2_enabled: bool = Field(default=False, alias="AML_INTELLIGENCE_V2_ENABLED")
    aml_opensanctions_noncommercial: bool = Field(default=False, alias="AML_OPENSANCTIONS_NONCOMMERCIAL")
    aml_opensanctions_enabled: bool = Field(default=False, alias="AML_OPENSANCTIONS_ENABLED")
    aml_opensanctions_commercial_approved: bool = Field(default=False, alias="AML_OPENSANCTIONS_COMMERCIAL_APPROVED")
    aml_opensanctions_token: str = Field(default="", alias="AML_OPENSANCTIONS_TOKEN")
    aml_optional_sources: str = Field(default="", alias="AML_OPTIONAL_SOURCES")
    aml_intel_eth_rpc: str = Field(default="https://rpc.mevblocker.io", alias="AML_INTEL_ETH_RPC")
    aml_intel_eth_log_blocks: int = Field(default=10000, ge=1, le=10000, alias="AML_INTEL_ETH_LOG_BLOCKS")
    aml_intel_eth_backfill_batches: int = Field(default=50, ge=1, le=50, alias="AML_INTEL_ETH_BACKFILL_BATCHES")

    aml_enabled: bool = Field(default=False, alias="AML_ENABLED")
    aml_paid_enabled: bool = Field(default=False, alias="AML_PAID_ENABLED")
    aml_provider_license_approved: bool = Field(default=False, alias="AML_PROVIDER_LICENSE_APPROVED")
    aml_payment_policy_approved: bool = Field(default=False, alias="AML_PAYMENT_POLICY_APPROVED")
    aml_getblock_api_key: str = Field(default="", alias="AML_GETBLOCK_API_KEY")
    aml_getblock_cost_usd: str = Field(default="", alias="AML_GETBLOCK_COST_USD")
    aml_usdt_per_usd: str = Field(default="", alias="AML_USDT_PER_USD")
    aml_pricing_valid_until: datetime | None = Field(default=None, alias="AML_PRICING_VALID_UNTIL")
    aml_pricing_version: str = Field(default="unverified", alias="AML_PRICING_VERSION")
    aml_payment_address: str = Field(default="", alias="AML_PAYMENT_ADDRESS")
    aml_ofac_enabled: bool = Field(default=True, alias="AML_OFAC_ENABLED")
    aml_uk_enabled: bool = Field(default=True, alias="AML_UK_ENABLED")
    aml_publicaml_api_key: SecretStr = Field(default=SecretStr(""), alias="AML_PUBLICAML_API_KEY", repr=False)
    aml_wallet_attribution_enabled: bool = Field(default=True, alias="AML_WALLET_ATTRIBUTION_ENABLED")
    aml_freeze_alert_enabled: bool = Field(default=True, alias="AML_FREEZE_ALERT_ENABLED")
    aml_ransomwhere_enabled: bool = Field(default=True, alias="AML_RANSOMWHERE_ENABLED")
    aml_ransomlook_enabled: bool = Field(default=True, alias="AML_RANSOMLOOK_ENABLED")
    aml_doj_cases_enabled: bool = Field(default=True, alias="AML_DOJ_CASES_ENABLED")

    aml_achivx_enabled: bool = Field(default=False, alias="AML_ACHIVX_ENABLED")
    aml_achivx_api_key: SecretStr = Field(default=SecretStr(""), alias="AML_ACHIVX_API_KEY", repr=False)

    aml_eagle_virtual_enabled: bool = Field(default=False, alias="AML_EAGLE_VIRTUAL_ENABLED")
    aml_eagle_virtual_license_approved: bool = Field(default=False, alias="AML_EAGLE_VIRTUAL_LICENSE_APPROVED")
    aml_eagle_virtual_api_key: SecretStr = Field(default=SecretStr(""), alias="AML_EAGLE_VIRTUAL_API_KEY", repr=False)
    aml_eagle_virtual_daily_budget: int = Field(default=900, ge=0, le=1000, alias="AML_EAGLE_VIRTUAL_DAILY_BUDGET")
    aml_bewary_enabled: bool = Field(default=True, alias="AML_BEWARY_ENABLED")
    aml_bewary_api_key: SecretStr = Field(default=SecretStr(""), alias="AML_BEWARY_API_KEY", repr=False)
    aml_publicaml_enabled: bool = Field(default=True, alias="AML_PUBLICAML_ENABLED")
    aml_circle_enabled: bool = Field(default=True, alias="AML_CIRCLE_ENABLED")
    aml_eu_enabled: bool = Field(default=True, alias="AML_EU_ENABLED")
    aml_switzerland_seco_enabled: bool = Field(default=True, alias="AML_SWITZERLAND_SECO_ENABLED")
    aml_bitminer_fbi_enabled: bool = Field(default=True, alias="AML_BITMINER_FBI_ENABLED")
    aml_france_enabled: bool = Field(default=True, alias="AML_FRANCE_ENABLED")
    aml_goplus_enabled: bool = Field(default=False, alias="AML_GOPLUS_ENABLED")

    tron_activation_deposit_sun: int = Field(default=1, ge=1, le=1_000_000_000, alias="TRON_ACTIVATION_DEPOSIT_SUN")

    provider_mode: str = Field(default="trongrid", alias="PROVIDER_MODE")
    tron_own_node_url: str = Field(default="", alias="TRON_OWN_NODE_URL")
    tron_own_node_api_key: SecretStr = Field(default=SecretStr(""), alias="TRON_OWN_NODE_API_KEY", repr=False)
    tron_own_node_ca_file: str = Field(default="", alias="TRON_OWN_NODE_CA_FILE")
    tron_notifications_ca_file: str = Field(default="", alias="TRON_NOTIFICATIONS_CA_FILE")
    tron_mainnet_api_url: str = Field(default="https://api.trongrid.io", alias="TRON_MAINNET_API_URL")
    tron_nile_api_url: str = Field(default="https://nile.trongrid.io", alias="TRON_NILE_API_URL")
    tron_mainnet_api_key: str = Field(default="", alias="TRON_MAINNET_API_KEY")
    tron_nile_api_key: str = Field(default="", alias="TRON_NILE_API_KEY")
    trongrid_api_key: str = Field(default="", alias="TRONGRID_API_KEY")
    trongrid_extra_keys_file: str = Field(default="", alias="TRONGRID_EXTRA_KEYS_FILE")
    tron_live_discovery: bool = Field(default=False,alias="TRON_LIVE_DISCOVERY")
    tron_address_polling: bool = Field(default=False, alias="TRON_ADDRESS_POLLING")
    tron_notifications_mode: Literal["polling", "shadow", "webhook"] = Field(default="polling", alias="TRON_NOTIFICATIONS_MODE")
    tron_notifications_api_url: str = Field(default="https://api.tatum.io", alias="TRON_NOTIFICATIONS_API_URL")
    tron_notifications_api_key: SecretStr = Field(default=SecretStr(""), alias="TRON_NOTIFICATIONS_API_KEY", repr=False)
    tron_notifications_api_key_file: str = Field(default="", alias="TRON_NOTIFICATIONS_API_KEY_FILE")
    tron_notifications_hmac_secret: SecretStr = Field(default=SecretStr(""), alias="TRON_NOTIFICATIONS_HMAC_SECRET", repr=False)
    tron_notifications_hmac_file: str = Field(default="", alias="TRON_NOTIFICATIONS_HMAC_FILE")
    tron_notifications_webhook_url: str = Field(default="", alias="TRON_NOTIFICATIONS_WEBHOOK_URL")
    tron_notifications_audit_seconds: int = Field(default=3600, ge=300, le=3600, alias="TRON_NOTIFICATIONS_AUDIT_SECONDS")
    tron_notifications_installation_id: UUID | None = Field(default=None, alias="TRON_NOTIFICATIONS_INSTALLATION_ID")
    tron_notifications_max_addresses: int = Field(default=2000, ge=1, le=10000, alias="TRON_NOTIFICATIONS_MAX_ADDRESSES")

    trongrid_credits_per_second: int = Field(default=300, ge=80, le=100000, alias="TRONGRID_CREDITS_PER_SECOND")
    trongrid_requests_per_second: int = Field(default=2, ge=1, le=1000, alias="TRONGRID_REQUESTS_PER_SECOND")
    trongrid_primary_daily_credits: int = Field(default=2000000, ge=0, alias="TRONGRID_PRIMARY_DAILY_CREDITS")
    trongrid_extra_daily_credits: int = Field(default=2000000, ge=0, alias="TRONGRID_EXTRA_DAILY_CREDITS")
    trongrid_daily_credits_by_key: dict[str, Annotated[int, Field(ge=0)]] = Field(default_factory=dict, alias="TRONGRID_DAILY_CREDITS_BY_KEY")
    quota_mail_relay_url: str = Field(default="", alias="QUOTA_MAIL_RELAY_URL")
    quota_mail_relay_token: SecretStr = Field(default=SecretStr(""), alias="QUOTA_MAIL_RELAY_TOKEN")
    trongrid_reserve_fraction: float = Field(default=0.1, ge=0, le=0.5, alias="TRONGRID_RESERVE_FRACTION")

    apns_mode: str = Field(default="log", alias="APNS_MODE")
    apns_key_id: str = Field(default="", alias="APNS_KEY_ID")
    apns_team_id: str = Field(default="", alias="APNS_TEAM_ID")
    apns_bundle_id: str = Field(default="app.shixpeer.wallet", alias="APNS_BUNDLE_ID")
    apns_private_key: str = Field(default="", alias="APNS_PRIVATE_KEY")
    apns_private_key_path: str = Field(default="", alias="APNS_PRIVATE_KEY_PATH")

    ops_token: str = Field(default="", alias="OPS_TOKEN")
    trust_proxy: bool = Field(default=False, alias="TRUST_PROXY")

    provider_rps: float = Field(default=3, alias="PROVIDER_RPS")
    provider_burst: int = Field(default=6, alias="PROVIDER_BURST")
    provider_timeout_seconds: float = Field(default=20, alias="PROVIDER_TIMEOUT_SECONDS")
    provider_max_inflight: int = Field(default=4, alias="PROVIDER_MAX_INFLIGHT")

    worker_concurrency: int = Field(default=4, alias="WORKER_CONCURRENCY")
    active_poll_seconds: int = Field(default=20, alias="ACTIVE_POLL_SECONDS")
    default_poll_seconds: int = Field(default=60, alias="DEFAULT_POLL_SECONDS")
    dormant_poll_seconds: int = Field(default=300, alias="DORMANT_POLL_SECONDS")
    dormant_after_seconds: int = Field(default=86400, alias="DORMANT_AFTER_SECONDS")
    active_after_seconds: int = Field(default=900, alias="ACTIVE_AFTER_SECONDS")
    reconcile_seconds: int = Field(default=21600, alias="RECONCILE_SECONDS")
    reconcile_active_seconds: int = Field(default=3600, alias="RECONCILE_ACTIVE_SECONDS")
    reconcile_default_seconds: int = Field(default=21600, alias="RECONCILE_DEFAULT_SECONDS")
    reconcile_dormant_seconds: int = Field(default=86400, alias="RECONCILE_DORMANT_SECONDS")
    event_gap_seconds: int = Field(default=900, alias="EVENT_GAP_SECONDS")
    retention_grace_days: int = Field(default=14, alias="RETENTION_GRACE_DAYS")
    backfill_page_limit: int = Field(default=40, alias="BACKFILL_PAGE_LIMIT")
    backfill_max_pages: int = Field(default=5, alias="BACKFILL_MAX_PAGES")
    snapshot_default_limit: int = Field(default=40, alias="SNAPSHOT_DEFAULT_LIMIT")
    snapshot_max_limit: int = Field(default=100, alias="SNAPSHOT_MAX_LIMIT")
    stale_after_seconds: int = Field(default=86400, alias="STALE_AFTER_SECONDS")
    alchemy_api_key: str = Field(default="", alias="ALCHEMY_API_KEY")
    alchemy_auth_token: str = Field(default="", alias="ALCHEMY_AUTH_TOKEN")
    public_api_base_url: str = Field(default="", alias="PUBLIC_API_BASE_URL")
    claim_lease_seconds: int = Field(default=45, alias="CLAIM_LEASE_SECONDS")

    @property
    def production(self) -> bool:
        return self.environment.strip().lower() == "production"

    def resolved(self) -> Settings:
        """Apply legacy SHIXPEER_* notifier variables when the new names are empty."""
        data = self.model_dump()
        if not os.environ.get("TRON_MAINNET_API_URL") and os.environ.get("SHIXPEER_GRID"):
            data["tron_mainnet_api_url"] = os.environ["SHIXPEER_GRID"]
        if not os.environ.get("TRONGRID_API_KEY") and os.environ.get("SHIXPEER_TRONGRID_API_KEY"):
            data["trongrid_api_key"] = os.environ["SHIXPEER_TRONGRID_API_KEY"]
        if not data.get("tron_mainnet_api_key") and data.get("trongrid_api_key"):
            data["tron_mainnet_api_key"] = data["trongrid_api_key"]
        if not data.get("tron_nile_api_key"):
            data["tron_nile_api_key"] = data.get("tron_nile_api_key") or data.get("trongrid_api_key") or data.get("tron_mainnet_api_key") or ""
        if not os.environ.get("APNS_KEY_ID"):
            data["apns_key_id"] = _alias("APNS_KEY_ID", "SHIXPEER_APNS_KEY_ID", data["apns_key_id"])
        if not os.environ.get("APNS_TEAM_ID"):
            data["apns_team_id"] = _alias("APNS_TEAM_ID", "SHIXPEER_APNS_TEAM_ID", data["apns_team_id"])
        if not os.environ.get("APNS_BUNDLE_ID") and os.environ.get("SHIXPEER_APNS_TOPIC"):
            data["apns_bundle_id"] = os.environ["SHIXPEER_APNS_TOPIC"]
        if not os.environ.get("APNS_PRIVATE_KEY_PATH") and os.environ.get("SHIXPEER_APNS_KEY_PATH"):
            data["apns_private_key_path"] = os.environ["SHIXPEER_APNS_KEY_PATH"]
        if not os.environ.get("APNS_MODE") and os.environ.get("SHIXPEER_APNS_SANDBOX"):
            data["apns_mode"] = "token" if self.apns_credentials_present(data) else "log"
        return Settings.model_validate(data)

    def key_for(self, api_env: str) -> str:
        """Credential for one TronGrid host. Nile falls back to the shared key, then the mainnet key."""
        if api_env == "mainnet":
            return (self.tron_mainnet_api_key or self.trongrid_api_key).strip()
        return (self.tron_nile_api_key or self.trongrid_api_key or self.tron_mainnet_api_key).strip()

    @staticmethod
    def apns_credentials_present(data: dict) -> bool:
        return bool(data.get("apns_key_id") and data.get("apns_team_id") and (data.get("apns_private_key") or data.get("apns_private_key_path")))


def validate_settings(settings: Settings) -> None:
    errors: list[str] = []
    mode = settings.provider_mode.strip().lower()
    apns = settings.apns_mode.strip().lower()
    if mode not in {"trongrid", "fake"}:
        errors.append("PROVIDER_MODE must be trongrid or fake")
    if apns not in {"log", "token"}:
        errors.append("APNS_MODE must be log or token")
    if settings.tron_own_node_url:
        from urllib.parse import urlsplit
        own = urlsplit(settings.tron_own_node_url)
        if own.scheme != "https" or not own.netloc or own.username or own.password or own.query or own.fragment:
            errors.append("TRON_OWN_NODE_URL must be an HTTPS endpoint")
        if not settings.tron_own_node_api_key.get_secret_value().strip():
            errors.append("TRON_OWN_NODE_API_KEY is required for the own node")
    if settings.tron_notifications_mode != "polling":
        from urllib.parse import urlsplit
        url = urlsplit(settings.tron_notifications_api_url)
        webhook = urlsplit(settings.tron_notifications_webhook_url)
        if url.scheme != "https" or not url.netloc or url.username or url.password or url.query or url.fragment:
            errors.append("TRON_NOTIFICATIONS_API_URL must be an HTTPS endpoint")
        if webhook.scheme != "https" or not webhook.netloc or webhook.username or webhook.password or webhook.query or webhook.fragment:
            errors.append("TRON_NOTIFICATIONS_WEBHOOK_URL must be an HTTPS endpoint")
        from app.notification_source import secret
        try:
            if not secret(settings.tron_notifications_api_key, settings.tron_notifications_api_key_file):
                errors.append("Tatum-compatible API key is required")
            if len(secret(settings.tron_notifications_hmac_secret, settings.tron_notifications_hmac_file)) < 32:
                errors.append("Notification HMAC secret must contain at least 32 characters")
        except OSError:
            errors.append("Notification secret file is not readable")
        if not settings.tron_address_polling:
            errors.append("TRON_ADDRESS_POLLING=true is required for notification fallback")
    if settings.production:
        if mode == "fake":
            errors.append("PROVIDER_MODE=fake is not allowed when ENVIRONMENT=production")
        if mode == "trongrid" and not settings.tron_mainnet_api_key.strip():
            errors.append("TRON_MAINNET_API_KEY is required when ENVIRONMENT=production")
        if mode == "trongrid" and not settings.tron_nile_api_key.strip():
            errors.append("TRON_NILE_API_KEY is required when ENVIRONMENT=production")
        if apns == "log":
            errors.append("APNS_MODE=log is not allowed when ENVIRONMENT=production")
        if apns == "token":
            if not settings.apns_key_id or not settings.apns_team_id or not settings.apns_bundle_id:
                errors.append("APNS_KEY_ID, APNS_TEAM_ID, and APNS_BUNDLE_ID are required when APNS_MODE=token")
            if not settings.apns_private_key.strip() and not settings.apns_private_key_path.strip():
                errors.append("APNS_PRIVATE_KEY or APNS_PRIVATE_KEY_PATH is required when APNS_MODE=token")
        if not settings.ops_token.strip():
            errors.append("OPS_TOKEN is required when ENVIRONMENT=production")
        if not settings.database_url.startswith("postgresql"):
            errors.append("DATABASE_URL must be PostgreSQL in production")
        if settings.public_api_base_url.strip().rstrip("/") != "https://wallet.shixpeer.com/api/v1":
            errors.append("PUBLIC_API_BASE_URL must be https://wallet.shixpeer.com/api/v1")
        if not settings.alchemy_api_key.strip():
            errors.append("ALCHEMY_API_KEY is required when ENVIRONMENT=production")
        if not settings.alchemy_auth_token.strip():
            errors.append("ALCHEMY_AUTH_TOKEN is required when ENVIRONMENT=production")
    elif apns == "token":
        if not settings.apns_key_id or not settings.apns_team_id or not settings.apns_bundle_id:
            errors.append("APNS_KEY_ID, APNS_TEAM_ID, and APNS_BUNDLE_ID are required when APNS_MODE=token")
        if not settings.apns_private_key.strip() and not settings.apns_private_key_path.strip():
            errors.append("APNS_PRIVATE_KEY or APNS_PRIVATE_KEY_PATH is required when APNS_MODE=token")
    if errors:
        raise SystemExit("configuration error:\n- " + "\n- ".join(errors))


@lru_cache
def get_settings() -> Settings:
    return Settings().resolved()
