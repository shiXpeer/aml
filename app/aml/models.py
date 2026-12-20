from __future__ import annotations
import uuid
from datetime import datetime
from sqlalchemy import (
    String,
    Text,
    Integer,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    UniqueConstraint,
    CheckConstraint,
    Index,
    JSON,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from app.db import Base

Document = JSONB().with_variant(JSON(), "sqlite")


class AMLSource(Base):
    __tablename__ = "aml_sources"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    url: Mapped[str] = mapped_column(Text)
    license: Mapped[str] = mapped_column(Text)
    version: Mapped[str] = mapped_column(String(128), default="unavailable")
    status: Mapped[str] = mapped_column(String(32), default="unavailable")
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AMLIndicator(Base):
    __tablename__ = "aml_risk_indicators"
    __table_args__ = (
        UniqueConstraint(
            "source_id", "network", "address", "category", name="uq_aml_indicator"
        ),
        Index("ix_aml_indicator_target", "network", "address"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[str] = mapped_column(ForeignKey("aml_sources.id"))
    network: Mapped[str] = mapped_column(String(64))
    address: Mapped[str] = mapped_column(String(128))
    category: Mapped[str] = mapped_column(String(64))
    confidence: Mapped[str] = mapped_column(String(32))
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    first_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_verified: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    dataset_version: Mapped[str] = mapped_column(String(128))
    evidence: Mapped[dict] = mapped_column(Document, default=dict)


class AMLAddressIntelligence(Base):
    __tablename__ = "aml_address_intelligence"
    __table_args__ = (
        UniqueConstraint("network", "address", "source_id", name="uq_aml_intelligence"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    network: Mapped[str] = mapped_column(String(64))
    address: Mapped[str] = mapped_column(String(128))
    source_id: Mapped[str] = mapped_column(ForeignKey("aml_sources.id"))
    entity: Mapped[str | None] = mapped_column(String(256))
    payload: Mapped[dict] = mapped_column(Document, default=dict)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AMLRelationship(Base):
    __tablename__ = "aml_transaction_relationships"
    __table_args__ = (
        UniqueConstraint("network", "tx_id", "event_index", name="uq_aml_relationship"),
        Index("ix_aml_edge_from", "network", "sender"),
        Index("ix_aml_edge_to", "network", "recipient"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    network: Mapped[str] = mapped_column(String(64))
    tx_id: Mapped[str] = mapped_column(String(128))
    event_index: Mapped[int] = mapped_column(Integer)
    sender: Mapped[str] = mapped_column(String(128))
    recipient: Mapped[str] = mapped_column(String(128))
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    evidence: Mapped[dict] = mapped_column(Document, default=dict)


class AMLReport(Base):
    __tablename__ = "aml_reports"
    __table_args__ = (UniqueConstraint("cache_key", name="uq_aml_report_cache"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    cache_key: Mapped[str] = mapped_column(String(128))
    network: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(128))
    mode: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    payload: Mapped[dict] = mapped_column(Document)


class AMLCheck(Base):
    __tablename__ = "aml_check_requests"
    __table_args__ = (
        UniqueConstraint("owner_id", "idempotency_key", name="uq_aml_check_key"),
        Index("ix_aml_check_history", "owner_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("installations.id"))
    idempotency_key: Mapped[str] = mapped_column(String(128))
    network: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(128))
    mode: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32))
    report_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("aml_reports.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    request_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    price_units: Mapped[int] = mapped_column(BigInteger, default=0)
    payment_status: Mapped[str] = mapped_column(String(32), default="free")
    payment_tx_id: Mapped[str | None] = mapped_column(String(128))
    provider: Mapped[str | None] = mapped_column(String(64))
    pricing: Mapped[dict] = mapped_column(Document, default=dict)


class AMLProviderRequest(Base):
    __tablename__ = "aml_provider_requests"
    __table_args__ = (UniqueConstraint("check_id", name="uq_aml_provider_check"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    check_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("aml_check_requests.id"))
    provider: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    provider_reference: Mapped[str | None] = mapped_column(String(128))
    audit: Mapped[dict] = mapped_column(Document, default=dict)


class AMLPaymentIntent(Base):
    __tablename__ = "aml_payment_intents"
    __table_args__ = (
        UniqueConstraint("owner_id", "idempotency_key", name="uq_aml_payment_key"),
        UniqueConstraint("expected_tx_id", name="uq_aml_expected_tx"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("installations.id"))
    idempotency_key: Mapped[str] = mapped_column(String(128))
    check_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("aml_check_requests.id")
    )
    package_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("aml_package_definitions.id")
    )
    network: Mapped[str] = mapped_column(String(64))
    sender: Mapped[str] = mapped_column(String(128))
    recipient: Mapped[str] = mapped_column(String(128))
    amount_units: Mapped[int] = mapped_column(BigInteger)
    nonce: Mapped[str] = mapped_column(String(128))
    challenge: Mapped[str] = mapped_column(Text)
    expected_tx_id: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    pricing: Mapped[dict] = mapped_column(Document, default=dict)
    units: Mapped[int] = mapped_column(Integer, default=1)


class AMLPaymentTransaction(Base):
    __tablename__ = "aml_payment_transactions"
    __table_args__ = (
        UniqueConstraint(
            "network", "tx_id", "event_index", name="uq_aml_payment_consumption"
        ),
        UniqueConstraint("intent_id", name="uq_aml_intent_payment"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    intent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("aml_payment_intents.id"))
    network: Mapped[str] = mapped_column(String(64))
    tx_id: Mapped[str] = mapped_column(String(128))
    event_index: Mapped[int] = mapped_column(Integer)
    confirmed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    evidence: Mapped[dict] = mapped_column(Document)


class AMLPackage(Base):
    __tablename__ = "aml_package_definitions"
    __table_args__ = (
        CheckConstraint(
            "quantity > 0 AND provider_units_available >= 0",
            name="ck_aml_package_units",
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(128))
    quantity: Mapped[int] = mapped_column(Integer)
    provider_units_available: Mapped[int] = mapped_column(Integer, default=0)
    active: Mapped[bool] = mapped_column(Boolean, default=False)
    provider_cost_usd: Mapped[str] = mapped_column(String(64))
    rate_usdt_per_usd: Mapped[str] = mapped_column(String(64))
    pricing_version: Mapped[str] = mapped_column(String(128))
    verified_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AMLPackagePurchase(Base):
    __tablename__ = "aml_package_purchases"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("installations.id"))
    package_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("aml_package_definitions.id")
    )
    intent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("aml_payment_intents.id"), unique=True
    )
    quantity: Mapped[int] = mapped_column(Integer)
    price_units: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AMLCreditBalance(Base):
    __tablename__ = "aml_credit_balances"
    __table_args__ = (
        CheckConstraint(
            "available >= 0 AND reserved >= 0", name="ck_aml_nonnegative_credits"
        ),
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("installations.id"), primary_key=True
    )
    available: Mapped[int] = mapped_column(Integer, default=0)
    reserved: Mapped[int] = mapped_column(Integer, default=0)


class AMLCreditLedger(Base):
    __tablename__ = "aml_credit_ledger"
    __table_args__ = (
        UniqueConstraint("owner_id", "reference", "kind", name="uq_aml_credit_event"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("installations.id"))
    reference: Mapped[str] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(32))
    delta: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    economics: Mapped[dict] = mapped_column(Document, default=dict)


class AMLSyncState(Base):
    __tablename__ = "aml_data_sync_state"
    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cursor: Mapped[dict] = mapped_column(Document, default=dict)
    error: Mapped[str | None] = mapped_column(String(128))


class AMLReportShare(Base):
    __tablename__ = "aml_report_shares"
    __table_args__ = (UniqueConstraint("owner_id", "report_id", name="uq_aml_report_share_owner"),)
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    report_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    request_ip: Mapped[str | None] = mapped_column(String(45))
    snapshot: Mapped[dict] = mapped_column(Document, nullable=False)


class AMLReportViews(Base):
    __tablename__ = "aml_report_views"
    report_key: Mapped[str] = mapped_column(String(48), primary_key=True)
    views: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")


AML_TABLES = [
    AMLReportViews,
    AMLReportShare,
    AMLSource,
    AMLIndicator,
    AMLAddressIntelligence,
    AMLRelationship,
    AMLReport,
    AMLCheck,
    AMLProviderRequest,
    AMLPaymentIntent,
    AMLPaymentTransaction,
    AMLPackage,
    AMLPackagePurchase,
    AMLCreditBalance,
    AMLCreditLedger,
    AMLSyncState,
]

# Imported last: these use the shared JSON type and only reference their own job tables.
from app.aml.branch_models import BranchJob,BranchScan,BranchReceipt,BranchTransfer,BranchNode,BranchFinding  # noqa: E402,F401


from sqlalchemy import event as _event
@_event.listens_for(AMLCheck, 'before_insert')
def _capture_check_ip(_mapper,_connection,check):
    from app.aml.request_context import current_ip
    if check.request_ip is None:check.request_ip=current_ip.get()
