"""Provenance-first intelligence. No cascading deletion of evidence/history."""

from datetime import datetime
import uuid
from sqlalchemy import (
    String,
    Text,
    ForeignKey,
    UniqueConstraint,
    CheckConstraint,
    Index,
    DateTime,
    Integer,
    Boolean,
    LargeBinary,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column
from app.db import Base
from app.aml.models import Document


class IngestionRun(Base):
    __tablename__ = "aml_ingestion_runs"
    __table_args__ = (Index("ix_aml_runs_source_time", "source_id", "started_at"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[str] = mapped_column(ForeignKey("aml_sources.id"))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(32))
    parser_version: Mapped[str] = mapped_column(String(64))
    stats: Mapped[dict] = mapped_column(Document, default=dict)
    error: Mapped[str | None] = mapped_column(String(128))


class SourceSnapshot(Base):
    __tablename__ = "aml_source_snapshots"
    __table_args__ = (
        UniqueConstraint("source_id", "sha256", name="uq_aml_snapshot_digest"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[str] = mapped_column(ForeignKey("aml_sources.id"))
    sha256: Mapped[str] = mapped_column(String(64))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    url: Mapped[str] = mapped_column(Text)
    media_type: Mapped[str] = mapped_column(String(128))
    body: Mapped[bytes] = mapped_column(LargeBinary)
    metadata_: Mapped[dict] = mapped_column("metadata", Document, default=dict)


class Entity(Base):
    __tablename__ = "aml_entities"
    __table_args__ = (
        UniqueConstraint("source_id", "external_id", name="uq_aml_entity_external"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[str] = mapped_column(ForeignKey("aml_sources.id"))
    external_id: Mapped[str] = mapped_column(String(256))
    name: Mapped[str] = mapped_column(Text)
    metadata_: Mapped[dict] = mapped_column("metadata", Document, default=dict)


class Address(Base):
    __tablename__ = "aml_addresses"
    __table_args__ = (
        UniqueConstraint("network", "canonical", name="uq_aml_canonical_address"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    network: Mapped[str] = mapped_column(String(64))
    canonical: Mapped[str] = mapped_column(String(128))
    display: Mapped[str] = mapped_column(String(128))


class Assertion(Base):
    __tablename__ = "aml_assertions"
    __table_args__ = (
        UniqueConstraint(
            "source_id",
            "external_id",
            "address_id",
            "category",
            name="uq_aml_assertion_identity",
        ),
        CheckConstraint(
            "state IN ('active','removed','historical','disputed')",
            name="ck_aml_assertion_state",
        ),
        Index("ix_aml_assertion_address_state", "address_id", "state"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[str] = mapped_column(ForeignKey("aml_sources.id"))
    external_id: Mapped[str] = mapped_column(String(256))
    address_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("aml_addresses.id"))
    entity_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("aml_entities.id"))
    snapshot_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("aml_source_snapshots.id")
    )
    category: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(32), default="active")
    trust_tier: Mapped[str] = mapped_column(String(32))
    automatic_enforcement: Mapped[bool] = mapped_column(Boolean, default=False)
    confidence: Mapped[str] = mapped_column(String(32))
    evidence: Mapped[dict] = mapped_column(Document, default=dict)
    history: Mapped[list] = mapped_column(Document, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class IssuerStatus(Base):
    __tablename__ = "aml_issuer_status"
    __table_args__ = (
        UniqueConstraint(
            "network", "contract", "tx_id", "event_index", name="uq_aml_issuer_event"
        ),
        Index("ix_aml_issuer_address", "address_id", "observed_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[str] = mapped_column(ForeignKey("aml_sources.id"))
    address_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("aml_addresses.id"))
    network: Mapped[str] = mapped_column(String(64))
    contract: Mapped[str] = mapped_column(String(128))
    tx_id: Mapped[str] = mapped_column(String(128))
    event_index: Mapped[int] = mapped_column(Integer)
    block_height: Mapped[int] = mapped_column(Integer)
    event: Mapped[str] = mapped_column(String(64))
    frozen: Mapped[bool] = mapped_column(Boolean)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    evidence: Mapped[dict] = mapped_column(Document, default=dict)


class ManualReview(Base):
    __tablename__ = "aml_manual_reviews"
    __table_args__ = (
        UniqueConstraint("source_id", "fingerprint", name="uq_aml_review_candidate"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[str] = mapped_column(ForeignKey("aml_sources.id"))
    snapshot_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("aml_source_snapshots.id")
    )
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(32), default="pending")
    reason: Mapped[str] = mapped_column(String(128))
    candidate: Mapped[dict] = mapped_column(Document)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewer: Mapped[str | None] = mapped_column(String(128))
    decision: Mapped[dict] = mapped_column(Document, default=dict)
