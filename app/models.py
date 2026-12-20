from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def _uuid() -> uuid.UUID:
    return uuid.uuid4()


class Installation(Base):
    __tablename__ = "installations"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)

class NormalizedTransaction(Base):
    __tablename__ = "normalized_transactions"
    __table_args__ = (
        UniqueConstraint("network_id", "tx_id", "event_index", "asset_id", name="uq_tx_network_event_asset"),
        Index("ix_tx_network_time", "network_id", "block_timestamp"),
        Index("ix_tx_open", "network_id", "status"),
        Index("ix_aml_tx_sender", "network_id", "from_address", "block_timestamp"),
        Index("ix_aml_tx_recipient", "network_id", "to_address", "block_timestamp"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    network_id: Mapped[str] = mapped_column(String(64), nullable=False)
    tx_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_index: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_id: Mapped[str] = mapped_column(String(64), nullable=False)
    block_height: Mapped[int | None] = mapped_column(BigInteger)
    block_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    confirmation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finalized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    success: Mapped[bool | None] = mapped_column(Boolean)
    from_address: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    to_address: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    amount: Mapped[str] = mapped_column(Text, nullable=False, default="0")
    fee_raw: Mapped[str | None] = mapped_column(Text)
    fee_authoritative: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    provider_meta: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
