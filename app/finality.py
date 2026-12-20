"""TRON finality matches WalletCore TransferConfirmations.

A reverted transaction stays failed no matter how many blocks follow it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class ConfirmationState:
    status: str
    confirmation_count: int
    finalized: bool
    success: bool | None


def count(transaction_block: int | None, latest_block: int | None) -> int:
    if not transaction_block or transaction_block <= 0 or latest_block is None or latest_block < transaction_block:
        return 0
    return int(latest_block - transaction_block + 1)


def evaluate(
    *,
    transaction_block: int | None,
    latest_block: int | None,
    success: bool | None,
    solidified: bool,
    target: int = 19,
) -> ConfirmationState:
    if success is False:
        return ConfirmationState("failed", count(transaction_block, latest_block), True, False)
    included = count(transaction_block, latest_block)
    if included == 0:
        if solidified and success is True:
            return ConfirmationState("confirmed", max(target, 1), True, True)
        return ConfirmationState("pending", 0, False, success)
    goal = max(target, 1)
    if solidified and success is True:
        return ConfirmationState("confirmed", included, True, True)
    if included >= goal:
        return ConfirmationState("confirmed", included, False, True if success is None else success)
    return ConfirmationState("confirming", included, False, True if success is None else success)


def list_status_without_block(*, success: bool | None, timestamp: datetime | None, now: datetime) -> ConfirmationState | None:
    """The activity list treats a successful row as confirmed after 19 * 3 seconds when no block number was returned."""
    if success is False:
        return ConfirmationState("failed", 0, True, False)
    if timestamp is None:
        return None
    if timestamp.tzinfo is None:
        return None
    if now - timestamp >= timedelta(seconds=57) and success is not False:
        return ConfirmationState("confirmed", 19, False, True if success is None else success)
    return ConfirmationState("pending", 0, False, success)


_ORDER = {"pending": 0, "confirming": 1, "confirmed": 2, "failed": 3}


def merge_status(previous: str | None, computed: ConfirmationState) -> ConfirmationState:
    if previous == "failed" or computed.status == "failed":
        return ConfirmationState("failed", computed.confirmation_count, True, False)
    if previous is None:
        return computed
    if _ORDER.get(computed.status, 0) >= _ORDER.get(previous, 0):
        return computed
    return ConfirmationState(previous, computed.confirmation_count, computed.finalized and previous == "confirmed", computed.success)
