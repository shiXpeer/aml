"""TRON mainnet reconciliation schedule.

The block watcher is the discovery source. Address calls are a repair and a
slow audit. A quiet healthy address is not polled every few hours.

Steady state, after addresses have reached the long rung, a history audit is
one account read, one native history page, and one TRC-20 page (3 calls) when
the watcher has already published a chain head. A balance repair is the
account read only.

Audit ladder after a clean pass, plus a stable per-address stagger of up to
one eighth of the rung so a fleet does not fire together:

    0 clean passes  -> 1 day
    1               -> 3 days
    2               -> 7 days
    3 or more       -> 14 days

A history pass that finds a missed transfer or a balance drift schedules one
follow-up in about 6 hours, then starts the ladder again. An unknown TRX fee
or a missing balance row schedules one account read in 1–10 minutes.

Pull-to-refresh of a verified backfilled TRON address does not schedule any of this.
Legacy balances without a strict-read version receive one balance-only validation.
The snapshot is the read model. The watcher catch-up is the outage repair.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta

TRON_BALANCE_READ_VERSION = 1

AUDIT_LADDER_SECONDS = (86400, 3 * 86400, 7 * 86400, 14 * 86400)
REPAIR_FOLLOWUP_SECONDS = 6 * 3600
INHERITED_SPREAD_SECONDS = 14 * 86400
BALANCE_REPAIR_MIN_SECONDS = 60
BALANCE_REPAIR_MAX_SECONDS = 600


def stable_span(key: str, low: int, high: int) -> int:
    if high <= low:
        return low
    digest = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big")
    return low + digest % (high - low + 1)


def audit_wait_seconds(consecutive_clean: int, address_id: str) -> int:
    rung = AUDIT_LADDER_SECONDS[min(max(consecutive_clean, 0), len(AUDIT_LADDER_SECONDS) - 1)]
    return rung + stable_span(address_id + ":audit", 0, max(60, rung // 8))


def due_in(address_id: str, cursor: dict, now: datetime) -> tuple[int, str, str]:
    """Seconds until the next provider call, the call scope, and the reason.

    Zero seconds means the call is due. Scope is ``history``, ``balance``, or
    the pending reason's scope.
    """
    reason = str(cursor.get("reconcile_reason") or "")
    scheduled = _parse(cursor.get("next_reconcile_at"), now)
    if reason in {"balance", "repair"}:
        scope = "balance" if reason == "balance" else "history"
        if scheduled is None or scheduled <= now:
            return 0, scope, reason
        return int((scheduled - now).total_seconds()), scope, reason
    if scheduled is not None:
        remaining = int((scheduled - now).total_seconds())
        if remaining <= 0:
            return 0, "history", "audit"
        return remaining, "history", "audit"
    slot = stable_span(address_id + ":inherited", 3600, INHERITED_SPREAD_SECONDS)
    return slot, "history", "audit"


def next_audit_at(address_id: str, consecutive_clean: int, now: datetime) -> datetime:
    return now + timedelta(seconds=audit_wait_seconds(consecutive_clean, address_id))


def balance_repair_at(address_id: str, now: datetime) -> datetime:
    delay = stable_span(address_id + ":balance", BALANCE_REPAIR_MIN_SECONDS, BALANCE_REPAIR_MAX_SECONDS)
    return now + timedelta(seconds=delay)


def repair_followup_at(address_id: str, now: datetime) -> datetime:
    delay = REPAIR_FOLLOWUP_SECONDS + stable_span(address_id + ":repair", 0, 1800)
    return now + timedelta(seconds=delay)


def mark_balance_repair(row, now: datetime) -> None:
    """Schedule one account read. Leave a repair that is already waiting."""
    cursor = dict(row.sync_cursor or {})
    existing = _parse(cursor.get("next_reconcile_at"), now)
    if cursor.get("reconcile_reason") == "balance" and existing is not None and existing > now:
        return
    when = balance_repair_at(str(row.id), now)
    cursor["reconcile_reason"] = "balance"
    cursor["reconcile_scope"] = "balance"
    cursor["next_reconcile_at"] = when.isoformat()
    cursor["reconciliation_reason"] = "balance"
    row.sync_cursor = cursor
    row.next_check_at = when


def refresh_needs_provider(network_id: str, cursor: dict) -> bool:
    """Verified TRON balances use the index; legacy balances need one validation."""
    if network_id == "tronMainnet" and cursor.get("backfill_complete"):
        return cursor.get("tron_balance_read_version") != TRON_BALANCE_READ_VERSION
    return True


def record_audit(cursor: dict, *, address_id: str, now: datetime, scope: str, clean: bool) -> dict:
    saved = dict(cursor)
    saved.pop("reconcile_scope", None)
    saved.pop("chain_head", None)
    saved.pop("reconcile_reason", None)
    previous = int(saved.get("consecutive_clean") or 0)
    if scope == "history" and clean:
        clean_count = min(previous + 1, len(AUDIT_LADDER_SECONDS) - 1)
        saved["consecutive_clean"] = clean_count
        saved["last_reconcile_at"] = now.isoformat()
        saved["reconciliation_reason"] = "audit"
        saved["next_reconcile_at"] = next_audit_at(address_id, clean_count, now).isoformat()
        return saved
    if scope == "history":
        saved["consecutive_clean"] = 0
        saved["reconcile_reason"] = "repair"
        saved["last_reconcile_at"] = now.isoformat()
        saved["reconciliation_reason"] = "repair"
        saved["next_reconcile_at"] = repair_followup_at(address_id, now).isoformat()
        return saved
    saved["last_reconcile_at"] = saved.get("last_reconcile_at") or now.isoformat()
    saved["reconciliation_reason"] = "balance"
    if clean:
        clean_count = min(previous, len(AUDIT_LADDER_SECONDS) - 1)
        saved["consecutive_clean"] = clean_count
        saved["next_reconcile_at"] = next_audit_at(address_id, clean_count, now).isoformat()
        return saved
    saved["consecutive_clean"] = 0
    saved["next_reconcile_at"] = next_audit_at(address_id, 0, now).isoformat()
    return saved


def spread_inherited_tron_audits(session) -> int:
    """Spread already-backfilled TRON addresses across 14 days once.

    Rows that already carry ``next_reconcile_at`` or ``consecutive_clean`` are
    left alone, so a worker restart does not reshuffle them.
    """
    from sqlalchemy import text

    result = session.execute(
        text(
            """
            UPDATE monitored_addresses
            SET next_check_at = now() + ((abs(hashtext(id::text)::bigint) % 1209600) * interval '1 second'),
                sync_cursor = sync_cursor || jsonb_build_object(
                    'next_reconcile_at',
                    to_char(
                        (now() AT TIME ZONE 'utc') + ((abs(hashtext(id::text)::bigint) % 1209600) * interval '1 second'),
                        'YYYY-MM-DD"T"HH24:MI:SS"+00:00"'
                    ),
                    'consecutive_clean', 3,
                    'reconciliation_reason', 'audit'
                )
            WHERE network_id = 'tronMainnet'
              AND status IN ('pending_backfill', 'backfilling', 'active', 'grace')
              AND sync_cursor->>'backfill_complete' = 'true'
              AND NOT (sync_cursor ? 'next_reconcile_at')
              AND NOT (sync_cursor ? 'consecutive_clean')
            """
        )
    )
    session.commit()
    return int(result.rowcount or 0)


def schedule_legacy_tron_balance_repairs(session) -> int:
    """Once-only repair of legacy zero-token rows with positive token history.

    A successful strict balance read stamps its version in the cursor. Reads that
    fail leave the version absent and are retried by the existing worker backoff.
    Verified addresses and pending repairs are left on their existing schedules.
    """
    from sqlalchemy import text

    result = session.execute(text("""
        WITH candidates AS (
            SELECT watched.id,
                   LEAST(COALESCE(watched.next_check_at, now()),
                         now() + ((60 + abs(hashtext(watched.id::text)::bigint) % 541) * interval '1 second')) AS repair_at
            FROM monitored_addresses AS watched
            WHERE watched.network_id = 'tronMainnet'
              AND watched.status IN ('active', 'grace')
              AND watched.sync_cursor->>'backfill_complete' = 'true'
              AND COALESCE(watched.sync_cursor->>'tron_balance_read_version', '0') <> :version
              AND COALESCE(watched.sync_cursor->>'reconcile_reason', '') NOT IN ('balance', 'repair')
              AND NOT EXISTS (
                  SELECT 1 FROM address_balances AS native
                  WHERE native.monitored_address_id = watched.id
                    AND native.asset_id = 'trx' AND native.raw_amount <> '0'
              )
              AND EXISTS (
                  SELECT 1 FROM transaction_addresses AS link
                  JOIN normalized_transactions AS tx ON tx.id = link.transaction_id
                  LEFT JOIN address_balances AS balance
                    ON balance.monitored_address_id = watched.id AND balance.asset_id = tx.asset_id
                  WHERE link.monitored_address_id = watched.id
                    AND link.direction = 'incoming' AND tx.asset_id IN ('usdt', 'usdc')
                    AND tx.amount <> '0' AND tx.status <> 'failed'
                    AND COALESCE(balance.raw_amount, '0') = '0'
              )
        )
        UPDATE monitored_addresses AS watched
        SET next_check_at = candidates.repair_at,
            sync_cursor = watched.sync_cursor || jsonb_build_object(
                'reconcile_reason', 'balance', 'reconcile_scope', 'balance',
                'reconciliation_reason', 'balance', 'consecutive_clean', 0,
                'next_reconcile_at', candidates.repair_at)
        FROM candidates WHERE watched.id = candidates.id
    """), {"version": str(TRON_BALANCE_READ_VERSION)})
    session.commit()
    return int(result.rowcount or 0)


def _parse(value, now: datetime) -> datetime | None:
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    if stamp.tzinfo is None:
        return stamp.replace(tzinfo=now.tzinfo)
    return stamp
