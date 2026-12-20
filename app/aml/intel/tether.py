"""Official USDT issuer events plus independent current-state reconciliation. Read-only."""

import hashlib, re
import time
import threading
from datetime import timedelta
import httpx
from Crypto.Hash import keccak
from sqlalchemy import select
from app.addresses import tron_from_evm, tron_evm_hex, normalize_tron
from app.aml.models import AMLSyncState, AMLSource
from app.timeutil import utcnow
from .registry import load
from .ingestion import ensure_sources, source_lock, address_row
from .models import IssuerStatus, Address

EVENTS = {
    name: "0x"
    + keccak.new(
        digest_bits=256,
        data=(
            name
            + ("(address,uint256)" if name == "DestroyedBlackFunds" else "(address)")
        ).encode(),
    ).hexdigest()
    for name in ("AddedBlackList", "RemovedBlackList", "DestroyedBlackFunds")
}
SELECTOR = keccak.new(digest_bits=256, data=b"isBlackListed(address)").hexdigest()[:8]


class IssuerClient:
    def __init__(self, settings, adapters, client=None):
        self.rpc_lock = threading.Lock()
        self.last_rpc = 0.0
        self.eth_verified = False
        self.settings = settings
        self.adapters = adapters
        self.http = client or httpx.Client(
            timeout=15,
            follow_redirects=False,
            headers={"User-Agent": "ShixpeerWallet/1.0"},
        )

    def rpc(self, method, params):
        if not self.eth_verified:
            if self._rpc_request("eth_chainId", []) != "0x1":
                raise ValueError("issuer_rpc_wrong_network")
            self.eth_verified = True
        return self._rpc_request(method, params)

    def tron_read(self, method, path, body):
        from app.providers import ProviderRateLimit, QUERY_REASON

        token = QUERY_REASON.set("aml-issuer")
        try:
            for attempt in range(3):
                try:
                    return getattr(self.adapters["tronMainnet"], method)(path, body)
                except ProviderRateLimit as error:
                    if attempt == 2:
                        raise
                    time.sleep(min(max(error.retry_after, 0.1), 5))
        finally:
            QUERY_REASON.reset(token)

    def _rpc_request(self, method, params):
        from .fetch import allowed

        allowed(self.settings.aml_intel_eth_rpc, load(self.settings)["tether-ethereum"])
        with self.rpc_lock:
            time.sleep(max(0, 1.0 - (time.monotonic() - self.last_rpc)))
            self.last_rpc = time.monotonic()
        r = self.http.post(
            self.settings.aml_intel_eth_rpc,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        )
        r.raise_for_status()
        body = r.json()
        if "error" in body or "result" not in body:
            raise ValueError("issuer_rpc_unavailable")
        return body["result"]

    def state(self, network, address):
        p = load(self.settings)[
            "tether-tron" if network == "tronMainnet" else "tether-ethereum"
        ]
        if network == "tronMainnet":
            stable = False
            block = self.tron_read("_post", "/walletsolidity/getnowblock", {})
            for _ in range(3):
                height = block["block_header"]["raw_data"]["number"]
                blockhash = block["blockID"]
                raw = self.tron_read(
                    "_post",
                    "/walletsolidity/triggerconstantcontract",
                    {
                        "owner_address": p["contract"],
                        "contract_address": p["contract"],
                        "visible": True,
                        "function_selector": "isBlackListed(address)",
                        "parameter": tron_evm_hex(address)[2:].rjust(64, "0"),
                    },
                )
                if raw.get("result", {}).get("result") is not True:
                    raise ValueError("issuer_state_unavailable")
                values = raw.get("constant_result")
                if not isinstance(values, list) or len(values) != 1:
                    raise ValueError("issuer_state_schema")
                after = self.tron_read("_post", "/walletsolidity/getnowblock", {})
                if after.get("blockID") == blockhash:
                    stable = True
                    result = values[0]
                    break
                # The closing head is already the opening head for the next attempt.
                # An extra getnowblock would waste quota and can phase-lock retries to
                # TRON's three-second block cadence under a one-request/second budget.
                block = after
            if not stable:
                raise ValueError("issuer_state_block_changed")
        elif network == "ethereum":
            block = self.rpc("eth_getBlockByNumber", ["finalized", False])
            height = int(block["number"], 16)
            blockhash = block["hash"]
            result = self.rpc(
                "eth_call",
                [
                    {
                        "to": p["contract"],
                        "data": "0x" + SELECTOR + address[2:].rjust(64, "0"),
                    },
                    block["number"],
                ],
            ).removeprefix("0x")
        else:
            raise ValueError("issuer_network_unsupported")
        if (
            result not in ("0" * 64, "0" * 63 + "1")
            or not height
            or not re.fullmatch(r"(?:0x)?[a-fA-F0-9]{64}", blockhash)
        ):
            raise ValueError("issuer_boolean_or_block_invalid")
        return result.endswith("1"), height, blockhash

    def tron_events(self, contract, event, cursor):
        # Existing API client supplies its approved key and shared provider budget.
        params = {
            "event_name": event,
            "only_confirmed": "true",
            "order_by": "block_timestamp,asc",
            "limit": 200,
            "min_block_timestamp": cursor.get(
                "windowStart", cursor.get("timestamp", 0)
            ),
        }
        if cursor.get("fingerprint"):
            params["fingerprint"] = cursor["fingerprint"]

        # TronAdapter._get uses the same gate/session as its existing indexer.
        return self.tron_read("_get", "/v1/contracts/" + contract + "/events", params)

    def eth_logs(self, contract, start, end):
        return self.rpc(
            "eth_getLogs",
            [
                {
                    "address": contract,
                    "fromBlock": hex(start),
                    "toBlock": hex(end),
                    "topics": [list(EVENTS.values())],
                }
            ],
        )


def record(
    session, policy, address, txid, index, height, event, evidence, observed_at=None
):
    if event not in EVENTS and event != "ReconciledState":
        raise ValueError("issuer_event_unknown")
    row = address_row(session, policy["networks"][0], address)
    if session.scalar(
        select(IssuerStatus.id).where(
            IssuerStatus.network == row.network,
            IssuerStatus.contract == policy["contract"],
            IssuerStatus.tx_id == txid,
            IssuerStatus.event_index == index,
        )
    ):
        return False
    session.add(
        IssuerStatus(
            source_id=policy["key"],
            address_id=row.id,
            network=row.network,
            contract=policy["contract"],
            tx_id=txid,
            event_index=index,
            block_height=height,
            event=event,
            frozen=evidence["frozen"]
            if event == "ReconciledState"
            else event != "RemovedBlackList",
            observed_at=observed_at or utcnow(),
            evidence=evidence,
        )
    )
    session.flush()
    return True


def reconcile(session, client, network, address):
    ensure_sources(session, client.settings)
    p = load(client.settings)[
        "tether-tron" if network == "tronMainnet" else "tether-ethereum"
    ]
    addr = address_row(session, network, address)
    frozen, height, blockhash = client.state(network, addr.canonical)
    txid = (
        "state:"
        + blockhash
        + ":"
        + hashlib.sha256(addr.canonical.encode()).hexdigest()[:16]
    )
    record(
        session,
        p,
        addr.canonical,
        txid,
        -1,
        height,
        "ReconciledState",
        {
            "frozen": frozen,
            "blockHash": blockhash,
            "contract": p["contract"],
            "method": "isBlackListed(address)",
            "readAt": utcnow().isoformat(),
        },
    )
    # Same block/read is idempotent. Proof timestamps remain tied to a real read, not an expired cache.
    return frozen, height


def sync(session, key, client):
    policies = ensure_sources(session, client.settings)
    p = policies[key]
    if not source_lock(session, key):
        return {"source": key, "status": "already_running"}
    now = utcnow()
    state = session.get(AMLSyncState, "intel:" + key)
    if state is None:
        state = AMLSyncState(source_id="intel:" + key, cursor={})
        session.add(state)
    cursor = dict(state.cursor or {})
    count = 0
    caught_up = False
    try:
        if key == "tether-ethereum":
            head = client.rpc("eth_getBlockByNumber", ["finalized", False])
            latest = int(head["number"], 16)
            start = max(
                p["start_block"], int(cursor.get("nextBlock", p["start_block"]))
            )
            end = min(latest, start + client.settings.aml_intel_eth_log_blocks - 1)
            logs = client.eth_logs(p["contract"], start, end) if start <= end else []
            if not isinstance(logs, list):
                raise ValueError("issuer_log_schema")
            for log in logs:
                if (
                    log.get("removed") is True
                    or log.get("address", "").lower() != p["contract"]
                ):
                    raise ValueError("unverified_issuer_log")
                event = next(
                    (
                        name
                        for name, topic in EVENTS.items()
                        if log.get("topics") == [topic]
                    ),
                    None,
                )
                data = log.get("data", "").removeprefix("0x")
                if (
                    event is None
                    or len(data) != (128 if event == "DestroyedBlackFunds" else 64)
                    or data[:24] != "0" * 24
                ):
                    raise ValueError("issuer_event_schema")
                txid = log.get("transactionHash", "")
                height = int(log["blockNumber"], 16)
                if (
                    not re.fullmatch("0x[0-9a-fA-F]{64}", txid)
                    or not start <= height <= end
                ):
                    raise ValueError("issuer_event_identity")
                count += record(
                    session,
                    p,
                    "0x" + data[24:64],
                    txid,
                    int(log["logIndex"], 16),
                    height,
                    event,
                    {
                        "blockHash": log["blockHash"],
                        "contract": p["contract"],
                        "rawData": log["data"],
                    },
                )
            cursor.update(
                nextBlock=max(start, end + 1),
                head=latest,
                bootstrapFrom=p["start_block"],
            )
            caught_up = end >= latest
        else:
            by_event = dict(cursor.get("events", {}))
            all_done = True
            for event in EVENTS:
                part = dict(by_event.get(event, {}))
                body = client.tron_events(p["contract"], event, part)
                if body.get("success") is not True or not isinstance(
                    body.get("data"), list
                ):
                    raise ValueError("issuer_tron_event_schema")
                timestamp = part.get("timestamp", 0)
                for log in body["data"]:
                    raw = log.get("result", {})
                    address = raw.get("_user") or raw.get("_blackListedUser")
                    address = normalize_tron(address or "") or tron_from_evm(
                        address or ""
                    )
                    txid = log.get("transaction_id", "")
                    height = log.get("block_number")
                    index = log.get("event_index")
                    if (
                        not address
                        or not re.fullmatch("[0-9a-fA-F]{64}", txid)
                        or not isinstance(height, int)
                        or not isinstance(index, int)
                        or log.get("event_name") != event
                    ):
                        raise ValueError("issuer_tron_event_identity")
                    if (
                        log.get("contract_address")
                        and normalize_tron(log["contract_address"]) != p["contract"]
                    ):
                        raise ValueError("issuer_contract_mismatch")
                    count += record(
                        session,
                        p,
                        address,
                        txid,
                        index,
                        height,
                        event,
                        {
                            "contract": p["contract"],
                            "rawResult": raw,
                            "blockTimestamp": log["block_timestamp"],
                        },
                    )
                    timestamp = max(timestamp, int(log["block_timestamp"]))
                meta = body.get("meta", {})
                next_token = (
                    meta.get("fingerprint")
                    if meta.get("links", {}).get("next")
                    else None
                )
                part = {
                    "timestamp": timestamp,
                    "windowStart": part.get("windowStart", part.get("timestamp", 0)),
                    "fingerprint": next_token,
                }
                if next_token:
                    all_done = False
                else:
                    part = {"timestamp": timestamp}
                by_event[event] = part
            cursor["events"] = by_event
            caught_up = all_done
        state.cursor = cursor
        state.checked_at = now
        state.last_success = now
        state.error = None
        source = session.get(AMLSource, key)
        source.status = "current" if caught_up else "catching_up"
        source.verified_at = now
        source.expires_at = now + timedelta(minutes=5)
        source.version = hashlib.sha256(str(cursor).encode()).hexdigest()
        session.commit()
        return {
            "source": key,
            "status": source.status,
            "eventsAdded": count,
            "checkpoint": cursor,
        }
    except Exception:
        session.rollback()
        state = session.get(AMLSyncState, "intel:" + key)
        if state is None:
            state = AMLSyncState(source_id="intel:" + key, cursor={})
            session.add(state)
        state.checked_at = now
        state.error = "issuer_sync_failed"
        session.commit()
        raise


def daily_reconcile(session, client, key, limit=10):
    if not source_lock(session, "daily:" + key):
        return 0
    p = load(client.settings)[key]
    network = p["networks"][0]
    # Bound each iteration; persistent keyset checkpoint allows every observed issuer address to be visited.
    state = session.get(AMLSyncState, "intel:reconcile:" + key)
    if state is None:
        state = AMLSyncState(source_id="intel:reconcile:" + key, cursor={})
        session.add(state)
    cursor = state.cursor or {}
    started = (
        cursor.get("cycleStartedAt")
        if cursor.get("inProgress")
        else utcnow().isoformat()
    )
    last = (
        cursor.get("after", "")
        if cursor.get("inProgress", bool(cursor.get("after")))
        else ""
    )
    query = (
        select(Address)
        .where(
            Address.network == network,
            Address.canonical > last,
            Address.id.in_(
                select(IssuerStatus.address_id).where(IssuerStatus.source_id == key)
            ),
        )
        .order_by(Address.canonical)
        .limit(limit)
    )
    rows = session.scalars(query).all()
    completed = last
    for addr in rows:
        try:
            # Retain successful reads if a later address fails. Keep the source lock
            # until one atomic commit, and never move the cursor past the failed read.
            with session.begin_nested():
                reconcile(session, client, network, addr.canonical)
            completed = addr.canonical
        except Exception:
            state.checked_at = utcnow()
            state.cursor = {
                "after": completed,
                "cycleStartedAt": started,
                "inProgress": True,
            }
            state.error = "daily_reconciliation_failed"
            session.commit()
            raise
    state.checked_at = utcnow()
    state.cursor = {
        "after": rows[-1].canonical if len(rows) == limit else "",
        "cycleStartedAt": started,
        "inProgress": len(rows) == limit,
    }
    if len(rows) < limit:
        state.last_success = utcnow()
    state.error = None
    session.commit()
    return len(rows)


def reconciliation_due(session, key):
    from datetime import datetime
    from app.aml.domain import aware

    state = session.get(AMLSyncState, "intel:reconcile:" + key)
    if state is None or state.error or not state.last_success:
        return True
    cursor = state.cursor or {}
    if cursor.get("inProgress") or ("inProgress" not in cursor and cursor.get("after")):
        return True
    start = (
        aware(datetime.fromisoformat(cursor["cycleStartedAt"]))
        if cursor.get("cycleStartedAt")
        else aware(state.last_success)
    )
    return (utcnow() - start).total_seconds() >= 86400


def reconciliation_coverage(session, key):
    """A sample read is not proof that a complete issuer ledger was reconciled."""
    from datetime import datetime
    from sqlalchemy import func, or_
    from app.aml.domain import aware

    state = session.get(AMLSyncState, "intel:reconcile:" + key)
    cursor = (state.cursor or {}) if state else {}
    started = cursor.get("cycleStartedAt")
    try:
        since = aware(datetime.fromisoformat(started)) if started else None
    except (TypeError, ValueError):
        since = None
    events = (
        select(
            IssuerStatus.address_id, func.max(IssuerStatus.block_height).label("height")
        )
        .where(IssuerStatus.source_id == key, IssuerStatus.event != "ReconciledState")
        .group_by(IssuerStatus.address_id)
        .subquery()
    )
    proofs = (
        select(
            IssuerStatus.address_id, func.max(IssuerStatus.block_height).label("height")
        )
        .where(
            IssuerStatus.source_id == key,
            IssuerStatus.event == "ReconciledState",
            IssuerStatus.observed_at >= (since or utcnow()),
        )
        .group_by(IssuerStatus.address_id)
        .subquery()
    )
    known = session.scalar(select(func.count()).select_from(events))
    missing = session.scalar(
        select(func.count())
        .select_from(
            events.outerjoin(proofs, events.c.address_id == proofs.c.address_id)
        )
        .where(or_(proofs.c.height.is_(None), proofs.c.height < events.c.height))
    )
    complete = bool(
        state
        and state.last_success
        and not state.error
        and since
        and not cursor.get("inProgress")
        and not cursor.get("after")
        and 0 <= (utcnow() - since).total_seconds() < 86400
        and known > 0
        and missing == 0
    )
    return {
        "complete": complete,
        "knownAddresses": known,
        "unverifiedAddresses": missing,
        "lastCompletedAt": state.last_success.isoformat()
        if state and state.last_success
        else None,
        "inProgress": bool(cursor.get("inProgress") or cursor.get("after")),
    }
