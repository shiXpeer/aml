"""Blockchain adapters. Network details stay behind this boundary."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

from app.addresses import normalize_tron
from app.chains import CHAINS, AssetSpec, ChainSpec, tokens
from app.config import Settings
from app.finality import ConfirmationState, evaluate
from app.providers import ProviderGate, ProviderRateLimit, ProviderRejected, ProviderUnavailable
from app.reconcile import TRON_BALANCE_READ_VERSION

log = logging.getLogger("shixpeer.adapter")


@dataclass
class BalanceUpdate:
    asset_id: str
    raw_amount: str
    block_height: int | None = None


@dataclass
class TransferUpdate:
    tx_id: str
    event_index: int
    asset_id: str
    contract: str | None
    from_address: str
    to_address: str
    amount: str
    block_height: int | None
    block_timestamp: datetime | None
    success: bool | None
    solidified: bool = False
    fee_raw: str | None = None
    fee_authoritative: bool = False
    meta: dict = field(default_factory=dict)


@dataclass
class SyncBatch:
    balances: list[BalanceUpdate]
    transfers: list[TransferUpdate]
    called_contracts: list[str]
    latest_block: int | None
    solid_block: int | None
    cursor: dict
    backfill_complete: bool


class BlockchainAdapter:
    network_id: str

    def normalize_address(self, value: str) -> str | None:
        raise NotImplementedError

    def fetch_current_height(self) -> tuple[int | None, int | None]:
        raise NotImplementedError

    def determine_confirmation_state(self, **kwargs) -> ConfirmationState:
        raise NotImplementedError

    def backfill(self, address: str, cursor: dict) -> SyncBatch:
        raise NotImplementedError

    def incremental_sync(self, address: str, cursor: dict, *, reconcile: bool) -> SyncBatch:
        raise NotImplementedError


def _ms_to_dt(value) -> datetime | None:
    try:
        millis = int(value)
    except (TypeError, ValueError):
        return None
    if millis <= 0:
        return None
    return datetime.fromtimestamp(millis / 1000, tz=timezone.utc)


def _integer(value) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return 0
    if isinstance(value, dict):
        if "_" in value:
            return _integer(value.get("_"))
        return 0
    return 0


def _direction(owner: str, sender: str, recipient: str) -> str:
    if sender == owner:
        return "outgoing"
    return "incoming"


class TronAdapter(BlockchainAdapter):
    def __init__(self, spec: ChainSpec, base_url: str, api_key: str, gate: ProviderGate, page_limit: int = 40, max_pages: int = 5, address_polling: bool = False):
        self.address_polling = address_polling
        self.spec = spec
        self.network_id = spec.network_id
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key.strip()
        self.gate = gate
        self.page_limit = max(1, min(page_limit, 200))
        self.max_pages = max(1, max_pages)
        self.client = httpx.Client(timeout=gate.timeout)

    def close(self) -> None:
        self.client.close()

    def normalize_address(self, value: str) -> str | None:
        return normalize_tron(value)

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["TRON-PRO-API-KEY"] = self.api_key
        return headers

    def _get(self, path: str, params: dict | None = None) -> dict:
        url = self.base_url + path
        if params:
            query = "&".join(f"{key}={value}" for key, value in params.items() if value is not None)
            url = f"{url}?{query}"
        response = self.gate.request("GET", url, headers=self._headers(), client=self.client)
        body = response.json()
        if isinstance(body, dict) and body.get("success") is False:
            message = str(body.get("error") or "request failed")
            lowered = message.lower()
            if any(word in lowered for word in ("rate", "suspended", "rps", "too many")):
                raise ProviderRateLimit(5)
            raise ProviderUnavailable(message[:180])
        return body if isinstance(body, dict) else {}

    def _post(self, path: str, payload: dict) -> dict:
        response = self.gate.request("POST", self.base_url + path, headers=self._headers(), json=payload, client=self.client)
        body = response.json()
        return body if isinstance(body, dict) else {}

    def fetch_current_height(self) -> tuple[int | None, int | None]:
        latest = self._block("/wallet/getnowblock")
        solid = self._block("/walletsolidity/getnowblock")
        return latest, solid

    def _block(self, path: str) -> int | None:
        try:
            body = self._post(path, {})
        except (ProviderRateLimit, ProviderRejected, ProviderUnavailable):
            return None
        header = ((body.get("block_header") or {}).get("raw_data") or {})
        number = _integer(header.get("number"))
        return number or None

    def determine_confirmation_state(self, **kwargs) -> ConfirmationState:
        return evaluate(target=self.spec.finality_blocks, **kwargs)

    def backfill(self, address: str, cursor: dict) -> SyncBatch:
        return self._sync(address, cursor, paging=True, reconcile=True)

    def incremental_sync(self, address: str, cursor: dict, *, reconcile: bool) -> SyncBatch:
        if not reconcile:
            kept = dict(cursor or {})
            kept["backfill_complete"] = True
            return SyncBatch([], [], [], None, None, kept, True)
        return self._sync(address, cursor, paging=False, reconcile=True)

    def _sync(self, address: str, cursor: dict, *, paging: bool, reconcile: bool) -> SyncBatch:
        canonical = self.normalize_address(address)
        if not canonical:
            raise ProviderRejected("invalid address")
        if self.address_polling:
            from app.address_poll import poll
            return poll(self, canonical, cursor)
        scope = str((cursor or {}).get("reconcile_scope") or "history")
        head = (cursor or {}).get("chain_head")
        if head:
            latest, solid = int(head), int(head)
        else:
            latest, solid = self.fetch_current_height()
        balances = self._balances(canonical, latest)
        if scope == "balance" and not paging:
            kept = dict(cursor or {})
            kept.pop("reconcile_scope", None)
            kept.pop("chain_head", None)
            kept["backfill_complete"] = bool(kept.get("backfill_complete", True))
            kept["tron_balance_read_version"] = TRON_BALANCE_READ_VERSION
            return SyncBatch(balances, [], [], latest, solid, kept, True)
        streams = self._unify_trc20_cursor(dict((cursor or {}).get("streams") or {}))
        transfers: list[TransferUpdate] = []
        called: list[str] = []
        complete = True
        trx_cursor = dict(streams.get("trx") or {})
        trx_rows, trx_next, trx_done = self._drain_transactions(canonical, trx_cursor, paging=paging, reconcile=reconcile)
        transfers.extend(self._native_transfers(canonical, trx_rows))
        called.extend(self._called_contracts(canonical, trx_rows))
        streams["trx"] = {"pages": int(trx_cursor.get("pages") or 0), "fingerprint": trx_next, "done": trx_done, "min_timestamp": trx_cursor.get("min_timestamp")}
        if paging and not trx_done:
            complete = False
        trc_state = dict(streams.get("trc20") or {})
        trc_rows, trc_next, trc_done = self._trc20(canonical, trc_state, paging=paging, reconcile=reconcile)
        transfers.extend(trc_rows)
        streams["trc20"] = {
            "pages": int(trc_state.get("pages") or 0),
            "fingerprint": trc_next,
            "done": trc_done,
            "min_timestamp": trc_state.get("min_timestamp"),
        }
        if paging and not trc_done:
            complete = False
        if not paging:
            complete = bool((cursor or {}).get("backfill_complete", True))
        return SyncBatch(
            balances=balances,
            transfers=transfers,
            called_contracts=sorted(set(called)),
            latest_block=latest,
            solid_block=solid,
            cursor={"streams": streams, "backfill_complete": complete, "tron_balance_read_version": TRON_BALANCE_READ_VERSION},
            backfill_complete=complete,
        )

    def _balances(self, address: str, height: int | None) -> list[BalanceUpdate]:
        body = self._get(f"/v1/accounts/{address}")
        data = body.get("data")
        if not isinstance(data, list):
            raise ProviderUnavailable("Account balance response is incomplete")
        row = data[0] if data else {}
        if not row:
            # TronGrid omits an account that was never activated. TRC-20 can still sit in the
            # token contract, and the transfer history is indexed, so a missing row is not zero.
            updates = [BalanceUpdate("trx", str(self._account_balance(address)), height)]
            for asset in tokens(self.spec):
                raw = self._balance_of(address, asset)
                if raw is None:
                    raise ProviderUnavailable("TRC-20 balance could not be verified")
                updates.append(BalanceUpdate(asset.asset_id, str(raw), height))
            return updates
        updates = [BalanceUpdate("trx", str(_balance_integer(row.get("balance", 0))), height)]
        listed = "trc20" in row
        token_map = _trc20_map(row.get("trc20")) if listed else None
        for asset in tokens(self.spec):
            if token_map is not None and asset.contract:
                updates.append(BalanceUpdate(asset.asset_id, str(token_map.get(asset.contract, 0)), height))
            else:
                raw = self._balance_of(address, asset)
                if raw is None:
                    raise ProviderUnavailable("TRC-20 balance could not be verified")
                updates.append(BalanceUpdate(asset.asset_id, str(raw), height))
        return updates

    def _account_balance(self, address: str) -> int:
        body = self._post("/wallet/getaccount", {"address": address, "visible": True})
        if not body:
            return 0  # A successful empty getaccount response means not activated.
        if "Error" in body or "error" in body or "address" not in body:
            raise ProviderUnavailable("TRX balance could not be verified")
        return _balance_integer(body.get("balance", 0))

    def _balance_of(self, address: str, asset: AssetSpec) -> int | None:
        parameter = _address_parameter(address)
        if not parameter or not asset.contract:
            return None
        body = self._post(
            "/wallet/triggerconstantcontract",
            {
                "owner_address": address,
                "contract_address": asset.contract,
                "function_selector": "balanceOf(address)",
                "parameter": parameter,
                "visible": True,
            },
        )
        if (body.get("result") or {}).get("result") is False:
            return None
        results = body.get("constant_result") or []
        if not results:
            return None
        try:
            return int(results[0], 16)
        except (TypeError, ValueError):
            return None

    def _transactions(self, address: str, state: dict, *, paging: bool, reconcile: bool) -> tuple[list[dict], str | None, bool]:
        if not paging and state.get("done") and not reconcile:
            params = {
                "only_confirmed": "false",
                "limit": str(self.page_limit),
                "min_timestamp": state.get("min_timestamp") or None,
            }
        else:
            params = {"only_confirmed": "false", "limit": str(self.page_limit)}
            if paging and state.get("fingerprint"):
                params["fingerprint"] = state["fingerprint"]
        pages_done = int(state.get("pages") or 0)
        if paging and pages_done >= self.max_pages:
            return [], state.get("fingerprint"), True
        body = self._get(f"/v1/accounts/{address}/transactions", params)
        rows = body.get("data") or []
        fingerprint = (body.get("meta") or {}).get("fingerprint")
        _note_timestamp(state, rows)
        done = not fingerprint or not rows or not paging or pages_done + 1 >= self.max_pages
        return rows, fingerprint, done

    def _drain_transactions(self, address: str, state: dict, *, paging: bool, reconcile: bool) -> tuple[list[dict], str | None, bool]:
        rows: list[dict] = []
        fingerprint = state.get("fingerprint")
        done = False
        while True:
            if paging and int(state.get("pages") or 0) >= self.max_pages:
                return rows, fingerprint, True
            page, fingerprint, done = self._transactions(address, state, paging=paging, reconcile=reconcile)
            rows.extend(page)
            state["pages"] = int(state.get("pages") or 0) + 1
            state["fingerprint"] = fingerprint
            state["done"] = done
            if done or not paging:
                return rows, fingerprint, done

    def _unify_trc20_cursor(self, streams: dict) -> dict:
        if "trc20" in streams:
            return streams
        legacy_ids = [asset.asset_id for asset in tokens(self.spec) if asset.asset_id in streams]
        if not legacy_ids:
            return streams
        stamps: list[int] = []
        dones: list[bool] = []
        for asset_id in legacy_ids:
            item = streams.pop(asset_id) or {}
            if item.get("min_timestamp"):
                stamps.append(_integer(item.get("min_timestamp")))
            dones.append(bool(item.get("done")))
        streams["trc20"] = {
            "pages": 0,
            "fingerprint": None,
            "done": all(dones) if dones else False,
            "min_timestamp": str(min(stamps)) if any(stamps) else None,
        }
        return streams

    def _trc20(self, address: str, state: dict, *, paging: bool, reconcile: bool) -> tuple[list[TransferUpdate], str | None, bool]:
        """One address-level TRC-20 stream, filtered to wallet assets. Page size is the provider maximum."""
        supported: dict[str, AssetSpec] = {}
        for asset in tokens(self.spec):
            if not asset.contract:
                continue
            canonical = self.normalize_address(asset.contract) or asset.contract
            supported[canonical] = asset
        limit = 200
        params: dict[str, str] = {"only_confirmed": "false", "limit": str(limit)}
        if paging and state.get("fingerprint"):
            params["fingerprint"] = state["fingerprint"]
        elif not paging and state.get("min_timestamp") and not reconcile:
            params["min_timestamp"] = str(state["min_timestamp"])
        pages_done = int(state.get("pages") or 0)
        if paging and pages_done >= self.max_pages:
            return [], state.get("fingerprint"), True
        updates: list[TransferUpdate] = []
        fingerprint = state.get("fingerprint")
        done = False
        fetched = 0
        while fetched < self.max_pages and pages_done + fetched < self.max_pages:
            body = self._get(f"/v1/accounts/{address}/transactions/trc20", params)
            rows = body.get("data") or []
            fingerprint = (body.get("meta") or {}).get("fingerprint")
            updates.extend(self._map_trc20(address, rows, supported))
            _note_timestamp(state, rows)
            fetched += 1
            if not rows or not fingerprint:
                done = True
                break
            if paging and pages_done + fetched >= self.max_pages:
                done = True
                break
            if not paging and len(rows) < limit:
                done = True
                break
            if not paging and fetched >= self.max_pages:
                done = True
                break
            params["fingerprint"] = fingerprint
            if paging:
                continue
            done = False
        if not done and pages_done + fetched >= self.max_pages:
            done = True
        if not paging:
            done = True
        state["pages"] = pages_done + fetched
        state["done"] = done
        return updates, fingerprint, done

    def _map_trc20(self, address: str, rows: list[dict], supported: dict[str, AssetSpec]) -> list[TransferUpdate]:
        updates: list[TransferUpdate] = []
        for row in rows:
            if row.get("type") != "Transfer":
                continue
            token = row.get("token_info") if isinstance(row.get("token_info"), dict) else {}
            contract = self.normalize_address(str(token.get("address") or ""))
            asset = supported.get(contract or "")
            if asset is None:
                continue
            tx_id = row.get("transaction_id") or ""
            sender = self.normalize_address(row.get("from") or "")
            recipient = self.normalize_address(row.get("to") or "")
            if not tx_id or not sender or not recipient or address not in {sender, recipient}:
                continue
            updates.append(
                TransferUpdate(
                    tx_id=tx_id,
                    event_index=1,
                    asset_id=asset.asset_id,
                    contract=asset.contract,
                    from_address=sender,
                    to_address=recipient,
                    amount=str(row.get("value") or "0"),
                    block_height=_integer(row.get("block_number") or row.get("blockNumber")) or None,
                    block_timestamp=_ms_to_dt(row.get("block_timestamp")),
                    success=True,
                    meta={"symbol": asset.symbol, "decimals": asset.decimals},
                )
            )
        return updates

    def _native_transfers(self, owner: str, rows: list[dict]) -> list[TransferUpdate]:
        updates: list[TransferUpdate] = []
        for row in rows:
            tx_id = row.get("txID") or ""
            if not tx_id:
                continue
            contract = (((row.get("raw_data") or {}).get("contract") or [{}])[0]) or {}
            contract_type = contract.get("type")
            value = ((contract.get("parameter") or {}).get("value") or {})
            ret = ((row.get("ret") or [{}])[0].get("contractRet")) or "SUCCESS"
            success = str(ret).upper() == "SUCCESS"
            timestamp = _ms_to_dt(row.get("block_timestamp"))
            height = _integer(row.get("blockNumber") or row.get("block_number")) or None
            meta = _resource_meta(row)
            if contract_type == "TransferContract":
                sender = self.normalize_address(str(value.get("owner_address") or ""))
                recipient = self.normalize_address(str(value.get("to_address") or ""))
                if sender and recipient and owner in {sender, recipient}:
                    updates.append(
                        TransferUpdate(
                            tx_id=tx_id,
                            event_index=0,
                            asset_id="trx",
                            contract=None,
                            from_address=sender,
                            to_address=recipient,
                            amount=str(_integer(value.get("amount"))),
                            block_height=height,
                            block_timestamp=timestamp,
                            success=success,
                            meta=meta,
                        )
                    )
            emitted = 0
            for item in row.get("internal_transactions") or []:
                data = item.get("data") or {}
                if data.get("rejected") is True:
                    continue
                amount = _call_sun(data.get("call_value"))
                if amount <= 0:
                    continue
                sender = self.normalize_address(str(item.get("from_address") or ""))
                recipient = self.normalize_address(str(item.get("to_address") or ""))
                if not sender or not recipient or owner not in {sender, recipient}:
                    continue
                event_index = 10 + emitted if contract_type == "TransferContract" or emitted > 0 else 0
                emitted += 1
                updates.append(
                    TransferUpdate(
                        tx_id=tx_id,
                        event_index=event_index,
                        asset_id="trx",
                        contract=None,
                        from_address=sender,
                        to_address=recipient,
                        amount=str(amount),
                        block_height=height,
                        block_timestamp=timestamp,
                        success=success,
                        meta=meta,
                    )
                )
        return updates

    def _called_contracts(self, owner: str, rows: list[dict]) -> list[str]:
        found: list[str] = []
        seen: set[str] = set()
        for row in rows:
            ret = ((row.get("ret") or [{}])[0].get("contractRet")) or "SUCCESS"
            if str(ret).upper() != "SUCCESS":
                continue
            contract = (((row.get("raw_data") or {}).get("contract") or [{}])[0]) or {}
            if contract.get("type") != "TriggerSmartContract":
                continue
            value = ((contract.get("parameter") or {}).get("value") or {})
            caller = self.normalize_address(str(value.get("owner_address") or ""))
            target = self.normalize_address(str(value.get("contract_address") or ""))
            if caller != owner or not target or target == owner or target in seen:
                continue
            seen.add(target)
            found.append(target)
        return found

    def transaction_info(self, tx_id: str) -> dict:
        info = self._post("/wallet/gettransactioninfobyid", {"value": tx_id})
        solid = {}
        try:
            solid = self._post("/walletsolidity/gettransactionbyid", {"value": tx_id})
        except (ProviderRateLimit, ProviderRejected, ProviderUnavailable):
            solid = {}
        return {"info": info, "solidified": bool(solid.get("txID"))}


class FakeAdapter(BlockchainAdapter):
    """Development stand-in. Production startup rejects this mode."""

    def __init__(self, spec: ChainSpec):
        self.spec = spec
        self.network_id = spec.network_id
        self.calls = 0

    def normalize_address(self, value: str) -> str | None:
        return normalize_tron(value)

    def fetch_current_height(self) -> tuple[int | None, int | None]:
        return 1_000, 990

    def determine_confirmation_state(self, **kwargs) -> ConfirmationState:
        return evaluate(target=self.spec.finality_blocks, **kwargs)

    def backfill(self, address: str, cursor: dict) -> SyncBatch:
        return self._batch(address, cursor, complete=True)

    def incremental_sync(self, address: str, cursor: dict, *, reconcile: bool) -> SyncBatch:
        return self._batch(address, cursor, complete=True)

    def _batch(self, address: str, cursor: dict, *, complete: bool) -> SyncBatch:
        self.calls += 1
        canonical = self.normalize_address(address) or address
        when = datetime(2024, 1, 1, tzinfo=timezone.utc)
        balances = [BalanceUpdate(asset.asset_id, "0" if asset.asset_id != "trx" else "5000000", 1_000) for asset in self.spec.assets]
        transfer = TransferUpdate(
            tx_id="fake-" + canonical[:8],
            event_index=0,
            asset_id="trx",
            contract=None,
            from_address="T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            to_address=canonical,
            amount="1000000",
            block_height=980,
            block_timestamp=when,
            success=True,
            solidified=True,
            meta={"symbol": "TRX", "decimals": 6},
        )
        return SyncBatch(
            balances=balances,
            transfers=[transfer],
            called_contracts=[],
            latest_block=1_000,
            solid_block=990,
            cursor={"backfill_complete": complete, "streams": {}},
            backfill_complete=complete,
        )


class EventOnlyAdapter(BlockchainAdapter):
    """No chain calls. Events fill the index. Reconciliation is a no-op until a query URL exists."""

    def __init__(self, spec: ChainSpec):
        self.spec = spec
        self.network_id = spec.network_id

    def normalize_address(self, value: str) -> str | None:
        from app.addresses import normalize_address

        return normalize_address(self.network_id, value)

    def fetch_current_height(self) -> tuple[int | None, int | None]:
        return None, None

    def determine_confirmation_state(self, **kwargs) -> ConfirmationState:
        return evaluate(target=self.spec.finality_blocks, **kwargs)

    def backfill(self, address: str, cursor: dict) -> SyncBatch:
        return self._empty(cursor)

    def incremental_sync(self, address: str, cursor: dict, *, reconcile: bool) -> SyncBatch:
        return self._empty(cursor)

    def _empty(self, cursor: dict) -> SyncBatch:
        return SyncBatch([], [], [], None, None, {"backfill_complete": True, "streams": cursor.get("streams") or {}}, True)


def build_adapters(settings: Settings, gate: ProviderGate | None = None) -> dict[str, BlockchainAdapter]:
    mode = settings.provider_mode.strip().lower()
    if mode == "fake":
        return {key: FakeAdapter(spec) for key, spec in CHAINS.items()}
    planned = []
    adapters: dict[str, BlockchainAdapter] = {}
    for key, spec in CHAINS.items():
        if spec.family != "tron":
            from app.bootstrap import BootstrapAdapter

            adapters[key] = BootstrapAdapter(spec, settings.alchemy_api_key)
            continue
        base = settings.tron_mainnet_api_url if spec.api_env == "mainnet" else settings.tron_nile_api_url
        planned.append((key, spec, base, settings.key_for(spec.api_env)))
    distinct = {(api_key or "") for _, _, _, api_key in planned}
    gates: dict[str, ProviderGate] = {}
    for key, spec, base, api_key in planned:
        slot = api_key or "anonymous"
        if gate is not None:
            chosen = gate
        elif slot in gates:
            chosen = gates[slot]
        else:
            name = "trongrid" if len(distinct) == 1 else f"trongrid-{spec.api_env}"
            chosen = ProviderGate(
                name=name,
                rps=settings.provider_rps,
                burst=settings.provider_burst,
                timeout=settings.provider_timeout_seconds,
                max_inflight=settings.provider_max_inflight,
            )
            gates[slot] = chosen
        adapter_class = TronAdapter
        extra = {}
        if key == "tronMainnet" and settings.tron_own_node_url:
            from app.own_tron import OwnNode, OwnNodeTronAdapter
            adapter_class = OwnNodeTronAdapter
            extra["node"] = OwnNode(settings.tron_own_node_url,
                settings.tron_own_node_api_key.get_secret_value(), settings.tron_own_node_ca_file)
        adapters[key] = adapter_class(
            spec,
            base,
            api_key,
            chosen,
            page_limit=settings.backfill_page_limit,
            max_pages=settings.backfill_max_pages,
            address_polling=settings.tron_address_polling,
            **extra,
        )
    return adapters


def _balance_integer(value) -> int:
    raw = str(value)
    if not raw.isascii() or not raw.isdecimal():
        raise ProviderUnavailable("Balance amount is invalid")
    return int(raw)


def _trc20_map(entries) -> dict[str, int]:
    if not isinstance(entries, list):
        raise ProviderUnavailable("Token balance response is incomplete")
    found: dict[str, int] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ProviderUnavailable("Token balance response is incomplete")
        for contract, raw in entry.items():
            if contract:
                found[contract] = _balance_integer(raw)
    return found


def _note_timestamp(state: dict, rows: list[dict]) -> None:
    if not rows:
        return
    newest = max(_integer(row.get("block_timestamp")) for row in rows)
    if not newest:
        return
    previous = _integer(state.get("min_timestamp"))
    state["min_timestamp"] = str(max(previous, newest - 1000))


def _call_sun(value) -> int:
    if isinstance(value, dict):
        if "_" in value:
            return _integer(value.get("_"))
        return 0
    return _integer(value)


def _resource_meta(row: dict) -> dict:
    nested = row.get("receipt") if isinstance(row.get("receipt"), dict) else {}
    keys = ("net_fee", "energy_fee", "net_usage", "energy_usage", "energy_usage_total", "energy_penalty_total")

    def present(key: str) -> bool:
        return row.get(key) is not None or nested.get(key) is not None

    def value(key: str) -> int:
        if row.get(key) is not None:
            return _integer(row.get(key))
        return _integer(nested.get(key))

    if not any(present(key) for key in keys):
        return {"symbol": "TRX", "decimals": 6}
    reports_total = present("energy_usage_total")
    energy = value("energy_usage_total") if reports_total else value("energy_usage")
    return {
        "symbol": "TRX",
        "decimals": 6,
        "energyUsed": max(0, energy),
        "bandwidthUsed": max(0, value("net_usage")),
        "energyFeeSun": max(0, value("energy_fee")),
        "bandwidthFeeSun": max(0, value("net_fee")),
        "energyPenalty": max(0, value("energy_penalty_total")),
    }


def _address_parameter(address: str) -> str | None:
    raw = None
    from app.addresses import base58check_decode

    decoded = base58check_decode(address)
    if decoded and len(decoded) == 21 and decoded[0] == 0x41:
        raw = decoded[1:]
    if raw is None:
        return None
    return raw.rjust(32, b"\x00").hex()
