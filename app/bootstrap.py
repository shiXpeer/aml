"""One-shot balance and recent-history read for a newly monitored address.

Realtime discovery stays on the existing webhook, socket, or block watcher.
This runs when an address is first registered, and once more if a previous
deploy marked it complete without storing a balance. It does not poll.
"""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from app.addresses import normalize_address, normalize_evm
from app.adapters import BalanceUpdate, BlockchainAdapter, SyncBatch, TransferUpdate
from app.chains import ChainSpec, configured_tokens
from app.finality import evaluate
from app.providers import ProviderRateLimit, ProviderRejected, ProviderUnavailable

ALCHEMY_HOSTS = {
    "ethereum": "https://eth-mainnet.g.alchemy.com/v2/",
    "polygon": "https://polygon-mainnet.g.alchemy.com/v2/",
    "solana": "https://solana-mainnet.g.alchemy.com/v2/",
}
BITCOIN_API = "https://blockstream.info/api/address/"
HISTORY_LIMIT = 8
BALANCE_OF = "70a08231"


class BootstrapAdapter(BlockchainAdapter):
    def __init__(self, spec: ChainSpec, api_key: str = "", client: httpx.Client | None = None):
        self.spec = spec
        self.network_id = spec.network_id
        self.api_key = (api_key or "").strip()
        self.client = client or httpx.Client(timeout=20)
        self.backfill_calls = 0

    def normalize_address(self, value: str) -> str | None:
        return normalize_address(self.network_id, value)

    def fetch_current_height(self) -> tuple[int | None, int | None]:
        return None, None

    def determine_confirmation_state(self, **kwargs):
        return evaluate(target=self.spec.finality_blocks, **kwargs)

    def backfill(self, address: str, cursor: dict) -> SyncBatch:
        self.backfill_calls += 1
        canonical = self.normalize_address(address)
        if not canonical:
            raise ProviderRejected("invalid address")
        if self.spec.family == "evm":
            balances, transfers, height = self._evm(canonical)
        elif self.spec.family == "solana":
            balances, transfers, height = self._solana(canonical)
        elif self.spec.family == "bitcoin":
            balances, transfers, height = self._bitcoin(canonical)
        else:
            raise ProviderRejected("unsupported network")
        kept = dict(cursor or {})
        kept["backfill_complete"] = True
        return SyncBatch(balances, transfers, [], height, height, kept, True)

    def incremental_sync(self, address: str, cursor: dict, *, reconcile: bool) -> SyncBatch:
        kept = dict(cursor or {})
        kept["backfill_complete"] = True
        return SyncBatch([], [], [], None, None, kept, True)

    def _evm(self, address: str) -> tuple[list[BalanceUpdate], list[TransferUpdate], int | None]:
        url = self._alchemy()
        height = _hex_int(self._rpc(url, "eth_blockNumber", []))
        native = next(item for item in self.spec.assets if item.kind == "native")
        balances = [BalanceUpdate(native.asset_id, str(_hex_int(self._rpc(url, "eth_getBalance", [address, "latest"]))), height)]
        for asset in configured_tokens(self.spec):
            raw = self._rpc(
                url,
                "eth_call",
                [{"to": asset.contract, "data": "0x" + BALANCE_OF + address.removeprefix("0x").rjust(64, "0")}, "latest"],
            )
            balances.append(BalanceUpdate(asset.asset_id, str(_hex_int(raw)), height))
        transfers: list[TransferUpdate] = []
        for direction in ("toAddress", "fromAddress"):
            result = self._rpc(
                url,
                "alchemy_getAssetTransfers",
                [{
                    "fromBlock": "0x0",
                    direction: address,
                    "category": ["external", "erc20"],
                    "order": "desc",
                    "maxCount": hex(HISTORY_LIMIT),
                    "withMetadata": True,
                    "excludeZeroValue": True,
                }],
            )
            transfers.extend(_evm_transfers(self.spec, (result or {}).get("transfers") or []))
        return balances, _dedupe(transfers)[:HISTORY_LIMIT], height

    def _solana(self, address: str) -> tuple[list[BalanceUpdate], list[TransferUpdate], int | None]:
        url = self._alchemy()
        native = next(item for item in self.spec.assets if item.kind == "native")
        lamports = int(((self._rpc(url, "getBalance", [address]) or {}).get("value") or 0))
        balances = [BalanceUpdate(native.asset_id, str(lamports), None)]
        for asset in configured_tokens(self.spec):
            owned = self._rpc(
                url,
                "getTokenAccountsByOwner",
                [address, {"mint": asset.contract}, {"encoding": "jsonParsed"}],
            )
            balances.append(BalanceUpdate(asset.asset_id, str(_spl_amount(owned)), None))
        signatures = self._rpc(url, "getSignaturesForAddress", [address, {"limit": HISTORY_LIMIT}]) or []
        transfers: list[TransferUpdate] = []
        for entry in signatures:
            if not isinstance(entry, dict) or not entry.get("signature"):
                continue
            body = self._rpc(url, "getTransaction", [entry["signature"], {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}])
            transfers.extend(_solana_transfers(self.spec, address, entry["signature"], body))
        return balances, transfers[:HISTORY_LIMIT], None

    def _bitcoin(self, address: str) -> tuple[list[BalanceUpdate], list[TransferUpdate], int | None]:
        quoted = quote(address, safe="")
        account = self._get(BITCOIN_API + quoted)
        stats = account.get("chain_stats") or {} if isinstance(account, dict) else {}
        funded = int(stats.get("funded_txo_sum") or 0)
        spent = int(stats.get("spent_txo_sum") or 0)
        txs = self._get(BITCOIN_API + quoted + "/txs")
        transfers = _bitcoin_transfers(address, txs if isinstance(txs, list) else [])
        height = max((item.block_height or 0 for item in transfers), default=None)
        return [BalanceUpdate("btc", str(funded - spent), height)], transfers[:HISTORY_LIMIT], height

    def _alchemy(self) -> str:
        host = ALCHEMY_HOSTS.get(self.network_id)
        if not host or not self.api_key:
            raise ProviderUnavailable("bootstrap key missing")
        return host + self.api_key

    def _rpc(self, url: str, method: str, params: list):
        body = self._post(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        if not isinstance(body, dict):
            raise ProviderUnavailable("empty provider response")
        return body.get("result")

    def _post(self, url: str, payload: dict):
        return self._loaded(self.client.post(url, json=payload))

    def _get(self, url: str):
        return self._loaded(self.client.get(url))

    def _loaded(self, response: httpx.Response):
        if response.status_code == 429:
            raise ProviderRateLimit(5)
        if response.status_code >= 500:
            raise ProviderUnavailable(f"http {response.status_code}")
        if response.status_code >= 400:
            raise ProviderRejected(f"http {response.status_code}")
        body = response.json()
        if isinstance(body, dict) and body.get("error"):
            message = body["error"]
            if isinstance(message, dict):
                message = message.get("message") or "provider error"
            raise ProviderUnavailable(str(message)[:160])
        return body


def _evm_transfers(spec: ChainSpec, rows: list) -> list[TransferUpdate]:
    native = next(item for item in spec.assets if item.kind == "native")
    tokens = {item.contract.lower(): item for item in configured_tokens(spec) if item.contract}
    found: list[TransferUpdate] = []
    for index, item in enumerate(rows):
        if not isinstance(item, dict):
            continue
        raw = (item.get("rawContract") or {}).get("value")
        amount = _hex_int(raw)
        if amount <= 0:
            continue
        category = item.get("category")
        contract = None
        if category == "external":
            asset = native
        elif category == "erc20":
            contract_text = str((item.get("rawContract") or {}).get("address") or "")
            asset = tokens.get(contract_text.lower())
            if asset is None:
                continue
            contract = asset.contract
        else:
            continue
        tx_id = str(item.get("hash") or "")
        if not tx_id:
            continue
        meta = item.get("metadata") or {}
        found.append(
            TransferUpdate(
                tx_id=tx_id,
                event_index=index,
                asset_id=asset.asset_id,
                contract=contract,
                from_address=normalize_evm(str(item.get("from") or "")) or "",
                to_address=normalize_evm(str(item.get("to") or "")) or "",
                amount=str(amount),
                block_height=_hex_int(item.get("blockNum")) or None,
                block_timestamp=_time(meta.get("blockTimestamp")),
                success=True,
                solidified=True,
                meta={"symbol": asset.symbol, "decimals": asset.decimals},
            )
        )
    return found


def _solana_transfers(spec: ChainSpec, address: str, signature: str, body: dict | None) -> list[TransferUpdate]:
    if not isinstance(body, dict):
        return []
    meta = body.get("meta") or {}
    message = ((body.get("transaction") or {}).get("message") or {})
    keys = [_account_key(item) for item in message.get("accountKeys") or []]
    native = next(item for item in spec.assets if item.kind == "native")
    found: list[TransferUpdate] = []
    if address in keys:
        slot = keys.index(address)
        pre = (meta.get("preBalances") or [0])[slot] if slot < len(meta.get("preBalances") or []) else 0
        post = (meta.get("postBalances") or [0])[slot] if slot < len(meta.get("postBalances") or []) else 0
        delta = int(post) - int(pre)
        if delta:
            found.append(_sol_row(spec, signature, 0, native.asset_id, None, address, delta, body.get("slot")))
    for asset in configured_tokens(spec):
        before = _token_amount(meta.get("preTokenBalances"), address, asset.contract)
        after = _token_amount(meta.get("postTokenBalances"), address, asset.contract)
        delta = after - before
        if delta:
            found.append(_sol_row(spec, signature, len(found), asset.asset_id, asset.contract, address, delta, body.get("slot")))
    return found


def _sol_row(spec, signature, index, asset_id, contract, address, delta, slot) -> TransferUpdate:
    asset = spec.asset(asset_id)
    incoming = delta > 0
    return TransferUpdate(
        tx_id=signature,
        event_index=index,
        asset_id=asset_id,
        contract=contract,
        from_address="" if incoming else address,
        to_address=address if incoming else "",
        amount=str(abs(delta)),
        block_height=int(slot) if isinstance(slot, int) else None,
        block_timestamp=None,
        success=True,
        solidified=True,
        meta={"symbol": asset.symbol if asset else asset_id, "decimals": asset.decimals if asset else 0},
    )


def _bitcoin_transfers(address: str, txs: list) -> list[TransferUpdate]:
    found: list[TransferUpdate] = []
    for tx in txs[:HISTORY_LIMIT]:
        if not isinstance(tx, dict) or not tx.get("txid"):
            continue
        received = 0
        sent = 0
        counterparty = ""
        for vin in tx.get("vin") or []:
            prev = vin.get("prevout") or {}
            owner = str(prev.get("scriptpubkey_address") or "")
            value = int(prev.get("value") or 0)
            if owner == address:
                sent += value
            elif owner and not counterparty:
                counterparty = owner
        for vout in tx.get("vout") or []:
            owner = str(vout.get("scriptpubkey_address") or "")
            value = int(vout.get("value") or 0)
            if owner == address:
                received += value
            elif owner and not counterparty:
                counterparty = owner
        net = received - sent
        if net == 0:
            continue
        status = tx.get("status") or {}
        stamp = datetime.fromtimestamp(int(status["block_time"]), timezone.utc) if status.get("block_time") else None
        found.append(
            TransferUpdate(
                tx_id=str(tx["txid"]),
                event_index=0,
                asset_id="btc",
                contract=None,
                from_address=counterparty if net > 0 else address,
                to_address=address if net > 0 else counterparty,
                amount=str(abs(net)),
                block_height=int(status["block_height"]) if status.get("block_height") is not None else None,
                block_timestamp=stamp,
                success=True,
                solidified=bool(status.get("confirmed")),
                meta={"symbol": "BTC", "decimals": 8},
            )
        )
    return found


def _spl_amount(body) -> int:
    total = 0
    for account in ((body or {}).get("value") or []):
        info = (((account.get("account") or {}).get("data") or {}).get("parsed") or {}).get("info") or {}
        total += int(((info.get("tokenAmount") or {}).get("amount") or 0))
    return total


def _token_amount(rows, owner: str, mint: str | None) -> int:
    total = 0
    for row in rows or []:
        if row.get("owner") == owner and row.get("mint") == mint:
            total += int(((row.get("uiTokenAmount") or {}).get("amount") or 0))
    return total


def _account_key(item) -> str:
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        return str(item.get("pubkey") or "")
    return ""


def _dedupe(rows: list[TransferUpdate]) -> list[TransferUpdate]:
    seen = set()
    kept = []
    for item in rows:
        key = (item.tx_id.lower(), item.asset_id, item.from_address, item.to_address)
        if key in seen:
            continue
        seen.add(key)
        kept.append(item)
    return kept


def _hex_int(value) -> int:
    if isinstance(value, int):
        return value
    if not isinstance(value, str) or not value:
        return 0
    try:
        return int(value, 16) if value.startswith("0x") else int(value)
    except ValueError:
        return 0


def _time(value):
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
