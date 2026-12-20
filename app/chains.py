"""Wallet asset registry.

Token standards are not networks. A new TRC-20, ERC-20, or SPL asset is another AssetSpec
on an existing chain. Monitoring does not grow a new worker or table for that asset.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AssetSpec:
    asset_id: str
    symbol: str
    decimals: int
    kind: str
    contract: str | None = None


@dataclass(frozen=True)
class ChainSpec:
    network_id: str
    family: str
    display_name: str
    finality_blocks: int
    api_env: str
    assets: tuple[AssetSpec, ...]
    # block: our sequential watcher. alchemy-webhook / alchemy-websocket: one subscription per network.
    # query: reconciliation and backfill only. Solana stays here until Alchemy publishes a webhook network slug.
    event_source: str = "query"
    provider_network: str | None = None

    def asset(self, asset_id: str) -> AssetSpec | None:
        return next((item for item in self.assets if item.asset_id == asset_id), None)

    def token(self, contract: str) -> AssetSpec | None:
        for item in self.assets:
            if not item.contract:
                continue
            if item.contract.startswith("0x") or contract.startswith("0x"):
                if item.contract.lower() == contract.lower():
                    return item
            elif item.contract == contract:
                return item
        return None


MAINNET_USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
MAINNET_USDC = "TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8"
NILE_USDT = "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf"
ETH_USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
POLYGON_USDC = "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"
SOL_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"

CHAINS: dict[str, ChainSpec] = {
    "tronMainnet": ChainSpec(
        network_id="tronMainnet",
        family="tron",
        display_name="TRON",
        finality_blocks=19,
        api_env="mainnet",
        assets=(
            AssetSpec("trx", "TRX", 6, "native"),
            AssetSpec("usdt", "USDT", 6, "trc20", MAINNET_USDT),
            AssetSpec("usdc", "USDC", 6, "trc20", MAINNET_USDC),
        ),
        event_source="block",
    ),
    "tronNile": ChainSpec(
        network_id="tronNile",
        family="tron",
        display_name="TRON Nile",
        finality_blocks=19,
        api_env="nile",
        assets=(
            AssetSpec("trx", "TRX", 6, "native"),
            AssetSpec("usdt", "USDT", 6, "trc20", NILE_USDT),
        ),
        event_source="query",
    ),
    "ethereum": ChainSpec(
        network_id="ethereum",
        family="evm",
        display_name="Ethereum",
        finality_blocks=12,
        api_env="mainnet",
        assets=(
            AssetSpec("eth", "ETH", 18, "native"),
            AssetSpec("usdc", "USDC", 6, "erc20", ETH_USDC),
        ),
        event_source="alchemy-webhook",
        provider_network="ETH_MAINNET",
    ),
    "polygon": ChainSpec(
        network_id="polygon",
        family="evm",
        display_name="Polygon",
        finality_blocks=30,
        api_env="mainnet",
        assets=(
            AssetSpec("pol", "POL", 18, "native"),
            AssetSpec("usdc", "USDC", 6, "erc20", POLYGON_USDC),
        ),
        event_source="alchemy-webhook",
        provider_network="MATIC_MAINNET",
    ),
    "bitcoin": ChainSpec(
        network_id="bitcoin",
        family="bitcoin",
        display_name="Bitcoin",
        finality_blocks=6,
        api_env="mainnet",
        assets=(AssetSpec("btc", "BTC", 8, "native"),),
        event_source="alchemy-websocket",
    ),
    "solana": ChainSpec(
        network_id="solana",
        family="solana",
        display_name="Solana",
        finality_blocks=1,
        api_env="mainnet",
        assets=(
            AssetSpec("sol", "SOL", 9, "native"),
            AssetSpec("usdc", "USDC", 6, "spl", SOL_USDC),
        ),
        event_source="query",
    ),
}


def chain(network_id: str) -> ChainSpec | None:
    return CHAINS.get(network_id)


def tokens(spec: ChainSpec) -> list[AssetSpec]:
    return [item for item in spec.assets if item.kind == "trc20"]


def configured_tokens(spec: ChainSpec) -> list[AssetSpec]:
    return [item for item in spec.assets if item.kind != "native" and item.contract]
