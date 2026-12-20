"""Fixed HTTP tariffs from trongrid.io/creditCosts, verified 2026-11-28.

Unknown methods are rejected before dispatch; they must never default to 80.
"""
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

_TARIFFS = json.loads(Path(__file__).with_name('tron_tariffs.json').read_text())
_PATTERNS = [(re.compile('^'+re.sub(r'\\\{[^}]+\\\}', '[^/]+', re.escape(route))+'$'), cost)
             for route,cost in _TARIFFS.items()]


# Isolated live billing on 2026-11-28: three Mainnet account reads
# debit 765, not the published 240. Keep the source table and override distinct.
_LIVE_OVERRIDES = {'/v1/accounts/{address}': 255}


def credits(url):
    parsed=urlsplit(url);path=parsed.path
    route=path if path in _TARIFFS else None
    if route is None:
        for (pattern,_),candidate in zip(_PATTERNS,_TARIFFS):
            if pattern.fullmatch(path):route=candidate;break
    if route is None:
        from app.providers import ProviderUnavailable
        raise ProviderUnavailable('TronGrid method has no verified credit tariff')
    # Two isolated Nile reads left Mainnet usage/summary unchanged. Testnet
    # requests retain separate request/cooldown protection, not Mainnet debits.
    if parsed.hostname=='nile.trongrid.io':return 0
    return _LIVE_OVERRIDES.get(route,_TARIFFS[route])
