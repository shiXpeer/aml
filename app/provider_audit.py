"""Persistent, bounded provider request accounting. No addresses or credentials."""
from datetime import datetime, timezone
import hashlib
import json
import re
import sys
from urllib.parse import urlsplit

_client = None


def configure(client):
    global _client
    _client = client


def record(provider, method, url, headers, status, reason):
    if _client is None:
        return
    host = (urlsplit(url).hostname or '').lower()
    if host not in {'api.trongrid.io', 'nile.trongrid.io'}:
        return
    path = urlsplit(url).path
    path = re.sub(r'^/v1/accounts/[^/]+', '/v1/accounts/:address', path)
    path = re.sub(r'^/v1/contracts/[^/]+', '/v1/contracts/:address', path)
    # Bound cardinality; never store arbitrary URLs, queries or account IDs.
    if not re.fullmatch(r'/(?:wallet(?:solidity)?/[a-z]+|v1/accounts/:address(?:/transactions(?:/trc20)?|/internal-transactions)?|v1/contracts/:address/events)', path):
        path = '/other'
    key = next((str(v).strip() for k, v in (headers or {}).items() if k.lower() == 'tron-pro-api-key'), '')
    args = ' '.join(sys.argv)
    role = 'worker' if 'worker' in sys.argv else ('public' if 'app.public.standalone' in args else 'api')
    allowed = {'backfill', 'reconciliation', 'gap', 'targeted', 'aml-issuer', 'block-stream', 'client-rpc', 'unspecified'}
    from app.tron_costs import credits
    field = json.dumps(dict(estimatedCreditsPerRequest=credits(url), role=role, provider=provider, host=host, method=method,
        path=path, status=str(status), reason=reason if reason in allowed else 'other',
        keyed=bool(key), keyFingerprint=hashlib.sha256(key.encode()).hexdigest()[:10] if key else None), sort_keys=True)
    counter = 'provider:requests:' + datetime.now(timezone.utc).strftime('%Y-%m-%d')
    try:
        pipe = _client.pipeline(transaction=False)
        pipe.hincrby(counter, field, 1)
        pipe.expire(counter, 15 * 86400)
        pipe.execute()
    except Exception:
        pass  # Accounting failure must not interrupt wallet reads or broadcasting.
