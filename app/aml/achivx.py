"""Backend-only ACHIVX observations for Basic screening.

No bulk feed, proxy, provider score conversion or automatic enforcement.
"""
from datetime import datetime, timezone, timedelta
from app.aml.identity import normalize

BASE_URL = 'https://stablescan.achivx.com'
CHAINS = {'tronMainnet': 728126428, 'ethereum': 1, 'bsc': 56, 'base': 8453,
          'optimism': 10, 'arbitrum': 42161, 'solana': -1}


def risk_request(network, address):
    if network not in CHAINS:
        raise ValueError('achivx_unsupported_network')
    # Validation supports only networks currently understood by Wallet's identity policy.
    identity = normalize('ethereum' if network in ('bsc', 'base', 'optimism', 'arbitrum') else network, address)
    return f'{BASE_URL}/v1/addresses/{identity.canonical}/risk', {'chain': CHAINS[network]}


def evaluate(body, network, address, *, now=None):
    """Retain provider evidence as observation; unknown is never a clean result."""
    now = now or datetime.now(timezone.utc)
    _, params = risk_request(network, address)
    identity_network = 'ethereum' if network in ('bsc', 'base', 'optimism', 'arbitrum') else network
    canonical = normalize(identity_network, address).canonical
    if (not isinstance(body, dict) or type(body.get('chain_id')) is not int or
        body['chain_id'] != params['chain'] or body.get('chain_source') != 'explicit' or
        body.get('address_respelled') is not False or
        normalize(identity_network, body.get('address')).canonical != canonical):
        raise ValueError('achivx_identity')
    stamp = datetime.fromisoformat(body['computed_at'].replace('Z', '+00:00'))
    if stamp.tzinfo is None or not now - timedelta(minutes=5) <= stamp <= now + timedelta(minutes=1):
        raise ValueError('achivx_stale_result')
    tier = body.get('tier')
    if tier not in ('unknown', 'none', 'low', 'medium', 'high', 'critical'):
        raise ValueError('achivx_tier')
    incomplete = body.get('incomplete_reasons')
    if not isinstance(incomplete, list) or not isinstance(body.get('evidence'), list):
        raise ValueError('achivx_evidence')
    freshness = body.get('freshness_seconds')
    complete = (tier != 'unknown' and not incomplete and network != 'solana'
                and type(freshness) is int and 0 <= freshness <= 300
                and not body.get('degraded_reason'))
    # Even a complete provider 'none' is only no indicators within its own scope.
    return {'source': 'achivx_stablescan', 'network': network, 'address': canonical,
            'availability': 'observed' if complete else 'incomplete',
            'providerTier': tier, 'noIndicatorsInProviderScope': complete and tier == 'none',
            'automaticEnforcement': False, 'evidence': body}

# Provider facts are review signals, never direct Shixpeer sanctions designations.
KEY, NAME = 'achivx_stablescan', 'ACHIVX Stablecoin Scanner'
WALLET_NETWORKS = {'tronMainnet', 'ethereum', 'solana'}


class ACHIVX:
    def __init__(self, settings, client=None):
        import httpx
        from app.aml.domain import fingerprint
        self.enabled = settings.aml_achivx_enabled
        secret = settings.aml_achivx_api_key.get_secret_value().strip()
        self.scope = KEY + ':budget:' + fingerprint(secret or 'anonymous')[:12]
        self.client = client or httpx.Client(timeout=5, follow_redirects=False)
        if secret:
            self.client.headers['X-API-Key'] = secret

    def reserve(self, session):
        from sqlalchemy.orm import Session
        from app.aml.models import AMLSyncState
        from app.aml.collectors import lock
        from app.aml.domain import aware
        from app.timeutil import utcnow
        now = utcnow()
        # Shared committed minute budget across API processes, even on report rollback.
        with Session(bind=session.get_bind()) as budget:
            lock(budget, self.scope)
            row = budget.get(AMLSyncState, self.scope)
            if row is None:
                row = AMLSyncState(source_id=self.scope, cursor={})
                budget.add(row)
            data = row.cursor or {}
            if data.get('retryAt') and aware(datetime.fromisoformat(data['retryAt'])) > now:
                return False
            minute = now.strftime('%Y%m%d%H%M')
            used = data.get('used', 0) if data.get('minute') == minute else 0
            if used >= 60:
                return False
            row.cursor = {'minute': minute, 'used': used + 1}
            row.checked_at = now
            budget.commit()
            return True

    def pause(self, session, seconds, error):
        from sqlalchemy.orm import Session
        from app.aml.models import AMLSyncState
        from app.aml.collectors import lock
        from app.timeutil import utcnow
        with Session(bind=session.get_bind()) as budget:
            lock(budget, self.scope)
            row = budget.get(AMLSyncState, self.scope)
            if row:
                row.cursor = {**(row.cursor or {}), 'retryAt': (utcnow() + timedelta(seconds=seconds)).isoformat()}
                row.error = error
                budget.commit()

    def get(self, session, network, address, *, requested=False):
        import json
        import httpx
        from sqlalchemy import select
        from app.aml.models import AMLAddressIntelligence, AMLSource, AMLSyncState
        from app.aml.collectors import lock
        from app.aml.domain import aware, fingerprint
        from app.timeutil import utcnow
        if not self.enabled or network not in WALLET_NETWORKS:
            return None
        url, params = risk_request(network, address)
        canonical = normalize(network, address).canonical
        lock(session, KEY + ':' + network + ':' + canonical)
        row = session.scalar(select(AMLAddressIntelligence).where(
            AMLAddressIntelligence.source_id == KEY, AMLAddressIntelligence.network == network,
            AMLAddressIntelligence.address == canonical))
        if row and aware(row.expires_at) > utcnow():
            return row
        if not requested or not self.reserve(session):
            return row
        try:
            with self.client.stream('GET', url, params=params) as response:
                if response.status_code != 200:
                    retry = response.headers.get('Retry-After', '60')
                    seconds = max(10, min(int(retry) if retry.isdecimal() else 60, 3600))
                    self.pause(session, seconds, 'http_' + str(response.status_code))
                    return row
                age = response.headers.get('Age', '0')
                if not age.isdecimal() or int(age) > 60:
                    raise ValueError('achivx_replayed_result')
                data = bytearray()
                for chunk in response.iter_bytes():
                    data.extend(chunk)
                    if len(data) > 200000:
                        raise ValueError('achivx_size')
                payload = evaluate(json.loads(data), network, canonical)
            flags = payload['evidence'].get('flags')
            if not isinstance(flags, dict) or any(type(v) is not bool for v in flags.values()):
                raise ValueError('achivx_flags')
            payload['flags'] = [k for k in ('frozen', 'sanctioned', 'exposed') if flags.get(k) is True]
            if payload['providerTier'] in ('low', 'medium', 'high', 'critical') and payload['evidence'].get('evidence'):
                payload['flags'].append('provider_reported_risk')
            if payload['providerTier'] == 'none' and payload['flags']:
                raise ValueError('achivx_inconsistent_none')
            now = utcnow()
            checked = datetime.fromisoformat(payload['evidence']['computed_at'].replace('Z', '+00:00'))
            expires = min(now + timedelta(seconds=60 if payload['availability'] == 'observed' else 10), checked + timedelta(seconds=60))
            if expires <= now:
                raise ValueError('achivx_cache_expired')
        except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
            self.pause(session, 15, 'invalid_or_unavailable_response')
            return row
        source = session.get(AMLSource, KEY)
        if source is None:
            source = AMLSource(id=KEY, name=NAME, url=BASE_URL, license='ACHIVX API Outputs terms, 2026-11-26; commercial product use, no API resale/proxy')
            session.add(source)
            session.flush()
        source.status, source.verified_at, source.expires_at = 'current', now, expires
        source.version = fingerprint(payload)
        if row is None:
            row = AMLAddressIntelligence(source_id=KEY, network=network, address=canonical)
            session.add(row)
        row.payload, row.verified_at, row.expires_at = payload, checked, expires
        state = session.get(AMLSyncState, KEY)
        if state is None:
            state = AMLSyncState(source_id=KEY, cursor={})
            session.add(state)
        state.checked_at = now
        state.last_success = now
        state.error = None
        session.flush()
        return row


def append_checks(session, service, network, addresses, source_info, indicators, *, requested=False, progress=None):
    from app.aml.domain import aware, fingerprint
    from app.timeutil import utcnow, iso
    provider = service.achivx
    if not provider.enabled or network not in WALLET_NETWORKS:
        return []
    if progress:
        progress.start(KEY)
    observed = {a: provider.get(session, network, a, requested=requested) for a in sorted(set(addresses))[:2]}
    current = {a: r for a, r in observed.items() if r and aware(r.expires_at) > utcnow()}
    complete = bool(addresses) and len(current) == len(set(addresses)) and all(
        r.payload['availability'] == 'observed' for r in current.values())
    no_indicators = complete and all(r.payload['noIndicatorsInProviderScope'] for r in current.values())
    flagged = {a: r for a, r in current.items() if r.payload.get('flags')}
    for a, r in flagged.items():
        indicators.append({'address': a, 'source': KEY, 'category': 'provider_reported_list_match',
                           'verified': False, 'fresh': True, 'matchType': 'candidate',
                           'lastUpdated': iso(r.verified_at), 'evidence': r.payload})
    source_info.append({'id': KEY, 'name': NAME, 'reference': BASE_URL,
                        'version': fingerprint([r.payload for r in current.values()]),
                        'lastUpdated': iso(max((r.verified_at for r in current.values()), default=None)),
                        'status': 'current' if complete else 'unavailable'})
    check = {'id': KEY, 'title': NAME, 'sourceIds': [KEY],
             'status': 'review' if flagged else 'clear' if no_indicators else 'unavailable',
             'summary': 'Provider reports restrictions, sanctions or exposure; review the attributed evidence. This is not an independent legal designation.' if flagged else
             'No indicators returned within the provider scope; this is not a safety guarantee.' if no_indicators else
             'Provider data is incomplete or unavailable. No clean conclusion is possible.'}
    if current and not flagged and len(current)==len(set(addresses)) and all(r.payload.get('providerTier')=='unknown' for r in current.values()):
        check.update(displayStatus='no_findings',resultLabel='OK',providerTier='unknown')
    if progress:
        progress.outcome(check)
    return [check]


def display_saved_unknown(session,check,sources,network,target):
    """Restore display metadata only from the same observation as the saved check."""
    if check.get('id')!=KEY or check.get('status')!='unavailable' or check.get('displayStatus'):return
    source=next((s for s in sources if s.get('id')==KEY),{})
    if not source.get('lastUpdated') or not network or not target:return
    from app.aml.models import AMLAddressIntelligence
    from app.aml.domain import aware
    from sqlalchemy import select
    row=session.scalar(select(AMLAddressIntelligence).where(AMLAddressIntelligence.source_id==KEY,
        AMLAddressIntelligence.network==network,AMLAddressIntelligence.address==target))
    if not row or row.payload.get('providerTier')!='unknown' or row.payload.get('flags'):return
    from datetime import datetime
    try:stamp=datetime.fromisoformat(source['lastUpdated'].replace('Z','+00:00'))
    except (ValueError,TypeError):return
    if aware(row.verified_at)!=aware(stamp):return
    check.update(displayStatus='no_findings',resultLabel='OK',providerTier='unknown')
