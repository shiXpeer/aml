"""Attributed FtM JSONL import under the configured license mode. Stable wallet keys survive Sanction ID churn.

Only explicit CryptoWallet identifiers with sanction topics are assertions.
Relationship/statement provenance is retained, not inferred from entity origin.
"""
import json
from app.aml.domain import fingerprint
from app.aml.intel.normalize import normalize
from app.aml.intel.parsers import Parsed, Record

CURRENCIES = {'TRX': 'tronMainnet', 'TRON': 'tronMainnet', 'ETH': 'ethereum',
              'BTC': 'bitcoin', 'XBT': 'bitcoin'}


def line_endings(value):
    if isinstance(value, str):
        return value.replace('\r\n', '\n').replace('\r', '\n')
    if isinstance(value, list):
        return [line_endings(v) for v in value]
    if isinstance(value, dict):
        return {k: line_endings(v) for k, v in value.items()}
    return value


def parse(data):
    entities = [json.loads(line) for line in data.decode('utf-8-sig').splitlines() if line.strip()]
    if not entities or any(not isinstance(e, dict) or not e.get('id') or
                           not isinstance(e.get('properties'), dict) or not e.get('schema') for e in entities):
        raise ValueError('opensanctions_schema')
    sanctions = {}
    for e in entities:
        if e['schema'] == 'Sanction':
            for subject in e['properties'].get('entity', []):
                sanctions.setdefault(subject, []).append(e)
    out = Parsed(rows=len(entities), metadata={'format': 'ftm-jsonl', 'entityOriginRequired': False})
    for entity in entities:
        if entity['schema'] != 'CryptoWallet':
            continue
        props = entity['properties']
        related = sanctions.get(entity['id'], []) + [s for holder in props.get('holder', [])
                    for s in sanctions.get(holder, [])]
        if not set(props.get('topics', [])) & {'sanction'}:
            # Links alone do not prove an active designation (expiry/removal semantics vary).
            out.rejected.append({'reason': 'wallet_without_sanction_topic', 'recordId': entity['id']})
            continue
        networks = {CURRENCIES[c.upper()] for c in props.get('currency', []) if c.upper() in CURRENCIES}
        if len(networks) != 1:
            out.rejected.append({'reason': 'unsupported_or_ambiguous_currency', 'recordId': entity['id']})
            continue
        network = next(iter(networks))
        for raw in props.get('publicKey', []):
            try:
                ident = normalize(network, raw)
            except (ValueError, TypeError):
                out.rejected.append({'reason': 'invalid_wallet_identifier', 'recordId': entity['id']})
                continue
            # Dates/IDs/prose changes update evidence, never create another wallet assertion.
            stable = 'wallet-' + fingerprint([ident.network, ident.canonical])
            provenance = {'wallet': entity, 'sanctions': related,
                          'sourceDates': [{k: s['properties'].get(k, []) for k in
                                           ('listingDate', 'startDate', 'modifiedAt')} for s in related],
                          'processingLastChange': entity.get('last_change'),
                          'sourceChangeIsNewDesignation': False}
            out.records.append(Record(ident.network, ident.canonical, stable, 'sanctions',
                                      entity.get('caption', ''), line_endings(provenance)))
    # Multiple deduplicated entity IDs may describe the same wallet. Retain all
    # provenance while producing one address assertion, independently of upstream IDs.
    unique = {}
    for record in out.records:
        if record.external_id in unique:
            unique[record.external_id].evidence.setdefault('additionalProvenance', []).append(record.evidence)
        else:
            unique[record.external_id] = record
    out.records = list(unique.values())
    return out

KEY = 'opensanctions'
DATA_URL = 'https://data.opensanctions.org/datasets/latest/sanctions/index.json'
LICENSE_URL = 'https://creativecommons.org/licenses/by-nc/4.0/'
ATTRIBUTION = 'OpenSanctions, Consolidated Sanctions — CC BY-NC 4.0. Filtered to explicit supported-chain cryptocurrency identifiers; normalized and deduplicated by Shixpeer.'


def enabled(settings):
    return bool(settings.aml_opensanctions_enabled and settings.aml_opensanctions_noncommercial)


def parse_file(path, expected_rows=None):
    """Two bounded-memory passes: keep wallets and only their related sanctions."""
    wallets, subjects, count = [], set(), 0
    def entities():
        with open(path, 'rb') as stream:
            while line := stream.readline(4_000_001):
                if len(line) > 4_000_000:
                    raise ValueError('opensanctions_entity_size')
                if not line.strip():
                    continue
                e = json.loads(line)
                if not isinstance(e, dict) or not isinstance(e.get('id'), str) or not isinstance(e.get('properties'), dict) or not e.get('schema'):
                    raise ValueError('opensanctions_schema')
                yield e
    for e in entities():
        count += 1
        if e['schema'] == 'CryptoWallet':
            wallets.append(e)
            if len(wallets) > 50000:
                raise ValueError('opensanctions_wallet_limit')
            subjects.add(e['id'])
            subjects.update(e['properties'].get('holder', []))
    if expected_rows is not None and count != expected_rows:
        raise ValueError('opensanctions_entity_count')
    relevant = [e for e in entities() if e['schema'] == 'Sanction' and subjects.intersection(e['properties'].get('entity', []))]
    result = parse(('\n'.join(json.dumps(e) for e in wallets + relevant)).encode())
    result.rows = count
    result.metadata['walletEntities'] = len(wallets)
    return result


def sync(session, client=None):
    """Public non-commercial snapshot. No customer addresses leave the backend."""
    import hashlib
    import tempfile
    import re
    import httpx
    from datetime import datetime, timezone, timedelta
    from urllib.parse import urljoin, urlsplit
    from app.aml.bulk_feeds import publish, POLICIES
    from app.timeutil import utcnow
    own = client is None
    client = client or httpx.Client(timeout=60, follow_redirects=False)
    # A caller-supplied transport is used unchanged by fixture tests.
    def fetch(url, sink, limit):
        for redirect in range(5):
            p = urlsplit(url)
            if p.scheme != 'https' or p.hostname != 'data.opensanctions.org' or p.port not in (None,443) or p.username or p.password:
                raise ValueError('opensanctions_unapproved_host')
            with client.stream('GET', url) as response:
                if response.status_code in (301,302,303,307,308):
                    url = urljoin(url, response.headers['Location'])
                    continue
                response.raise_for_status()
                total, digest = 0, hashlib.sha1()
                for chunk in response.iter_bytes():
                    if time.monotonic() - started > 240:
                        raise ValueError('opensanctions_download_deadline')
                    total += len(chunk)
                    if total > limit:
                        raise ValueError('opensanctions_size')
                    digest.update(chunk);sink.write(chunk)
                return total, digest.hexdigest()
        raise ValueError('opensanctions_redirect_limit')
    import io, time
    started = time.monotonic()
    index = io.BytesIO()
    try:
        fetch(DATA_URL,index,4_000_000)
        doc = json.loads(index.getvalue())
        if doc.get('name') != 'sanctions' or doc.get('result') != 'success' or doc.get('disabled') or doc.get('deprecated'):
            raise ValueError('opensanctions_index')
        published = datetime.fromisoformat(doc['last_export'].replace('Z','+00:00'))
        # Official metadata expresses export timestamps in UTC, sometimes without suffix.
        if published.tzinfo is None: published = published.replace(tzinfo=timezone.utc)
        if not utcnow()-timedelta(hours=48) < published < utcnow()+timedelta(minutes=5):
            raise ValueError('opensanctions_stale_export')
        resource = next(r for r in doc['resources'] if r['name']=='entities.ftm.json')
        size, checksum = resource.get('size'), resource.get('checksum')
        if type(size) is not int or not 1 <= size <= 600_000_000 or not isinstance(checksum,str) or not re.fullmatch('[a-f0-9]{40}',checksum):
            raise ValueError('opensanctions_resource')
        with tempfile.NamedTemporaryFile() as temp:
            actual_size, actual_hash = fetch(resource['url'],temp,600_000_000)
            if actual_size != size or actual_hash != checksum:
                raise ValueError('opensanctions_checksum')
            temp.flush()
            parsed = parse_file(temp.name,doc['entity_count'])
        if not parsed.records:
            raise ValueError('opensanctions_empty_wallet_snapshot')
        for network in POLICIES[KEY]['networks']:
            records = [r for r in parsed.records if r.network == network]
            if not records:
                raise ValueError('opensanctions_empty_network')
            entries = [dict(address=r.address,category='sanctions',evidence={**r.evidence,
                'riskSignal':True,'reference':'https://www.opensanctions.org/datasets/sanctions/',
                'attribution':ATTRIBUTION,'licenseUrl':LICENSE_URL,
                'summary':'OpenSanctions lists this explicit-chain wallet under the sanctions topic. Verify the linked authority publication.',
                'stableWalletKey':r.external_id}) for r in records]
            publish(session,KEY,network,entries,dict(complete=True,publishedAt=published.isoformat(),
                exportVersion=doc['version'],sourceChecksum=checksum,entityCount=parsed.rows,
                walletEntities=parsed.metadata['walletEntities'],rejectedRecords=len(parsed.rejected),
                attribution=ATTRIBUTION,licenseUrl=LICENSE_URL,
                coverage='Public sanctions snapshot; explicit TRON/ETH/BTC currency only. Ambiguous and unsupported identifiers excluded. Not exhaustive legal screening.'))
        return {'exportVersion':doc['version'],'rows':len(parsed.records),'rejected':len(parsed.rejected)}
    finally:
        if own: client.close()
