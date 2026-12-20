"""Daily secondary discovery feed; only exact, network-scoped FBI matches admitted.

Four original publications are fetched once per snapshot, never per screened wallet.
Secondary rows cannot create sanctions or independently corroborate FBI evidence.
"""
import hashlib
import json
import re
from html.parser import HTMLParser
from datetime import datetime
from urllib.parse import urlparse

import httpx
from app.aml.identity import normalize
from app.timeutil import utcnow

KEY = 'bitminer_fbi'
URL = 'https://bitminer.io/data/fbi-theft-addresses.json'
ATTRIBUTION = 'Bitminer.io — https://bitminer.io/ledger/north-korea/ — CC BY 4.0; original FBI notices retained.'
NETWORKS = {'Ethereum (EVM)': 'ethereum', 'Bitcoin': 'bitcoin', 'Solana': 'solana', 'TRON': 'tronMainnet'}
FIELDS = ['address', 'network', 'thefts_named_in_notice', 'fbi_notice_date', 'fbi_notice', 'fbi_says', 'on_ofac_list']
POLICY = {'evidence_hosts': ['bitminer.io', 'www.fbi.gov', 'fbi.gov']}


def parse(data, originals):
    if not data or len(data) > 5_000_000:
        raise ValueError('bitminer_size')
    doc = json.loads(data)
    if doc.get('fields') != FIELDS or doc.get('license', {}).get('name') != 'CC BY 4.0':
        raise ValueError('bitminer_schema_or_license')
    updated = datetime.fromisoformat(doc['updated']).date()
    if updated > utcnow().date():
        raise ValueError('bitminer_future_publication')
    rows = doc['rows']
    if not isinstance(rows, list) or not 1 <= len(rows) <= 10000:
        raise ValueError('bitminer_rows')
    result = {n: {} for n in NETWORKS.values()}
    rejected = {n: 0 for n in result}
    verified = {}
    for url, body in originals.items():
        require_fbi(url)
        verified[url] = (primary_facts(body), hashlib.sha256(body).hexdigest())
    for row in rows:
        if not isinstance(row, list) or len(row) != len(FIELDS) or not all(isinstance(v, str) for v in row):
            raise ValueError('bitminer_row_schema')
        address, label, theft, date, url, sentence, ofac = row
        network = NETWORKS.get(label)
        if network is None:
            raise ValueError('bitminer_unknown_network')
        require_fbi(url)
        try:
            address = normalize(network, address).canonical
            published = datetime.fromisoformat(date).date()
            if published > updated or not sentence.strip():
                raise ValueError('bitminer_notice_date')
            facts, digest = verified[url]
            if (network, address) not in facts:
                raise ValueError('bitminer_primary_address_missing')
        except (ValueError, KeyError):
            rejected[network] += 1
            continue
        item = result[network].setdefault(address, dict(address=address, category='official_stolen_funds_alert', evidence={
            'reference': url, 'riskSignal': True, 'primarySourceVerified': True,
            'independentCorroboration': False, 'upstreamSources': ['fbi'],
            'summary': 'Address published in an FBI stolen-funds notice. This is not a sanctions designation.',
            'attribution': ATTRIBUTION, 'compilationReference': URL, 'notices': []}))
        notice = {'reference': url, 'publishedAt': date, 'primarySha256': digest, 'theftsNamedInNotice': theft[:500]}
        if notice not in item['evidence']['notices']:
            item['evidence']['notices'].append(notice)
    return {n: list(v.values()) for n,v in result.items()}, {
        n: {'complete': bool(result[n]) and not rejected[n], 'quarantinedCount': rejected[n], 'feedUpdatedAt': doc['updated'],
            'publishedAt': None, 'coverage': 'Exact address and blockchain corroborated in original FBI notices; historical stolen-funds alerts, not sanctions.',
            'compilationVersion': hashlib.sha256(data).hexdigest(), 'primaryPublications': len(verified),
            'fetchedAt': utcnow().isoformat()} for n in result}


def html_lines(body):
    class Text(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.lines, self.parts, self.hidden = [], [], 0
        def flush(self):
            text = ' '.join(''.join(self.parts).split())
            if text: self.lines.append(text)
            self.parts = []
        def handle_starttag(self, tag, attrs):
            if tag in ('script','style'): self.hidden += 1
            if tag in ('p','div','br','li','pre','td','h1','h2','h3','h4'): self.flush()
        def handle_endtag(self, tag):
            if tag in ('script','style'): self.hidden = max(0, self.hidden-1)
            if tag in ('p','div','br','li','pre','td','h1','h2','h3','h4'): self.flush()
        def handle_data(self, text):
            if not self.hidden: self.parts.append(text)
    parser = Text(); parser.feed(body.decode('utf-8')); parser.flush()
    return parser.lines


def primary_facts(body):
    facts = set()
    # The Harmony update contains a mixed, address-only list introduced by an
    # explicit stolen-funds sentence, without individual blockchain headings.
    lines = html_lines(body)
    heading = ''
    for text in lines:
        if re.search(r'(?:BTC|Bitcoin|ETH|Ethereum|TRON|TRX|SOL|Solana)\s+(?:wallet\s+)?addresses', text, re.I):
            heading = text
        for words, network in [('bitcoin|btc','bitcoin'),('ethereum|eth','ethereum'),('tron|trx','tronMainnet'),('solana|sol','solana')]:
            if not re.search(r'\b(' + words + r')\b', heading, re.I):
                continue
            for token in re.findall(r'(?<!\w)(?:0x[0-9a-fA-F]{40}|bc1[ac-hj-np-z02-9]{11,87}|[1-9A-HJ-NP-Za-km-z]{26,90})(?!\w)', text):
                try:
                    item = normalize(network, token)
                except ValueError:
                    continue
                facts.add((network, item.canonical))
    for i, line in enumerate(lines):
        if not re.search(r'following .*virtual currency wallets as having contained.*stolen assets|remaining bitcoin subsequently moved to the following addresses', line, re.I):
            continue
        for candidate in lines[i+1:i+2001]:
            found = False
            for network in (('bitcoin',) if 'remaining bitcoin' in line.lower() else ('bitcoin', 'ethereum')):
                try:
                    item = normalize(network, candidate.strip())
                except ValueError:
                    continue
                facts.add((network, item.canonical)); found = True; break
            if not found:
                break  # Only the contiguous explicitly introduced address list.
    return facts


def require_fbi(url):
    p = urlparse(url)
    if p.scheme != 'https' or p.hostname not in ('www.fbi.gov', 'fbi.gov') or p.username or p.password or p.port not in (None, 443) or not p.path.startswith(('/news/press-releases/', '/investigate/cyber/alerts/')) or p.query or p.fragment:
        raise ValueError('bitminer_primary_url')


def download(client, url):
    if url != URL:
        require_fbi(url)
    # Redirects are rejected; no remote URL can reach an unapproved host.
    with client.stream('GET', url) as response:
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError('bitminer_response')
        data = bytearray()
        for chunk in response.iter_bytes():
            data.extend(chunk)
            if len(data) > 5_000_000:
                raise ValueError('bitminer_size')
        return bytes(data)


def sync(session):
    from app.aml.bulk_feeds import publish
    with httpx.Client(timeout=40, follow_redirects=False, headers={'User-Agent': 'ShixpeerWallet AML/1.0'}) as client:
        data = download(client, URL)
        doc = json.loads(data)
        if doc.get('fields') != FIELDS or not isinstance(doc.get('rows'), list) or len(doc['rows']) > 10000:
            raise ValueError('bitminer_schema')
        urls = set()
        for row in doc['rows']:
            if not isinstance(row, list) or len(row) != len(FIELDS):
                raise ValueError('bitminer_row_schema')
            require_fbi(row[4]); urls.add(row[4])
        if not 1 <= len(urls) <= 20:
            raise ValueError('bitminer_primary_count')
        originals = {u: download(client, u) for u in sorted(urls)}
    entries, metadata = parse(data, originals)
    for network, values in entries.items():
        publish(session, KEY, network, values, metadata[network])
