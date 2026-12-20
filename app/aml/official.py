"""Explicit official crypto identifiers, retaining ambiguous EVM scope as candidates only."""
import re, hashlib
import xml.etree.ElementTree as ET
from datetime import timedelta,datetime
from sqlalchemy import select
import httpx
from app.aml.identity import normalize
from app.aml.models import AMLIndicator, AMLSource, AMLSyncState
from app.aml.collectors import lock
from app.timeutil import utcnow

EU_KEY='eu_fsf'
EU_URL='https://webgate.ec.europa.eu/fsd/fsf/public/files/xmlFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw'
EU_REFERENCE='https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions'
CANDIDATE=re.compile(r'0x[0-9A-Fa-f]{40}|bc1[ac-hj-np-z02-9]{11,87}|[1-9A-HJ-NP-Za-km-z]{26,44}')
SCOPES={'ETH':'ethereum','ETHEREUM':'ethereum','TRX':'tronMainnet','TRON':'tronMainnet','BTC':'bitcoin','XBT':'bitcoin','BITCOIN':'bitcoin','SOL':'solana','SOLANA':'solana','POLYGON':'polygon','BSC':'unsupported'}


def identity(raw,scope=None):
    if scope=='unsupported':return None
    networks=[scope] if scope else (['evm'] if raw.lower().startswith('0x') else ['tronMainnet','bitcoin','solana'])
    for network in networks:
        try:return normalize(network,raw)
        except ValueError:pass
    return None


def labeled(text):
    scope=None
    if not re.search(r'crypto|blockchain|wallet|bitcoin|ethereum|tron|USDT|USDC|solana',text,re.I):return []
    found=[]
    for line in text.splitlines():
        label=re.match(r'\s*(?:(?:digital currency )?address\s*[-:]\s*)?(ETHEREUM|ETH|TRON|TRX|BITCOIN|BTC|XBT|SOLANA|SOL|POLYGON|BSC)\b',line,re.I)
        if label:scope=SCOPES[label.group(1).upper()]
        for match in CANDIDATE.finditer(line):
            item=identity(match.group(),scope)
            if item:found.append(item)
    return found


def ofac(data):
    root=xml(data)
    if root.tag!='sdnList' or not root.findall('sdnEntry'):raise ValueError('ofac_schema')
    result=[]
    for row in root.findall('sdnEntry'):
        for field in row.findall('./idList/id'):
            kind=field.findtext('idType') or '';raw=field.findtext('idNumber') or ''
            if 'digital currency' not in kind.lower():continue
            suffix=kind.upper().split('-')[-1].strip()
            scope=SCOPES.get(suffix)
            if 'POLYGON' in kind.upper():scope='polygon'
            if suffix not in SCOPES and suffix not in ('USDC','USDT','MATIC','POL'):continue
            item=identity(raw,scope)
            if not item:continue
            result.append(dict(network=item.network,address=item.canonical,recordId=row.findtext('uid'),entity=' '.join(filter(None,[row.findtext('firstName'),row.findtext('lastName')])),identifierType=kind,originalValue=raw))
    return result


def xml(data):
    if not data or len(data)>90_000_000 or b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():raise ValueError('official_xml_size_or_entities')
    root=ET.fromstring(data)
    for e in root.iter():e.tag=e.tag.rsplit('}',1)[-1]
    return root


def eu_parse(data):
    root=xml(data)
    rows=root.findall('sanctionEntity')
    date=root.get('generationDate')
    if root.tag!='export' or not rows or not date:raise ValueError('eu_schema')
    published=datetime.fromisoformat(date)
    if published.tzinfo is None or published>utcnow()+timedelta(days=1):raise ValueError('eu_publication')
    entries=[]
    for row in rows:
        texts=[' '.join(e.itertext()) for e in row.iter() if e.tag in ('remark','identification')]
        texts += [' '.join(e.attrib.values()) for e in row.iter() if e.tag=='identification']
        names=[e.get('wholeName','') for e in row.findall('nameAlias')]
        for text in texts:
            for item in labeled(text):
                entries.append(dict(network=item.network,address=item.canonical,recordId=row.get('euReferenceNumber') or row.get('logicalId'),entity=next((n for n in names if n),''),designationDate=row.get('designationDate'),context=text[:2000]))
    return entries,{'rows':len(rows),'publicationDate':date}


def fetch_eu():
    with httpx.Client(timeout=45,follow_redirects=False) as c,c.stream('GET',EU_URL) as r:
        r.raise_for_status();out=bytearray()
        for chunk in r.iter_bytes():
            out.extend(chunk)
            if len(out)>90_000_000:raise ValueError('eu_size')
        return bytes(out)


def import_snapshot(session,key,name,url,license,data,entries,metadata=None,hours=8):
    lock(session,'aml-source:'+key)
    grouped={}
    for e in entries:grouped.setdefault((e['network'],e['address']),[]).append(e)
    old=list(session.scalars(select(AMLIndicator).where(AMLIndicator.source_id==key)))
    active=sum(r.active for r in old)
    if active and len(grouped)<active*0.5:raise ValueError('official_unexpected_drop')
    state=session.get(AMLSyncState,key)
    previous=(state.cursor or {}) if state else {}
    meta=metadata or {}
    if meta.get('publicationDate','') and previous.get('publicationDate','')>meta['publicationDate']:raise ValueError('official_date_rollback')
    source=session.get(AMLSource,key)
    if source is None:
        source=AMLSource(id=key,name=name,url=url,license=license);session.add(source);session.flush()
    now=utcnow();version=hashlib.sha256(data).hexdigest()
    indexed={(r.network,r.address,r.category):r for r in old}
    for r in old:r.active=False
    for (network,address),records in grouped.items():
        verified=network!='evm';category='sanctions' if verified else 'sanctions_candidate'
        row=indexed.get((network,address,category))
        if row is None:
            row=AMLIndicator(source_id=key,network=network,address=address,category=category,first_observed=now);session.add(row)
        row.active,row.verified,row.confidence=True,verified,'verified' if verified else 'unverified'
        row.last_verified,row.dataset_version=now,version
        row.evidence={'reference':url,'license':license,'designations':records,'riskSignal':True,'networkScope':'explicit' if verified else 'EVM chain not specified; candidate only',**meta}
    source.status,source.version,source.verified_at,source.expires_at='current',version,now,now+timedelta(hours=hours)
    if state is None:state=AMLSyncState(source_id=key,cursor={});session.add(state)
    state.checked_at,state.last_success,state.error,state.cursor=now,now,None,{'version':version,'addresses':len(grouped),**meta}
    session.flush();return len(grouped)


def import_eu(session,data):
    entries,meta=eu_parse(data)
    return import_snapshot(session,EU_KEY,'EU Financial Sanctions',EU_REFERENCE,'European Commission public data, Decision 2011/833/EU; acknowledge source; Official Journal remains authoritative.',data,entries,meta,hours=48)
