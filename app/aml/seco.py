"""Swiss SECO whole-list import. Current subjects only; no modification-history revival."""
import re
from datetime import datetime
import xml.etree.ElementTree as ET

import httpx
from sqlalchemy import select
from app.aml.domain import aware
from app.aml.france import identifiers
from app.aml.models import AMLIndicator, AMLSource
from app.aml.official import import_snapshot
from app.timeutil import utcnow, iso

KEY = 'switzerland_seco'
NAME = 'Switzerland SECO sanctions'
REFERENCE = 'https://www.seco.admin.ch/en/searching-for-subjects-sanctions'
URL = 'https://www.sesam.search.admin.ch/sesam-search-web/pages/downloadXmlGesamtliste.xhtml?action=downloadXmlGesamtlisteAction&lang=en'
LICENSE = 'SECO official sanctions identifiers and legal references; Swiss Copyright Act Art. 5. Attribution: State Secretariat for Economic Affairs SECO. No redistribution of the complete register.'
MAX_BYTES = 60_000_000


def text(node):
    return ' '.join(' '.join(node.itertext()).split())


def parse(data):
    if not data or len(data) > MAX_BYTES or b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        raise ValueError('seco_size_or_unsafe_xml')
    decoded = data.decode('utf-8-sig')
    if '<!DOCTYPE' in decoded.upper() or '<!ENTITY' in decoded.upper():
        raise ValueError('seco_unsafe_xml')
    root = ET.fromstring(decoded)
    for node in root.iter():
        node.tag = node.tag.rsplit('}',1)[-1]
    if root.tag != 'swiss-sanctions-list' or root.get('list-type') != 'whole-list':
        raise ValueError('seco_whole_list_required')
    date = root.get('date','')
    if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',date) or datetime.fromisoformat(date).date() > utcnow().date():
        raise ValueError('seco_publication_date')
    targets = root.findall('target')
    if not 1 <= len(targets) <= 100000:
        raise ValueError('seco_target_count')
    programs = {}
    for program in root.findall('sanctions-program'):
        names = [text(n) for n in program.findall('program-name') if n.get('lang') == 'eng']
        for entry in program.findall('sanctions-set'):
            if entry.get('lang') == 'eng':
                programs[entry.get('ssid')] = {'programId':program.get('ssid'),'programName':'; '.join(names),'sanctionsSetId':entry.get('ssid'),'legalBasis':text(entry),'jurisdiction':'CH'}
    entries = []; seen = set()
    for target in targets:
        record_id = target.get('ssid')
        if not record_id or record_id in seen:
            raise ValueError('seco_record_id')
        seen.add(record_id)
        subjects = [n for n in target if n.tag in ('individual','entity','object')]
        if len(subjects) != 1:
            raise ValueError('seco_current_subject')
        subject = subjects[0]
        names = [text(n) for identity in subject.findall('identity') if identity.get('main') == 'true' for n in identity.findall('name') if n.get('name-type') == 'primary-name']
        legal = []
        for n in target.findall('sanctions-set-id'):
            identity = text(n)
            if identity not in programs:
                raise ValueError('seco_missing_legal_basis')
            legal.append(programs[identity])
        if not legal:
            raise ValueError('seco_missing_sanctions_set')
        dates = [{k:v for k,v in m.attrib.items() if k in ('modification-type','enactment-date','publication-date','effective-date')} for m in target.findall('modification')]
        # Never descend through target/modification/{added,removed}.
        fields = subject.findall('other-information') + subject.findall('.//remark')
        for field in fields:
            raw = text(field)
            # Remarks may contain arbitrary non-crypto identification documents.
            if not re.search(r'wallet|blockchain|crypto|\b(?:ETH|BTC|TRX|TRON|BSC|Bitcoin|Ethereum)\s*:',raw,re.I):
                continue
            for network,address in identifiers(raw,'IDENTIFICATION'):
                entries.append({'network':network,'address':address,'recordId':record_id,'entity':'; '.join(names),
                    'originalField':field.tag,'originalValue':raw,'fieldId':field.get('ssid'),
                    'jurisdiction':'CH','legalBasis':legal,'designationHistory':dates,'reference':REFERENCE,
                    'sourceRecordId':record_id,'independentCorroboration':False})
    return entries,{'publicationDate':date,'rows':len(targets),'jurisdiction':'CH',
        'coverage':'Exact crypto identifiers in current SECO subjects only. BSC excluded; unscoped EVM identifiers remain candidates.',
        'independentCorroboration':False,'attribution':'State Secretariat for Economic Affairs SECO','sourceReference':REFERENCE}


def fetch():
    with httpx.Client(timeout=60,follow_redirects=False,headers={'User-Agent':'ShixpeerWallet AML/1.0','Accept':'application/xml,text/xml'}) as c, c.stream('GET',URL) as r:
        r.raise_for_status()
        if r.status_code != 200:raise ValueError('seco_http_status')
        out = bytearray()
        for chunk in r.iter_bytes():
            out.extend(chunk)
            if len(out) > MAX_BYTES:raise ValueError('seco_size')
        return bytes(out)


def sync(session):
    data = fetch(); entries,meta = parse(data)
    return import_snapshot(session,KEY,NAME,REFERENCE,LICENSE,data,entries,meta,hours=50)


def append_check(session, network, addresses, sources, indicators):
    source = session.get(AMLSource,KEY)
    current = bool(source and source.status == 'current' and source.expires_at and aware(source.expires_at) > utcnow())
    sources[:] = [s for s in sources if s['id'] != KEY]
    sources.append({'id':KEY,'name':NAME,'reference':REFERENCE,'version':source.version if source else 'unavailable','lastUpdated':iso(source.verified_at) if source else None,'status':'current' if current else 'unavailable'})
    scopes = [network] + (['evm'] if network in ('ethereum','polygon') else [])
    rows = list(session.scalars(select(AMLIndicator).where(AMLIndicator.source_id==KEY,AMLIndicator.network.in_(scopes),AMLIndicator.address.in_(addresses),AMLIndicator.active==True))) if addresses else []
    for r in rows:
        indicators.append({'address':r.address,'source':KEY,'category':r.category,'verified':r.verified and r.network==network,'fresh':current,
            'matchType':'direct' if r.network==network else 'candidate','lastUpdated':iso(r.last_verified),'evidence':r.evidence})
    certain = any(r.verified and r.network==network for r in rows)
    return {'id':KEY,'title':NAME,'sourceIds':[KEY],'status':'match' if current and certain else 'review' if rows else 'clear' if current and addresses else 'unavailable',
        'summary':'Exact address listed under Swiss sanctions.' if current and certain else 'Listed evidence requires blockchain scope or freshness review.' if rows else 'No exact crypto identifier in the current SECO publication; coverage is partial.' if current else 'The SECO publication is unavailable or stale; previous evidence is retained.',
        'evidence':[r.evidence for r in rows]}
