"""Reviewed court-document evidence. New/changed documents only enter a review queue.

The published complaint's allegations are not a sanctions designation, final
judgment, or a conclusion about the owner of the entire address.
"""
import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy import select
from app.aml.bulk_feeds import DOJ, POLICIES, download, publish
from app.aml.identity import normalize
from app.aml.models import AMLSyncState
from app.timeutil import utcnow

MANIFEST=Path(__file__).with_name('notices')/'doj-reviewed.json'
FEED='https://www.justice.gov/api/v1/press_releases.json?sort=date&direction=DESC&pagesize=100&fields=date,title,url,uuid'


def official_url(url):
    p=urlparse(url)
    if p.scheme!='https' or p.hostname not in ('www.justice.gov','justice.gov') or p.username or p.password or p.port not in (None,443):raise ValueError('doj_source_host')
    return url


def parse_reviewed(doc):
    if doc.get('version')!=1 or not isinstance(doc.get('cases'),list):raise ValueError('doj_manifest')
    entries={n:[] for n in POLICIES[DOJ]['networks']}
    for case in doc['cases']:
        official_url(case['url'])
        if case.get('role')!='subject_of_forfeiture_complaint' or not re.fullmatch('[a-f0-9]{64}',case['sha256']) or not case.get('reviewedAt') or not case.get('reviewer'):raise ValueError('doj_review_required')
        for item in case['addresses']:
            network=item['network'];address=normalize(network,item['address']).canonical
            if network not in entries:raise ValueError('doj_unreviewed_scope')
            entries[network].append(dict(address=address,category='court_forfeiture_complaint',evidence={
                'reference':case['url'],'riskSignal':True,'caseId':case['caseId'],'documentSHA256':case['sha256'],
                'asset':'USDC','documentDate':case['filedAt'],'reviewedAt':case['reviewedAt'],'role':case['role'],
                'subjectLabel':item['subjectLabel'],'upstreamSources':['us-doj-court-document'],
                'originFactId':'doj:'+case['sha256']+':'+network+':'+address,
                'proceduralStage':'complaint_as_published','automaticEnforcement':False,
                'summary':f"USDC associated with this address is identified as Subject Address {item['subjectLabel']} in DOJ forfeiture complaint {case['caseId']} ({case['filedAt']}). This is an allegation about specified property, not a sanctions listing, final judgment, or finding against the whole wallet. Current case disposition is not verified."}))
    return entries


def discover(session,raw):
    if b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():raise ValueError('doj_xml_entities')
    candidates=[]
    if raw.lstrip().startswith(b'{'):
        body=json.loads(raw);items=body.get('results')
        if not isinstance(items,list):raise ValueError('doj_news_schema')
        items=[(item.get('title',''),item.get('url','')) for item in items[:100]]
    else:
        root=ET.fromstring(raw)
        items=[(item.findtext('title') or '',item.findtext('link') or '') for item in root.findall('.//item')[:100]]
    for title,url in items:
        if re.search(r'crypto|virtual currency|stablecoin|USDT|USDC|bitcoin|ethereum|ransomware',title,re.I):
            official_url(url);candidates.append({'title':title[:400],'url':url,'status':'pending_review'})
    state=session.get(AMLSyncState,'doj_cases:discovery')
    if state is None:state=AMLSyncState(source_id='doj_cases:discovery',cursor={});session.add(state)
    old=(state.cursor or {}).get('candidates',[])
    merged={r['url']:r for r in old+candidates}
    state.checked_at=state.last_success=utcnow();state.error=None;state.cursor={'candidates':list(merged.values())[-500:],'automaticPublication':False}
    return len(candidates)


class ReviewRequired(ValueError):
    def __init__(self,candidate):
        super().__init__('doj_document_changed_review_required')
        self.candidate=candidate


def sync(session):
    manifest=json.loads(MANIFEST.read_text());entries=parse_reviewed(manifest)
    for case in manifest['cases']:
        data=download(official_url(case['url']),limit=15_000_000)
        digest=hashlib.sha256(data).hexdigest()
        if not data.startswith(b'%PDF') or digest!=case['sha256']:
            raise ReviewRequired({'url':case['url'],'caseId':case['caseId'],'sha256':digest,'previousSHA256':case['sha256'],'status':'pending_review'})
    for network,rows in entries.items():publish(session,DOJ,network,rows,{'complete':True,'publishedAt':None,'coverage':'Only manually reviewed court documents; not an exhaustive court/sanctions search. Current case disposition is not verified.','reviewedCases':len(manifest['cases'])})
    # Discovery cannot undo a verified import or silently renew its own failed status.
    try:
        with session.begin_nested():discover(session,download(FEED,limit=3_000_000))
    except Exception:
        state=session.get(AMLSyncState,'doj_cases:discovery')
        if state is None:state=AMLSyncState(source_id='doj_cases:discovery',cursor={});session.add(state)
        state.checked_at=utcnow();state.error='discovery_unavailable_previous_queue_retained'


def main():
    parser=argparse.ArgumentParser(description='Extract court-document candidates for review, never publish automatically.')
    parser.add_argument('url');args=parser.parse_args()
    # PDF dependency is only needed on the review workstation, not in the service.
    from pypdf import PdfReader
    import io
    data=download(official_url(args.url),limit=15_000_000)
    reader=PdfReader(io.BytesIO(data));text='\n'.join(p.extract_text() for p in reader.pages)
    candidates=re.findall(r'virtual currency address\s+([A-Za-z0-9]+)\s+on the\s+([A-Za-z0-9 ]+?)\s+Network.*?\(Subject\s+Address\s+([A-Z]+)\)',text,re.S)
    print(json.dumps({'status':'pending_review','url':args.url,'sha256':hashlib.sha256(data).hexdigest(),'candidates':[{'address':a,'networkLabel':n,'subjectLabel':s} for a,n,s in candidates]},indent=2))

if __name__=='__main__':main()
