"""Bounded backend-only evidence feeds. Aggregated claims never become legal designations.

Snapshots are atomic and network-scoped. No feed can enable a paid provider,
sign a transaction, or request a user's private data.
"""
import gzip
import hashlib
import io
import json
import logging
import re
import sqlite3
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, unquote

import httpx
from sqlalchemy import select, update
from app.aml.collectors import lock, note_failure
from app.aml.domain import aware, fingerprint
from app.aml.identity import normalize
from app.aml.models import AMLAddressIntelligence, AMLIndicator, AMLSource, AMLSyncState
from app.aml.wallet_attribution import _upsert
from app.timeutil import utcnow, iso

FREEZE = 'freeze_alert'
RANSOMWHERE = 'ransomwhere'
RANSOMLOOK = 'ransomlook'
DOJ = 'doj_cases'
BITMINER = 'bitminer_fbi'
SECO = 'switzerland_seco'
ROOT = 'https://raw.githubusercontent.com/prettydeath/usdt-freeze-alert/data/'
POLICIES = {
    'trustsniffer_freezes': dict(name='TrustSniffer · issuer history', url='https://trustsniffer.com/usdt-freeze-tracker', license='CC BY 4.0; TrustSniffer, https://trustsniffer.com/usdt-freeze-tracker; normalized by Shixpeer; issuer events only, not sanctions.', networks=('tronMainnet','ethereum','polygon'), seconds=86400, ttl=172800),
    'opensanctions': dict(name='OpenSanctions · sanctions', url='https://www.opensanctions.org/datasets/sanctions/', license='OpenSanctions Consolidated Sanctions, CC BY-NC 4.0, https://creativecommons.org/licenses/by-nc/4.0/; filtered and normalized by Shixpeer.', networks=('tronMainnet','ethereum','bitcoin'), seconds=21600, ttl=172800),
    SECO: dict(name='Switzerland SECO sanctions', url='https://www.seco.admin.ch/en/searching-for-subjects-sanctions', license='SECO official sanctions identifiers and legal references; Swiss Copyright Act Art. 5. No redistribution of the complete register.', networks=('tronMainnet','ethereum','bitcoin','polygon'), seconds=86400, ttl=180000),
    BITMINER: dict(name='FBI stolen-funds notices · Bitminer.io', url='https://bitminer.io/ledger/north-korea/', license='CC BY 4.0; Bitminer.io compilation. Original FBI publications verified; not sanctions or independent corroboration.', networks=('ethereum','bitcoin'), seconds=86400, ttl=172800),
    FREEZE: dict(name='Issuer freeze history', url='https://github.com/prettydeath/usdt-freeze-alert', license='MIT; public issuer events only. Third-party labels excluded.', networks=('tronMainnet','ethereum','polygon','solana'), seconds=600, ttl=3600),
    RANSOMWHERE: dict(name='Ransomwhere ransomware reports', url='https://ransomwhe.re/', license='CC BY 4.0; Jack Cable, Ransomwhere dataset; 90-day publication delay.', networks=('bitcoin',), seconds=86400, ttl=172800),
    RANSOMLOOK: dict(name='RansomLook ransomware reports', url='https://www.ransomlook.io/crypto', license='CC BY 4.0; RansomLook. Original provenance retained; mirrors excluded.', networks=('bitcoin',), seconds=86400, ttl=172800),
    DOJ: dict(name='DOJ reviewed court records', url='https://www.justice.gov/', license='US federal factual records; original document and procedural role retained.', networks=('ethereum','polygon','solana'), seconds=86400, ttl=172800),
}

def enabled(settings, key):
    if key == 'opensanctions':
        from app.aml.opensanctions import enabled as opensanctions_enabled
        return opensanctions_enabled(settings)
    return bool(getattr(settings, 'aml_'+key+'_enabled', False))

def state_key(key, network):
    return key+':'+network

def timestamp(value):
    if not isinstance(value,str): raise ValueError('feed_timestamp')
    result=datetime.fromisoformat(value.replace('Z','+00:00'))
    if result.tzinfo is None or result>utcnow()+timedelta(minutes=5): raise ValueError('feed_timestamp')
    return result

def download(url, *, limit=30_000_000, client=None, redirects=False):
    own = client is None
    c = client or httpx.Client(timeout=45,follow_redirects=False)
    try:
        with c.stream('GET',url,follow_redirects=redirects) as r:
            r.raise_for_status(); result=bytearray()
            for chunk in r.iter_bytes():
                result.extend(chunk)
                if len(result)>limit: raise ValueError('feed_size')
            return bytes(result)
    finally:
        if own:c.close()

def info(session,key,network):
    state=session.get(AMLSyncState,state_key(key,network)); meta=state.cursor or {} if state else {}
    current=bool(state and state.last_success and aware(state.last_success)+timedelta(seconds=POLICIES[key]['ttl'])>utcnow() and meta.get('complete') is True)
    if meta.get('publishedAt') and timestamp(meta['publishedAt'])+timedelta(seconds=POLICIES[key]['ttl'])<=utcnow():current=False
    return dict(id=key,name=POLICIES[key]['name'],reference=POLICIES[key]['url'],network=network,
        version=meta.get('version','unavailable'),status='current' if current else 'unavailable',
        lastUpdated=meta.get('publishedAt'),lastSuccessfulFetch=iso(state.last_success) if state else None,
        lastAttempt=iso(state.checked_at) if state else None,refreshError=state.error if state else None,
        coverage=meta.get('coverage','Partial public-source coverage'),complete=meta.get('complete',False))

def publish(session,key,network,entries,meta):
    """Call inside a transaction; invalid/empty regressions never erase old facts."""
    lock(session,'aml-source:'+state_key(key,network))
    state=session.get(AMLSyncState,state_key(key,network)); old=state.cursor or {} if state else {}
    identities=set()
    for e in entries:
        address=normalize(network,e['address']).canonical
        identity=(address,e['category'])
        if address!=e['address'] or identity in identities:raise ValueError('feed_duplicate_or_identity')
        identities.add(identity)
    if old.get('rows',0)>len(entries)*2:raise ValueError('feed_unexpected_drop')
    if old.get('publishedAt') and meta.get('publishedAt') and timestamp(meta['publishedAt'])<timestamp(old['publishedAt']):raise ValueError('feed_rollback')
    now=utcnow();p=POLICIES[key]
    source=session.get(AMLSource,key)
    if source is None:
        source=AMLSource(id=key,name=p['name'],url=p['url'],license=p['license']);session.add(source);session.flush()
    session.execute(update(AMLIndicator).where(AMLIndicator.source_id==key,AMLIndicator.network==network).values(active=False),execution_options={'synchronize_session':False})
    version=fingerprint([entries,meta]);payloads=[]
    for e in entries:
        evidence={**e['evidence'],'sourceName':p['name'],'license':p['license'],'independentCorroboration':False,'verifiedOnChain':False}
        payloads.append(dict(id=uuid.uuid4(),source_id=key,network=network,address=e['address'],category=e['category'],active=True,verified=False,confidence='unverified',first_observed=now,last_verified=now,dataset_version=version,evidence=evidence))
        if len(payloads)==500:_upsert(session,payloads);payloads=[]
    if payloads:_upsert(session,payloads)
    source.status='current' if meta.get('complete') else 'unavailable';source.version=version;source.verified_at=now;source.expires_at=now+timedelta(seconds=p['ttl'])
    if state is None:state=AMLSyncState(source_id=state_key(key,network),cursor={});session.add(state)
    state.checked_at=state.last_success=now;state.error=None;state.cursor={**meta,'rows':len(entries),'version':version}
    session.flush()
    return state.cursor

# Explicit contract scopes; an EVM address never inherits another chain's status.
CONTRACTS={
 'eth':('ethereum','USDT','0xdac17f958d2ee523a2206206994597c13d831ec7'),
 'tron':('tronMainnet','USDT','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'),
 'pol':('polygon','USDT','0xc2132d05d31c914a87c6611c10748aeb04b58e8f'),
 'usdc_eth':('ethereum','USDC','0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48'),
 'sol_usdc':('solana','USDC','EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'),
 'sol_usdt':('solana','USDT','Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB'),
}


def parse_freeze(path, health):
    """Open downloaded SQLite read-only. Never execute upstream schema or code."""
    result={n:[] for n in POLICIES[FREEZE]['networks']};meta={}
    statuses={r['source']:r for r in health.get('sources',[]) if isinstance(r,dict) and 'source' in r}
    with sqlite3.connect('file:'+str(Path(path).resolve())+'?mode=ro&immutable=1',uri=True) as db:
        db.row_factory=sqlite3.Row
        started=time.monotonic()
        last_ok=dict(db.execute('SELECT source,last_ok FROM source_health'))
        db.set_progress_handler(lambda: 1 if time.monotonic()-started>15 else 0,10000)
        events={}
        quarantined={n:0 for n in result}
        def add(source,address,action,when,tx,subject=None):
            network,asset,contract=CONTRACTS[source]
            address=normalize(network,address).canonical
            moment=timestamp(when)
            if not isinstance(tx,str) or not re.fullmatch(r'(?:0x)?[0-9a-fA-F]{64}|[1-9A-HJ-NP-Za-km-z]{64,100}',tx):raise ValueError('freeze_tx')
            scope=subject or address
            key=(network,address,asset,scope)
            value={'address':address,'asset':asset,'contract':contract,'scope':scope,'action':action,'at':moment.isoformat(),'txId':tx,'source':source}
            events.setdefault(key,[]).append(value)
        def safe_add(source,*args):
            try:add(source,*args)
            except (ValueError,TypeError,KeyError):quarantined[CONTRACTS[source][0]]+=1
        functions={'addBlackList':'freeze','removeBlackList':'unfreeze','addToBlockedList':'freeze','removeFromBlockedList':'unfreeze','destroyBlackFunds':'destroy','destroyBlockedFunds':'destroy'}
        for r in db.execute("SELECT chain,destination,function,target,executed_at,exec_tx FROM proposals WHERE executed=1 AND chain_verified=1 AND chain IN ('eth','tron','pol')"):
            source=r['chain'];network,asset,contract=CONTRACTS[source]
            if r['function'] not in functions:continue
            if not r['destination'] or normalize(network,r['destination']).canonical!=normalize(network,contract).canonical:continue
            safe_add(source,r['target'],functions[r['function']],r['executed_at'],r['exec_tx'])
        for r in db.execute("SELECT source,subject,owner,action,ts,tx_hash FROM freezes WHERE source IN ('usdc_eth','sol_usdc','sol_usdt')"):
            if r['action'] not in ('freeze','unfreeze'):raise ValueError('freeze_action')
            safe_add(r['source'],r['owner'] or r['subject'],r['action'],r['ts'],r['tx_hash'],r['subject'])
        grouped={}
        for (network,address,asset,scope),items in events.items():
            items=sorted({fingerprint(e):e for e in items}.values(),key=lambda e:(e['at'],e['txId']))
            last=next((e for e in reversed(items) if e['action'] in ('freeze','unfreeze')),None)
            states=[e for e in items if last and e['at']==last['at'] and e['action'] in ('freeze','unfreeze')]
            if len({e['action'] for e in states})>1:
                quarantined[network]+=1
                last=next(e for e in states if e['action']=='freeze')
            grouped.setdefault((network,address,asset),[]).append((last,items))
        for (network,address,asset),scopes in grouped.items():
            history=sorted([e for _,es in scopes for e in es],key=lambda e:(e['at'],e['txId']))
            restricted=any(last and last['action']=='freeze' for last,_ in scopes)
            result[network].append(dict(address=address,category='issuer_history_'+asset.lower(),evidence={
                'reference':POLICIES[FREEZE]['url'],'riskSignal':restricted,'asset':asset,'contract':history[-1]['contract'],
                'issuerStatus':'reported_frozen' if restricted else 'reported_unfrozen',
                'summary':f'{asset}: '+('freeze reported in issuer event history' if restricted else 'historical restriction; latest observed state is unfrozen')+'. Current contract state takes precedence; not a legal designation.',
                'history':history,'historyCount':len(history),'historyTruncated':False,'firstObservedFreezeAt':next((e['at'] for e in history if e['action']=='freeze'),None),'lastObservedChangeAt':history[-1]['at'],
                'upstreamSources':['issuer-contract-events'],'originFactIds':[fingerprint([network,e['contract'],e['txId'],e['scope'],e['action']]) for e in history],
                'coverage':'Reported issuer event history; absence is not proof of no restriction. Solana scope is token account, not the entire owner wallet.'}))
        for network in result:
            sources=[s for s,v in CONTRACTS.items() if v[0]==network]
            # Both downloaded database and per-chain health must be fresh. A healthy
            # global build cannot conceal stale/partial history for this token.
            times=[timestamp(last_ok[s]) for s in sources if last_ok.get(s)]
            complete=len(times)==len(sources) and all(utcnow()-t<timedelta(hours=1) for t in times)
            complete=complete and all(statuses.get(s,{}).get('status')=='ok' and not statuses.get(s,{}).get('partial',True) for s in sources)
            meta[network]={'complete':complete and not quarantined[network],'quarantinedCount':quarantined[network],'publishedAt':min(times).isoformat() if times else None,'coverage':'Issuer event history; per-token gaps preserved. Current freeze state requires a live contract check.'}
    return result,meta


def sync_freeze(session):
    health=json.loads(download(ROOT+'site/health.json',limit=2_000_000))
    compressed=download('https://github.com/prettydeath/usdt-freeze-alert/releases/download/data-latest/freezewatch.sqlite.gz',limit=50_000_000,redirects=True)
    with tempfile.TemporaryDirectory(prefix='aml-freeze-') as tmp:
        path=Path(tmp)/'snapshot.sqlite'
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as z,path.open('wb') as out:
            size=0
            while chunk:=z.read(1024*1024):
                size+=len(chunk)
                if size>500_000_000:raise ValueError('freeze_expanded_size')
                out.write(chunk)
        values,metadata=parse_freeze(path,health)
    for network,entries in values.items():publish(session,FREEZE,network,entries,metadata[network])


def parse_ransomwhere(data):
    body=json.loads(data);rows=body.get('result')
    if not isinstance(rows,list) or not 1<=len(rows)<=100000:raise ValueError('ransomwhere_schema')
    entries=[];seen=set()
    for r in rows:
        if r.get('blockchain')!='bitcoin':raise ValueError('ransomwhere_chain')
        address=normalize('bitcoin',r['address']).canonical
        if address in seen:raise ValueError('ransomwhere_duplicate')
        seen.add(address)
        # Never retain balances/transactions as if this were our own chain index.
        entries.append(dict(address=address,category='ransomware_report',evidence={'riskSignal':True,
            'reference':'https://ransomwhe.re/','summary':'Ransomwhere reports this Bitcoin address as a ransomware payment address; not a sanctions designation.',
            'family':str(r.get('family',''))[:300],'reportedAt':r.get('createdAt'),'upstreamSources':['ransomwhere'],
            'publicationDelayDays':90,'originFactId':'ransomwhere:bitcoin:'+address}))
    return entries


def parse_ransomlook(body,group):
    if not isinstance(body,dict) or body.get('group')!=group or not isinstance(body.get('by_chain'),dict):raise ValueError('ransomlook_schema')
    entries={n:[] for n in POLICIES[RANSOMLOOK]['networks']}
    for network,rows in body['by_chain'].items():
        if not isinstance(rows,list):raise ValueError('ransomlook_rows')
        if network not in entries:continue
        for row in rows:
            # Ransomwhere mirrors are not new independent evidence.
            if row.get('source') in ('ransomwhe.re','ransomwhere'):continue
            address=normalize(network,row['address']).canonical
            entries[network].append(dict(address=address,category='ransomware_report',evidence={
                'riskSignal':True,'reference':'https://www.ransomlook.io/crypto/'+group,
                'summary':f'RansomLook associates this address with {group}; public attribution requiring review, not a sanctions designation.',
                'group':group,'originalSource':str(row.get('source','RansomLook'))[:300],
                'upstreamSources':['ransomlook'],'originFactId':'ransomlook:'+network+':'+address}))
    return entries


def sync_ransomlook(session,client=None,batch=10):
    """Checkpoint a bounded crawl; incomplete groups never replace the last full snapshot."""
    key=RANSOMLOOK+':crawl';lock(session,'aml-source:'+key)
    state=session.get(AMLSyncState,key)
    old=state.cursor or {} if state else {}
    if not old.get('groups') or old.get('done'):
        html=download('https://www.ransomlook.io/crypto',limit=2_000_000,client=client).decode()
        groups=sorted({unquote(g) for g in re.findall(r'href=[\"\x27]/crypto/([^\"\x27]+)[\"\x27]',html)})
        if any(not re.fullmatch(r'[a-z0-9][a-z0-9$_.-]{0,80}',g) for g in groups):raise ValueError('ransomlook_group_slug')
        if not 10<=len(groups)<=1000:raise ValueError('ransomlook_discovery')
        old={'groups':groups,'offset':0,'entries':{},'startedAt':utcnow().isoformat()}
    if utcnow()-timestamp(old['startedAt'])>timedelta(hours=6):raise ValueError('ransomlook_crawl_expired')
    offset=old['offset'];staged={n:list(es) for n,es in old.get('entries',{}).items()}
    for group in old['groups'][offset:offset+batch]:
        body=json.loads(download('https://www.ransomlook.io/api/crypto/'+quote(group,safe=''),limit=5_000_000,client=client))
        for network,entries in parse_ransomlook(body,group).items():staged.setdefault(network,[]).extend(entries)
        offset+=1
        if client is None:time.sleep(1)  # Undocumented provider limit: at most one group/second.
    done=offset==len(old['groups'])
    if done:
        for network in POLICIES[RANSOMLOOK]['networks']:
            grouped={}
            for e in staged.get(network,[]):
                if e['address'] in grouped:
                    groups=grouped[e['address']]['evidence'].setdefault('groups',[grouped[e['address']]['evidence']['group']])
                    if e['evidence']['group'] not in groups:groups.append(e['evidence']['group'])
                else:grouped[e['address']]=e
            publish(session,RANSOMLOOK,network,list(grouped.values()),{'complete':True,'publishedAt':None,'coverage':'Curated group wallet claims; Ransomwhere mirrors excluded. Not exhaustive ransomware coverage.','groupsChecked':offset})
    if state is None:state=AMLSyncState(source_id=key,cursor={});session.add(state)
    state.cursor={**old,'offset':offset,'entries':{} if done else staged,'done':done};state.checked_at=utcnow();state.last_success=utcnow();state.error=None
    session.flush();return done


def run_due(session_factory,settings):
    logger=logging.getLogger('shixpeer.aml.bulk')
    for key,p in POLICIES.items():
        if not enabled(settings,key):continue
        try:
            with session_factory() as session:
                lock(session,'aml-bulk-job:'+key)
                job=session.get(AMLSyncState,key+':job')
                delay=(21600 if key=='opensanctions' else 3600 if key==SECO else 300) if job and job.error else p['seconds']
                if key==RANSOMLOOK:
                    crawl=session.get(AMLSyncState,key+':crawl')
                    if crawl and not (crawl.cursor or {}).get('done'):delay=60
                if job and job.checked_at and aware(job.checked_at)+timedelta(seconds=delay)>utcnow():continue
                if key=='trustsniffer_freezes':
                    from app.aml.trustsniffer import sync
                    sync(session)
                elif key=='opensanctions':
                    from app.aml.opensanctions import sync
                    sync(session)
                elif key==SECO:
                    from app.aml.seco import sync
                    sync(session)
                elif key==FREEZE:sync_freeze(session)
                elif key==RANSOMWHERE:publish(session,key,'bitcoin',parse_ransomwhere(download('https://api.ransomwhe.re/export',limit=90_000_000)),{'complete':True,'publishedAt':None,'coverage':'Public ransomware payment reports; addresses have a 90-day publication delay.'})
                elif key==RANSOMLOOK:sync_ransomlook(session)
                elif key==BITMINER:
                    from app.aml.bitminer_fbi import sync
                    sync(session)
                elif key==DOJ:
                    from app.aml.doj_cases import sync
                    sync(session)
                if job is None:job=AMLSyncState(source_id=key+':job',cursor={});session.add(job)
                job.checked_at=job.last_success=utcnow();job.error=None;session.commit()
        except Exception as e:
            with session_factory() as session:
                if key==DOJ and getattr(e,'candidate',None):
                    queue=session.get(AMLSyncState,'doj_cases:discovery')
                    if queue is None:queue=AMLSyncState(source_id='doj_cases:discovery',cursor={});session.add(queue)
                    old=(queue.cursor or {}).get('candidates',[])
                    queue.cursor={'candidates':[r for r in old if r['url']!=e.candidate['url']]+[e.candidate],'automaticPublication':False}
                    queue.checked_at=utcnow();queue.error='document_changed_review_required'
                note_failure(session,key+':job',type(e).__name__)
            logger.warning('AML bulk source %s refresh failed; retained previous snapshot (%s)',key,type(e).__name__)


def append_checks(session,settings,network,addresses,sources,indicators,progress=None):
    result=[]
    for key,p in POLICIES.items():
        if key=='trustsniffer_freezes':continue # Appended with on-chain verification and no independent risk signal.
        if not enabled(settings,key) or network not in p['networks']:continue
        if progress:progress.start(key)
        if key==SECO:
            from app.aml.seco import append_check
            c=append_check(session,network,addresses,sources,indicators);result.append(c)
            if progress:progress.outcome(c)
            continue
        source=info(session,key,network)
        if key=='opensanctions':
            from app.aml.opensanctions import ATTRIBUTION, LICENSE_URL
            source.update(license=POLICIES[key]['license'], attribution=ATTRIBUTION, licenseUrl=LICENSE_URL)
        sources[:]=[s for s in sources if s['id']!=key];sources.append(source)
        rows=list(session.scalars(select(AMLIndicator).where(AMLIndicator.source_id==key,AMLIndicator.network==network,AMLIndicator.address.in_(addresses),AMLIndicator.active==True))) if addresses else []
        risky=[]
        issuer_overrides=[]
        for row in rows:
            if not row.evidence.get('riskSignal'):continue
            if key==FREEZE:
                proof_source='tether-tron' if network=='tronMainnet' and row.evidence.get('asset')=='USDT' else 'circle-usdc' if row.evidence.get('asset')=='USDC' else None
                proof=session.scalar(select(AMLAddressIntelligence).where(AMLAddressIntelligence.source_id==proof_source,AMLAddressIntelligence.network==network,AMLAddressIntelligence.address==row.address)) if proof_source else None
                if proof and aware(proof.expires_at)>utcnow() and proof.payload.get('blacklisted') is False:
                    issuer_overrides.append(row.address)
                    continue
            risky.append(row)
        for row in risky:
            indicators.append(dict(address=row.address,source=key,category=row.category,verified=False,fresh=source['status']=='current',lastUpdated=iso(row.last_verified),evidence=report_evidence(row.evidence)))
        current=source['status']=='current'
        # Feed history is supporting evidence, never a current-state proof or a clean bill.
        status='review' if risky else 'clear' if current and addresses else 'unavailable'
        summary='; '.join(dict.fromkeys(r.evidence.get('summary',r.category) for r in risky))[:1600] if risky else 'Historical restriction was lifted in the latest observed events; verify current token state.' if rows and key==FREEZE else 'No matching record in the available public evidence; this is not a safety guarantee.' if current else 'Source coverage is unavailable, incomplete or stale; previous evidence is retained.'
        if key==FREEZE and not risky:status='unavailable' if not current else 'clear'
        if issuer_overrides and not risky:
            summary='The fresh issuer contract check shows no current restriction; older freeze history is retained as historical evidence, not a current freeze.'

        c=dict(id=key,title=p['name'],status=status,summary=summary,sourceIds=[key],evidence=[report_evidence(r.evidence) for r in rows],coverage=source['coverage'])
        result.append(c)
        if progress:progress.outcome(c)
    return result


def group_findings(network,indicators):
    """Count an issue once even when an aggregator repeats its original source.

    Keep all evidence rows for inspection; grouping never elevates confidence.
    """
    for i in indicators:
        category=i.get('category','');ev=i.get('evidence') or {};source=i.get('source')
        asset=None
        if source=='tether-tron' and category=='tether_blacklist':asset='USDT'
        elif source=='circle-usdc' and category=='circle_blacklist':asset='USDC'
        elif source==FREEZE:asset=ev.get('asset')
        elif source=='wallet_attribution' and 'frozen' in ev.get('categories',[]):
            origins=set(ev.get('upstreamSources',[]))
            if origins=={'tether-blacklist'}:asset='USDT'
            elif origins=={'circle-blacklist'}:asset='USDC'
        if source in ('switzerland_seco','france_dg_tresor','opensanctions') and category=='sanctions':
            i['findingKey']='official-sanctions:'+network+':'+str(i.get('address'))
        elif source in ('bitminer_fbi','fbi') and category=='official_stolen_funds_alert':
            i['findingKey']='fbi-stolen-funds:'+network+':'+str(i.get('address'))
        elif asset:i['findingKey']='issuer-restriction:'+network+':'+str(i.get('address'))+':'+asset
        elif category=='ransomware_report' or (source=='wallet_attribution' and ev.get('categories')==['ransomware']):
            i['findingKey']='ransomware-attribution:'+network+':'+str(i.get('address'))
        elif source=='ofac-sdn' or (source=='wallet_attribution' and set(ev.get('upstreamSources',[]))=={'ofac-sdn'}):
            i['findingKey']='ofac-listing:'+network+':'+str(i.get('address'))


def report_evidence(evidence):
    """Keep the complete imported timeline in PostgreSQL; bound the report payload."""
    result=dict(evidence)
    if isinstance(result.get('history'),list):
        result['historyCount']=len(result['history'])
        result['historyTruncated']=len(result['history'])>30
        result['history']=result['history'][-30:]
        if isinstance(result.get('originFactIds'),list):result['originFactIds']=result['originFactIds'][-30:]
    return result
