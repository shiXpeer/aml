"""Amounts, never risk scores: resumable confirmed all-time TRON USDT inflows and current list matches."""
from datetime import timedelta
from decimal import Decimal
from sqlalchemy import select
from app.aml.models import AMLIndicator, AMLSource
from app.aml.domain import aware
from app.chains import MAINNET_USDT
from app.timeutil import utcnow, iso

SOURCES = {'ofac:sdn':'ofac-sdn', 'ofac:sdn_advanced':'ofac-sdn',
           'ofsi:uk_sanctions_list':'uk-sanctions', 'tether:blacklist':'freeze_alert',
           'circle:blacklist':'circle-usdc'}
REQUIRED_USDT_SOURCES = {'ofac-sdn','uk-sanctions','freeze_alert'}

def coverage_complete(flow):
    if flow.get('basis')=='chronologicalFinalHop':return flow.get('coverageComplete') is True
    return flow.get('coverageComplete') is not False and REQUIRED_USDT_SOURCES.issubset({v.get('source') for v in flow.get('sources',[]) if isinstance(v,dict)})

RISK_CATEGORIES = {'sanctions', 'sanction', 'sanctioned', 'issuer_freeze', 'issuer-freeze', 'frozen', 'blacklisted', 'freeze'}

def summarize(events, matches, *, complete, start, end, available):
    total = sum((v['amount'] for v in events), Decimal(0))
    result = dict(status='complete' if complete else 'partial', asset='USDT', network='tronMainnet',
                  start=iso(start), end=iso(end), totalAmount=str(total), transferCount=len(events),
                  basis='Direct senders in current published lists; not tracing through intermediaries.', sources=[])
    if not complete or total <= 0:
        return result
    def pct(amount): return format(amount * 100 / total, '.2f')
    flagged = Decimal(0)
    for event in events:
        if matches.get(event['sender']): flagged += event['amount']
    for source in sorted(available):
        value = sum((v['amount'] for v in events if source in matches.get(v['sender'], set())), Decimal(0))
        result['sources'].append(dict(source=source, amount=str(value), percent=pct(value)))
    result.update(matchedPercent=pct(flagged), assessedSourceCount=len(available), coverageComplete=REQUIRED_USDT_SOURCES.issubset(available))
    if result['coverageComplete']:result.update(unmatchedPercent=pct(total-flagged),unmatchedAmount=str(total-flagged))
    return result

def collect(session, service, network, address):
    if network != 'tronMainnet': return None
    # Do not let tests or simulated adapters send synthetic addresses to mainnet.
    adapter=service.adapters.get(network)
    if not adapter or not hasattr(adapter, '_get'): return None
    end=utcnow()
    from app.aml.models import AMLSyncState
    from app.aml.domain import fingerprint
    from app.aml.collectors import lock
    from datetime import datetime, timezone
    start=datetime(1970,1,1,tzinfo=timezone.utc)
    key='inflows-all:'+fingerprint([network,address])[:48]
    lock(session,key)
    cache=session.get(AMLSyncState,key)
    state=dict(cache.cursor or {}) if cache else {}
    if state.get('nextAt') and aware(datetime.fromisoformat(state['nextAt']))>end:
        return state.get('result')
    if state.get('complete') or not state:
        state={'address':address,'network':network,'end':iso(end),'amounts':{},'count':0,'pages':0}
    snapshot_end=aware(datetime.fromisoformat(state['end']))
    amounts=dict(state.get('amounts') or {});count=state.get('count',0)
    cursor=state.get('fingerprint');previous=set(state.get('previousKeys') or []);complete=False;blocked=False
    try:
        for _ in range(2):
            params={'only_confirmed':'true','only_to':'true','limit':200,'contract_address':MAINNET_USDT,
                    'min_timestamp':0,'max_timestamp':int(snapshot_end.timestamp()*1000),
                    'order_by':'block_timestamp,desc'}
            if cursor:params['fingerprint']=cursor
            page=adapter._get('/v1/accounts/'+address+'/transactions/trc20',params)
            if page.get('success') is not True or not isinstance(page.get('data'),list) or len(page['data'])>200:raise ValueError('history')
            page_amounts={};page_keys=set();page_count=0
            for row in page['data']:
                if row.get('type')!='Transfer':continue
                if str((row.get('token_info') or {}).get('decimals'))!='6':raise ValueError('decimals')
                if row.get('to')!=address or (row.get('token_info') or {}).get('address')!=MAINNET_USDT:raise ValueError('scope')
                stamp=row.get('block_timestamp');raw=row.get('value');tx=row.get('transaction_id')
                if type(stamp) is not int or not 0<=stamp<=params['max_timestamp']:raise ValueError('window')
                if not isinstance(raw,str) or not raw.isdecimal() or len(raw)>40:raise ValueError('amount')
                if not isinstance(tx,str) or len(tx)!=64 or any(c not in '0123456789abcdefABCDEF' for c in tx):raise ValueError('identity')
                from app.addresses import normalize_tron
                sender=normalize_tron(row.get('from'))
                if not sender:raise ValueError('sender')
                if sender==address:continue
                identity=fingerprint([tx,sender,address,raw])
                if identity in previous or identity in page_keys:blocked=True;raise ValueError('ambiguous_duplicate_event')
                page_keys.add(identity)
                amount=Decimal(raw)/1000000
                if amount>0:
                    page_amounts[sender]=page_amounts.get(sender,Decimal(0))+amount;page_count+=1
            for sender,amount in page_amounts.items():amounts[sender]=str(Decimal(amounts.get(sender,'0'))+amount)
            count+=page_count;previous=page_keys;state['pages']=state.get('pages',0)+1
            if len(amounts)>100000:blocked=True;raise ValueError('sender_budget')
            nxt=(page.get('meta') or {}).get('fingerprint')
            if not nxt:complete=True;cursor=None;break
            if not isinstance(nxt,str) or nxt==cursor:blocked=True;raise ValueError('cursor')
            cursor=nxt
    except Exception:
        complete=False
    events=[dict(sender=k,amount=Decimal(v)) for k,v in amounts.items()]
    available=set()
    for source_id in set(SOURCES.values()):
        source=session.get(AMLSource,source_id)
        from app.aml.bulk_feeds import POLICIES,info
        if source_id in POLICIES:
            if info(session,source_id,network)['status']=='current':available.add(source_id)
        elif source and source.status=='current' and source.expires_at and aware(source.expires_at)>end:available.add(source_id)
    matches={}
    senders={v['sender'] for v in events}
    if complete and senders and available:
        ordered=sorted(senders)
        for offset in range(0,len(ordered),1000):
            for row in session.scalars(select(AMLIndicator).where(AMLIndicator.network==network,
                AMLIndicator.address.in_(ordered[offset:offset+1000]),AMLIndicator.active.is_(True),AMLIndicator.source_id.in_(available))):
                if row.category in RISK_CATEGORIES or (row.source_id=='freeze_alert' and row.evidence.get('riskSignal') is True and row.evidence.get('asset')=='USDT'):
                    matches.setdefault(row.address,set()).add(row.source_id)
    result=summarize(events,matches,complete=complete,start=start,end=snapshot_end,available=available)
    if not available:
        for field in ('matchedPercent','unmatchedPercent','unmatchedAmount'):result.pop(field,None)
    result['transferCount']=count
    result['period']='allTime'
    result['status']='complete' if complete else 'unavailable' if blocked else 'processing'
    if cache is None:
        cache=AMLSyncState(source_id=key);session.add(cache)
    state.update(amounts=amounts,count=count,fingerprint=cursor,previousKeys=list(previous),complete=complete,
        blocked=blocked,result=result,nextAt=iso(end+timedelta(minutes=5) if complete or blocked else end+timedelta(seconds=10)))
    cache.cursor=state;cache.checked_at=end
    session.flush()
    return result

def process_pending(session, service):
    """One bounded job per worker iteration; request and worker share a DB lock/cursor."""
    from app.aml.models import AMLSyncState
    from datetime import datetime
    now=utcnow()
    candidates=session.scalars(select(AMLSyncState).where(AMLSyncState.source_id.like('inflows-all:%'),
        AMLSyncState.cursor['complete'].as_boolean().is_(False), AMLSyncState.cursor['blocked'].as_boolean().is_(False))
        .order_by(AMLSyncState.checked_at).limit(100)).all()
    for row in candidates:
        state=row.cursor or {}
        if not state.get('complete') and not state.get('blocked') and state.get('address') and (
            not state.get('nextAt') or aware(datetime.fromisoformat(state['nextAt']))<=now):
            collect(session,service,state.get('network'),state['address']);return True
    return False
