"""Durable retries of incomplete free provider lookups, updating the same report.

Paid dispatches and successful source results are never repeated. Progress survives
worker restarts; reads only enqueue work, never call a provider.
"""
from copy import deepcopy
from datetime import datetime, timedelta
import logging
import uuid
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from app.aml.models import AMLReport, AMLReportShare, AMLSyncState, AMLAddressIntelligence
from app.aml.domain import aware
from app.timeutil import utcnow, iso

PREFIX = 'source-retry:'
BULK_SOURCES = {'france_dg_tresor'}
SOURCES = {'eagle_virtual', 'publicaml', 'achivx_stablescan'} | BULK_SOURCES
DELAYS = (15, 75, 180)
log = logging.getLogger('shixpeer.aml.retry')


def pending(payload):
    return [c['id'] for c in (payload.get('basic') or {}).get('checks', [])
            if c.get('id') in SOURCES and c.get('status') == 'unavailable'
            and c.get('displayStatus') != 'no_findings']


def identity(row):
    return ('report:' + str(row.report_id)) if isinstance(row, AMLReportShare) and row.report_id else ('share:' + row.id) if isinstance(row, AMLReportShare) else 'report:' + str(row.id)


def document(row):
    return row.snapshot if isinstance(row, AMLReportShare) else {**row.payload, 'network': row.network, 'target': row.target, 'targetType': row.target_type}


def ensure(session, row, *, manual=False):
    key = PREFIX + identity(row)
    needed = pending(document(row))
    if not needed:
        return {'status': 'complete', 'revision': 0, 'sources': []}
    now = utcnow()
    session.execute(insert(AMLSyncState).values(source_id=key, cursor={'status':'queued', 'attempts':0, 'nextAt':iso(now + timedelta(seconds=DELAYS[0])), 'sources':needed, 'revision':0}, checked_at=now).on_conflict_do_nothing(index_elements=['source_id']))
    state = session.scalar(select(AMLSyncState).where(AMLSyncState.source_id == key).with_for_update())
    data = dict(state.cursor)
    data['sources'] = needed
    state.cursor = data
    # A new incomplete bulk source can appear in an already completed job.
    if data.get('status') == 'complete' or (set(needed) & BULK_SOURCES and data.get('status') == 'exhausted'):
        data.update(status='queued', nextAt=iso(now), sources=needed)
        state.cursor = data
    if manual and data.get('status') in ('queued','exhausted'):
        last = data.get('manualAt')
        if not last or now - aware(datetime.fromisoformat(last)) >= timedelta(minutes=1):
            # Bound public-link retries independently of provider quotas.
            hour = now.strftime('%Y-%m-%dT%H')
            used = data.get('manualUsed',0) if data.get('manualHour') == hour else 0
            if used < 6:
                data.update(status='queued', attempts=0, nextAt=iso(now), manualAt=iso(now), manualHour=hour, manualUsed=used+1)
                state.cursor = data
    session.commit()
    return {k:data.get(k) for k in ('status','attempts','sources','revision')}


def merge(payload, source, checks, sources, indicators):
    value = deepcopy(payload); basic = value['basic']
    current = next((c for c in basic['checks'] if c['id'] == source), {})
    replacement = next((c for c in checks if c['id'] == source), None)
    if not replacement:
        return value
    # Do not discard existing evidence on an unavailable replacement.
    if replacement['status'] == 'unavailable':
        return value
    from app.aml.check_status import decorate
    basic['checks'] = [decorate(replacement, sources) if c['id'] == source else c for c in basic['checks']]
    replaced_ids = {s['id'] for s in sources} | {source}
    basic['sources'] = [s for s in basic.get('sources',[]) if s['id'] not in replaced_ids] + sources
    if 'coverage' in basic:
        basic['coverage'] = {**basic['coverage'], 'sourcesChecked': sum(s.get('status') == 'current' for s in basic['sources']), 'sourcesExpected': len(basic['sources'])}
    basic['indicators'] = [i for i in basic.get('indicators',[]) if i.get('source') != source] + indicators
    from app.aml.presentation import interpret
    from app.aml.domain import AMLRiskEngine
    risk = AMLRiskEngine().analyze(basic['indicators'],basic['sources'],[])
    levels = {'unknown':0,'low':1,'medium':2,'high':3,'critical':4}
    if levels.get(risk.get('riskLevel'),0) > levels.get(basic.get('riskLevel'),0):
        basic['riskLevel']=risk['riskLevel']
        value.setdefault('assessment',{})['riskLevel']=risk['riskLevel']
    value.pop('presentation',None)
    value['presentation'] = interpret(value)
    return value


def process_one(session, service):
    now = utcnow()
    state = session.scalar(select(AMLSyncState).where(
        AMLSyncState.source_id.like(PREFIX+'%'),
        AMLSyncState.cursor['status'].as_string() == 'queued',
        AMLSyncState.cursor['nextAt'].as_string() <= iso(now),
    ).order_by(AMLSyncState.checked_at).with_for_update(skip_locked=True).limit(1))
    if state is None:
        return False
    data = dict(state.cursor); kind, key = state.source_id[len(PREFIX):].split(':',1)
    row = session.get(AMLReport if kind == 'report' else AMLReportShare, uuid.UUID(key) if kind == 'report' else key)
    if row is None:
        state.cursor = {**data,'status':'complete'}; session.commit(); return True
    payload = deepcopy(document(row)); network = payload['network']
    retried = set(pending(payload))
    addresses = (payload.get('basic') or {}).get('analyzedAddresses') or ([payload['target']] if payload.get('targetType','address') == 'address' else [])
    # Only addresses originally screened, never a new graph traversal.
    if not addresses:
        for t in ((payload.get('basic') or {}).get('transaction') or {}).get('transfers',[]):
            addresses += [a for a in (t.get('sender'),t.get('recipient')) if isinstance(a,str)]
    for source in pending(payload):
        if source not in BULK_SOURCES and data.get('attempts',0) >= len(DELAYS):continue
        checks=[]; sources=[]; indicators=[]
        savepoint = session.begin_nested()
        try:
            # Reuse complete cached answers; retry a partial cached answer now.
            for cached in session.scalars(select(AMLAddressIntelligence).where(
                AMLAddressIntelligence.source_id == source,
                AMLAddressIntelligence.network == network,
                AMLAddressIntelligence.address.in_(addresses),
            )):
                incomplete = cached.payload.get('complete') is False if source == 'eagle_virtual' else cached.payload.get('availability') not in ('scored','not_found','observed')
                if incomplete:cached.expires_at=now-timedelta(seconds=1)
            session.flush()
            if source in BULK_SOURCES:
                from app.aml.france import retry_saved
                checks = retry_saved(session, network, addresses, sources, indicators)
            elif source == 'eagle_virtual':
                from app.aml.eagle_virtual import checks as run
                checks = run(session, service.eagle_virtual, network, addresses, sources, indicators, requested=True)
            elif source == 'publicaml':
                from app.aml.publicaml import enrich_basic
                checks = enrich_basic(session, service.publicaml, network, addresses, sources, indicators, allow_network=True)
            elif source == 'achivx_stablescan':
                from app.aml.achivx import append_checks
                checks = append_checks(session, service, network, addresses, sources, indicators, requested=True)
            if kind == 'share':
                from app.public.aml import public_check, public_indicator
                checks = [public_check(c,network) for c in checks]
                indicators = [public_indicator(i,network) for i in indicators]
            payload = merge(payload,source,checks,sources,indicators)
            savepoint.commit()
        except Exception:
            # Roll back partial adapter writes, keep this durable job for retry.
            savepoint.rollback()
            log.warning('Free AML source retry failed: %s',source)
    left = pending(payload); attempts = data.get('attempts',0)+1
    revision = data.get('revision',0)+1
    waiting_bulk = bool(set(left) & BULK_SOURCES)
    status = 'complete' if not left else 'queued' if waiting_bulk else 'exhausted' if attempts >= len(DELAYS) else 'queued'
    delay = 300 if waiting_bulk and attempts >= len(DELAYS) else DELAYS[min(attempts,len(DELAYS)-1)]
    data.update(status=status,attempts=attempts,sources=left,revision=revision,nextAt=iso(now+timedelta(seconds=delay)))
    state.cursor=data;state.checked_at=now
    from app.aml.presentation import interpret
    payload['presentation']=interpret(payload)
    payload['sourceRetry']={k:data[k] for k in ('status','attempts','sources','revision')}
    if kind == 'report':
        payload.pop('network',None);payload.pop('target',None);payload.pop('targetType',None)
        row.payload=payload
        for share in session.scalars(select(AMLReportShare).where(AMLReportShare.report_id == row.id)):
            # Each token stays stable. Preserve creation time, URL and view counter.
            snap=deepcopy(share.snapshot)
            # Preserve public formatting, stored flow totals and successful evidence.
            basic=snap.get('basic') or {}
            updated=payload['basic']
            for field,key in (('checks','id'),('sources','id'),('indicators','source')):
                fresh=[deepcopy(v) for v in updated.get(field,[]) if v.get(key) in retried]
                by_id={v.get(key):v for v in fresh} if field=='checks' else None
                if by_id is not None:
                    basic[field]=[by_id.get(v.get(key),v) for v in basic.get(field,[])]
                else:
                    basic[field]=[v for v in basic.get(field,[]) if v.get(key) not in retried]+fresh
            if 'coverage' in basic:
                basic['coverage'] = {**basic['coverage'], 'sourcesChecked': sum(s.get('status') == 'current' for s in basic.get('sources',[])), 'sourcesExpected': len(basic.get('sources',[]))}
            snap['basic']=basic
            snap['sourceRetry']=deepcopy(payload['sourceRetry'])
            snap['presentation']=interpret(snap)
            share.snapshot=snap
    else:
        row.snapshot=payload
    session.commit();return True


def run_forever(stop,service):
    from app import db
    while not stop.is_set():
        try:
            with db.SessionLocal() as session:
                process_one(session,service)
        except Exception:
            log.exception('AML source retry iteration failed')
        stop.wait(3)


def controls(state):
    status = state.get('status')
    if status not in ('queued','exhausted'):return ''
    message = ('Waiting for the source. This report updates automatically.' if set(state.get('sources') or []) & BULK_SOURCES
               else 'Finishing remaining checks…') if status == 'queued' else ''
    return '<div class="source-retry-state">'+('<p class="muted" role="status">'+message+'</p>' if message else '')+'<button type="button" class="source-retry-button" data-retry-sources>↻ Try again</button><span class="muted" role="status" data-retry-message></span></div>'
