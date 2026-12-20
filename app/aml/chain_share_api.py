"""Read-only live amount calculation, scoped by a report's stored job identity."""
from copy import deepcopy
import uuid
from sqlalchemy import select
from fastapi import Depends,HTTPException
from fastapi.responses import Response
from app.aml.models import AMLReport,AMLCheck,AMLReportShare

def observations(payload):
 basic=payload.get('basic') or {};seen=set()
 for indicator in basic.get('indicators',[]):
  if indicator.get('source')!='publicaml':continue
  data=indicator.get('evidence') or indicator.get('providerDetails') or {}
  address=indicator.get('address') or payload.get('target')
  if address not in seen:
   seen.add(address);yield data,address
 for check in basic.get('checks',[]):
  if check.get('id')!='publicaml':continue
  details=check.get('providerDetails') or []
  if isinstance(details,dict):details=[details]
  for data in details:
   address=data.get('address') or payload.get('target')
   if address in seen:continue
   if not (data.get('origins') or ((data.get('risk') or {}).get('breakdown') or {}).get('propagated_sources') or data.get('fundFlow')):continue
   seen.add(address);yield data,address

def ensure_history(session,network,address):
 # Queue only a missing incoming-history index; do not re-screen or crawl chains.
 if network!='tronMainnet' or not address:return
 from app.aml.models import AMLSyncState
 from app.aml.domain import fingerprint
 from app.timeutil import utcnow,iso
 from sqlalchemy.dialects.postgresql import insert
 key='inflows-all:'+fingerprint([network,address])[:48]
 if session.get(AMLSyncState,key) is not None:return
 now=utcnow()
 session.execute(insert(AMLSyncState).values(source_id=key,checked_at=now,cursor={
  'address':address,'network':network,'end':iso(now),'amounts':{},'count':0,'pages':0,
  'complete':False,'blocked':False,'nextAt':iso(now)}).on_conflict_do_nothing(index_elements=['source_id']))
 session.commit()

def report_flow(payload):
 for data,address in observations(payload):
  flow=data.get('fundFlow') or {}
  if flow.get('jobId') or flow.get('method')=='existingLinkedSenderTotals':return flow,address
 return None,None

def progress(session,payload):
 from app.aml.known_incoming_shares import collect
 for data,address in observations(payload):
  ensure_history(session,payload['network'],address)
  return collect(session,payload['network'],address,data)
 raise HTTPException(404,'Incoming share calculation not found')

def refresh(session,payload):
 from app.aml.known_incoming_shares import collect
 result=deepcopy(payload)
 for data,address in observations(result):
  ensure_history(session,result['network'],address)
  data['fundFlow']=collect(session,result['network'],address,data)
 return result
