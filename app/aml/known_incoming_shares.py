"""Sum already available incoming totals by final senders in reported inbound routes.

No network I/O, receipt re-verification or intermediary-history crawl belongs here.
"""
from decimal import Decimal,InvalidOperation,localcontext
from sqlalchemy import select
from app.aml.models import AMLSyncState,AMLAddressIntelligence
from app.aml.domain import fingerprint
from app.aml.fund_flow import SOURCES
from app.timeutil import utcnow,iso


def candidates(data):
 return ((data.get('risk') or {}).get('breakdown') or {}).get('propagated_sources') or data.get('origins') or []

def summarize(amounts,origins,*,complete=True):
 with localcontext() as ctx:
  ctx.prec=90;totals={}
  for sender,raw in amounts.items():
   try:value=Decimal(str(raw))
   except (InvalidOperation,ValueError):raise ValueError('invalid_existing_amount')
   if not value.is_finite() or value<0:raise ValueError('invalid_existing_amount')
   totals[sender]=value
  total=sum(totals.values(),Decimal(0));source_senders={};unresolved=set()
  for row in origins:
   if row.get('scored') is False or row.get('excluded_reason') or row.get('direction')!='inbound':continue
   source=SOURCES.get(row.get('source'),row.get('source'))
   if not isinstance(source,str) or not source:continue
   source_senders.setdefault(source,set())
   sender=row.get('via') or (row.get('src') if row.get('hops') in (0,1) else None)
   if not isinstance(sender,str) or not sender:unresolved.add(source);continue
   # Membership in the existing incoming history anchors this as a final sender.
   # Never sum provider risk scores/value_usd or count repeated origins twice.
   if sender not in totals:unresolved.add(source);continue
   source_senders[source].add(sender)
  result={'status':'complete' if complete else 'unavailable','totalAmount':str(total),
      'sources':[],'coverageComplete':complete and not unresolved,
      'method':'existingLinkedSenderTotals','meaning':'Sum of known incoming amounts from final senders in reported inbound chains; not tracing the original units of money.'}
  if not complete or total<=0:return result
  def pct(amount):
   value=amount*100/total
   return format(value,'.2f') if value==value.quantize(Decimal('.01')) else format(value,'f')
  # Allocate each final sender only once across the source partition. A sender
  # linked to several sources contributes an equal share to each; preserve the
  # unsplit linked amount separately for evidence, never present it as additive.
  memberships={}
  for source,senders in source_senders.items():
   for sender in senders:memberships.setdefault(sender,[]).append(source)
  allocated={source:Decimal(0) for source in source_senders}
  for sender,sources in memberships.items():
   share=totals[sender]/len(sources)
   for source in sorted(sources):allocated[source]+=share
  union=set(memberships)
  for source in sorted(source_senders):
   senders=source_senders[source]
   entry={'source':source,'status':'unmeasured' if source in unresolved else 'complete'}
   if source not in unresolved:
    amount=allocated[source]
    linked=sum((totals[a] for a in senders),Decimal(0))
    entry.update(amount=str(amount),linkedAmount=str(linked),percent=pct(amount))
   result['sources'].append(entry)
  matched=sum((totals[a] for a in union),Decimal(0))
  result['matchedPercent']=pct(matched)
  result['allocation']='equalSplitAcrossSources'
  result['overlappingSenders']=sum(len(sources)>1 for sources in memberships.values())
  if result['coverageComplete']:
   unmatched=total-matched
   result.update(unmatchedAmount=str(unmatched),unmatchedPercent=pct(unmatched))
   # Largest remainder in tenths: the numbers actually rendered add to 100.0.
   values={entry['source']:allocated[entry['source']]*1000/total for entry in result['sources']}
   values['__unmatched__']=unmatched*1000/total
   units={key:int(value) for key,value in values.items()}
   order=sorted(values,key=lambda key:(-(values[key]-units[key]),key))
   for key in order[:1000-sum(units.values())]:units[key]+=1
   for entry in result['sources']:entry['displayPercent']=format(Decimal(units[entry['source']])/10,'.1f')
   result['unmatchedDisplayPercent']=format(Decimal(units['__unmatched__'])/10,'.1f')
  return result


def collect(session,network,address,data):
 key='inflows-all:'+fingerprint([network,address])[:48]
 row=session.get(AMLSyncState,key);state=(row.cursor or {}) if row else {}
 complete=state.get('complete') is True and not state.get('blocked')
 origins=[dict(r) for r in candidates(data)]
 # Reuse an already stored path when the provider row omitted its final via address.
 if any(not r.get('via') and r.get('hops') not in (0,1) for r in origins):
  paths=session.scalars(select(AMLAddressIntelligence).where(AMLAddressIntelligence.source_id=='publicaml-path',
     AMLAddressIntelligence.network==network,AMLAddressIntelligence.payload['address'].as_string()==address))
  last={}
  for path in paths:
   p=path.payload;links=p.get('links') or []
   if p.get('status')=='complete' and p.get('direction')=='in' and links and links[-1].get('recipient')==address:last[p.get('origin')]=links[-1].get('sender')
  for origin in origins:
   if not origin.get('via') and origin.get('src') in last:origin['via']=last[origin['src']]
 result=summarize(state.get('amounts') or {},origins,complete=complete)
 if not complete and state and not state.get('blocked'):result['status']='processing'
 result.update(asset='USDT',network=network,period='allTime',start='1970-01-01T00:00:00Z',
     end=state.get('end') or iso(utcnow()),transferCount=state.get('count',0),updatedAt=iso(utcnow()),
     # Retain this legacy protocol discriminator for installed clients. The method
     # field above explicitly identifies the aggregation; no chain recheck occurs.
     basis='chronologicalFinalHop')
 return result
