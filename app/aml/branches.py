"""Complete finite-depth traversal: persisted work, no node/branch count cut-offs."""
import uuid
from datetime import timedelta
from sqlalchemy import select,func,update,delete,or_
from sqlalchemy.dialects.postgresql import insert
from app.aml.branch_models import BranchJob,BranchScan,BranchReceipt,BranchTransfer,BranchNode,BranchFinding
from app.aml.models import AMLIndicator,AMLSource
from app.aml.domain import aware,fingerprint
from app.aml.identity import normalize
from app.aml.collectors import lock
from app.timeutil import utcnow,iso
from app.aml import branch_reader

KEY='shixpeer_branches'
SUPPORTED=set(branch_reader.CONTRACTS)
TERMINAL={'complete','unsupported'}

def enqueue(session,service,network,address):
 if not getattr(service.settings,'aml_branch_scan_enabled',False) or network not in SUPPORTED:return None
 address=normalize(network,address).canonical;depth=service.settings.aml_branch_depth
 lock(session,'aml-branch-create:'+fingerprint([network,address,depth]))
 old=session.scalar(select(BranchJob).where(BranchJob.network==network,BranchJob.address==address,BranchJob.depth==depth)
  .order_by(BranchJob.created_at.desc()).limit(1))
 now=utcnow()
 if old and ((old.status not in TERMINAL and old.status!='complete_with_gaps') or aware(old.snapshot_at)+timedelta(minutes=15)>now):return project(session,old)
 job=BranchJob(id=uuid.uuid4(),cache_key=str(uuid.uuid4()),network=network,address=address,depth=depth,
  status='queued',snapshot_at=now,created_at=now,updated_at=now,next_at=now,context={'readerVersion':'stablecoin-v1'},classify_cursor=0,source_version='',source_coverage=[],attempts=0)
 session.add(job);session.flush()
 add_node(session,job,address,0,now,None,None)
 return project(session,job)

def add_node(session,job,address,depth,cutoff,parent,transfer):
 node=session.scalar(select(BranchNode).where(BranchNode.job_id==job.id,BranchNode.address==address,BranchNode.depth==depth))
 if node is None:
  node=BranchNode(job_id=job.id,address=address,depth=depth,cutoff_at=cutoff,parent_address=parent,parent_transfer=transfer,
   cursor=0,status='queued' if depth<job.depth else 'done');session.add(node);session.flush()
 elif cutoff>aware(node.cutoff_at):
  node.cutoff_at=cutoff;node.parent_address=parent;node.parent_transfer=transfer;node.cursor=0
  node.status='queued' if depth<job.depth else 'done'
 if depth<job.depth:
  session.execute(insert(BranchScan).values(job_id=job.id,address=address,status='queued',cursor={},pages=0,updated_at=utcnow())
   .on_conflict_do_nothing(index_elements=['job_id','address']))
 return node

def current_sources(session,service,network):
 from app.aml.bulk_feeds import POLICIES,enabled,info
 flags={'ofac-sdn':'aml_ofac_enabled','uk-sanctions':'aml_uk_enabled','france_dg_tresor':'aml_france_enabled',
        'eu_fsf':'aml_eu_enabled','switzerland_seco':'aml_switzerland_seco_enabled','opensanctions':'aml_opensanctions_enabled',
        'wallet_attribution':'aml_wallet_attribution_enabled','freeze_alert':'aml_freeze_alert_enabled','bitminer_fbi':'aml_bitminer_fbi_enabled','doj_cases':'aml_doj_cases_enabled'}
 out=[];now=utcnow()
 for identity,flag in flags.items():
  if not getattr(service.settings,flag,False):continue
  if identity=='wallet_attribution':
   from app.aml import wallet_attribution as wa
   if network not in wa.NETWORK_FILES:continue
   meta=wa.snapshot_info(session,network)
   out.append(dict(id=identity,name=wa.NAME,reference=wa.URL,version=meta['version'],status=meta['status']));continue
  if identity in POLICIES:
   if not enabled(service.settings,identity) or network not in POLICIES[identity]['networks']:continue
   s=info(session,identity,network);out.append({k:s.get(k) for k in ('id','name','reference','version','status')});continue
  row=session.get(AMLSource,identity)
  out.append(dict(id=identity,name=row.name if row else identity,reference=row.url if row else '',version=row.version if row else '',
   status='current' if row and row.status=='current' and row.expires_at and aware(row.expires_at)>now else 'unavailable'))
 return out

def classify(session,service,job):
 coverage=current_sources(session,service,job.network);version=fingerprint(coverage)
 if version!=job.source_version:
  session.execute(delete(BranchFinding).where(BranchFinding.job_id==job.id));job.classify_cursor=0;job.source_version=version;job.source_coverage=coverage
 nodes=list(session.scalars(select(BranchNode).where(BranchNode.job_id==job.id,BranchNode.id>job.classify_cursor,BranchNode.depth>0,BranchNode.address!=job.address)
  .order_by(BranchNode.id).limit(500)))
 available={s['id'] for s in coverage if s['status']=='current'}
 if nodes and available:
  by_address={}
  for n in nodes:
   prior=by_address.get(n.address)
   if prior is None or n.depth<prior.depth:by_address[n.address]=n
  rows=session.scalars(select(AMLIndicator).where(AMLIndicator.network==job.network,AMLIndicator.active.is_(True),
   AMLIndicator.address.in_(by_address),AMLIndicator.source_id.in_(available)))
  for row in rows:
   if row.category!='sanctions' and not row.evidence.get('riskSignal'):continue
   node=by_address[row.address]
   stmt=insert(BranchFinding).values(job_id=job.id,address=row.address,source_id=row.source_id,depth=node.depth,category=row.category)
   session.execute(stmt.on_conflict_do_update(index_elements=['job_id','address','source_id'],
    set_={'depth':func.least(BranchFinding.depth,node.depth)}))
 if nodes:job.classify_cursor=nodes[-1].id
 if len(nodes)<500:
  job.status='complete' if coverage and all(s['status']=='current' for s in coverage) else 'complete_with_gaps'
 else:job.status='classifying'


def _step(session,service,*,reader=branch_reader):
 """One atomic quantum; SKIP LOCKED also permits safely running multiple workers."""
 now=utcnow()
 job=session.scalar(select(BranchJob).where(BranchJob.status.not_in(TERMINAL),BranchJob.next_at<=now)
  .order_by(BranchJob.updated_at).with_for_update(skip_locked=True).limit(1))
 if job is None:return False
 try:
  # Network I/O is inside a savepoint. A crash/error never advances a cursor or half-publishes a page.
  with session.begin_nested():
   scan=session.scalar(select(BranchScan).where(BranchScan.job_id==job.id,BranchScan.status!='done').order_by(BranchScan.updated_at,BranchScan.id).limit(1))
   if scan:
    txs,cursor,done=reader.page(service,job,scan)
    for item in txs:
     tx=item if isinstance(item,str) else item['tx_id']
     expected=[] if isinstance(item,str) else [{k:v for k,v in item.items() if k!='tx_id'}]
     queued=session.scalar(select(BranchReceipt).where(BranchReceipt.job_id==job.id,BranchReceipt.tx_id==tx))
     if queued:
      extra=[v for v in expected if v not in (queued.expected or [])]
      if extra:queued.expected=(queued.expected or [])+extra;queued.status='queued'
     else:session.add(BranchReceipt(job_id=job.id,tx_id=tx,status='queued',expected=expected))
     session.flush()
    scan.cursor=cursor;scan.pages+=1;scan.status='done' if done else 'queued';scan.updated_at=now;job.status='scanning'
   else:
    receipt=session.scalar(select(BranchReceipt).where(BranchReceipt.job_id==job.id,BranchReceipt.status=='queued').order_by(BranchReceipt.id).limit(1))
    if receipt:
     previous=session.scalar(select(BranchReceipt).join(BranchJob,BranchJob.id==BranchReceipt.job_id)
      .where(BranchReceipt.tx_id==receipt.tx_id,BranchReceipt.status=='done',BranchReceipt.job_id!=job.id,
       BranchJob.network==job.network,BranchJob.context['readerVersion'].as_string()=='stablecoin-v1').limit(1))
     values=[]
     if previous:
      stored=session.scalars(select(BranchTransfer).where(BranchTransfer.job_id==previous.job_id,BranchTransfer.tx_id==receipt.tx_id))
      values=[{k:getattr(v,k) for k in ('tx_id','event_index','sender','recipient','asset','amount','at','block')} for v in stored]
      if job.network!='tronMainnet' and any(v['block']>(job.context or {}).get('finalBlock',-1) for v in values):values=[]
     if not values:values=reader.receipt(service,job,receipt.tx_id)
     from decimal import Decimal
     for expected in receipt.expected or []:
      if not any(v['recipient']==expected['recipient'] and v['asset']==expected['asset'] and Decimal(v['amount'])*1000000==Decimal(expected['raw']) for v in values):
       raise branch_reader.HistoryGap('history_receipt_mismatch')
     for value in values:
      if aware(value['at'])>aware(job.snapshot_at):continue
      stmt=insert(BranchTransfer).values(job_id=job.id,**value).on_conflict_do_nothing(index_elements=['job_id','tx_id','event_index']).returning(BranchTransfer.id)
      identity=session.scalar(stmt)
      if identity:
       session.execute(update(BranchNode).where(BranchNode.job_id==job.id,BranchNode.address==value['recipient'],BranchNode.depth<job.depth).values(status='queued'))
     receipt.status='done';job.status='scanning'
    else:
     node=session.scalar(select(BranchNode).where(BranchNode.job_id==job.id,BranchNode.status=='queued').order_by(BranchNode.id).limit(1))
     if node:
      transfers=list(session.scalars(select(BranchTransfer).where(BranchTransfer.job_id==job.id,BranchTransfer.recipient==node.address,
       BranchTransfer.id>node.cursor).order_by(BranchTransfer.id).limit(250)))
      for transfer in transfers:
       node.cursor=transfer.id
       if aware(transfer.at)<=aware(node.cutoff_at):add_node(session,job,transfer.sender,node.depth+1,aware(transfer.at),node.address,transfer.id)
      node.status='done' if len(transfers)<250 else 'queued';job.status='scanning'
     else:classify(session,service,job)
  job.error_code=None;job.attempts=0;job.next_at=now+timedelta(minutes=5) if job.status=='complete_with_gaps' else now
 except Exception as error:
  # Provider failures pause the exact work item, never discard the branch or expose URLs/keys.
  import logging
  logging.getLogger('shixpeer.aml.branches').warning('Branch job %s paused (%s)',str(job.id),type(error).__name__)
  job.status='waiting';job.error_code='history_unavailable';job.attempts+=1
  job.next_at=now+timedelta(seconds=max(min(300,5*2**min(job.attempts,6)),float(getattr(error,'retry_after',0) or 0)))
  # Expired pagination is restarted inclusively at its durable watermark; receipts deduplicate.
  text=str(error).lower()
  if 'cursor' in text or 'fingerprint' in text or 'pagekey' in text:
   scan=session.scalar(select(BranchScan).where(BranchScan.job_id==job.id,BranchScan.status!='done').order_by(BranchScan.updated_at,BranchScan.id).limit(1))
   if scan and (scan.cursor or {}).get('next'):
    state=dict(scan.cursor);state.pop('next',None);state.pop('queryEnd',None)
    if job.network!='tronMainnet':state['fromBlock']=state.get('restartBlock',0)
    scan.cursor=state
 job.updated_at=now;session.flush();job.context={**(job.context or {}),'publicCounters':counts(session,job)};session.flush();return True

def counts(session,job):
 def n(model,*where):return session.scalar(select(func.count()).select_from(model).where(model.job_id==job.id,*where))
 return dict(addressesDiscovered=session.scalar(select(func.count(func.distinct(BranchNode.address))).where(BranchNode.job_id==job.id)),
  historiesCompleted=n(BranchScan,BranchScan.status=='done'),historiesPending=n(BranchScan,BranchScan.status!='done'),
  receiptsCompleted=n(BranchReceipt,BranchReceipt.status=='done'),receiptsPending=n(BranchReceipt,BranchReceipt.status!='done'),
  transfers=n(BranchTransfer),pages=session.scalar(select(func.coalesce(func.sum(BranchScan.pages),0)).where(BranchScan.job_id==job.id)),
  findings=n(BranchFinding),matchedAddresses=session.scalar(select(func.count(func.distinct(BranchFinding.address))).where(BranchFinding.job_id==job.id)))

def project(session,job,after=0):
 rows=list(session.scalars(select(BranchFinding).where(BranchFinding.job_id==job.id,BranchFinding.id>after).order_by(BranchFinding.id).limit(51)))
 info={s['id']:s for s in job.source_coverage or []};findings=[]
 for row in rows[:50]:
  node=session.scalar(select(BranchNode).where(BranchNode.job_id==job.id,BranchNode.address==row.address,BranchNode.depth==row.depth))
  path=[]
  for _ in range(job.depth):
   if not node or node.parent_transfer is None:break
   transfer=session.get(BranchTransfer,node.parent_transfer)
   if not transfer:break
   path.append(dict(sender=transfer.sender,recipient=transfer.recipient,asset=transfer.asset,amount=transfer.amount,
    txId=transfer.tx_id,eventIndex=transfer.event_index,timestamp=iso(transfer.at),block=transfer.block))
   node=session.scalar(select(BranchNode).where(BranchNode.job_id==job.id,BranchNode.address==node.parent_address,BranchNode.depth==node.depth-1))
  source=info.get(row.source_id,{})
  findings.append(dict(id=str(row.id),address=row.address,source=row.source_id,sourceName=source.get('name') or row.source_id,
   reference=source.get('reference') or '',hops=row.depth,category=row.category,path=path))
 return dict(id=str(job.id),status=job.status,traversalComplete=job.status in ('complete','complete_with_gaps'),
  scope=dict(network=job.network,assets=sorted(set(branch_reader.CONTRACTS[job.network].values())),maxHops=job.depth,
   period='allTime',direction='incoming',snapshotAt=iso(job.snapshot_at),noBranchCutoff=True,
   meaning='Confirmed stablecoin address links, not allocation of funds or a legal designation.'),
  counters=(job.context or {}).get('publicCounters') or counts(session,job),sourceCoverage=job.source_coverage or [],findings=findings,
  nextCursor=str(rows[49].id) if len(rows)>50 else None,updatedAt=iso(job.updated_at),
  message='Waiting for history provider; progress is saved.' if job.status=='waiting' else None)

def contextualize(session,payload,graph):
 primary={r.get('address') for r in (payload.get('basic') or {}).get('indicators',[]) if r.get('address')}
 if graph['counters'].get('matchedAddresses',0):
  graph['counters']=dict(graph['counters'])
  graph['counters']['additionalAddresses']=session.scalar(select(func.count(func.distinct(BranchFinding.address)))
   .where(BranchFinding.job_id==uuid.UUID(graph['id']),BranchFinding.address.not_in(primary))) if primary else graph['counters']['matchedAddresses']
 return graph

def refresh_report(session,payload):
 """Explicit report reads may show live progress; saved report payload/share snapshots are never rewritten."""
 basic=payload.get('basic') or {};graph=basic.get('backgroundGraph')
 if not graph:return payload
 try:job=session.get(BranchJob,uuid.UUID(graph['id']))
 except (ValueError,KeyError):return payload
 if job:
  basic['backgroundGraph']=contextualize(session,payload,project(session,job))
  for c in basic.get('checks') or []:
   if c['id']==KEY:c.update(check_summary(basic['backgroundGraph']))
 return payload

def check_summary(graph):
 pending=not graph['traversalComplete'];found=graph['counters']['findings']>0
 return dict(id=KEY,title='Shixpeer · full branch analysis',sourceIds=[KEY],status='processing' if pending else 'review' if found else 'clear' if graph['status']=='complete' else 'unavailable',
  summary='All incoming stablecoin branches within the declared depth; no branch-count cut-off. Related records are not a direct designation of the screened address.',informational=True)


def step(session,service,*,reader=branch_reader):
 from app.providers import QUERY_REASON
 token=QUERY_REASON.set('aml-branches')
 try:return _step(session,service,reader=reader)
 finally:QUERY_REASON.reset(token)
