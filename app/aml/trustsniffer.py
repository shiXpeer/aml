"""CC BY issuer-event history, not sanctions, ownership attribution or an independent risk signal."""
import csv,io,json,re
from datetime import timedelta
from Crypto.Hash import keccak
from sqlalchemy import select
from app.aml.identity import normalize
from app.aml.domain import aware,fingerprint
from app.aml.models import AMLIndicator,AMLAddressIntelligence,AMLSyncState
from app.timeutil import utcnow,iso

KEY='trustsniffer_freezes'
HOME='https://trustsniffer.com/usdt-freeze-tracker'
REPO='https://github.com/trustsniffer/trustsniffer-security-research'
ROOT='https://raw.githubusercontent.com/trustsniffer/trustsniffer-security-research/'
CHAINS={'tron':'tronMainnet','ethereum':'ethereum','polygon':'polygon'}
CONTRACTS={('tronMainnet','USDT'):'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
 ('ethereum','USDT'):'0xdac17f958d2ee523a2206206994597c13d831ec7',
 ('ethereum','USDC'):'0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
 ('polygon','USDC'):'0x3c499c542cef5e3811e1192ce70d8cc03d5c3359'}

def parse(data,manifest):
 from app.aml.bulk_feeds import timestamp
 if manifest.get('publisher')!='TrustSniffer' or manifest.get('license')!='CC BY 4.0':raise ValueError('trustsniffer_license')
 published=timestamp(manifest['generated_at'])
 if not utcnow()-timedelta(days=3)<=published<=utcnow()+timedelta(minutes=5):raise ValueError('trustsniffer_freshness')
 stats=manifest['files']['stablecoin-freeze-events'];expected=stats['rows']
 if type(expected) is not int or not 1<=expected<=200000:raise ValueError('trustsniffer_count')
 reader=csv.DictReader(io.StringIO(data.decode('utf-8-sig')))
 if reader.fieldnames!=['time_utc','action','token','network','address','tx_hash','tx_url','balance_at_freeze','block'] or reader.fieldnames!=stats.get('columns'):raise ValueError('trustsniffer_schema')
 rows=list(reader)
 if len(rows)!=expected:raise ValueError('trustsniffer_manifest_count')
 grouped={};seen=set();counts={};actions={};tokens={};quarantine=[]
 for r in rows:
  network=CHAINS.get(r.get('network'));asset=r.get('token');action={'frozen':'freeze','released':'unfreeze'}.get(r.get('action'))
  if not network or (network,asset) not in CONTRACTS or not action:raise ValueError('trustsniffer_scope')
  counts[r['network']]=counts.get(r['network'],0)+1;actions[r['action']]=actions.get(r['action'],0)+1;tokens[asset]=tokens.get(asset,0)+1
  try:address=normalize(network,r['address']).canonical
  except ValueError:
   quarantine.append(dict(network=network,recordHash=fingerprint(r),reason='invalid_address'));continue
  tx=r.get('tx_hash','')
  if not re.fullmatch('[a-fA-F0-9]{64}' if network=='tronMainnet' else '0x[a-fA-F0-9]{64}',tx):raise ValueError('trustsniffer_tx')
  tx=tx.lower();when=timestamp(r['time_utc']);block=r.get('block','')
  if when>published or not block.isdecimal() or not 0<int(block)<10**12:raise ValueError('trustsniffer_block')
  contract=CONTRACTS[network,asset];identity=(network,contract,tx,address,action)
  if identity in seen:raise ValueError('trustsniffer_duplicate')
  seen.add(identity)
  event=dict(address=address,asset=asset,contract=contract,scope=address,action=action,at=iso(when),txId=tx,blockNumber=int(block),
    factId=fingerprint([network,contract,tx,address,action]))
  grouped.setdefault((network,address,asset),[]).append(event)
 if counts!=stats['by_network'] or actions!=stats['by_action'] or tokens!=stats['by_token']:raise ValueError('trustsniffer_manifest_scope_counts')
 result={n:[] for n in CHAINS.values()}
 for (network,address,asset),history in grouped.items():
  history.sort(key=lambda e:(e['blockNumber'],e['at'],e['txId']))
  if len({e['action'] for e in history if e['blockNumber']==history[-1]['blockNumber']})>1:raise ValueError('trustsniffer_ambiguous_order')
  result[network].append(dict(address=address,category='issuer_history_'+asset.lower(),evidence=dict(
   asset=asset,contract=CONTRACTS[network,asset],reference=HOME,attribution='TrustSniffer',license='CC BY 4.0',
   riskSignal=False,independentRiskSignal=False,history=history,historyCount=len(history),historyTruncated=False,
   originFactIds=[e['factId'] for e in history],lastObservedChangeAt=history[-1]['at'],lastReportedAction=history[-1]['action'],
   summary='Issuer freeze/release history. Events require on-chain verification; not sanctions or proof of a current freeze.')))
 return result,{'complete':True,'publishedAt':iso(published),'eventCount':expected,'quarantine':quarantine,'coverage':'Issuer event history only; absence is not proof of no restriction. On-chain proof is required before displaying an event as verified.'}

def sync(session):
 from app.aml.bulk_feeds import download,publish
 ref=json.loads(download('https://api.github.com/repos/trustsniffer/trustsniffer-security-research/git/ref/heads/main',limit=20000))
 commit=ref.get('object',{}).get('sha','')
 if ref.get('object',{}).get('type')!='commit' or not re.fullmatch('[0-9a-f]{40}',commit):raise ValueError('trustsniffer_commit')
 base=ROOT+commit+'/'
 license=download(base+'LICENSE',limit=100000).decode()
 if not license.startswith('Attribution 4.0 International'):raise ValueError('trustsniffer_license_text')
 manifest=json.loads(download(base+'data/dataset-manifest.json',limit=100000))
 data=download(base+'data/stablecoin-freeze-events.csv',limit=30000000)
 entries,meta=parse(data,manifest);meta.update(commit=commit,csvSha256=__import__('hashlib').sha256(data).hexdigest())
 for network,rows in entries.items():
  rejected=[r for r in meta['quarantine'] if r['network']==network]
  publish(session,KEY,network,rows,{**meta,'complete':not rejected,'quarantinedCount':len(rejected)})
 return meta

def verify_event(service,network,event):
 """Require the actual issuer event on a finalized/solidified successful receipt."""
 from app.addresses import tron_evm_hex,normalize_tron
 from app.aml.bulk_feeds import timestamp
 tx=event['txId'];contract=CONTRACTS[network,event['asset']];adapter=service.adapters[network]
 if network=='tronMainnet':
  receipt=adapter._post('/walletsolidity/gettransactioninfobyid',{'value':tx})
  if receipt.get('id')!=tx or receipt.get('blockNumber')!=event['blockNumber'] or receipt.get('result') in ('FAILED','REVERT') or receipt.get('receipt',{}).get('result') not in (None,'SUCCESS'):raise ValueError('trustsniffer_receipt')
  if abs(receipt.get('blockTimeStamp',0)/1000-timestamp(event['at']).timestamp())>1:raise ValueError('trustsniffer_time')
  logs=receipt.get('log') or [];word=tron_evm_hex(event['address'])[2:].rjust(64,'0').lower()
 else:
  rpc=lambda method,params:service.issuers.rpc(adapter,method,params)
  if int(rpc('eth_chainId',[]),16)!={'ethereum':1,'polygon':137}[network]:raise ValueError('trustsniffer_chain')
  receipt=rpc('eth_getTransactionReceipt',[tx]);final=rpc('eth_getBlockByNumber',['finalized',False])
  if not receipt or receipt.get('transactionHash','').lower()!=tx or int(receipt.get('status','0x0'),16)!=1:raise ValueError('trustsniffer_receipt')
  height=int(receipt['blockNumber'],16)
  if height!=event['blockNumber'] or height>int(final['number'],16):raise ValueError('trustsniffer_finality')
  block=rpc('eth_getBlockByNumber',[hex(height),False])
  if block.get('hash')!=receipt.get('blockHash') or abs(int(block['timestamp'],16)-timestamp(event['at']).timestamp())>1:raise ValueError('trustsniffer_block')
  logs=receipt.get('logs') or [];word=event['address'][2:].rjust(64,'0').lower()
 names=([('AddedBlackList(address)','AddedBlockedList(address)') if event['action']=='freeze' else ('RemovedBlackList(address)','RemovedBlockedList(address)')][0]
   if event['asset']=='USDT' else ('Blacklisted(address)',) if event['action']=='freeze' else ('UnBlacklisted(address)',))
 topics={keccak.new(digest_bits=256,data=v.encode()).hexdigest() for v in names};matches=[]
 for index,log in enumerate(logs):
  if log.get('removed') is True:continue
  issuer=normalize_tron('41'+log.get('address','').removeprefix('0x')) if network=='tronMainnet' else str(log.get('address','')).lower()
  if issuer!=contract:continue
  ts=[str(v).removeprefix('0x').lower() for v in log.get('topics',[])];data=str(log.get('data','')).removeprefix('0x').lower()
  if not ts or ts[0] not in topics:continue
  if not ((len(ts)==1 and data==word) or (len(ts)==2 and ts[1]==word and data=='')):continue
  if network!='tronMainnet' and log.get('transactionHash','').lower()!=tx:continue
  log_index=index if network=='tronMainnet' else int(log['logIndex'],16)
  matches.append({**event,'logIndex':log_index,'verifiedOnChain':True,'finality':'solidified' if network=='tronMainnet' else 'finalized',
   'transactionUrl':('https://tronscan.org/#/transaction/' if network=='tronMainnet' else 'https://etherscan.io/tx/' if network=='ethereum' else 'https://polygonscan.com/tx/')+tx})
 if len(matches)!=1:raise ValueError('trustsniffer_event_identity')
 return matches[0]

def check(session,service,network,addresses,sources,progress=None,*,requested=False):
 from app.aml.bulk_feeds import info
 source=info(session,KEY,network)
 # Valid rows remain searchable when malformed rows are quarantined. Coverage
 # stays partial; a completed no-match lookup is never a full-clean conclusion.
 state=session.get(AMLSyncState,KEY+':'+network)
 meta=(state.cursor or {}) if state else {}
 from app.aml.bulk_feeds import timestamp,POLICIES
 fresh=bool(state and state.last_success and aware(state.last_success)+timedelta(seconds=POLICIES[KEY]['ttl'])>utcnow()
   and meta.get('publishedAt') and timestamp(meta['publishedAt'])+timedelta(seconds=POLICIES[KEY]['ttl'])>utcnow())
 partial=fresh and bool(meta.get('quarantinedCount')) and bool(meta.get('rows'))
 lookup_available=source['status']=='current' or partial
 if partial:source.update(status='partial',complete=False)
 source.update(attribution='TrustSniffer',license='CC BY 4.0 · TrustSniffer · https://trustsniffer.com/usdt-freeze-tracker',licenseUrl='https://creativecommons.org/licenses/by/4.0/')
 sources[:]=[s for s in sources if s['id']!=KEY];sources.append(source)
 rows=list(session.scalars(select(AMLIndicator).where(AMLIndicator.source_id==KEY,AMLIndicator.network==network,AMLIndicator.address.in_(addresses),AMLIndicator.active.is_(True)))) if addresses else []
 history=[];pending=False
 for row in rows[:4]:
  last=(row.evidence.get('history') or [])[-1:]
  for event in last:
   from app.aml.collectors import lock
   lock(session,'trustsniffer-proof:'+fingerprint([network,event]))
   proof=session.scalar(select(AMLAddressIntelligence).where(AMLAddressIntelligence.source_id==KEY,AMLAddressIntelligence.network==network,AMLAddressIntelligence.address==fingerprint(event)))
   if proof and proof.payload.get('verifiedOnChain') is True:history.append(proof.payload);continue
   if not requested:pending=True;continue
   try:verified=verify_event(service,network,event)
   except Exception:pending=True;continue # Never expose credential-bearing RPC errors.
   if proof is None:proof=AMLAddressIntelligence(source_id=KEY,network=network,address=fingerprint(event));session.add(proof)
   proof.payload=verified;proof.verified_at=utcnow();proof.expires_at=utcnow()+timedelta(days=365);history.append(verified)
 if len(rows)>4:pending=True
 status='review' if history and not pending else 'clear' if not rows and lookup_available else 'unavailable'
 return dict(id=KEY,title='TrustSniffer · issuer history',sourceIds=[KEY],status=status,informational=True,independentRiskSignal=False,
  historyEvents=history,historyMatch=bool(rows),lookupCompleted=lookup_available and not pending,coverageComplete=source.get('complete',False),resultLabel='History checked' if history else 'No matches' if not rows else 'Source information',summary='Verified issuer event history; not a current-state or sanctions finding.' if history else ('No matches in available issuer history. Coverage is limited.' if partial else 'No matching issuer history in this source.') if not rows else 'Issuer history is being verified on-chain.')
