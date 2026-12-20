"""Paginated archive discovery + finalized receipts, independent of recent-wallet bootstrap."""
from datetime import datetime,timezone
from decimal import Decimal,localcontext
from Crypto.Hash import keccak
from app.aml.identity import normalize
from app.addresses import normalize_tron,tron_evm_hex
from app.aml.domain import aware
from app.chains import MAINNET_USDT,MAINNET_USDC,ETH_USDC,POLYGON_USDC

CONTRACTS={
 'tronMainnet':{MAINNET_USDT:'USDT',MAINNET_USDC:'USDC'},
 'ethereum':{'0xdac17f958d2ee523a2206206994597c13d831ec7':'USDT',ETH_USDC.lower():'USDC'},
 'polygon':{'0xc2132d05d31c914a87c6611c10748aeb04b58e8f':'USDT',POLYGON_USDC.lower():'USDC','0x2791bca1f2de4661ed88a30c99a7a9449aa84174':'USDC.e'},
}
TOPIC=keccak.new(digest_bits=256,data=b'Transfer(address,address,uint256)').hexdigest()
class HistoryGap(ValueError):pass

def tx_identity(network,raw):
 import re
 if not isinstance(raw,str) or not re.fullmatch('[a-fA-F0-9]{64}' if network=='tronMainnet' else '0x[a-fA-F0-9]{64}',raw):raise HistoryGap('invalid_transaction_identity')
 return raw.lower()

def page(service,job,scan):
 """One archive page; an empty page with a next cursor is NOT an exhausted listing."""
 adapter=service.adapters[job.network];state=dict(scan.cursor or {});contracts={k:v for k,v in CONTRACTS[job.network].items() if not (job.context or {}).get('assets') or v in job.context['assets']}
 if job.network=='tronMainnet':
  stream=state.get('stream',0);contract=list(contracts)[stream]
  params={'limit':200,'only_confirmed':'true','only_to':'true','contract_address':contract,
   'min_timestamp':0,'max_timestamp':state.get('queryEnd',int(aware(job.snapshot_at).timestamp()*1000)) if state.get('next') else state.get('restartAt',int(aware(job.snapshot_at).timestamp()*1000)), 'order_by':'block_timestamp,desc'}
  if state.get('next'):params['fingerprint']=state['next']
  body=adapter._get('/v1/accounts/'+scan.address+'/transactions/trc20',params)
  if body.get('success') is not True or not isinstance(body.get('data'),list):raise HistoryGap('history_schema')
  ids=[];times=[]
  for row in body['data']:
   stamp=row.get('block_timestamp')
   if type(stamp) is not int or not 0<=stamp<=params['max_timestamp']:raise HistoryGap('history_time')
   times.append(stamp)
   if row.get('type')!='Transfer':continue
   if normalize_tron(row.get('to'))!=scan.address or (row.get('token_info') or {}).get('address')!=contract:raise HistoryGap('history_scope')
   raw=row.get('value');sender=normalize_tron(row.get('from'))
   if not sender or not isinstance(raw,str) or not raw.isdecimal():raise HistoryGap('history_sender_or_amount')
   if sender==scan.address or sender==normalize_tron('41'+'00'*20) or int(raw)==0:continue
   ids.append(dict(tx_id=tx_identity(job.network,row.get('transaction_id')),recipient=scan.address,asset=contracts[contract],raw=str(int(raw))))
  nxt=(body.get('meta') or {}).get('fingerprint')
  if nxt and (not isinstance(nxt,str) or nxt==state.get('next')):raise HistoryGap('cursor_cycle')
  if nxt:
   state.update(next=nxt,restartAt=min(times) if times else params['max_timestamp'])
   # Keep original page filters while a cursor is live; restartAt is used only after expiry.
   state.setdefault('queryEnd',params['max_timestamp'])
  else:
   stream+=1;state={'stream':stream}
  return ids,state,stream>=len(contracts)
 # Alchemy page keys expire; retain a block watermark to restart inclusively without losing receipts.
 rpc=lambda method,params:adapter._rpc(adapter._alchemy(),method,params)
 context=dict(job.context or {})
 if 'finalBlock' not in context:
  if int(rpc('eth_chainId',[]),16)!={'ethereum':1,'polygon':137}[job.network]:raise HistoryGap('wrong_chain')
  block=rpc('eth_getBlockByNumber',['finalized',False])
  height=int(block['number'],16)
  if int(block['timestamp'],16)>aware(job.snapshot_at).timestamp():
   search=context.get('blockSearch') or {'low':0,'high':height}
   if search['low']<search['high']:
    middle=(search['low']+search['high']+1)//2
    candidate=rpc('eth_getBlockByNumber',[hex(middle),False])
    if int(candidate['timestamp'],16)<=aware(job.snapshot_at).timestamp():search['low']=middle
    else:search['high']=middle-1
    context['blockSearch']=search;job.context=context
    return [],state,False
   height=search['low']
  context['finalBlock']=height;context.pop('blockSearch',None);job.context=context
 params={'fromBlock':hex(state.get('fromBlock',0)),'toBlock':hex(context['finalBlock']),
  'toAddress':scan.address,'category':['erc20'],'contractAddresses':list(contracts),'order':'asc',
  'maxCount':'0xc8','withMetadata':True,'excludeZeroValue':False}
 if state.get('next'):params['pageKey']=state['next']
 body=rpc('alchemy_getAssetTransfers',[params])
 if not isinstance(body,dict) or not isinstance(body.get('transfers'),list):raise HistoryGap('history_schema')
 ids=[];blocks=[]
 for row in body['transfers']:
  if str(row.get('to','')).lower()!=scan.address or str((row.get('rawContract') or {}).get('address','')).lower() not in contracts:raise HistoryGap('history_scope')
  height=int(row['blockNum'],16)
  if not 0<=height<=context['finalBlock']:raise HistoryGap('history_block')
  blocks.append(height)
  raw=(row.get('rawContract') or {}).get('value');sender=normalize(job.network,row.get('from')).canonical
  if not isinstance(raw,str) or not raw.startswith('0x'):raise HistoryGap('history_amount')
  value=int(raw,16)
  if value==0 or sender==scan.address or sender=='0x'+'00'*20:continue
  ids.append(dict(tx_id=tx_identity(job.network,row.get('hash')),recipient=scan.address,asset=contracts[str(row['rawContract']['address']).lower()],raw=str(value)))
 nxt=body.get('pageKey')
 if nxt and (not isinstance(nxt,str) or nxt==state.get('next')):raise HistoryGap('cursor_cycle')
 state.update(next=nxt,restartBlock=max(blocks) if blocks else state.get('fromBlock',0))
 return ids,state,not nxt

def receipt(service,job,txid):
 adapter=service.adapters[job.network];contracts={k:v for k,v in CONTRACTS[job.network].items() if not (job.context or {}).get('assets') or v in job.context['assets']}
 if job.network=='tronMainnet':
  body=adapter._post('/walletsolidity/gettransactioninfobyid',{'value':txid})
  if body.get('id')!=txid or type(body.get('blockNumber')) is not int:raise HistoryGap('receipt_unavailable')
  if body.get('result') in ('FAILED','REVERT') or body.get('receipt',{}).get('result') not in (None,'SUCCESS'):return []
  at=datetime.fromtimestamp(body['blockTimeStamp']/1000,timezone.utc);height=body['blockNumber'];logs=body.get('log') or []
 else:
  rpc=lambda method,params:adapter._rpc(adapter._alchemy(),method,params)
  body=rpc('eth_getTransactionReceipt',[txid])
  if not body or str(body.get('transactionHash','')).lower()!=txid:raise HistoryGap('receipt_unavailable')
  if int(body.get('status','0x0'),16)!=1:return []
  height=int(body['blockNumber'],16)
  if height>(job.context or {}).get('finalBlock',-1):raise HistoryGap('receipt_not_final')
  block=rpc('eth_getBlockByNumber',[hex(height),False])
  if not block or block.get('hash')!=body.get('blockHash'):raise HistoryGap('receipt_block_identity')
  at=datetime.fromtimestamp(int(block['timestamp'],16),timezone.utc);logs=body.get('logs') or []
 if at>aware(job.snapshot_at):return []
 result=[]
 for position,row in enumerate(logs):
  if row.get('removed') is True:raise HistoryGap('removed_log')
  contract=normalize_tron('41'+row.get('address','').removeprefix('0x')) if job.network=='tronMainnet' else str(row.get('address','')).lower()
  if contract not in contracts:continue
  topics=[str(v).removeprefix('0x').lower() for v in row.get('topics',[])]
  if not topics or topics[0]!=TOPIC:continue
  data=str(row.get('data','')).removeprefix('0x')
  if len(topics)!=3 or any(len(v)!=64 for v in topics) or any(int(v[:24],16) for v in topics[1:]) or len(data)!=64:raise HistoryGap('invalid_transfer_event')
  index=position if job.network=='tronMainnet' else int(row['logIndex'],16)
  if job.network!='tronMainnet' and str(row.get('transactionHash','')).lower()!=txid:raise HistoryGap('log_identity')
  sender=normalize(job.network,'41'+topics[1][-40:] if job.network=='tronMainnet' else '0x'+topics[1][-40:]).canonical
  target=normalize(job.network,'41'+topics[2][-40:] if job.network=='tronMainnet' else '0x'+topics[2][-40:]).canonical
  value=int(data,16)
  if value<=0 or sender==target or int(topics[1],16)==0:continue # Zero-value noise and minting have no paying sender branch.
  with localcontext() as ctx:
   ctx.prec=90;amount=format(Decimal(value)/Decimal(10)**6,'f')
  result.append(dict(tx_id=txid,event_index=index,sender=sender,recipient=target,asset=contracts[contract],amount=amount,at=at,block=height))
 return result
