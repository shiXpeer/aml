"""Read-only transaction resolution for AML. Never mutates wallet/indexer state."""
from datetime import datetime,timezone
from decimal import Decimal
import httpx
from Crypto.Hash import keccak
from app.aml.identity import normalize
from app.chains import ETH_USDC,POLYGON_USDC,SOL_USDC
from app.timeutil import iso


def resolve(service,network,txid):
    result={'status':'unavailable','txId':txid,'blockHeight':None,'timestamp':None,'detail':'Transaction participants could not be verified. No clean conclusion is possible.','transfers':[],'addresses':[]}
    try:
        if network in ('ethereum','polygon'):return evm(service,network,txid,result)
        if network=='bitcoin':return bitcoin(txid,result)
        if network=='solana':return solana(service,txid,result)
    except Exception:pass # RPC URLs may contain credentials; never expose exception strings.
    return result


def rpc(service,network,method,params):
    return service.issuers.rpc(service.adapters[network],method,params)


def amount(raw,decimals):return format(Decimal(raw)/(Decimal(10)**decimals),'f')


def transfer(sender,recipient,raw,asset,decimals,index,contract=None):
    return dict(sender=sender,recipient=recipient,asset=asset,amount=amount(raw,decimals),rawAmount=str(raw),contract=contract,officialUSDT=asset=='usdt',recognizedAsset=True,eventIndex=index)


def finish(result,addresses,transfers,height,timestamp,detail):
    result.update(status='confirmed',addresses=sorted(set(addresses)),transfers=transfers,blockHeight=height,timestamp=iso(datetime.fromtimestamp(timestamp,timezone.utc)) if timestamp is not None else None,detail=detail)
    return result


def evm(service,network,txid,result):
    if int(rpc(service,network,'eth_chainId',[]),16)!={'ethereum':1,'polygon':137}[network]:raise ValueError('wrong_chain')
    tx=rpc(service,network,'eth_getTransactionByHash',[txid]);receipt=rpc(service,network,'eth_getTransactionReceipt',[txid])
    if not tx or not receipt or tx.get('hash','').lower()!=txid or receipt.get('transactionHash','').lower()!=txid:raise ValueError('identity')
    if int(receipt['status'],16)!=1:raise ValueError('not_successful')
    block=rpc(service,network,'eth_getBlockByHash',[receipt['blockHash'],False])
    if not block or block['hash']!=receipt['blockHash'] or tx['blockHash']!=block['hash']:raise ValueError('block_identity')
    addresses=[];transfers=[]
    for name in ('from','to'):
        if tx.get(name):addresses.append(normalize(network,tx[name]).canonical)
    if tx.get('to') and int(tx['value'],16)>0:
        transfers.append(transfer(normalize(network,tx['from']).canonical,normalize(network,tx['to']).canonical,int(tx['value'],16),'eth' if network=='ethereum' else 'pol',18,-1))
    usdc=ETH_USDC if network=='ethereum' else POLYGON_USDC
    contracts={usdc.lower():('usdc',6)}
    topic='0x'+keccak.new(digest_bits=256,data=b'Transfer(address,address,uint256)').hexdigest()
    for log in receipt.get('logs',[]):
        contract=log.get('address','').lower();topics=log.get('topics',[])
        if contract not in contracts or len(topics)!=3 or topics[0].lower()!=topic:continue
        if log.get('removed') or log.get('transactionHash','').lower()!=txid:raise ValueError('log_identity')
        sender=normalize(network,'0x'+topics[1][-40:]).canonical;recipient=normalize(network,'0x'+topics[2][-40:]).canonical
        raw=int(log['data'],16);asset,decimals=contracts[contract]
        addresses.extend([sender,recipient]);transfers.append(transfer(sender,recipient,raw,asset,decimals,int(log['logIndex'],16),contract))
    return finish(result,addresses,transfers,int(block['number'],16),int(block['timestamp'],16),'Verified successful transaction; native transfer and supported official token logs only. Internal calls and other tokens are outside this check.')


def bitcoin(txid,result):
    with httpx.Client(timeout=8,follow_redirects=False) as client:
        response=client.get('https://blockstream.info/api/tx/'+txid);response.raise_for_status()
        if len(response.content)>2_000_000:raise ValueError('size')
        tx=response.json()
    status=tx.get('status') or {}
    if tx.get('txid')!=txid or status.get('confirmed') is not True:raise ValueError('identity_or_pending')
    addresses=[]
    for row in tx.get('vin',[]):
        raw=(row.get('prevout') or {}).get('scriptpubkey_address')
        if raw:addresses.append(normalize('bitcoin',raw).canonical)
    for row in tx.get('vout',[]):
        if row.get('scriptpubkey_address'):addresses.append(normalize('bitcoin',row['scriptpubkey_address']).canonical)
    if not addresses:raise ValueError('participants')
    # UTXO inputs cannot be paired reliably with individual outputs. Never fabricate a money trail.
    return finish(result,addresses,[],status['block_height'],status.get('block_time'),'Confirmed input/output addresses. Input-to-output attribution, change ownership and amounts per sender are not inferred.')


def solana(service,txid,result):
    tx=rpc(service,'solana','getTransaction',[txid,{'encoding':'jsonParsed','commitment':'finalized','maxSupportedTransactionVersion':0}])
    if not tx or tx['meta'].get('err') is not None or txid not in tx['transaction']['signatures']:raise ValueError('identity_or_failed')
    message=tx['transaction']['message'];meta=tx['meta'];owners={}
    keys=[k['pubkey'] if isinstance(k,dict) else k for k in message['accountKeys']]
    for row in meta.get('preTokenBalances',[])+meta.get('postTokenBalances',[]):
        if row.get('mint')==SOL_USDC and row.get('owner'):owners[keys[row['accountIndex']]]=row['owner']
    addresses=[];transfers=[]
    instructions=list(message.get('instructions',[]))
    for group in meta.get('innerInstructions',[]):instructions+=group.get('instructions',[])
    for index,item in enumerate(instructions):
        parsed=item.get('parsed') or {};info=parsed.get('info') or {};kind=parsed.get('type')
        if item.get('program')=='system' and kind=='transfer':
            sender=normalize('solana',info['source']).canonical;recipient=normalize('solana',info['destination']).canonical
            addresses.extend([sender,recipient]);transfers.append(transfer(sender,recipient,int(info['lamports']),'sol',9,index))
        elif item.get('program')=='spl-token' and kind in ('transfer','transferChecked') and info.get('source') in owners and info.get('destination') in owners:
            sender=normalize('solana',owners[info['source']]).canonical;recipient=normalize('solana',owners[info['destination']]).canonical
            raw=int((info.get('tokenAmount') or {}).get('amount',info.get('amount')))
            addresses.extend([sender,recipient]);transfers.append(transfer(sender,recipient,raw,'usdc',6,index,SOL_USDC))
    if not addresses:raise ValueError('no_supported_transfer')
    return finish(result,addresses,transfers,tx['slot'],tx.get('blockTime'),'Finalized parsed SOL/USDC transfers only. Unsupported instructions are not treated as clean.')
