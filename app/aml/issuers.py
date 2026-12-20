"""Read-only finalized issuer state; no keys, signing, events ingestion or balance writes."""
from datetime import timedelta
import httpx
from Crypto.Hash import keccak
from sqlalchemy import select
from app.aml.collectors import lock
from app.aml.models import AMLSource, AMLAddressIntelligence
from app.aml.domain import aware
from app.addresses import tron_evm_hex
from app.chains import MAINNET_USDC,ETH_USDC,POLYGON_USDC,SOL_USDC
from app.timeutil import utcnow

KEY='circle-usdc'
REFERENCE='https://developers.circle.com/stablecoins/usdc-contract-addresses'
CONTRACTS={'tronMainnet':MAINNET_USDC,'ethereum':ETH_USDC,'polygon':POLYGON_USDC,'solana':SOL_USDC}


def bool_word(raw):
    if not isinstance(raw,str):raise ValueError('issuer_boolean_schema')
    raw=raw.removeprefix('0x')
    if raw not in ('0'*64,'0'*63+'1'):raise ValueError('issuer_boolean_schema')
    return raw.endswith('1')


class IssuerReader:
    def __init__(self,settings,adapters,client=None):
        self.settings,self.adapters=settings,adapters
        self.client=client or httpx.Client(timeout=6,follow_redirects=False)

    def rpc(self,adapter,method,params):
        response=self.client.post(adapter._alchemy(),json={'jsonrpc':'2.0','id':1,'method':method,'params':params})
        response.raise_for_status()
        if len(response.content)>2_000_000:raise ValueError('issuer_response_size')
        body=response.json()
        if not isinstance(body,dict) or body.get('error') or 'result' not in body:raise ValueError('issuer_rpc_schema')
        return body['result']

    def read(self,network,address):
        adapter=self.adapters[network];contract=CONTRACTS[network]
        if network=='tronMainnet':
            body=adapter._post('/walletsolidity/triggerconstantcontract',{
                'owner_address':contract,'contract_address':contract,'visible':True,
                'function_selector':'isBlacklisted(address)', # Verified USDC ABI; Tether uses different capitalization.
                'parameter':tron_evm_hex(address)[2:].rjust(64,'0')})
            values=body.get('constant_result')
            if (body.get('result') or {}).get('result') is not True or not isinstance(values,list) or len(values)!=1:raise ValueError('issuer_tron_schema')
            return {'blacklisted':bool_word(values[0]),'contract':contract,'scope':'address','finality':'solidified'}
        if network in ('ethereum','polygon'):
            chain=self.rpc(adapter,'eth_chainId',[])
            if int(chain,16)!={'ethereum':1,'polygon':137}[network]:raise ValueError('issuer_wrong_chain')
            block=self.rpc(adapter,'eth_getBlockByNumber',['finalized',False])
            height=block['number']
            if not isinstance(height,str) or int(height,16)<0:raise ValueError('issuer_finality')
            selector=keccak.new(digest_bits=256,data=b'isBlacklisted(address)').hexdigest()[:8]
            result=self.rpc(adapter,'eth_call',[{'to':contract,'data':'0x'+selector+address.removeprefix('0x').rjust(64,'0')},height])
            return {'blacklisted':bool_word(result),'contract':contract,'scope':'address','blockHeight':int(height,16),'finality':'finalized'}
        body=self.rpc(adapter,'getTokenAccountsByOwner',[address,{'mint':contract},{'encoding':'jsonParsed','commitment':'finalized'}])
        if not isinstance(body,dict) or not isinstance(body.get('value'),list) or type((body.get('context') or {}).get('slot')) is not int:raise ValueError('issuer_solana_schema')
        frozen=[]
        for row in body['value']:
            info=row['account']['data']['parsed']['info']
            if info.get('owner')!=address or info.get('mint')!=contract or info.get('state') not in ('initialized','frozen'):raise ValueError('issuer_solana_identity')
            if info['state']=='frozen':frozen.append(row['pubkey'])
        return {'blacklisted':bool(frozen),'contract':contract,'scope':'token_accounts','tokenAccountsChecked':len(body['value']),'frozenTokenAccounts':frozen,'slot':body['context']['slot'],'finality':'finalized'}

    def get(self,session,network,address,*,requested=False):
        if not self.settings.aml_circle_enabled or network not in CONTRACTS:return None
        lock(session,'aml-circle:'+network+':'+address)
        row=session.scalar(select(AMLAddressIntelligence).where(AMLAddressIntelligence.source_id==KEY,AMLAddressIntelligence.network==network,AMLAddressIntelligence.address==address))
        if row and aware(row.expires_at)>utcnow():return row
        if not requested:return row
        try:payload=self.read(network,address)
        except Exception:return row # Unknown is never converted to false; do not log RPC URLs containing keys.
        if session.get(AMLSource,KEY) is None:
            session.add(AMLSource(id=KEY,name='Circle USDC restriction state',url=REFERENCE,license='Official issuer contract and public finalized chain state. TRON USDC is a legacy token.'));session.flush()
        now=utcnow()
        if row is None:
            row=AMLAddressIntelligence(source_id=KEY,network=network,address=address);session.add(row)
        row.payload={**payload,'reference':REFERENCE,'coverage':'Token restrictions only; not a legal sanctions designation.'}
        row.verified_at,row.expires_at=now,now+timedelta(minutes=5);session.flush()
        return row


def append_check(session,service,network,addresses,sources,indicators,requested=False,progress=None):
    if not service.settings.aml_circle_enabled or network not in CONTRACTS:return []
    if progress:progress.start(KEY)
    values={a:service.issuers.get(session,network,a,requested=requested) for a in sorted(set(addresses))[:2]}
    current=[(a,r) for a,r in values.items() if r and aware(r.expires_at)>utcnow()]
    flagged=[(a,r) for a,r in current if r.payload.get('blacklisted') is True]
    for a,r in values.items():
        if r and r.payload.get('blacklisted') is True:
            indicators.append({'address':a,'source':KEY,'category':'circle_blacklist','verified':True,'fresh':aware(r.expires_at)>utcnow(),'evidence':r.payload,'lastUpdated':r.verified_at.isoformat()})
    complete=bool(addresses) and len(current)==len(addresses)
    sources.append({'id':KEY,'name':'Circle USDC restriction state','reference':REFERENCE,'version':'finalized-contract-v1','lastUpdated':max((r.verified_at.isoformat() for _,r in current),default=None),'status':'current' if complete else 'unavailable'})
    status='match' if flagged else 'clear' if complete else 'unavailable'
    summary=(f'{len(flagged)} address(es) have frozen USDC token accounts.' if network=='solana' else f'{len(flagged)} address(es) restricted by the USDC contract.') if flagged else 'No freeze found in the finalized USDC state checked; not a safety guarantee.' if complete else 'Current USDC restriction state could not be verified.'
    outcome={'id':KEY,'title':'USDC issuer restrictions','status':status,'summary':summary,'sourceIds':[KEY]}
    if progress:progress.outcome(outcome)
    return [outcome]
