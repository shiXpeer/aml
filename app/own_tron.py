"""Optional independently hosted TRON RPC; history remains provider-neutral.

Reads fail over to the original provider. A dispatched broadcast never silently
fails over after a timeout; callers must retain its signed transaction id.
"""
import ssl,time
import httpx
from app.providers import ProviderUnavailable
from app.adapters import BalanceUpdate,TronAdapter,tokens

HISTORY_METHODS={'gettransactionbyid','gettransactioninfobyid','getblockbynum','getblockbyid'}

class OwnNode:
 def __init__(self,url,key,ca_file='',*,transport=None):
  self.url=url.rstrip('/');self.key=key;self.down_until=0
  verify=ssl.create_default_context(cafile=ca_file) if ca_file else True
  self.client=httpx.Client(timeout=httpx.Timeout(8,connect=2),verify=verify,transport=transport,follow_redirects=False)
 def api(self,method,path,*,params=None,body=None):
  try:
   response=self.client.request(method,self.url+path,params=params,json=body,headers={'x-api-key':self.key})
   if response.is_error:return None
   value=response.json()
   return value if isinstance(value,dict) else None
  except (httpx.HTTPError,ValueError):return None
 def close(self):self.client.close()
 def request(self,path,payload):
  broadcast=path in ('/wallet/broadcasthex','/wallet/broadcasttransaction')
  if time.monotonic()<self.down_until:return None
  try:
   response=self.client.post(self.url+path,json=payload,headers={'x-api-key':self.key})
  except httpx.HTTPError as error:
   self.down_until=time.monotonic()+10
   if broadcast:raise ProviderUnavailable('Own node broadcast outcome is unknown') from error
   return None
  if response.status_code==503:
   try:not_dispatched=response.json().get('error')=='node_not_ready'
   except (ValueError,AttributeError):not_dispatched=False
   if not_dispatched:self.down_until=time.monotonic()+5;return None
  if response.is_error:
   self.down_until=time.monotonic()+10
   if broadcast:raise ProviderUnavailable('Own node broadcast outcome is unknown')
   return None
  try:value=response.json()
  except ValueError:
   if broadcast:raise ProviderUnavailable('Own node broadcast response is invalid')
   return None
  if not isinstance(value,dict):return None
  if value.get('Error') or value.get('error'):
   if broadcast:return value
   return None
  if not value and path.rsplit('/',1)[-1] in HISTORY_METHODS:return None
  return value

class OwnNodeTronAdapter(TronAdapter):
 def __init__(self,*args,node,**kwargs):super().__init__(*args,**kwargs);self.own_node=node
 def close(self):self.own_node.close();super().close()
 def _post(self,path,payload):
  value=self.own_node.request(path,payload)
  return value if value is not None else super()._post(path,payload)
 def _get(self,path,params=None):
  if path.startswith('/v1/accounts/'):
   value=self.own_node.api('GET',path,params=params)
   if value is not None and value.get('success') is True and isinstance(value.get('data'),list):return value
   # Node and provider cursors are not interchangeable. Replay the bounded
   # range via fallback; durable normalized transfer keys remove duplicates.
   if str((params or {}).get('fingerprint','')).startswith('ownhist:'):
    params={k:v for k,v in (params or {}).items() if k!='fingerprint'}
  return super()._get(path,params)
 def _balances(self,address,height):
  account=self.own_node.request('/wallet/getaccount',{'address':address,'visible':True})
  if account is None:return super()._balances(address,height)
  try:
   values=[BalanceUpdate('trx',str(int(account.get('balance') or 0)),height)]
   # These helpers route through our node and preserve verified provider fallback.
   for asset in tokens(self.spec):
    value=self._balance_of(address,asset)
    if value is None:raise ValueError('Unverified token balance')
    values.append(BalanceUpdate(asset.asset_id,str(value),height))
   return values
  except (ValueError,TypeError):return super()._balances(address,height)
