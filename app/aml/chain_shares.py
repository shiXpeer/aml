"""Sum already obtained history; load missing incoming index pages only once."""
def collect(session,service,network,address,evidence):
 if network!='tronMainnet':return None
 from app.aml.known_incoming_shares import collect as sum_existing
 from app.aml.models import AMLSyncState
 from app.aml.domain import fingerprint
 state=session.get(AMLSyncState,'inflows-all:'+fingerprint([network,address])[:48])
 # A complete incoming history is sufficient. Never re-confirm its receipts or
 # fetch intermediary accounts. New addresses may still need their history pages.
 if not state or not (state.cursor or {}).get('complete'):
  from app.aml.fund_flow import collect as load_missing_history
  if hasattr(service.adapters.get(network),'_get'):load_missing_history(session,service,network,address)
 return sum_existing(session,network,address,evidence)

def process_pending(session,service,reader=None):
 from app.aml.fund_flow import process_pending as load_missing_history
 return load_missing_history(session,service)
