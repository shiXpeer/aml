"""Durable per-address TRON discovery. No network-wide receipt scanning."""
from datetime import datetime, timezone
from app.providers import ProviderUnavailable,ProviderRateLimit
from app.tron_cache import cached

STREAMS = {'trx': 'transactions', 'trc20': 'transactions/trc20', 'internal': 'internal-transactions'}
OVERLAP_MS = 600_000
HISTORY_AUDIT_MS = 600_000


def _focused(cursor):
    try: return datetime.fromisoformat(cursor.get("focus_until", "")) > datetime.now(timezone.utc)
    except (ValueError, TypeError): return False


def poll(adapter, address, cursor):
    from app.adapters import SyncBatch, TransferUpdate
    from app.reconcile import TRON_BALANCE_READ_VERSION
    from app.tron_watch import parse_block, TronWatchSet
    now_ms = int(datetime.now(timezone.utc).timestamp()*1000)
    saved = dict(cursor)
    try:live=_focused(cursor) or datetime.fromisoformat(cursor.get('live_until',''))>datetime.now(timezone.utc)
    except (ValueError,TypeError):live=_focused(cursor)
    live=live or bool(cursor.get('notification_pending'))
    states = {k: dict(v) for k,v in (saved.get('address_streams') or {}).items()}
    seed = int(saved.get('poll_seed_ms') or 0)
    if not cursor.get('backfill_complete') and not cursor.get('address_balance_ready'):
        # Publish verified balances before historical receipt chunks. A newly
        # imported account need not wait for its old history to be decoded.
        balances = adapter._balances(address, None)
        saved.update(address_balance_ready=True, address_polling=True, poll_more=True,
                     backfill_complete=False, tron_balance_read_version=TRON_BALANCE_READ_VERSION)
        return SyncBatch(balances, [], [], None, None, saved, False)
    # Verify spendable balances first. An unchanged snapshot avoids three
    # expensive history reads, but never suppresses a bounded history audit.
    balances = adapter._balances(address, None)
    fingerprint = sorted([b.asset_id, str(b.raw_amount)] for b in balances)
    previous = saved.get('address_balance_fingerprint')
    if previous is not None and previous != fingerprint:
        # Account balances can lead confirmed-history indexing. Keep checking
        # after a change even if the first history response is still empty.
        saved['history_unsettled_until_ms'] = now_ms+180_000
    audit_ms = int(saved.get('notification_audit_seconds') or 3600)*1000 if saved.get('notification_covered') else HISTORY_AUDIT_MS
    audit_due = now_ms-int(saved.get('history_checked_ms') or 0) >= audit_ms
    in_progress = bool(saved.get('receipt_queue')) or any(v.get('page') for v in states.values())
    history_required = (not saved.get('backfill_complete') or previous != fingerprint or audit_due
                        or in_progress or live or saved.get('address_pending')
                        or int(saved.get('history_unsettled_until_ms') or 0)>now_ms)
    saved['address_balance_fingerprint'] = fingerprint
    if not history_required:
        saved.update(address_polling=True, poll_more=False,
                     tron_balance_read_version=TRON_BALANCE_READ_VERSION)
        return SyncBatch(balances, [], [], None, None, saved, True)
    try:
        return _history(adapter,address,saved,cursor,balances,now_ms,states,seed,in_progress,live)
    except (ProviderUnavailable,ProviderRateLimit) as error:
        # A slow history/receipt provider cannot discard a fresh verified balance.
        deferred=dict(cursor)
        deferred.update(address_balance_ready=True,address_balance_fingerprint=fingerprint,
            address_polling=True,poll_more=True,history_deferred=True,
            history_retry_after=max(3,min(300,int(getattr(error,'retry_after',3)))))
        return SyncBatch(balances,[],[],None,None,deferred,bool(cursor.get('backfill_complete')))


def _history(adapter,address,saved,cursor,balances,now_ms,states,seed,in_progress,live):
    from app.adapters import SyncBatch,TransferUpdate
    from app.tron_watch import parse_block,TronWatchSet
    from app.reconcile import TRON_BALANCE_READ_VERSION
    saved.pop('history_deferred',None);saved.pop('history_retry_after',None)
    native = {}; txids = set(); complete = True
    queued = list(dict.fromkeys(saved.get('receipt_queue') or []))
    if queued:
        txids.update(queued)
        complete = not any(v.get('page') for v in states.values())
    else:
        for name, suffix in STREAMS.items():
            state = states.setdefault(name, {})
            page = dict(state.get('page') or {})
            if not page:
                legacy = ((cursor.get('streams') or {}).get(name) or {}).get('min_timestamp')
                since = int(state.get('watermark') or legacy or seed or 0)
                if not state.get('watermark'): since = max(0, since-OVERLAP_MS)
                # A periodic overlap audit repairs delayed provider indexing.
                if now_ms-int(state.get('audit_at') or 0) >= 86400000 and state.get('watermark'):
                    since = max(0, min(since, now_ms-86400000))
                page = dict(since=since, until=now_ms, fingerprint=None)
            params = {'only_confirmed': 'false', 'limit': '200', 'order_by': 'block_timestamp,asc',
                      'min_timestamp': str(page['since']), 'max_timestamp': str(page['until'])}
            if page.get('fingerprint'): params['fingerprint'] = page['fingerprint']
            done = False
            for _ in range(2):
                body = adapter._get(f'/v1/accounts/{address}/{suffix}', params)
                if not isinstance(body.get('data'), list) or body.get('success') is False:
                    raise ProviderUnavailable('Address history is incomplete')
                for row in body['data']:
                    txid = row.get('txID') or row.get('transaction_id') or row.get('tx_id')
                    if not txid: continue
                    if name == 'trx':
                        native[txid] = row
                    if name == 'trc20':
                        token = (row.get('token_info') or {}).get('address')
                        if row.get('type') != 'Transfer' or adapter.spec.token(adapter.normalize_address(token or '') or '') is None:
                            continue
                    txids.add(txid)
                fingerprint = (body.get('meta') or {}).get('fingerprint')
                if not fingerprint or not body['data']:
                    done = True; break
                if fingerprint == params.get('fingerprint'):
                    raise ProviderUnavailable('Address history cursor did not advance')
                params['fingerprint'] = fingerprint
            if done:
                state['watermark'] = max(int(state.get('watermark') or 0), max(0, page['until']-OVERLAP_MS))
                state['audit_at'] = page['until'] if page['since'] <= page['until']-86400000 else state.get('audit_at', page['until'])
                state.pop('page', None)
            else:
                page['fingerprint'] = params['fingerprint']; state['page'] = page; complete = False
    urgent=list(queued) if cursor.get('notification_pending') else []
    if live and not cursor.get('notification_pending'):
        for suffix in ('transactions','transactions/trc20'):
            body=adapter._get(f'/v1/accounts/{address}/{suffix}',{'only_confirmed':'false','limit':'40','order_by':'block_timestamp,desc'})
            if not isinstance(body.get('data'),list) or body.get('success') is False:raise ProviderUnavailable('Latest history is incomplete')
            for row in body['data']:
                txid=row.get('txID') or row.get('transaction_id')
                if not txid:continue
                if suffix=='transactions':native[txid]=row
                else:
                    token=(row.get('token_info') or {}).get('address')
                    if row.get('type')!='Transfer' or adapter.spec.token(adapter.normalize_address(token or '') or '') is None:continue
                urgent.append(txid);txids.add(txid)
    txids.update(saved.get('unsettled_receipt_ids') or [])
    def verified_tx(txid):
        tx = adapter._post('/wallet/gettransactionbyid', {'value':txid})
        if tx.get('txID') != txid:return {}
        return tx
    def verified_receipt(txid):
        # Unsolidified inclusion is enough to show Processing and notify now.
        info=adapter._post('/wallet/gettransactioninfobyid',{'value':txid}) if live else {}
        if info.get('id')==txid and info.get('blockNumber') and info.get('blockTimeStamp'):
            return info
        info=adapter._post('/walletsolidity/gettransactioninfobyid',{'value':txid})
        if info.get('id')==txid and info.get('blockNumber') and info.get('blockTimeStamp'):
            return {**info,'_solid':True}
        return {}
    transfers = []; latest = None
    decoded = list(saved.get('decoded_receipt_ids') or [])
    known = set(decoded)
    ordered = list(dict.fromkeys([txid for txid in urgent if txid not in known]+sorted(txids-known)))
    settled=[];unsettled=[]
    saved['receipt_queue'] = ordered[16:]
    complete = complete and not saved['receipt_queue']
    # Keep confirmed transaction bodies from history in shared cache for later
    # receipt chunks. Only IDs, never whole bodies, enter the durable cursor.
    for txid, tx in native.items():
        cached(adapter.network_id+':tx', {'id':txid}, 86400, lambda tx=tx: tx)
    # Reserve room for old pages even while several fresh receipts are unsettled.
    urgent_set=set(urgent)
    fresh=[txid for txid in ordered if txid in urgent_set]
    historical=[txid for txid in ordered if txid not in urgent_set]
    observed=set(saved.get('recent_observed_ids') or [])
    arrivals=[txid for txid in fresh if txid not in observed]
    if live and arrivals:
        # Publish new arrivals before spending provider time on old receipts.
        selected=arrivals[:4]
    else:
        selected=list(dict.fromkeys(historical[:8]+fresh[:4]))
        selected += [txid for txid in ordered if txid not in selected][:16-len(selected)]
    saved['recent_observed_ids']=list(dict.fromkeys(list(saved.get('recent_observed_ids') or [])+selected))[-256:]

    saved['receipt_queue']=[txid for txid in ordered if txid not in selected]
    complete=complete and not saved['receipt_queue']
    for txid in selected:
        tx = native.get(txid)
        if tx is None:
            tx = cached(adapter.network_id+':tx', {'id':txid}, 86400,
                        lambda: verified_tx(txid))
        if tx.get('txID')!=txid:
            unsettled.append(txid);continue
        info = cached(adapter.network_id+':receipt-live', {'id':txid}, 2,
                      lambda: verified_receipt(txid))
        if not tx or tx.get('txID') != txid or info.get('id') != txid or not info.get('blockNumber'):
            contract=(((tx.get('raw_data') or {}).get('contract') or [{}])[0])
            value=((contract.get('parameter') or {}).get('value') or {})
            sender=adapter.normalize_address(value.get('owner_address') or '')
            recipient=adapter.normalize_address(value.get('to_address') or '')
            amount=value.get('amount')
            if contract.get('type')=='TransferContract' and sender and recipient and address in (sender,recipient) and type(amount) is int and amount>0:
                transfers.append(TransferUpdate(tx_id=txid,event_index=0,asset_id='trx',contract=None,
                    from_address=sender,to_address=recipient,amount=str(amount),block_height=None,
                    block_timestamp=datetime.now(timezone.utc),success=None,solidified=False,
                    meta={'source':'node-pending'}))
            unsettled.append(txid);continue
        height = int(info['blockNumber'])
        solid=bool(info.get('_solid'))
        if not solid and int(info.get('blockTimeStamp') or 0)<now_ms-90_000:
            solidity=adapter._post('/walletsolidity/gettransactioninfobyid',{'value':txid})
            solid=solidity.get('id')==txid and solidity.get('blockNumber')==height
        if solid:settled.append(txid)
        else:unsettled.append(txid)
        latest = max(latest or 0, height)

        block = {'block_header':{'raw_data':{'number':height,'timestamp':info.get('blockTimeStamp')}}, 'transactions':[tx]}
        rows, _ = parse_block(adapter.spec, block, [info], TronWatchSet(addresses={address}), head=height)
        for row in rows:
            transfers.append(TransferUpdate(tx_id=row['txId'], event_index=row['eventIndex'], asset_id=row['asset'],
                contract=row.get('contract'), from_address=row['from'], to_address=row['to'], amount=row['amount'],
                block_height=height, block_timestamp=datetime.fromtimestamp(int(info['blockTimeStamp'])/1000, timezone.utc),
                success=row['success'], solidified=solid, fee_raw=row.get('fee'), fee_authoritative=row.get('fee') is not None,
                meta={'source':'address-poll'}))
    saved['decoded_receipt_ids'] = (decoded+settled)[-1024:]
    saved['unsettled_receipt_ids']=list(dict.fromkeys(unsettled))
    if unsettled:saved['history_unsettled_until_ms']=now_ms+180_000
    if complete:
        saved['history_checked_ms'] = now_ms
        if in_progress:
            # A completed historical page/receipt queue may end in an older
            # time window. Follow it with fresh discovery before quiet mode.
            saved['history_unsettled_until_ms'] = now_ms+180_000
    saved.update(address_streams=states, address_polling=True, poll_more=not complete,
                 backfill_complete=bool(cursor.get('backfill_complete')) or complete,
                 tron_balance_read_version=TRON_BALANCE_READ_VERSION)
    return SyncBatch(balances, transfers, adapter._called_contracts(address, list(native.values())), latest, latest, saved, saved['backfill_complete'])
