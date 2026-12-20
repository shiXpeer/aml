"""Backend-only Basic screening on supported mainnets. No ingestion, signing or indexer writes."""
from sqlalchemy import select,or_
from app.aml.models import AMLSource,AMLIndicator,AMLRelationship
from app.aml.domain import AMLRiskEngine,aware,fingerprint
from app.aml.collectors import sources
from app.timeutil import utcnow,iso

NETWORKS=('tronMainnet','ethereum','polygon','bitcoin','solana')


def screen(session,service,network,kind,value,requested=False,progress=None):
    sources(session);now=utcnow();transaction=None
    if kind=='transaction':
        from app.aml.chain_transactions import resolve
        transaction=resolve(service,network,value)
        addresses=transaction['addresses']
    else:addresses=[value]
    info=[];indicators=[];checks=[];exposure=[]
    if progress and hasattr(progress,"bind_findings"):progress.bind_findings(network,indicators,relationships=exposure)
    from app.aml.supplemental import bulk_enabled,checks as extra_checks
    enabled={'ofac-sdn':service.settings.aml_ofac_enabled,'uk-sanctions':service.settings.aml_uk_enabled,'france_dg_tresor':service.settings.aml_france_enabled,'eu_fsf':service.settings.aml_eu_enabled,'wallet_attribution':service.settings.aml_wallet_attribution_enabled}
    source_rows={r.id:r for r in session.scalars(select(AMLSource))}
    for key,enabled_flag in enabled.items():
        if not enabled_flag:continue
        r=source_rows.get(key)
        status='current' if r and r.status=='current' and r.expires_at and aware(r.expires_at)>now else 'stale' if r and r.verified_at else 'unavailable'
        if key=='wallet_attribution':
            from app.aml.wallet_attribution import snapshot_current
            status='current' if snapshot_current(session,network) else 'unavailable'
        info.append({'id':key,'name':r.name if r else key,'reference':r.url if r else '', 'version':r.version if r else 'unavailable','lastUpdated':iso(r.verified_at) if r else None,'status':status})
    from app.aml.wallet_attribution import snapshot_info
    for item in info:
        if item['id']=='wallet_attribution':item.update(snapshot_info(session,network))
    fresh={s['id'] for s in info if s['status']=='current'}
    scopes=[network]+(['evm'] if network in ('ethereum','polygon') else [])
    rows=list(session.scalars(select(AMLIndicator).where(AMLIndicator.network.in_(scopes),AMLIndicator.address.in_(addresses),AMLIndicator.active==True))) if addresses else []
    for r in rows:
        if r.source_id not in enabled or not enabled[r.source_id]:continue
        if r.source_id=='wallet_attribution' and not r.evidence.get('riskSignal'):continue
        indicators.append({'address':r.address,'source':r.source_id,'category':r.category,'verified':r.verified and r.network==network,'fresh':r.source_id in fresh,'matchType':'candidate' if r.network=='evm' else 'direct','lastUpdated':iso(r.last_verified),'evidence':r.evidence})
    for key,title,identity in [('ofac-sdn','OFAC sanctions','sanctions'),('uk-sanctions','UK sanctions','uk-sanctions'),('france_dg_tresor','France DG Trésor sanctions','france_dg_tresor')]:
        if not enabled[key]:continue
        if progress:progress.start(identity)
        matching=[i for i in indicators if i['source']==key and i['fresh']]
        certain=[i for i in matching if i['verified']]
        c={'id':identity,'title':title,'sourceIds':[key],'status':'match' if certain else 'review' if matching else 'clear' if key in fresh and addresses else 'unavailable','summary':f'{len(certain)} exact officially listed address match(es).' if certain else 'An identifier is listed, but its blockchain is not specified; independent confirmation is required.' if matching else 'No exact identifier in the available official publication; coverage is partial.' if key in fresh and addresses else 'The official publication is unavailable or stale.'}
        checks.append(c)
        if progress:progress.outcome(c)
    if network in ('ethereum','polygon','solana') and service.settings.aml_goplus_enabled:
        if progress:progress.start('security-intelligence')
        values={a:service.intelligence.get(session,a,network=network,requested=requested) for a in sorted(addresses[:2])}
        current=[(a,r) for a,r in values.items() if r and aware(r.expires_at)>now]
        flagged=[(a,r) for a,r in current if r.payload.get('flags')]
        complete=bool(addresses) and len(current)==len(addresses)
        for a,r in flagged:indicators.append({'address':a,'source':'goplus','category':'reported_security_flags','verified':False,'fresh':True,'evidence':r.payload,'lastUpdated':iso(r.verified_at)})
        info.append({'id':'goplus','name':'GoPlus Security','reference':'https://docs.gopluslabs.io/reference/addresscontractusingget_1','version':'address-security-v1','lastUpdated':iso(max((r.verified_at for _,r in current),default=None)),'status':'current' if complete else 'unavailable'})
        c={'id':'security-intelligence','title':'Scam and phishing reports','sourceIds':['goplus'],'status':'review' if flagged else 'clear' if complete else 'unavailable','summary':'; '.join(sorted({f for _,r in flagged for f in r.payload.get('flags',[])})) if flagged else 'No malicious label returned within provider coverage.' if complete else 'Security-label data could not be verified.'};checks.append(c)
        if progress:progress.outcome(c)
    if service.settings.aml_publicaml_enabled and network!='polygon':
        from app.aml.publicaml import enrich_basic
        if progress:progress.start('publicaml')
        values=enrich_basic(session,service.publicaml,network,addresses,info,indicators,allow_network=requested)
        checks+=values
        if progress:
            for c in values:progress.outcome(c)
    checks+=extra_checks(session,service,network,addresses,info,indicators,requested=requested,progress=progress)
    if progress:progress.start("relationships")
    edges=list(session.scalars(select(AMLRelationship).where(AMLRelationship.network==network,or_(AMLRelationship.sender.in_(addresses),AMLRelationship.recipient.in_(addresses))).limit(100))) if addresses and service.indexed_relationships else []
    checks.append({'id':'relationships','title':'Indexed relationships','status':'clear' if edges else 'unavailable','summary':f'{len(edges)} indexed relationships consulted; this is not full-chain tracing.' if edges else 'No indexed transfer relationships available; full-chain tracing was not performed.'})
    for edge in edges:
        other=edge.recipient if edge.sender in addresses else edge.sender
        risky=session.scalar(select(AMLIndicator).where(AMLIndicator.network==network,AMLIndicator.address==other,AMLIndicator.active==True,AMLIndicator.verified==True,AMLIndicator.category.in_(['sanctions','scam','fraud','circle_blacklist','tether_blacklist'])))
        if risky and risky.source_id in fresh:
            exposure.append({'category':'risk_relationship','address':other,'source':risky.source_id,'txId':edge.tx_id,'evidence':edge.evidence,'lastUpdated':iso(edge.verified_at)})
    if exposure:
        checks[-1].update(status='review',summary=f'{len(exposure)} indexed direct relationship(s) with listed risk identifiers. This is not full-chain tracing.')
    result=AMLRiskEngine().analyze(indicators,info,exposure)
    result.update(checks=checks,analyzedAddresses=addresses,relationshipCountAnalyzed=len(edges),summary='Backend-only screening of supported sources; missing coverage is not a clean result.')
    if transaction:result['transaction']=transaction
    if progress:
        for c in checks:progress.outcome(c)
    return result,fingerprint(result)
