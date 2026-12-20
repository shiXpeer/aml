"""Server-owned AML interpretation. Clients render these decisions, never rescore evidence."""
from copy import deepcopy
from decimal import Decimal, InvalidOperation


def number(value):
    if isinstance(value,bool) or value is None:return None
    try:
        n=Decimal(str(value))
        return n if n.is_finite() else None
    except (InvalidOperation,ValueError,TypeError):return None


def publicaml_kind(evidence):
    breakdown=(evidence.get('risk') or {}).get('breakdown') or {}
    origins=[o for o in (breakdown.get('propagated_sources') or []) if isinstance(o,dict) and o.get('scored') is not False and not o.get('excluded_reason')]
    return 'indirect' if number(breakdown.get('direct_exposure'))==0 and origins and all(type(o.get('hops')) is int and o['hops']>=2 for o in origins) else 'review'


def publicaml_connections(payload):
    """Unique reported source/address links, independent of the provider's score."""
    basic=payload.get('basic') or {};data=[]
    for indicator in basic.get('indicators',[]):
        if indicator.get('source')=='publicaml':data.append(indicator.get('evidence') or indicator.get('providerDetails') or {})
    for check in basic.get('checks',[]):
        if check.get('id')!='publicaml':continue
        details=check.get('providerDetails') or []
        data.extend([details] if isinstance(details,dict) else details)
    from app.aml.fund_flow import SOURCES
    connections={}
    for detail in data:
        origins=((detail.get('risk') or {}).get('breakdown') or {}).get('propagated_sources') or detail.get('origins') or []
        for origin in origins:
            if not isinstance(origin,dict) or origin.get('scored') is False or origin.get('excluded_reason'):continue
            source=origin.get('source') or 'publicaml';address=origin.get('src')
            if not isinstance(address,str) or not address or not isinstance(source,str):continue
            key=(SOURCES.get(source,source),address)
            # Several routes to the same listed address are one finding.
            hop=origin.get('hops')
            distant=type(hop) is int and hop>=2
            connections[key]=connections.get(key,True) and distant
    return connections


def finding_sources(payload):
    """One finding per top-level source/check, never per linked address."""
    from app.aml.fund_flow import SOURCES
    basic=payload.get('basic') or {};checks=basic.get('checks') or []
    excluded={'trustsniffer_freezes','shixpeer_branches'}
    source_checks={}
    found=set()
    for check in checks:
        identity=check.get('id')
        if identity in excluded:continue
        for source in [identity]+list(check.get('sourceIds') or []):
            source_checks[source]=identity
            source_checks[SOURCES.get(source,source)]=identity
        if check.get('status') in ('match','review'):found.add(identity)
    for indicator in basic.get('indicators',[]):
        source=indicator.get('source')
        if not source or source in excluded:continue
        canonical=SOURCES.get(source,source)
        found.add(source_checks.get(source,source_checks.get(canonical,canonical)))
    if publicaml_connections(payload):found.add('publicaml')
    return found


def display_decision(payload):
    # Correct old counters from their saved evidence without a new screening.
    if publicaml_connections(payload):return interpret(payload)
    result=dict(payload.get('presentation') or interpret(payload))
    sources=finding_sources(payload)
    if sources:result['findingCount']=len(sources)
    checks=(payload.get('basic') or {}).get('checks') or []
    completed=sum(c.get('status') in ('clear','match','review') or c.get('displayStatus')=='no_findings' or (c.get('id')=='relationships' and (c.get('technical') or {}).get('kind')=='no_indexed_data') for c in checks)
    if checks:result.update(completedChecks=completed,totalChecks=len(checks),coveragePercent=completed*100//len(checks))
    return result


def interpret(payload):
    basic=payload.get('basic') or {};checks=basic.get('checks') or [];indicators=basic.get('indicators') or []
    completed=sum(c.get('status') in ('clear','match','review') or c.get('displayStatus')=='no_findings' for c in checks)
    connections=publicaml_connections(payload)
    found_sources=finding_sources(payload)
    matches=sum(c.get('status')=='match' for c in checks)
    level=(payload.get('assessment') or {}).get('riskLevel','unknown')
    severity=level if level in ('critical','high','medium') else None
    count=len(found_sources) or matches or None
    distant=bool(indicators) and all(i.get('source')=='publicaml' and publicaml_kind(i.get('evidence') or {})=='indirect' for i in indicators) and not any(c.get('status')=='review' and c.get('id') not in ('publicaml','trustsniffer_freezes') for c in checks) and not basic.get('exposure')
    distant=distant or bool(connections) and all(connections.values()) and not any((number(((i.get('evidence') or {}).get('risk') or {}).get('breakdown',{}).get('direct_exposure')) or 0)>0 for i in indicators) and not any(i.get('source')!='publicaml' for i in indicators) and not any(c.get('status')=='review' and c.get('id') not in ('publicaml','trustsniffer_freezes') for c in checks) and not basic.get('exposure')
    graph=basic.get('backgroundGraph') or {}
    graph_counts=graph.get('counters') or {}
    graph_findings=graph_counts.get('additionalAddresses',graph_counts.get('matchedAddresses',graph_counts.get('findings',0)))
    pending_graph=bool(graph and not graph.get('traversalComplete'))
    if graph_findings:count=len(found_sources|{'shixpeer_branches'})
    if level in ('critical','high') or matches:kind='risk'
    elif graph_findings:kind='indirect';severity=None
    elif distant:kind='indirect';severity=None
    elif any(c.get('status')=='review' and c.get('id')!='trustsniffer_freezes' for c in checks) or indicators or connections or basic.get('exposure') or level=='medium':kind='review'
    elif pending_graph:kind='partial';count=0
    else:
        coverage=basic.get('coverage') or {}
        missing=coverage.get('sourcesChecked',0)<coverage.get('sourcesExpected',1) or any(s.get('status') in ('stale','unavailable','failed','catching_up','partial','quarantined') for s in basic.get('sources',[]))
        if checks and all(c.get('status')=='clear' for c in checks) and not missing:kind='noIndicators';count=0
        elif completed or coverage.get('sourcesChecked',0)>0 or basic.get('relationshipCountAnalyzed',0)>0:kind='partial';count=0
        else:kind='unavailable'
    return dict(kind=kind,findingCount=count,completedChecks=completed,totalChecks=len(checks),severity=severity,coveragePercent=(100*completed//len(checks)) if checks else None)


def informational_check(check, indicators):
    own = [i for i in indicators if i.get('source') == check.get('id')]
    return bool(check.get('id') == 'publicaml' and check.get('status') == 'review'
                and own and all(publicaml_kind(i.get('evidence') or {}) == 'indirect' for i in own))


def enrich(payload, *, session=None):
    result=deepcopy(payload)
    from app.aml.check_status import decorate
    basic=result.get('basic') or {}
    basic.pop('backgroundGraph',None)
    if 'checks' in basic: basic['checks']=[c for c in basic['checks'] if c.get('id')!='shixpeer_branches']
    # Zero provider scores can coexist with reported indirect links.
    indicators=basic.setdefault('indicators',[])
    for check in basic.get('checks',[]):
        if check.get('id')!='publicaml':continue
        details=check.get('providerDetails') or []
        if isinstance(details,dict):details=[details]
        for detail in details:
            if 'risk' not in detail and detail.get('origins'):
                detail=deepcopy(detail)
                detail['risk']={'breakdown':{'direct_exposure':detail.get('direct'),'indirect_exposure':detail.get('indirect'),'propagated_sources':detail['origins']}}
            links=publicaml_connections({'basic':{'checks':[{'id':'publicaml','providerDetails':[detail]}]}})
            if not links:continue
            address=detail.get('address') or result.get('target')
            if not any(i.get('source')=='publicaml' and i.get('address')==address for i in indicators):
                indicators.append({'source':'publicaml','address':address,'category':'external_aml_exposure','matchType':'indirect' if all(links.values()) else 'direct','confidence':'provider_reported','verified':False,'evidence':deepcopy(detail)})
            check.update(status='review',resultLabel='Indirect connections found')
            check['informational']=all(links.values())
    from app.aml.source_descriptions import describe, indexed_sizes
    counts = indexed_sizes(session, basic.get('checks', [])) if session is not None else {}
    for check in basic.get('checks',[]):
        if check.get('id')=='relationships' and (check.get('technical') or {}).get('kind')=='no_indexed_data':
            check.update(status='clear',resultLabel='OK',summary='No matching links in available indexed history.')
            check.pop('technical',None)
        if session is not None:
            from app.aml.achivx import display_saved_unknown
            display_saved_unknown(session,check,basic.get('sources',[]),result.get('network'),result.get('target'))
        check['sourceDescription'] = describe(check, counts)
        decorate(check,basic.get('sources',[]))
        check['informational'] = check.get('informational', False) or informational_check(check,basic.get('indicators',[]))
    for check in basic.get('checks',[]):
        if check.get('id')=='publicaml':
            check['connectionSourceCount']=len({source for source,address in publicaml_connections(result)})
    result['presentation']=interpret(result)
    for i in (result.get('basic') or {}).get('indicators',[]):
        if i.get('source')=='publicaml':
            i.setdefault('evidence',{})['presentation']={'kind':publicaml_kind(i.get('evidence') or {})}
    return result
