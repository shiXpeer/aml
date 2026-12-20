"""One presentation contract for source matches and unavailable checks.

This never upgrades a failed/incomplete lookup to clear or changes risk evidence.
"""

NO_MATCHES = 'No matches in this source.'
NO_RESULT = 'No result from this source. This is not a risk finding.'


def decorate(check, sources):
    status = check.get('status')
    identity = check.get('id')
    if identity=='achivx_stablescan' and check.get('displayStatus')=='no_findings' and status=='unavailable':
        check.update(resultType='no_matches',resultLabel='OK',summary='No findings returned by ACHIVX.')
        check.pop('technical',None)
        return check
    if identity == 'eagle_virtual': check['title'] = 'Eagle Virtual'
    if identity=='trustsniffer_freezes':
        check.update(resultType='history' if check.get('historyEvents') else 'no_matches' if status=='clear' else 'not_checked', informational=True)
        check.pop('technical',None)
        return check
    if status == 'clear':
        check.update(resultType='no_matches', resultLabel='No matches')
        check.pop('technical', None)
        if identity == 'eagle_virtual':
            check['summary'] = 'No current restrictions or sanctions listed for this address. Data from Eagle Virtual.'
        elif identity in ('usdt-restrictions','circle-usdc'):
            check['summary'] = 'No active restrictions found in the checked issuer data.'
        elif identity == 'relationships':
            check['summary'] = 'No matching risk links in the indexed transfers checked.'
        else:
            check['summary'] = NO_MATCHES
    elif status in ('match','review'):
        check.update(resultType='findings',resultLabel='Matches found' if status=='match' else 'Review signal')
        check.pop('technical', None)
    elif status == 'unavailable':
        original = check.get('summary','').lower()
        keys = check.get('sourceIds') or [identity]
        linked = [s for s in sources if s.get('id') in keys]
        kind,title,detail = 'no_result','No result','This source could not provide a verified result for this check.'
        if identity == 'relationships':
            kind,title,detail = 'no_indexed_data','No indexed data','There are no indexed transfers available for this check.'
        elif identity == 'publicaml' and 'not assigned a risk assessment' in original:
            kind,title,detail = 'not_assessed','Not assessed','The source has a profile but has not provided an assessment.'
        elif 'not connected' in original or 'api key is required' in original:
            kind,title,detail = 'not_connected','Not connected','This source is not connected yet.'
        elif any(s.get('status')=='stale' for s in linked):
            kind,title,detail = 'needs_update','Needs update','The last available data needs to be refreshed.'
        check.update(resultType='not_checked',resultLabel=title,technical={'kind':kind,'title':title,'detail':detail})
        check['summary'] = 'No assessment from this source.' if kind=='not_assessed' else NO_RESULT
        if identity == 'eagle_virtual': check['summary'] += ' Data from Eagle Virtual.'
    return check
