"""Source identity/size metadata; independent from check outcomes or risk scoring."""

CATALOG = {
 'shixpeer_branches': ('Shixpeer', 'Resumable incoming stablecoin branches with verified receipts; no branch-count cut-off', None),
 'trustsniffer_freezes': ('TrustSniffer', 'USDT/USDC freeze and release events, verified on-chain when matched', 'trustsniffer_freezes'),
 'sanctions': ('U.S. Treasury / OFAC', 'Sanctioned wallet identifiers', 'ofac-sdn'),
 'uk-sanctions': ('UK Government', 'Sanctions list wallet identifiers', 'uk-sanctions'),
 'france_dg_tresor': ('France DG Trésor', 'Asset-freeze list wallet identifiers', 'france_dg_tresor'),
 'eu_fsf': ('European Commission', 'EU sanctions list wallet identifiers', 'eu_fsf'),
 'switzerland_seco': ('Swiss SECO', 'Sanctions list wallet identifiers', 'switzerland_seco'),
 'opensanctions': ('OpenSanctions', 'Consolidated sanctions wallet identifiers', 'opensanctions'),
 'wallet_attribution': ('prettydeath / Wallet Attribution', 'Public wallet labels', 'wallet_attribution'),
 'freeze_alert': ('usdt-freeze-alert', 'Issuer freeze and unfreeze history', 'freeze_alert'),
 'ransomwhere': ('Jack Cable / Ransomwhere', 'Reported ransomware payment wallets', 'ransomwhere'),
 'ransomlook': ('RansomLook', 'Ransomware wallet reports', 'ransomlook'),
 'doj_cases': ('U.S. Department of Justice', 'Reviewed court-record wallet references', 'doj_cases'),
 'bitminer_fbi': ('Bitminer.io', 'FBI-referenced stolen-fund wallets', 'bitminer_fbi'),
 'publicaml': ('PublicAML', 'Wallet attribution and fund exposure', None),
 'achivx_stablescan': ('ACHIVX', 'Stablecoin restrictions and fund exposure', None),
 'bewary': ('Bewary', 'Scam reports and sanctions lists', None),
 'security-intelligence': ('GoPlus Security', 'Scam and phishing wallet labels', None),
 'eagle_virtual': ('Eagle Virtual', 'Stablecoin restrictions and sanctions', None),
}
LIVE = {
 'usdt-restrictions': 'Tether · On-chain USDT restrictions.',
 'usdt': 'Tether · On-chain USDT restrictions.',
 'circle-usdc': 'Circle · On-chain USDC restrictions.',
}


def describe(check, counts=None):
 identity = check.get('id')
 if identity in LIVE: return LIVE[identity]
 if identity == 'relationships':
  count = (counts or {}).get('relationships')
  return 'Shixpeer · Relationships in indexed transfers' + (f' · {count:,} indexed links.' if count is not None else '.')
 if identity not in CATALOG: return (check.get('title') or 'Source') + '.'
 owner, kind, source = CATALOG[identity]
 count = (counts or {}).get(source) if source else None
 return f'{owner} · {kind}' + (f' · {count:,} currently indexed wallets.' if count is not None else '.')


def indexed_sizes(session, checks):
 """Count unique (network,address), not assertions/events or cached API lookups."""
 from sqlalchemy import select,func
 from app.aml.models import AMLIndicator,AMLRelationship
 keys={CATALOG[c['id']][2] for c in checks if c.get('id') in CATALOG and CATALOG[c['id']][2]}
 counts={}
 if keys:
  unique=select(AMLIndicator.source_id,AMLIndicator.network,AMLIndicator.address).where(AMLIndicator.source_id.in_(keys),AMLIndicator.active==True).distinct().subquery()
  counts=dict(session.execute(select(unique.c.source_id,func.count()).group_by(unique.c.source_id)).all())
 if any(c.get('id')=='relationships' for c in checks):
  counts['relationships']=session.scalar(select(func.count()).select_from(AMLRelationship))
 return counts


def display_description(check):
 """Clean old immutable share captions at render time, without changing the snapshot."""
 value = check.get('sourceDescription')
 if not isinstance(value, str) or not value.strip(): return describe(check)
 for suffix in (' · Size unavailable.', ' · Index size unavailable.', ' · Source information unavailable.'):
  if value.endswith(suffix): value = value[:-len(suffix)] + '.'
 return value.replace('; not a wallet database.', '.')
