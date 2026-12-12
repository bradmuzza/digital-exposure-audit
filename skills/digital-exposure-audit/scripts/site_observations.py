"""Merge bounded visible-browser observations while preserving failed CLI attempts."""
from copy import deepcopy
from datetime import datetime,timezone,timedelta

FIELDS={'run_id','check_id','site','status','method','observed_at','source_url','signal'}

def validate_site_observation(o,p):
    if not isinstance(o,dict) or set(o)!=FIELDS or o['run_id']!=p['run_id'] or o['method']!='visible-browser-result' or o['status']!='candidate':
        raise ValueError('Invalid browser observation')
    c=next((c for c in p['checks'] if c['id']==o['check_id']),None)
    if not c:raise ValueError('Unknown browser check')
    if o['site']=='Instagram':
        valid=c['kind']=='username' and o['source_url']=='https://www.instagram.com/'+c['target']+'/' and o['signal']=='exact-profile-heading-and-link'
    elif o['site']=='Atlassian':
        valid=c['kind']=='account' and o['source_url']=='https://id.atlassian.com/login' and o['signal']=='explicit-existing-trello-account'
    else:valid=False
    if not valid:raise ValueError('Unsupported browser signal')
    t=datetime.fromisoformat(o['observed_at'].replace('Z','+00:00'))
    if t.tzinfo is None or not datetime.now(timezone.utc)-timedelta(days=1)<=t<=datetime.now(timezone.utc)+timedelta(minutes=5):
        raise ValueError('Stale browser observation')
    return c

def merge_observations(p,receipts,observations):
    from live_audit import validate_receipt,site_status
    if not isinstance(observations,(list,tuple)):raise ValueError('Expected browser observations')
    result=deepcopy(list(receipts));seen=set()
    for o in observations:
        c=validate_site_observation(o,p);key=(c['id'],o['site'])
        if key in seen:raise ValueError('Duplicate browser observation')
        seen.add(key)
        matches=[r for r in result if r.get('check_id')==c['id']]
        if len(matches)!=1:raise ValueError('Browser observation needs one original scan receipt')
        r=matches[0];validate_receipt(r,p)
        s=next(s for s in r['sites'] if s['site']==o['site'])
        if s['status']=='not_applicable':raise ValueError('Invalid username cannot be replaced by a browser result')
        previous_status=s['status'];previous_reason=s['reason']
        s.update(status='candidate',previous_status=previous_status,previous_reason=previous_reason,
            method=o['method'],observed_at=o['observed_at'],source_url=o['source_url'],signal=o['signal'])
        if o['site']=='Instagram':
            s.update(url=o['source_url'],reason='The official public profile displayed the exact username and profile link. Account ownership still requires confirmation.')
        else:
            s.update(url='https://id.atlassian.com/',reason='An earlier same-session official page recognised an existing Trello account and reported sending a verification email. This is a retained observation, not a repeated login request. Ownership remains unverified.')
        r['observed_at']=max(datetime.fromisoformat(r['observed_at'].replace('Z','+00:00')),datetime.fromisoformat(o['observed_at'].replace('Z','+00:00'))).isoformat()
        r['status']=site_status(r['sites']);validate_receipt(r,p)
    return result
