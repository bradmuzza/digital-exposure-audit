"""One-input audit orchestration. Host browser/search tools supply bounded receipts."""
import argparse
import csv
from datetime import datetime, timezone, timedelta
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import dashboard
import report
import run_audit

SITES = ('GitHub', 'Reddit', 'Instagram', 'YouTube')
STATUSES = {'completed', 'partial', 'unavailable', 'skipped'}

def now():
    return datetime.now(timezone.utc).isoformat()

def safe_url(value):
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError('Invalid source URL')
    u = urlsplit(value)
    if u.scheme != 'https' or not u.hostname or u.username or u.password or any(ord(c)<32 for c in value):
        raise ValueError('Expected public HTTPS URL')
    return value

def read_json(path):
    with Path(path).open(encoding='utf-8') as f:
        raw = f.read(524289)
    if len(raw) > 524288:
        raise ValueError('Input too large')
    return json.loads(raw)

def validate_scope(scope):
    allowed = {'self_audit', 'emails', 'usernames', 'domains', 'personal', 'backend', 'inventory'}
    if not isinstance(scope, dict) or set(scope)-allowed or scope.get('self_audit') is not True:
        raise ValueError('An authorised self-audit scope is required')
    patterns = {'emails': r'[^\s@"<>]{1,64}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}',
                'usernames': r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}',
                'domains': r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}'}
    for key, pattern in patterns.items():
        values = scope.get(key, [])
        if not isinstance(values, list) or len(values)>5 or len(set(map(str, values))) != len(values):
            raise ValueError('Use at most five distinct authorised identifiers per category')
        if any(not isinstance(v,str) or not re.fullmatch(pattern,v) for v in values):
            raise ValueError('Invalid identifier')
    if 'personal' in scope: report.validate(scope['personal'])
    if 'backend' in scope: dashboard.assess_backend(scope['backend'])
    if 'inventory' in scope:
        a = scope['inventory']
        if not isinstance(a,dict) or set(a)!={'confirmed_accounts','unused_accounts'} or any(type(v)is not int for v in a.values()) or not 0<=a['unused_accounts']<=a['confirmed_accounts']<=100000:
            raise ValueError('Invalid aggregate inventory')
    return scope

def plan(scope):
    validate_scope(scope)
    # Fingerprint binds receipts to the exact scope; this is not an anonymisation guarantee.
    run_id = hashlib.sha256(json.dumps(scope,sort_keys=True).encode()).hexdigest()[:24]
    checks = []
    for i,email in enumerate(scope.get('emails',[])):
        checks.append(dict(id=f'hibp:{i}', kind='email', target=email, provider='hibp'))
        for suffix in ('', ' filetype:pdf', ' filetype:xlsx'):
            checks.append(dict(id=f'search:{len(checks)}',kind='search',query='"'+email+'"'+suffix,provider='host-search'))
    for i,user in enumerate(scope.get('usernames',[])):
        checks.append(dict(id=f'sherlock:{i}',kind='username',target=user,provider='sherlock'))
        checks.append(dict(id=f'search:{len(checks)}',kind='search',query='"'+user+'"',provider='host-search'))
    for domain in scope.get('domains',[]):
        checks.append(dict(id=f'search:{len(checks)}',kind='search',query='site:'+domain,provider='host-search'))
    return dict(run_id=run_id, checks=checks)

def receipt(p, check, status, reason='', **data):
    return dict(run_id=p['run_id'],check_id=check['id'],kind=check['kind'],provider=check['provider'],
                status=status,observed_at=now(),reason=reason,**data)

def validate_receipt(r,p):
    if not isinstance(r,dict) or r.get('run_id')!=p['run_id']:
        raise ValueError('Receipt belongs to another audit')
    c=next((c for c in p['checks'] if c['id']==r.get('check_id')),None)
    if c is None or r.get('provider')!=c['provider'] or r.get('kind')!=c['kind'] or r.get('status') not in STATUSES:
        raise ValueError('Unknown check or status')
    allowed={'run_id','check_id','kind','provider','status','observed_at','reason','method'}
    allowed.update({'email':{'source_url','count','breaches'},'search':{'results'},'username':{'sites'}}[c['kind']])
    if set(r)-allowed: raise ValueError('Unexpected evidence fields')
    t=datetime.fromisoformat(r.get('observed_at',''))
    if t.tzinfo is None or not datetime.now(timezone.utc)-timedelta(days=1)<=t<=datetime.now(timezone.utc)+timedelta(minutes=5):
        raise ValueError('Stale or invalid observation time')
    if not isinstance(r.get('reason',''),str) or len(r.get('reason',''))>1000:
        raise ValueError('Invalid reason')
    if r['status']=='completed' and c['kind']=='email':
        if r.get('source_url')!='https://haveibeenpwned.com/' or r.get('method')!='visible-browser-result':
            raise ValueError('Email result needs official browser evidence')
        n=r.get('count'); breaches=r.get('breaches')
        if type(n)is not int or not 0<=n<=1000 or not isinstance(breaches,list) or len(breaches)!=n:
            raise ValueError('Breach count and visible cards disagree')
        urls=[]
        for b in breaches:
            if set(b)!={'title','url','data_classes'} or not isinstance(b['title'],str) or not 1<=len(b['title'])<=250:
                raise ValueError('Invalid breach card')
            url=safe_url(b['url']); u=urlsplit(url)
            if u.netloc!='haveibeenpwned.com' or not re.fullmatch(r'/Breach/[A-Za-z0-9_-]+',u.path) or u.query or u.fragment:
                raise ValueError('Invalid breach evidence link')
            urls.append(url)
            if not isinstance(b['data_classes'],list) or not b['data_classes'] or len(b['data_classes'])>50 or any(not isinstance(x,str) or not 1<=len(x)<=100 for x in b['data_classes']):
                raise ValueError('Invalid data classes')
        if len(set(urls))!=n: raise ValueError('Duplicate breach cards')
    elif r['status']=='completed' and c['kind']=='search':
        if r.get('method')!='host-web-search' or not isinstance(r.get('results'),list) or len(r['results'])>20:
            raise ValueError('Search requires a host-tool receipt')
        for hit in r['results']:
            if set(hit)!={'title','url','verification'} or hit['verification'] not in ('snippet_only','source_verified') or not isinstance(hit['title'],str) or len(hit['title'])>500:
                raise ValueError('Invalid search evidence')
            safe_url(hit['url'])
    elif c['kind']=='username':
        if r.get('method')!='sherlock-cli' or not isinstance(r.get('sites'),list) or len(r['sites'])!=len(SITES):
            raise ValueError('Sherlock requires site-level outcomes')
        if {s.get('site') for s in r['sites']}!=set(SITES): raise ValueError('Site coverage mismatch')
        for s in r['sites']:
            if set(s)!={'site','status','url','reason'} or not isinstance(s['reason'],str) or len(s['reason'])>500: raise ValueError('Invalid site evidence')
            if s.get('status') not in ('candidate','not_found','unavailable'): raise ValueError('Invalid site result')
            if s.get('url'): safe_url(s['url'])
    if r['status']!='completed' and c['kind']=='email' and ('breaches' in r or 'count' in r):
        raise ValueError('Incomplete email check cannot assert results')
    return r

def parse_sherlock(text,username):
    rows=list(csv.DictReader(io.StringIO(text)))
    if not rows or any(not {'username','name','url_user','exists','http_status'}<=set(row) for row in rows):
        raise ValueError('Malformed Sherlock CSV')
    out=[]
    for site in SITES:
        found=[r for r in rows if r['name']==site and r['username']==username]
        if len(found)!=1:
            out.append(dict(site=site,status='unavailable',url='',reason='No unique site result'))
            continue
        row=found[0]; state=row['exists']; code=row['http_status']
        status={'Claimed':'candidate','Available':'not_found'}.get(state,'unavailable')
        if code in ('403','429','500','502','503'): status='unavailable'
        url=safe_url(row['url_user']) if status=='candidate' else ''
        out.append(dict(site=site,status=status,url=url,reason='Username match; ownership unverified' if status=='candidate' else ('Provider error or blocked' if status=='unavailable' else 'Not found on this site')))
    return out

def sherlock_check(p,c,execute=subprocess.run):
    sites=[dict(site=s,status='unavailable',url='',reason='Tool unavailable') for s in SITES]
    try:
        with tempfile.TemporaryDirectory(prefix='exposure-sherlock-') as d:
            args=[sys.executable,'-m','sherlock_project','--local','--csv','--print-all','--no-color','--timeout','12','--output',str(Path(d)/'matches.txt')]
            for site in SITES: args.extend(['--site',site])
            args.append(c['target'])
            proc=execute(args,cwd=d,capture_output=True,text=True,timeout=90,check=False)
            path=Path(d)/(c['target']+'.csv')
            if proc.returncode!=0 or not path.is_file():
                return receipt(p,c,'unavailable','Sherlock missing, failed, or produced no CSV',method='sherlock-cli',sites=sites)
            sites=parse_sherlock(path.read_text(),c['target'])
        failed=sum(s['status']=='unavailable' for s in sites)
        return receipt(p,c,'unavailable' if failed==len(sites) else 'partial' if failed else 'completed',
                       'Public username signals only; account ownership is not verified',method='sherlock-cli',sites=sites)
    except (OSError,ValueError,subprocess.TimeoutExpired):
        return receipt(p,c,'unavailable','Sherlock unavailable, malformed output, or timed out',method='sherlock-cli',sites=sites)

def assess(scope,receipts):
    p=plan(scope); indexed={}; rejected=[]
    for r in receipts:
        try:
            validate_receipt(r,p)
            if r['check_id'] in indexed: raise ValueError('Duplicate receipt')
            indexed[r['check_id']]=r
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
            # Do not include malformed payloads or identifiers in error logs.
            rejected.append('Invalid, duplicate, or stale receipt ignored')
    checks=[]
    for c in p['checks']:
        checks.append(indexed.get(c['id']) or receipt(p,c,'unavailable','No completed live observation supplied'))
    personal={k:None for k in report.FIELDS}; personal.update(self_audit=True,password='unchecked')
    personal.update(scope.get('personal',{}))
    emails=[r for r in checks if r['kind']=='email' and r['status']=='completed']
    if emails:
        # Unique incidents across addresses, without multiplying risk by the count.
        unique={b['url']:b for r in emails for b in r['breaches']}
        classes={v.casefold() for b in unique.values() for v in b['data_classes']}
        personal['email_breaches']=len(unique)
        personal['email_credentials_exposed']=bool(classes & {'passwords','password hints','security questions and answers'})
        personal['email_identity_or_financial_exposed']=bool(classes & {'credit cards','bank account numbers','passport numbers','government issued ids','social security numbers','driver\'s licenses'})
    backend=scope.get('backend',{'owner_review':True,'checks':{k:'not_applicable' for k in dashboard.CHECKS}})
    result,_,_=dashboard.render({'personal':personal,'backend':backend})
    result.update(schema_version=1,run_id=p['run_id'],created_at=now(),checks=checks,validation_gaps=rejected,
                  inventory=scope.get('inventory'),email_result_limit='Public HIBP results; sensitive and unknown breaches are outside this coverage.',
                  personal_inputs=personal)
    result['personal']['evidence']='Provider-observed email categories; other supplied indicators are owner-reported.'
    return result

def private_write(path,content):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(content)

def run(scope,output,receipts=(),run_sherlock=True):
    p=plan(scope); receipts=list(receipts)
    if Path(output).exists(): raise ValueError('Output already exists')
    known={r.get('check_id') for r in receipts if isinstance(r,dict)}
    for c in p['checks']:
        if c['kind']=='username' and c['id'] not in known and run_sherlock:
            receipts.append(sherlock_check(p,c))
    result=assess(scope,receipts)
    from live_dashboard import render
    page,remediation=render(result)
    output=Path(output); output.mkdir(mode=0o700,parents=True,exist_ok=False)
    for name,content in [('findings.json',json.dumps(result,indent=2)),('dashboard.html',page),('remediation.md',remediation)]:
        private_write(output/name,content)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scope',type=Path);parser.add_argument('output',type=Path)
    parser.add_argument('--plan',action='store_true');parser.add_argument('--evidence',type=Path)
    parser.add_argument('--offline',action='store_true')
    args=parser.parse_args()
    try:
        scope=read_json(args.scope)
        if args.plan:
            args.output.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            private_write(args.output,json.dumps(plan(scope),indent=2))
        else:
            results=read_json(args.evidence) if args.evidence else []
            if not isinstance(results,list): raise ValueError('Expected receipt array')
            run(scope,args.output,results,not args.offline)
    except (ValueError,TypeError,KeyError,OSError):
        parser.exit(2,'Invalid input or existing output. Use a fresh private path.\n')
    print('Audit plan saved.' if args.plan else 'Dashboard saved; unavailable checks remain unknown.')

if __name__=='__main__': main()
