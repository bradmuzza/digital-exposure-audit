"""Full User Scanner CLI adapter with notification-capable checks disabled."""
import asyncio
import importlib
from importlib.metadata import version
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from scanner_catalog import FULL_SITES
from scan_diagnostics import failure_reason, inspect_atlassian

VERSION = '1.5.2.7'
# Retained five-module library interface for older receipts and diagnostics.
# The normal audit calls scan(), which runs the full CLI workflow below.
MODULES = {
    'GitHub': ('dev.github', 'https://github.com/'),
    'Gravatar': ('social.gravatar', 'https://gravatar.com/'),
    'Hugging Face': ('dev.huggingface', 'https://huggingface.co/'),
    'Pinterest': ('social.pinterest', 'https://pinterest.com/'),
    'Atlassian': ('dev.atlassian', 'https://id.atlassian.com/'),
}

def outcome(site, status, reason):
    return dict(site=site, status=status, url=MODULES[site][1], reason=reason)

def normalise(site, raw, diagnostics=None):
    # Drop upstream metadata: bios, names, linked identities and avatars are
    # unnecessary for an account checklist. Never expose exception payloads.
    status = raw.get('status') if isinstance(raw, dict) else None
    if status == 'Registered':
        return outcome(site, 'candidate', 'The service appeared to recognise the email. Confirm ownership by signing in normally.')
    if status == 'Not Registered':
        return outcome(site, 'not_found', 'No registration signal returned. This does not prove you have no account here.')
    if status == 'Skipped':
        return outcome(site, 'skipped', 'Upstream safety policy skipped this check; no account conclusion.')
    return outcome(site, 'unavailable', failure_reason(raw.get('reason','') if isinstance(raw,dict) else '',diagnostics))

async def worker(site, target):
    if version('user-scanner') != VERSION:
        raise ValueError('Unreviewed scanner version')
    from user_scanner.core import engine
    from user_scanner.core.helpers import ScanConfig, set_global_timeout
    set_global_timeout(12)
    module = importlib.import_module('user_scanner.email_scan.' + MODULES[site][0])
    diagnostics={}; original=None
    if site=='Atlassian':
        original=module.impersonate_request_async
        async def observed_request(*args,**kwargs):
            response=await original(*args,**kwargs)
            diagnostics.update(inspect_atlassian(response))
            return response
        module.impersonate_request_async=observed_request
    try:
        result = await asyncio.wait_for(engine.check(module, target,
            configs=ScanConfig(allow_loud=False, no_nsfw=True, timeout=12)), timeout=30)
        return normalise(site, result.to_dict(),diagnostics)
    finally:
        if original is not None: module.impersonate_request_async=original

def scan_selected(target, execute=subprocess.run):
    sites = []
    # One bounded subprocess per site; one blocked provider cannot cancel others.
    for site in MODULES:
        try:
            proc = execute([sys.executable, str(Path(__file__).resolve()), '--worker'],
                input=json.dumps({'site': site, 'target': target}), capture_output=True,
                text=True, timeout=35, check=False)
            row = json.loads(proc.stdout) if proc.returncode == 0 else None
            if not isinstance(row, dict) or set(row) != {'site','status','url','reason'} or row['site'] != site or row['url'] != MODULES[site][1] or row['status'] not in {'candidate','not_found','unavailable','skipped'} or not isinstance(row['reason'],str) or len(row['reason']) > 500:
                raise ValueError('Invalid result')
            sites.append(row)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            sites.append(outcome(site, 'unavailable', 'User Scanner missing, failed, or timed out; no account conclusion.'))
    return sites

def canonical_site(value):
    aliases={'github':'GitHub','huggingface':'Hugging Face','hugging face':'Hugging Face'}
    value=str(value)
    return aliases.get(value.casefold()) or next((s for s in FULL_SITES if s.casefold()==value.casefold()),None)

def normalise_full(rows,target):
    if not isinstance(rows,list) or len(rows)>1000: raise ValueError('Invalid CLI export')
    indexed={}
    for raw in rows:
        if not isinstance(raw,dict): raise ValueError('Invalid CLI row')
        site=canonical_site(raw.get('site_name'))
        if not site or site in indexed or raw.get('email')!=target:
            raise ValueError('Wrong target, unknown site or duplicate CLI row')
        state=raw.get('status')
        status={'Registered':'candidate','Not Registered':'not_found','Skipped':'skipped','Error':'unavailable'}.get(state)
        if status is None: raise ValueError('Unknown CLI status')
        reason=('The service returned a registration signal. Confirm ownership; upstream checks can be wrong.' if status=='candidate' else
            'No registration signal returned; this does not prove the absence of an account.' if status=='not_found' else
            'Not run: this module may send an email or notification. Notification-sending checks are disabled.' if status=='skipped' else
            failure_reason(raw.get('reason','')))
        url=raw.get('url','');u=urlsplit(url) if isinstance(url,str) else None
        if not u or u.scheme!='https' or not u.hostname or u.username or u.password or len(url)>2048 or any(ord(c)<32 for c in url):url=''
        indexed[site]=dict(site=site,status=status,url=url,reason=reason)
    return [indexed.get(s) or dict(site=s,status='unavailable',url='',reason='No result in the CLI export; no account conclusion.') for s in FULL_SITES]

def scan(target,execute=subprocess.run):
    """Run the full terminal workflow, with no --allow-loud or cross-scan flags."""
    failed=[dict(site=s,status='unavailable',url='',reason='User Scanner missing, failed or timed out; no account conclusion.') for s in FULL_SITES]
    try:
        if version('user-scanner')!=VERSION:return failed
        with tempfile.TemporaryDirectory(prefix='exposure-accounts-') as directory:
            emailfile=Path(directory)/'input.txt';emailfile.write_text(target+'\n');emailfile.chmod(0o600)
            output=Path(directory)/'results.json'
            proc=execute([sys.executable,'-m','user_scanner','-ef',str(emailfile),'--all','-f','json','-o',str(output)],
                cwd=directory,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                timeout=300,check=False)
            if proc.returncode!=0 or not output.is_file() or output.stat().st_size>5_000_000:return failed
            return normalise_full(json.loads(output.read_text()),target)
    except (OSError,ValueError,subprocess.TimeoutExpired,importlib.metadata.PackageNotFoundError):
        return failed

if __name__ == '__main__':
    try:
        request = json.loads(sys.stdin.read(4096))
        from live_audit import validate_scope
        validate_scope({'self_audit': True, 'emails': [request['target']]})
        if sys.argv[1:] != ['--worker'] or request['site'] not in MODULES:
            raise ValueError('Invalid request')
        print(json.dumps(asyncio.run(worker(request['site'], request['target']))))
    except Exception:
        # No email, provider response, or identifier in diagnostics.
        sys.exit(2)
