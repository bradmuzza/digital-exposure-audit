"""Bounded User Scanner adapter. Only reviewed, non-notifying modules run."""
import asyncio
import importlib
from importlib.metadata import version
import json
from pathlib import Path
import subprocess
import sys

VERSION = '1.5.2.7'
# These modules were reviewed in this pinned upstream version. No discovery,
# recursive pivots, recovery messages, proxies, or broad scans are enabled.
MODULES = {
    'GitHub': ('dev.github', 'https://github.com/'),
    'Gravatar': ('social.gravatar', 'https://gravatar.com/'),
    'Hugging Face': ('dev.huggingface', 'https://huggingface.co/'),
    'Pinterest': ('social.pinterest', 'https://pinterest.com/'),
    'Atlassian': ('dev.atlassian', 'https://id.atlassian.com/'),
}

def outcome(site, status, reason):
    return dict(site=site, status=status, url=MODULES[site][1], reason=reason)

def normalise(site, raw):
    # Drop upstream metadata: bios, names, linked identities and avatars are
    # unnecessary for an account checklist. Never expose exception payloads.
    status = raw.get('status') if isinstance(raw, dict) else None
    if status == 'Registered':
        return outcome(site, 'candidate', 'The service appeared to recognise the email. Confirm ownership by signing in normally.')
    if status == 'Not Registered':
        return outcome(site, 'not_found', 'No registration signal returned. This does not prove you have no account here.')
    if status == 'Skipped':
        return outcome(site, 'skipped', 'Upstream safety policy skipped this check; no account conclusion.')
    reason = str(raw.get('reason', '')).lower() if isinstance(raw, dict) else ''
    label = ('Service rate limit' if '429' in reason or 'rate limit' in reason else
             'Service blocked the check' if any(s in reason for s in ('403', 'challenge', 'waf', 'forbidden')) else
             'Request timed out' if 'time' in reason and 'out' in reason else
             'Service response could not be interpreted')
    return outcome(site, 'unavailable', label + '; no account conclusion.')

async def worker(site, target):
    if version('user-scanner') != VERSION:
        raise ValueError('Unreviewed scanner version')
    from user_scanner.core import engine
    from user_scanner.core.helpers import ScanConfig, set_global_timeout
    set_global_timeout(12)
    module = importlib.import_module('user_scanner.email_scan.' + MODULES[site][0])
    result = await asyncio.wait_for(engine.check(module, target,
        configs=ScanConfig(allow_loud=False, no_nsfw=True, timeout=12)), timeout=30)
    return normalise(site, result.to_dict())

def scan(target, execute=subprocess.run):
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
