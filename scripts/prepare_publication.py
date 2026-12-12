"""Export reviewed source only; never include private audits or environments."""
import argparse
from datetime import datetime,timezone,timedelta
import hashlib
import json
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]
FILES={'README.md','LICENSE','SECURITY.md','.gitignore','requirements.txt','.github/workflows/test.yml'}
TREES={'skills/digital-exposure-audit':{'.py','.js','.md'},'tests':{'.py','.js'},'examples':{'.json','.md'},'scripts':{'.py'},'docs':{'.md','.json'}}
REQUIRED={'hibp_positive','hibp_negative','sherlock','host_search','password_range','dashboard','automated_tests','user_scanner','readable_report','installation','browser_fallback'}

def sources(root=ROOT):
    paths=[root/n for n in FILES]
    for folder,suffixes in TREES.items():
        paths.extend(p for p in (root/folder).rglob('*') if p.is_file() and p.suffix in suffixes and '__pycache__' not in p.parts)
    if any(p.is_symlink() or not p.resolve().is_relative_to(root.resolve()) for p in paths):
        raise ValueError('Symlink or path escape in publication input')
    return sorted(set(paths))

def fingerprint(root=ROOT):
    h=hashlib.sha256()
    for p in sources(root):
        rel=p.relative_to(root).as_posix()
        if rel=='docs/live-validation.json': continue
        h.update(rel.encode()+b'\0'+p.read_bytes()+b'\0')
    return h.hexdigest()

def gate(root=ROOT):
    data=json.loads((root/'docs/live-validation.json').read_text())
    if data.get('source_sha256')!=fingerprint(root): raise ValueError('Source changed since validation')
    if set(data.get('checks',{}))!=REQUIRED or any(v not in ('passed','passed_with_limitations') for v in data['checks'].values()):
        raise ValueError('Required live integration tests have not passed')
    t=datetime.fromisoformat(data['tested_at'])
    if t.tzinfo is None or not datetime.now(timezone.utc)-timedelta(days=7)<=t<=datetime.now(timezone.utc)+timedelta(minutes=5):
        raise ValueError('Live validation is stale')
    return True

def export(output,root=ROOT):
    gate(root)
    with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED) as z:
        for p in sources(root): z.write(p,'digital-exposure-audit/'+p.relative_to(root).as_posix())

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('output',type=Path);a=p.parse_args()
    try: export(a.output)
    except (OSError,ValueError,KeyError): p.exit(2,'Publication blocked: missing/current validation, unsafe source, or existing output.\n')
    print('Source archive prepared. No upload, release, or publication performed.')

if __name__=='__main__': main()
