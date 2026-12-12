"""Offline dashboard for sanitised personal and owner-side review outcomes."""
import argparse
import html
import json
from pathlib import Path
import report

CHECKS = {
    'credentials': (100, 'Production credentials exposed', 'Revoke and rotate credentials; review access logs.'),
    'private_api': (95, 'Private API data exposed', 'Require authentication and record-level authorisation.'),
    'database': (95, 'Database or backup exposed', 'Restrict network and storage access; assess incident impact.'),
    'admin': (90, 'Unprotected administrative functions', 'Require appropriate access controls and MFA.'),
    'storage': (85, 'Private cloud storage exposed', 'Restrict access policies and review access logs.'),
    'logs': (85, 'Sensitive logs exposed', 'Restrict log access and remove sensitive logging.'),
    'documents': (60, 'Unintended document publication', 'Restrict permissions and request index removal.'),
    'search_visibility': (40, 'Unexpected search visibility', 'Review publication permissions and indexing.'),
}
STATUSES = ('issue', 'clear', 'unchecked', 'not_applicable')

def assess_backend(data):
    if not isinstance(data, dict) or set(data) != {'owner_review', 'checks'} or data['owner_review'] is not True:
        raise ValueError('Expected owner-reviewed sanitised data')
    checks = data['checks']
    if not isinstance(checks, dict) or set(checks) != set(CHECKS) or any(v not in STATUSES for v in checks.values()):
        raise ValueError('Invalid check statuses')
    findings = [dict(id=k, score=CHECKS[k][0], title=CHECKS[k][1], action=CHECKS[k][2]) for k,v in checks.items() if v == 'issue']
    findings.sort(key=lambda f: -f['score'])
    known = sum(v in ('issue','clear') for v in checks.values())
    applicable = sum(v != 'not_applicable' for v in checks.values())
    return dict(score=max((f['score'] for f in findings), default=0) if known else None, completed=known, applicable=applicable, findings=findings, checks=checks, confidence='Owner-reported; not independently verified')

def render(data):
    if set(data) != {'personal', 'backend'}: raise ValueError('Expected personal and backend sections')
    pscore, band, pf, unknown = report.assess(data['personal'])
    b = assess_backend(data['backend'])
    result = dict(personal=dict(score=pscore, band=band, completed=len(report.RULES)-len(unknown), applicable=len(report.RULES), unknown=unknown, findings=[dict(id=k,points=p,title=t,action=a) for p,k,t,a in pf]), backend=b)
    e=html.escape
    sections=[]
    for label, block in [('Personal exposure',result['personal']),('Owner-side application review',b)]:
        rows=''.join(f'<details><summary>{e(f["title"])} | {f.get("score", f.get("points"))} {"risk score" if "score" in f else "priority points"}</summary><p>{e(f["action"])}</p><label><input type="checkbox"> Action taken (requires retest)</label></details>' for f in block['findings'])
        statuses = block.get('checks',{})
        rows += ''.join(f'<p class="status">{e(k.replace("_"," "))}: {e(v)}</p>' for k,v in statuses.items())
        if block.get('unknown'): rows += '<p>Unchecked: '+e(', '.join(block['unknown']))+'</p>'
        sections.append(f'<section><h2>{label}</h2><strong class="score">{block["score"] if block["score"] is not None else "Not assessed"}</strong><p>Coverage: {block["completed"]}/{block["applicable"]} applicable checks</p>{rows or "<p>No adverse findings reported. This does not establish safety.</p>"}</section>')
    page='''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Digital Exposure Audit</title><style>body{font:16px system-ui;background:#111827;color:#e5e7eb;max-width:1050px;margin:40px auto;padding:0 20px}h1,h2{color:#93c5fd}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:20px}section{background:#1f2937;padding:24px;border-radius:14px}.score{font-size:48px}details{padding:12px 0;border-top:1px solid #475569}summary{cursor:pointer}.status{font-size:14px;color:#cbd5e1}@media print{body{background:white;color:black}section{background:white;border:1px solid #aaa}h1,h2,.status{color:black}}</style><h1>Digital Exposure Audit</h1><p>Owner-reported evidence. Scores are heuristic, not probabilities. Unknown checks do not establish safety. Action checkboxes are temporary and do not verify fixes.</p><main>'''+''.join(sections)+'</main></html>'
    remediation='# Remediation plan\n\nOwner-reported findings; retest after changes.\n\n'+'\n'.join('- '+f['title']+': '+f['action'] for block in (b,result['personal']) for f in block['findings'])+'\n'
    return result,page,remediation

def main():
    p=argparse.ArgumentParser(); p.add_argument('input',type=Path); p.add_argument('output',type=Path); a=p.parse_args()
    try:
        with a.input.open(encoding='utf-8') as f: raw=f.read(32769)
        if len(raw)>32768: raise ValueError('Input too large')
        result,page,remediation=render(json.loads(raw)); a.output.mkdir(mode=0o700,parents=True,exist_ok=True)
        for name,content in [('dashboard.html',page),('findings.json',json.dumps(result,indent=2)),('remediation.md',remediation)]:
            with (a.output/name).open('x',encoding='utf-8') as f: f.write(content)
    except (ValueError,TypeError,OSError,KeyError): p.exit(2,'Invalid input or output already exists. Use a new private directory.\n')
if __name__=='__main__': main()
