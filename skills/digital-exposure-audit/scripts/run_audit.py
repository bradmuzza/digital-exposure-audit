"""Key-free local self-audit; never stores identifiers in reports."""
import argparse
import html
import json
import os
from pathlib import Path
import stat
import browser_providers
import dashboard
import report


def inventory(path):
    if path is None:
        return 'Not assessed: no owner-reviewed account inventory supplied'
    with path.open(encoding='utf-8') as f:
        raw=f.read(4097)
    if len(raw)>4096: raise ValueError('Inventory too large')
    data=json.loads(raw)
    if not isinstance(data,dict) or set(data)!={'confirmed_accounts','unused_accounts'}:
        raise ValueError('Expected only aggregate counts')
    a,b=data['confirmed_accounts'],data['unused_accounts']
    if type(a) is not int or type(b) is not int or not 0<=b<=a<=100000:
        raise ValueError('Invalid counts')
    return f'Owner-reported: {a} confirmed accounts; {b} unused. Review unused accounts and privacy settings.'


def run(output, browser=None, browser_opener=None, inventory_path=None):
    p={k:None for k in report.FIELDS}; p.update(self_audit=True,password='unchecked')
    b={'owner_review':True,'checks':{k:'not_applicable' for k in dashboard.CHECKS}}
    data,page,remediation=dashboard.render({'personal':p,'backend':b})
    data['automation']={'email_breaches':'Not assessed: no verified key-free unattended provider',
      'public_visibility':'Not assessed: owner review required', 'password':'Not assessed: separate local password checker',
      'account_controls':'Not assessed: owner review required', 'backend':'Not applicable to personal-only scope',
      'account_inventory':inventory(inventory_path), 'public_username_matches':'Not assessed: review own public profiles with optional Sherlock separately'}
    data['automation'].update(browser_providers.coverage())
    if browser: data['automation'][browser]=browser_providers.launch(browser,browser_opener)
    page=page.replace('</main>', '</main><section><h2>Audit coverage</h2>'+''.join('<p>'+html.escape(k.replace('_',' '))+': '+html.escape(v)+'</p>' for k,v in data['automation'].items())+'</section>')
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    for name,content in [('dashboard.html',page),('findings.json',json.dumps(data,indent=2)),('remediation.md',remediation+'\nReview unassessed checks before drawing conclusions.\n')]:
        fd=os.open(output/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(content)
    return data


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('output',type=Path); p.add_argument('--self-audit',action='store_true',required=True); p.add_argument('--browser',choices=browser_providers.PROVIDERS); p.add_argument('--inventory',type=Path,help='Optional aggregate account counts, no identities or passwords'); a=p.parse_args()
    try: run(a.output,browser=a.browser,inventory_path=a.inventory)
    except (OSError,ValueError,TypeError): p.exit(2,'Invalid inventory or output directory. Use a new private directory.\n')
    print('Audit dashboard generated. Unverified checks remain unassessed.')
if __name__=='__main__': main()
