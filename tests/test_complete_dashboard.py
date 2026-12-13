import base64
from collections import Counter
import csv
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPTS=Path(__file__).resolve().parents[1]/'skills/digital-exposure-audit/scripts'
sys.path.insert(0,str(SCRIPTS))
import live_audit as a
import live_dashboard as d
import account_scanner as scanner

class Page(HTMLParser):
    def __init__(self,text):
        super().__init__();self.tags=[];self.feed(text)
    def handle_starttag(self,tag,attrs):self.tags.append((tag,dict(attrs)))

class CompleteDashboardTests(unittest.TestCase):
    def setUp(self):
        scope={'self_audit':True,'emails':['fictional@example.invalid'],'usernames':['fictional_user']}
        p=a.plan(scope);receipts=[]
        for c in p['checks']:
            if c['kind'] not in ('account','username'):continue
            catalogue=scanner.FULL_SITES if c['kind']=='account' else a.SHERLOCK_SITES
            states=['candidate','not_found','unavailable','skipped']+(['not_applicable'] if c['kind']=='username' else [])
            rows=[dict(site=s,status=states[i%len(states)],url='https://example.invalid/',reason='Recorded outcome '+str(i)) for i,s in enumerate(catalogue)]
            extra={'package_version':scanner.VERSION} if c['kind']=='account' else {}
            receipts.append(a.receipt(p,c,a.site_status(rows),method='user-scanner-cli' if c['kind']=='account' else 'sherlock-cli-full',sites=rows,**extra))
        self.data=a.assess(scope,receipts)
    def test_every_service_and_status_is_in_dashboard_and_downloads(self):
        page,_=d.render(self.data);tags=Page(page).tags
        rows=[attrs for tag,attrs in tags if tag=='tr' and attrs.get('class')=='service-row']
        expected=[s for c in self.data['checks'] for s in c.get('sites',[])]
        self.assertEqual(len(rows),682)
        self.assertEqual(Counter(r['data-status'] for r in rows),Counter(s['status'] for s in expected))
        downloads={attrs['download']:base64.b64decode(attrs['href'].split(',',1)[1]).decode() for tag,attrs in tags if tag=='a' and 'download' in attrs}
        self.assertEqual(len(list(csv.reader(io.StringIO(downloads['accounts.csv'])))),683)
        self.assertEqual(json.loads(downloads['findings.json']),self.data)
        self.assertEqual(sum(tag=='section' for tag,_ in tags),14)
        self.assertIn('<strong>Unknown</strong><span class="label">Reported incidents',page)
    def test_email_account_list_excludes_username_matches(self):
        candidates=[s for c in self.data['checks'] if c['provider']=='user-scanner' for s in c.get('sites',[]) if s['status']=='candidate']
        content=d.email_accounts(self.data);tags=Page(content).tags
        self.assertEqual(sum(t=='article' and a.get('class')=='finding email-card' for t,a in tags),len(candidates))
        self.assertNotIn('Sherlock',content)
        self.assertNotIn('Username match; ownership unverified',content)
    def test_simple_view_keeps_technical_results_behind_details_tab(self):
        before=json.dumps(self.data)
        page,_=d.render(self.data)
        tags=Page(page).tags
        panels={a['id']:a for t,a in tags if a.get('role')=='tabpanel'}
        self.assertNotIn('hidden',panels['summary-panel'])
        self.assertIn('hidden',panels['details-panel'])
        summary=d.simple_summary(self.data)
        self.assertNotIn('service-row',summary)
        self.assertNotIn('risk-points',summary)
        self.assertNotIn('Source: ',summary)
        self.assertEqual(sum(t=='section' for t,a in Page(summary).tags),4)
        self.assertEqual(json.dumps(self.data),before)
    def test_simple_view_preserves_unknown_and_unverified_states(self):
        summary=d.simple_summary(self.data)
        self.assertIn('breach history is unknown',summary)
        self.assertIn('Public search visibility is unknown',summary)
        self.assertIn('possible matches',summary)
        self.assertIn('current passwords have not been checked',summary)
        c=next(c for c in self.data['checks'] if c['kind']=='search')
        c.update(status='completed',results=[dict(title='Unverified listing',url='https://example.invalid/',verification='snippet_only')])
        summary=d.simple_summary(self.data)
        self.assertIn('source page was not verified',summary)
        self.assertNotIn('identifier was checked on the source page',summary)
    def test_simple_view_keeps_email_and_username_accounts_separate(self):
        for c in self.data['checks']:
            for s in c.get('sites',[]):
                s['status']='not_found'
            if c['kind']=='username':c['sites'][0].update(site='USERNAME ONLY',status='candidate')
            if c['kind']=='account':c['sites'][0].update(site='EMAIL ONLY',status='candidate')
        summary=d.simple_summary(self.data)
        self.assertIn('EMAIL ONLY',summary)
        self.assertNotIn('USERNAME ONLY',summary)
        self.assertIn('1 possible match</strong>',summary)
    def test_unknown_services_do_not_claim_no_matches(self):
        for c in self.data['checks']:
            for site in c.get('sites', []):
                site['status'] = 'unavailable'
        summary = d.simple_summary(self.data)
        self.assertIn('No usable email account results', summary)
        self.assertNotIn('No matches returned', summary)
        self.assertNotIn('No listings returned', summary)

    def test_summary_source_links_and_partial_search_coverage(self):
        c = next(c for c in self.data['checks'] if c['kind'] == 'search')
        c.update(status='completed', results=[dict(title='Directory <entry>', url='https://example.invalid/entry', verification='source_verified')])
        summary = d.simple_summary(self.data)
        self.assertIn('Google was not checked directly', summary)
        self.assertIn('Some searches could not be completed', summary)
        self.assertIn('appeared on the source page', summary)
        self.assertIn('Directory &lt;entry&gt;', summary)
        self.assertIn('href="https://example.invalid/entry"', summary)
        self.assertNotIn(c['query'], summary)
        page, _ = d.render(self.data)
        self.assertIn('href="#search-0"', page)
        self.assertIn('<details id="search-0"', page)
        c['results'] = []
        self.assertIn('Some searches could not be completed', d.simple_summary(self.data))

    def test_incident_categories_and_summary_order(self):
        c = next(c for c in self.data['checks'] if c['kind'] == 'email')
        c.update(status='completed', count=1, breaches=[dict(title='Example',url='https://haveibeenpwned.com/Breach/Example',data_classes=['Names','Email addresses'])])
        summary = d.simple_summary(self.data)
        self.assertIn('Names, Email addresses', summary)
        self.assertIn('Open the incident report for more on what happened', summary)
        self.assertIn('Your own details may differ', summary)
        self.assertIn('href="https://haveibeenpwned.com/Breach/Example"', summary)
        self.assertEqual([attrs['id'] for tag,attrs in Page(summary).tags if tag=='section'],
                         ['summary-accounts','summary-breaches','summary-search','summary-actions'])

    def test_password_incident_does_not_invent_current_password_result(self):
        import readable_report as rr
        c=next(c for c in self.data['checks'] if c['kind']=='email')
        c.update(status='completed',count=1,breaches=[dict(title='LinkedIn',url='https://haveibeenpwned.com/Breach/LinkedIn',data_classes=['Passwords'])])
        before=json.dumps(self.data)
        text=rr.plain_text([dict(title='Passwords',items=rr.password_guidance(self.data))])
        self.assertIn('unsalted SHA-1',text)
        self.assertIn('current passwords have not been checked',text)
        self.assertIn('2012',text)
        self.assertEqual(json.dumps(self.data),before)
    def test_untrusted_content_cannot_create_elements_or_external_assets(self):
        check=next(c for c in self.data['checks'] if c.get('sites'))
        check['sites'][0].update(site='<img src=x onerror=alert(1)>',reason='</script><script>bad()</script>',url='javascript:alert(1)')
        page,_=d.render(self.data);tags=Page(page).tags
        self.assertEqual(sum(tag=='script' for tag,_ in tags),1)
        self.assertFalse(any(tag in ('img','iframe','link','object') for tag,_ in tags))
        self.assertFalse(any('src' in attrs or any(k.startswith('on') for k in attrs) for _,attrs in tags))
        self.assertFalse(any(attrs.get('href','').startswith('javascript:') for _,attrs in tags))
        self.assertIn('&lt;img',page)
    def test_reformat_preserves_old_snapshot_and_private_permissions(self):
        self.data['created_at']='2000-01-01T00:00:00+00:00'
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'findings.json';output=root/'dashboard.html'
            original=json.dumps(self.data);source.write_text(original)
            result=subprocess.run([sys.executable,str(SCRIPTS/'live_dashboard.py'),str(source),str(output)],capture_output=True,text=True,timeout=20)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(source.read_text(),original)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o600)
            tags=Page(output.read_text()).tags
            href=next(attrs['href'] for tag,attrs in tags if tag=='a' and attrs.get('download')=='findings.json')
            self.assertEqual(json.loads(base64.b64decode(href.split(',',1)[1])),self.data)

if __name__=='__main__':unittest.main()
