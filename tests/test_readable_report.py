import importlib.util
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'skills/digital-exposure-audit/scripts'))
import account_scanner as scanner
import live_audit as a
import readable_report as rr

class ReadableTests(unittest.TestCase):
    def setUp(self):
        self.scope={'self_audit':True,'emails':['fictional@example.invalid'],'usernames':['fictional_user']}
        self.plan=a.plan(self.scope)
    def test_stable_original_ids_and_named_account_plan(self):
        self.assertEqual([c['id'] for c in self.plan['checks']],['hibp:0','search:1','search:2','search:3','sherlock:0','search:5','accounts:0'])
        self.assertTrue(all(c['name'] and c['purpose'] for c in self.plan['checks']))
    def test_account_opt_out(self):
        self.scope['account_discovery']=False
        self.assertFalse(any(c['kind']=='account' for c in a.plan(self.scope)['checks']))
        self.assertTrue(any('switched off' in s for s in a.assess(self.scope,[])['not_planned']))
    def test_all_risks_named_and_unknown_not_safe(self):
        data=a.assess(self.scope,[]);rows=rr.risk_rows(data)
        self.assertEqual(len(rows),8);self.assertFalse(any(r['known'] for r in rows))
        self.assertEqual({r['key'] for r in rows},set(a.report.FIELDS)-{'self_audit'})
        self.assertTrue(all(r['next'] for r in rows))
    def test_known_risk_points_reconcile(self):
        r=a.receipt(self.plan,self.plan['checks'][0],'completed',method='visible-browser-result',source_url='https://haveibeenpwned.com/',count=1,
            breaches=[dict(title='Fictional',url='https://haveibeenpwned.com/Breach/Fictional',data_classes=['Email addresses','Passwords'])])
        data=a.assess(self.scope,[r]);rows=rr.risk_rows(data)
        self.assertEqual(sum(r['known'] for r in rows),3)
        self.assertEqual(sum(r['points'] for r in rows),data['personal']['score'])
        text=rr.plain_text(rr.build(data))
        self.assertIn('original format not established',text)
        self.assertNotIn('found in a spreadsheet',text)
    def test_empty_search_retains_exact_query_and_no_pages(self):
        c=self.plan['checks'][3]
        r=a.receipt(self.plan,c,'completed',method='host-web-search',results=[])
        data=a.assess(self.scope,[r]);text=rr.plain_text(rr.build(data))
        self.assertIn(c['query'],text);self.assertIn('0 source pages verified',text)
        self.assertIsNone(data['personal_inputs']['public_contact_exposed'])
    def test_uncompleted_search_cannot_smuggle_results(self):
        c=self.plan['checks'][1]
        r=a.receipt(self.plan,c,'partial',method='host-web-search',results=[dict(title='X',url='javascript:alert(1)',verification='source_verified')])
        with self.assertRaises(ValueError):a.validate_receipt(r,self.plan)
    def test_account_candidates_zero_risk_and_inventory_separate(self):
        c=self.plan['checks'][-1]
        sites=[scanner.outcome(s,'candidate','Recognised') for s in scanner.MODULES]
        r=a.receipt(self.plan,c,'completed',method='user-scanner-library',package_version=scanner.VERSION,sites=sites)
        data=a.assess(self.scope,[r]);self.assertIsNone(data['personal']['score']);self.assertIsNone(data['inventory'])
        rows=list(__import__('csv').reader(__import__('io').StringIO(rr.account_csv(data))))
        self.assertEqual(len(rows),6);self.assertTrue(all(r[3]=='Not confirmed' for r in rows[1:]))
    def test_site_failures_cannot_claim_completed(self):
        c=self.plan['checks'][-1]
        r=a.receipt(self.plan,c,'completed',method='user-scanner-library',package_version=scanner.VERSION,
            sites=[scanner.outcome(s,'unavailable','Blocked') for s in scanner.MODULES])
        with self.assertRaises(ValueError):a.validate_receipt(r,self.plan)
    def test_markdown_cannot_embed_remote_image(self):
        text=rr.markdown([dict(title='Title',items=[rr.item('![remote](https://bad.invalid/x)', '<script>bad</script>')])])
        self.assertNotIn('![remote]',text);self.assertNotIn('<script>',text)
    def test_default_dashboard_with_readable_exports(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'output';a.run(self.scope,out,[],False)
            for name in ('audit-report.txt','audit-report.md','accounts.csv','findings.json','remediation.md'):
                self.assertTrue((out/name).is_file());self.assertEqual(stat.S_IMODE((out/name).stat().st_mode),0o600)
            self.assertTrue((out/'dashboard.html').exists())
    def test_explicit_no_html_keeps_readable_exports(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'output';a.run(self.scope,out,[],False,html=False)
            self.assertTrue((out/'audit-report.txt').is_file())
            self.assertFalse((out/'dashboard.html').exists())
    def test_pdf_missing_keeps_readable_report(self):
        with tempfile.TemporaryDirectory() as d,patch('readable_report.write_pdf',side_effect=ImportError('missing')):
            data=a.run(self.scope,Path(d)/'output',[],False)
            self.assertIn('unavailable',data['exports']['pdf'])
            self.assertTrue((Path(d)/'output/audit-report.txt').is_file())
    @unittest.skipUnless(importlib.util.find_spec('reportlab') and importlib.util.find_spec('pypdf'),'Optional PDF dependencies unavailable')
    def test_pdf_searchable_and_complete(self):
        from pypdf import PdfReader
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'report.pdf';sections=rr.build(a.assess(self.scope,[]));rr.write_pdf(out,sections)
            text=' '.join(' '.join(page.extract_text() for page in PdfReader(out).pages).split())
            for section in sections:self.assertIn(section['title'],text)
            self.assertIn('fictional@example.invalid',text)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o600)

class ScannerTests(unittest.TestCase):
    def test_registered_is_only_candidate_and_metadata_dropped(self):
        r=scanner.normalise('GitHub',{'status':'Registered','email':'private','extra':{'bio':'private'}})
        self.assertEqual(r['status'],'candidate');self.assertNotIn('private',json.dumps(r))
    def test_unknown_response_not_negative(self):
        self.assertEqual(scanner.normalise('GitHub',{'status':'Error','reason':'HTTP 200 unexpected'})['status'],'unavailable')
    def test_sensitive_error_not_logged(self):
        r=scanner.normalise('GitHub',{'status':'Error','reason':'403 private@example.invalid TOKEN'})
        self.assertNotIn('private',json.dumps(r));self.assertNotIn('TOKEN',json.dumps(r))
    def test_timeout_all_sites_still_listed(self):
        def timeout(*args,**kw):raise subprocess.TimeoutExpired('scanner',35)
        rows=scanner.scan('fictional@example.invalid',timeout)
        self.assertEqual(len(rows),len(scanner.FULL_SITES));self.assertTrue(all(r['status']=='unavailable' for r in rows))
    def test_fixed_modules_and_stdin_not_commandline(self):
        called=[]
        def execute(args,**kw):
            self.assertNotIn('fictional@example.invalid',' '.join(args));self.assertNotIn('shell',kw)
            request=json.loads(kw['input']);called.append(request['site'])
            return subprocess.CompletedProcess(args,0,json.dumps(scanner.outcome(request['site'],'not_found','No signal')),'')
        self.assertEqual(len(scanner.scan_selected('fictional@example.invalid',execute)),5)
        self.assertEqual(set(called),set(scanner.MODULES))

if __name__=='__main__':unittest.main()
