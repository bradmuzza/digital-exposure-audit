import copy
from datetime import datetime,timezone,timedelta
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'skills/digital-exposure-audit/scripts'))
import live_audit as a
import live_dashboard

class LiveAuditTests(unittest.TestCase):
    def setUp(self):
        self.scope={'self_audit':True,'emails':['fictional@example.invalid'],'usernames':['fictional_user']}
        self.p=a.plan(self.scope); self.c=self.p['checks'][0]
        self.r=a.receipt(self.p,self.c,'completed',source_url='https://haveibeenpwned.com/',method='visible-browser-result',count=1,
          breaches=[{'title':'Fictional incident','url':'https://haveibeenpwned.com/Breach/Fictional','data_classes':['Email addresses','Passwords']}])
    def test_authorisation(self):
        self.scope['self_audit']=False
        with self.assertRaises(ValueError): a.plan(self.scope)
    def test_no_inferred_username(self):
        self.scope['usernames']=[]
        self.assertFalse(any(c['kind']=='username' for c in a.plan(self.scope)['checks']))
    def test_command_injection(self):
        for value in ['--help','user;id','a{?}','a/b','a\nfoo']:
            self.scope['usernames']=[value]
            with self.assertRaises(ValueError): a.plan(self.scope)
    def test_operator_injection(self):
        self.scope['emails']=['a" OR site:elsewhere@x.com']
        with self.assertRaises(ValueError): a.plan(self.scope)
    def test_scope_binding(self):
        self.r['run_id']='wrong'
        self.assertIsNone(a.assess(self.scope,[self.r])['personal']['score'])
    def test_expired_receipt(self):
        self.r['observed_at']=(datetime.now(timezone.utc)-timedelta(days=2)).isoformat()
        self.assertIsNone(a.assess(self.scope,[self.r])['personal']['score'])
    def test_breach_count_mismatch(self):
        self.r['count']=2
        self.assertIsNone(a.assess(self.scope,[self.r])['personal']['score'])
    def test_unavailable_is_unknown(self):
        r=a.receipt(self.p,self.c,'unavailable','Verification required')
        result=a.assess(self.scope,[r])
        self.assertIsNone(result['personal']['score']);self.assertEqual(result['checks'][0]['status'],'unavailable')
    def test_duplicate_does_not_inflate(self):
        result=a.assess(self.scope,[self.r,self.r])
        self.assertEqual(result['personal']['score'],30);self.assertEqual(len(result['validation_gaps']),1)
    def test_no_password_or_public_inference(self):
        result=a.assess(self.scope,[self.r])
        self.assertEqual(result['personal_inputs']['password'],'unchecked')
        self.assertIsNone(result['personal_inputs']['public_contact_exposed'])
        self.assertEqual(result['personal']['completed'],3)
    def test_bad_source_rejected(self):
        self.r['breaches'][0]['url']='javascript:alert(1)'
        self.assertIsNone(a.assess(self.scope,[self.r])['personal']['score'])
    def test_extra_personal_data_rejected(self):
        self.r['email']='fictional@example.invalid'
        self.assertIsNone(a.assess(self.scope,[self.r])['personal']['score'])
    def test_zero_search_does_not_clear_contact(self):
        c=next(c for c in self.p['checks'] if c['kind']=='search')
        r=a.receipt(self.p,c,'completed',method='host-web-search',results=[])
        result=a.assess(self.scope,[r])
        self.assertIsNone(result['personal_inputs']['public_contact_exposed'])
    def test_sherlock_statuses(self):
        csv='username,name,url_user,exists,http_status\nfictional_user,GitHub,https://github.com/fictional_user,Claimed,200\nfictional_user,Reddit,https://reddit.com/u/fictional_user,Claimed,429\nfictional_user,Instagram,https://instagram.com/fictional_user,Available,404\n'
        sites=a.parse_sherlock(csv,'fictional_user')
        self.assertEqual([x['status'] for x in sites],['candidate','unavailable','not_found','unavailable'])
    def test_sherlock_wrong_target(self):
        csv='username,name,url_user,exists,http_status\nother,GitHub,https://github.com/other,Claimed,200\n'
        self.assertTrue(all(x['status']=='unavailable' for x in a.parse_sherlock(csv,'fictional_user')))
    def test_sherlock_timeout_continues(self):
        c=next(c for c in self.p['checks'] if c['kind']=='username')
        def timeout(*args,**kw): raise subprocess.TimeoutExpired('sherlock',90)
        r=a.sherlock_check(self.p,c,timeout)
        self.assertEqual(r['status'],'unavailable')
        self.assertEqual(a.assess(self.scope,[self.r,r])['personal']['score'],30)
    def test_render_escape_and_permissions(self):
        self.r['breaches'][0]['title']='<img src=x onerror=alert(1)>'
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'report'; a.run(self.scope,out,[self.r],False,html=True)
            text=(out/'dashboard.html').read_text()
            self.assertNotIn('<img src=x',text); self.assertIn('&lt;img',text)
            # Exact search queries are now intentionally included in private reports.
            self.assertIn('fictional@example.invalid',text)
            self.assertEqual(stat.S_IMODE((out/'findings.json').stat().st_mode),0o600)
            with self.assertRaises(ValueError): a.run(self.scope,out,[],False)
    def test_backend_and_inventory_preserved(self):
        import dashboard
        self.scope['backend']={'owner_review':True,'checks':{k:'unchecked' for k in dashboard.CHECKS}}
        self.scope['backend']['checks']['credentials']='issue'
        self.scope['inventory']={'confirmed_accounts':4,'unused_accounts':1}
        result=a.assess(self.scope,[])
        self.assertEqual(result['backend']['score'],100);self.assertEqual(result['inventory']['unused_accounts'],1)
    def test_empty_scope_finishes(self):
        result=a.assess({'self_audit':True},[])
        self.assertIsNone(result['personal']['score'])

if __name__=='__main__': unittest.main()
