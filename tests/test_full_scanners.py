import copy,csv,json,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'skills/digital-exposure-audit/scripts'))
import account_scanner as s,live_audit as a
from scan_diagnostics import failure_reason,inspect_atlassian
from site_observations import merge_observations
import audit

class FullScannerTests(unittest.TestCase):
 def test_full_cli_has_no_site_restriction_or_notification_flags(self):
  def execute(args,**kw):
   self.assertNotIn('--allow-loud',args);self.assertNotIn('-m',args[3:]);self.assertNotIn('--cross-scan',args);self.assertNotIn('fictional@example.invalid',args)
   email=Path(args[args.index('-ef')+1]).read_text().strip();self.assertEqual(email,'fictional@example.invalid')
   Path(args[args.index('-o')+1]).write_text(json.dumps([dict(site_name='Github',email=email,status='Registered',url='https://github.com/',reason='')]))
   return subprocess.CompletedProcess(args,0)
  with patch('account_scanner.version',return_value=s.VERSION):rows=s.scan('fictional@example.invalid',execute)
  self.assertEqual(len(rows),len(s.FULL_SITES));self.assertEqual(next(r for r in rows if r['site']=='GitHub')['status'],'candidate')
 def test_wrong_target_and_duplicate_rejected(self):
  row=dict(site_name='Github',email='other@example.invalid',status='Registered')
  with self.assertRaises(ValueError):s.normalise_full([row],'fictional@example.invalid')
  row['email']='fictional@example.invalid'
  with self.assertRaises(ValueError):s.normalise_full([row,row],row['email'])
 def test_metadata_and_unsafe_urls_dropped(self):
  rows=s.normalise_full([dict(site_name='Github',email='fictional@example.invalid',status='Registered',url='javascript:bad',extra={'secret':'PRIVATE'})],'fictional@example.invalid')
  self.assertNotIn('PRIVATE',json.dumps(rows));self.assertNotIn('javascript:',json.dumps(rows))
 def test_missing_dependency_lists_whole_catalogue(self):
  from importlib.metadata import PackageNotFoundError
  with patch('account_scanner.version',side_effect=PackageNotFoundError()):rows=s.scan('fictional@example.invalid')
  self.assertEqual(len(rows),220);self.assertTrue(all(r['status']=='unavailable' for r in rows))
 def test_sherlock_invalid_is_not_provider_failure(self):
  text='username,name,url_user,exists,http_status\nfictional_user,GitHub,,Illegal,\n'
  self.assertEqual(a.parse_sherlock(text,'fictional_user')[0]['status'],'not_applicable')
 def test_sherlock_blocks_are_not_absent_accounts(self):
  text='username,name,url_user,exists,http_status\nfictional_user,Instagram,https://instagram.com/fictional_user,Available,403\n'
  row=next(r for r in a.parse_sherlock(text,'fictional_user') if r['site']=='Instagram')
  self.assertEqual(row['status'],'unavailable');self.assertIn('403',row['reason'])
 def test_one_http_source_does_not_abort_other_sites(self):
  text='username,name,url_user,exists,http_status\nfictional_user,Reddit,http://reddit.com/u/fictional_user,Claimed,200\n'
  self.assertEqual(len(a.parse_sherlock(text,'fictional_user')),4)
 def test_diagnostic_redacts_and_identifies_captcha(self):
  class Response:
   status_code=400
   def json(self):return {'uiErrors':[{'key':'captcha','error':'signup.captcha.response.required.error'}],'secret':'PRIVATE'}
  info=inspect_atlassian(Response());reason=failure_reason('unexpected PRIVATE',info)
  self.assertIn('CAPTCHA',reason);self.assertIn('400',reason);self.assertNotIn('PRIVATE',reason)
 def test_notifying_skips_not_failed_attempts(self):
  self.assertEqual(a.site_status([dict(status='skipped'),dict(status='candidate')]),'completed')
 def test_browser_observation_preserves_failed_attempt(self):
  scope={'self_audit':True,'usernames':['fictional_user']};p=a.plan(scope);c=p['checks'][0]
  rows=[dict(site=x,status='unavailable',url='',reason='HTTP 403') for x in a.SITES]
  r=a.receipt(p,c,'unavailable',method='sherlock-cli',sites=rows)
  o=dict(run_id=p['run_id'],check_id=c['id'],site='Instagram',status='candidate',method='visible-browser-result',observed_at=a.now(),source_url='https://www.instagram.com/fictional_user/',signal='exact-profile-heading-and-link')
  result=merge_observations(p,[r],[o]);row=next(x for x in result[0]['sites'] if x['site']=='Instagram')
  self.assertEqual(row['status'],'candidate');self.assertEqual(row['previous_reason'],'HTTP 403');self.assertEqual(r['status'],'unavailable')
  import readable_report as rr
  data=a.assess(scope,result)
  data['checks'][0]['observed_at']='2026-01-01T00:00:00+00:00'
  rendered=next(x for x in rr.account_rows(data) if x['site']=='Instagram')
  self.assertEqual(rendered['observed_at'],o['observed_at'])
  self.assertIn('Browser evidence recorded:',rr.plain_text(rr.build(data)))
  self.assertIn('3 unavailable',rr.plain_text(rr.summary(data)))
  o['source_url']='https://www.instagram.com/other/'
  with self.assertRaises(ValueError):merge_observations(p,[r],[o])
 def test_launcher_pins_match_root_requirements(self):
  root=Path(__file__).resolve().parents[1]
  requirements=(root/'requirements.txt').read_text()
  self.assertTrue(all(k+'=='+v in requirements for k,v in audit.PINS.items()))
 def test_skill_folder_runs_from_codex_and_claude_layouts(self):
  import shutil
  source=Path(__file__).resolve().parents[1]/'skills/digital-exposure-audit'
  for host in ('.agents','.claude'):
   with self.subTest(host=host),tempfile.TemporaryDirectory() as directory:
    root=Path(directory);skill=root/host/'skills/digital-exposure-audit'
    shutil.copytree(source,skill,ignore=shutil.ignore_patterns('__pycache__'))
    scope=root/'scope.json';scope.write_text(json.dumps({'self_audit':True,'emails':['fictional@example.invalid'],'usernames':['fictional_user']}))
    plan=root/'plan.json'
    run=subprocess.run([sys.executable,str(skill/'scripts/audit.py'),str(scope),str(plan),'--plan'],cwd=root,capture_output=True,text=True,timeout=20)
    self.assertEqual(run.returncode,0,run.stderr)
    self.assertEqual(len(json.loads(plan.read_text())['checks']),7)

if __name__=='__main__':unittest.main()
