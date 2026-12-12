import pathlib, sys, tempfile, unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'skills/digital-exposure-audit/scripts'))
import browser_providers, run_audit
class BrowserTests(unittest.TestCase):
    def test_official_url(self):
        seen=[]
        self.assertIn('not verified',browser_providers.launch('mozilla',lambda url: seen.append(url) or True))
        self.assertEqual(seen,['https://monitor.mozilla.org/'])
    def test_unknown(self):
        with self.assertRaises(ValueError): browser_providers.launch('unknown')
    def test_unavailable(self):
        self.assertIn('unavailable',browser_providers.launch('hibp',lambda url: False))
    def test_partial(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'out'
            result=run_audit.run(p,browser='fsecure',browser_opener=lambda url:True)
            self.assertIsNone(result['personal']['score'])
            self.assertIn('not verified',result['automation']['fsecure'])
            self.assertNotIn('demo@example.invalid',(p/'dashboard.html').read_text())
