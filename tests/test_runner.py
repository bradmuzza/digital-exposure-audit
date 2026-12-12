import sys, pathlib, tempfile, unittest, json
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'skills/digital-exposure-audit/scripts'))
import run_audit
class RunnerTests(unittest.TestCase):
    def test_no_key_required(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'out'; result=run_audit.run(p)
            self.assertIsNone(result['personal']['score']); self.assertIn('Not assessed',result['automation']['email_breaches'])
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); f=p/'inventory.json'; f.write_text('{"confirmed_accounts":4,"unused_accounts":2}')
            self.assertIn('4 confirmed accounts',run_audit.run(p/'out',inventory_path=f)['automation']['account_inventory'])
    def test_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'i'; p.write_text('{"confirmed_accounts":1,"unused_accounts":2}')
            with self.assertRaises(ValueError): run_audit.inventory(p)
    def test_reject_identifiers(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'i'; p.write_text('{"email":"demo@example.invalid","confirmed_accounts":1,"unused_accounts":0}')
            with self.assertRaises(ValueError): run_audit.inventory(p)
if __name__=='__main__': unittest.main()
