import json
import sys
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'skills/digital-exposure-audit/scripts'))
import dashboard
class DashboardTests(unittest.TestCase):
    def setUp(self): self.data=json.loads((ROOT/'examples/synthetic-dashboard.json').read_text())
    def test_demo(self):
        result,page,actions=dashboard.render(self.data)
        self.assertEqual(result['backend']['score'],100)
        self.assertEqual(result['backend']['completed'],6)
        self.assertIn('<details>',page)
        self.assertIn('Revoke and rotate',actions)
    def test_unknown(self):
        self.data['backend']['checks']={k:'unchecked' for k in dashboard.CHECKS}
        self.assertIsNone(dashboard.render(self.data)[0]['backend']['score'])
    def test_reject_identifiers(self):
        self.data['backend']['checks']['email']='demo@example.invalid'
        with self.assertRaises(ValueError): dashboard.render(self.data)
    def test_ownership(self):
        self.data['backend']['owner_review']=False
        with self.assertRaises(ValueError): dashboard.render(self.data)
