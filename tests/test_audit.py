import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/digital-exposure-audit/scripts"
def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

pw = load("password_check")
report = load("report")

class PasswordTests(unittest.TestCase):
    def test_prefix_only(self):
        value = "fictional-test-string-not-a-secret"
        digest = hashlib.sha1(value.encode()).hexdigest().upper()
        def fetch(prefix):
            self.assertEqual(prefix, digest[:5])
            self.assertEqual(len(prefix), 5)
            return digest[5:] + ":72\r\n" + "0"*35 + ":0\r\n"
        self.assertEqual(pw.check(value, fetch), 72)
    def test_not_found(self):
        self.assertEqual(pw.match_suffix("A"*35, "B"*35+":4"), 0)
    def test_padding(self):
        self.assertEqual(pw.match_suffix("A"*35, "A"*35+":0"), 0)
    def test_malformed(self):
        with self.assertRaises(ValueError):
            pw.match_suffix("A"*35, "bad")
    def test_empty(self):
        with self.assertRaises(ValueError):
            pw.match_suffix("A"*35, "")
    def test_duplicate(self):
        with self.assertRaises(ValueError):
            pw.match_suffix("A"*35, "A"*35+":1\n"+"A"*35+":2")

class ReportTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((ROOT/"examples/synthetic-audit.json").read_text())
    def test_cap_and_coverage(self):
        score, band, _, unknown = report.assess(self.data)
        self.assertEqual((score, band), (100, "urgent"))
        self.assertEqual(unknown, ["public_sensitive_exposed"])
    def test_unknown(self):
        d = {k: None for k in report.FIELDS}
        d.update(self_audit=True, password="unchecked")
        self.assertIsNone(report.assess(d)[0])
        self.assertIn("not assessed", report.render(d))
    def test_no_identifiers(self):
        self.data["email"] = "fictional@example.invalid"
        with self.assertRaises(ValueError):
            report.render(self.data)
    def test_requires_ownership_attestation(self):
        self.data["self_audit"] = False
        with self.assertRaises(ValueError):
            report.assess(self.data)
    def test_bad_count(self):
        self.data["email_breaches"] = True
        with self.assertRaises(ValueError):
            report.assess(self.data)
    def test_inconsistent(self):
        self.data["email_breaches"] = 0
        with self.assertRaises(ValueError):
            report.assess(self.data)
    def test_severity_and_links(self):
        text = report.render(self.data)
        self.assertIn("Replace immediately", text)
        self.assertIn("https://haveibeenpwned.com/Passwords", text)
        self.assertIn("Partial assessment", text)

if __name__ == "__main__":
    unittest.main()
