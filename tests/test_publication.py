import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from datetime import datetime,timezone
spec=importlib.util.spec_from_file_location('publication',Path(__file__).resolve().parents[1]/'scripts/prepare_publication.py')
pub=importlib.util.module_from_spec(spec);spec.loader.exec_module(pub)

class PublicationTests(unittest.TestCase):
    def make_root(self,d):
        root=Path(d)
        for name in pub.FILES:
            p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('synthetic')
        (root/'docs').mkdir();(root/'private').mkdir();(root/'private/secret.json').write_text('never export')
        data={'tested_at':datetime.now(timezone.utc).isoformat(),'checks':{k:'passed' for k in pub.REQUIRED}}
        data['source_sha256']=pub.fingerprint(root)
        (root/'docs/live-validation.json').write_text(json.dumps(data))
        return root
    def test_private_excluded(self):
        with tempfile.TemporaryDirectory() as d:
            root=self.make_root(d);self.assertTrue(pub.gate(root))
            self.assertFalse(any('private' in p.relative_to(root).parts for p in pub.sources(root)))
    def test_change_blocks_export(self):
        with tempfile.TemporaryDirectory() as d:
            root=self.make_root(d);(root/'README.md').write_text('changed')
            with self.assertRaises(ValueError): pub.gate(root)
    def test_missing_live_test_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            root=self.make_root(d);p=root/'docs/live-validation.json';v=json.loads(p.read_text());v['checks']['hibp_positive']='untested';p.write_text(json.dumps(v))
            with self.assertRaises(ValueError): pub.gate(root)

if __name__=='__main__': unittest.main()
