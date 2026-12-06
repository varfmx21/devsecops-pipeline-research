import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
P = runpy.run_path(str(ROOT / 'scripts/pilot-v1.py'))
A = P['agent']


class HistoricalPilotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.payload, cls.originals = P['prepare'](ROOT.parent, 'sast-sqli')
        cls.approved = A.digest(cls.payload)
        # Deterministic test fixture, NOT model-generated evidence.
        old = '    cursor.execute(query)\n'
        cls.candidate = {'status': 'candidate', 'rationale': 'Test fixture only.', 'edits': [
            {'path': 'target-app/app.py', 'old_text': old,
             'new_text': '    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))\n'}]}

    def response(self, candidate):
        return {'model': A.MODEL, 'id': 'mock-only', 'choices': [{'finish_reason': 'stop',
                'message': {'content': json.dumps(candidate)}}],
                'usage': {'prompt_tokens': 100, 'completion_tokens': 50, 'total_tokens': 150}}

    def test_historical_identity_and_selection(self):
        self.assertIsNone(self.payload['baseline_commit'])
        self.assertEqual(self.payload['experiment']['scan_provenance'], 'unverified')
        self.assertEqual(len(self.payload['findings']), 3)
        self.assertEqual(set(self.originals), {'target-app/app.py'})
        self.assertEqual(len(self.payload['experiment']['patch_base_commit']), 40)
        self.assertIn('[REDACTED]', A.canonical(self.payload).decode())

    def test_wrong_approval_blocks_api(self):
        call = Mock()
        with self.assertRaises(P['PilotError']):
            P['generate'](self.payload, self.originals, 'wrong', 'mock-key', call=call)
        call.assert_not_called()

    def test_generate_and_verify_bundle(self):
        call = Mock(return_value=self.response(self.candidate))
        meta, candidate, diff = P['generate'](self.payload, self.originals, self.approved, 'mock-key', call=call)
        call.assert_called_once()
        self.assertEqual(meta['status'], 'patch_prepared')
        self.assertIsNone(meta['fix_rate'])
        self.assertEqual(meta['security_rescan'], 'not_run')
        self.assertEqual(meta['changed_paths'], ['target-app/app.py'])
        with tempfile.TemporaryDirectory() as d:
            bundle = Path(d)
            A.save(bundle / 'run-metadata.json', meta)
            A.save(bundle / 'candidate.json', candidate)
            (bundle / 'candidate.patch').write_bytes(diff)
            self.assertEqual(P['verify_bundle'](self.payload, self.originals, self.approved, bundle)[0], diff)
            (bundle / 'candidate.patch').write_bytes(diff + b'altered')
            with self.assertRaises(P['PilotError']):
                P['verify_bundle'](self.payload, self.originals, self.approved, bundle)

    def test_needs_review_no_patch(self):
        result = {'status': 'needs_review', 'rationale': 'Insufficient evidence.', 'edits': []}
        meta, _, diff = P['generate'](self.payload, self.originals, self.approved, 'mock-key',
                                     call=Mock(return_value=self.response(result)))
        self.assertEqual(meta['status'], 'needs_review')
        self.assertIsNone(diff)

    def test_unauthorized_path_blocked(self):
        bad = {'status': 'candidate', 'rationale': 'Test.', 'edits': [
            {'path': '.github/workflows/01-baseline-corpus.yml', 'old_text': 'old', 'new_text': 'new'}]}
        meta, _, diff = P['generate'](self.payload, self.originals, self.approved, 'mock-key',
                                     call=Mock(return_value=self.response(bad)))
        self.assertEqual(meta['status'], 'failed_or_blocked')
        self.assertIsNone(diff)


if __name__ == '__main__':
    unittest.main()
