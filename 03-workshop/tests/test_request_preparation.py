import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
B = runpy.run_path(str(ROOT / 'scripts/build-request.py'))
S = B['SAN']
E = B['ENRICH']
SELECT = B['SELECT']


class RequestPreparationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (ROOT / 'artifacts/normalized-corpus/normalized-findings.json').read_bytes()
        cls.plan = json.loads((ROOT / 'examples/pilot-units.json').read_bytes())
        cls.drafts = {}
        for case in cls.plan['cases']:
            selected = SELECT['select_unit'](cls.raw, case['unit_id'])
            cls.drafts[case['case_id']] = E['enrich'](cls.raw, selected, cls.plan, case['case_id'], ROOT.parent)
        cls.sanitized = {k: S['sanitize'](v) for k, v in cls.drafts.items()}

    def test_pilot_seed_password_redacted(self):
        draft = self.drafts['sast-sqli']
        data = draft['context']['files'][1]['content']
        match = S['RULES']['sql_seed_password'].search(data)
        self.assertIsNotNone(match)
        sanitized = self.sanitized['sast-sqli']
        self.assertEqual(sanitized['redaction_counts'], {'sql_seed_password': 1})
        self.assertNotIn(match.group(3), json.dumps(sanitized))
        self.assertIn('[REDACTED]', sanitized['payload']['context']['files'][1]['content'])
        self.assertEqual(draft['context']['files'][1]['content'], data)

    def test_synthetic_credentials_in_context_and_evidence(self):
        draft = copy.deepcopy(self.drafts['dast-csp'])
        draft['context']['files'][0]['content'] += '\napi_key = "fake-test-secret"\n'
        draft['findings'][0]['details']['evidence'] = 'Authorization: Bearer synthetic-auth\nCookie: session=synthetic-cookie\n'
        draft['context']['http_evidence'] = ['ghp_' + 'X' * 30]
        clean = S['sanitize'](draft)
        self.assertEqual(clean['redaction_counts'], {'http_header': 2, 'quoted_credential': 1, 'token': 1})
        encoded = json.dumps(clean)
        for value in ('fake-test-secret', 'synthetic-auth', 'synthetic-cookie', 'ghp_' + 'X' * 30):
            self.assertNotIn(value, encoded)

    def test_private_key_or_sensitive_scope_rejected(self):
        draft = copy.deepcopy(self.drafts['sast-sqli'])
        draft['context']['files'][0]['content'] = '-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----'
        with self.assertRaises(S['SanitizationError']):
            S['sanitize'](draft)
        draft = copy.deepcopy(self.drafts['sast-sqli'])
        draft['allowed_paths'] = ['target-app/ghp_' + 'X' * 30]
        with self.assertRaises(S['SanitizationError']):
            S['sanitize'](draft)

    def test_pilot_conservation_and_preview(self):
        for case, draft in self.drafts.items():
            with self.subTest(case=case):
                clean = self.sanitized[case]
                preview = B['build'](self.raw, clean, self.plan, ROOT.parent, preview=True)
                payload = preview['request']
                self.assertEqual(payload['findings'], draft['findings'])
                self.assertEqual(payload['allowed_paths'], draft['allowed_paths'])
                self.assertEqual(len(payload['context']['files']), len(draft['context']['files']))
                self.assertFalse(preview['llm_ready'])
                self.assertIsNone(payload['baseline_commit'])
                self.assertEqual(payload['context']['status'], 'incomplete')
                self.assertFalse(B['validator']().is_valid(preview))
                self.assertFalse(B['validator']().is_valid(payload))
                self.assertNotIn('source_refs', payload)
                self.assertNotIn('reports', payload)

    def test_real_baseline_blocks_even_with_review(self):
        for clean in self.sanitized.values():
            with self.assertRaisesRegex(B['RequestError'], 'Final request blocked'):
                B['build'](self.raw, clean, self.plan, ROOT.parent, reviewed=True)

    def test_tampering_rejected(self):
        clean = copy.deepcopy(self.sanitized['sast-sqli'])
        clean['payload']['context']['files'][0]['content'] = 'changed'
        with self.assertRaisesRegex(B['RequestError'], 'differs'):
            B['build'](self.raw, clean, self.plan, ROOT.parent, preview=True)

    def test_synthetic_verified_metadata_fixture_final_schema(self):
        # In-memory simulated metadata ONLY. Never write these values to corpus
        # or use them as evidence of actual scan completion.
        inventory = json.loads(self.raw)
        simulated_commit = '1' * 40
        inventory['baseline_commit'] = simulated_commit
        for report in inventory['reports']:
            report.update(scan_commit=simulated_commit, completion='completed', workflow_run_id='synthetic-fixture')
        raw = S['canonical'](inventory)
        plan = copy.deepcopy(self.plan)
        plan.update(inventory_sha256=hashlib.sha256(raw).hexdigest(), context_snapshot_commit=simulated_commit)
        for case in plan['cases']:
            with self.subTest(case=case['case_id']):
                selected = SELECT['select_unit'](raw, case['unit_id'])
                clean = S['sanitize'](E['enrich'](raw, selected, plan, case['case_id'], ROOT.parent))
                with self.assertRaisesRegex(B['RequestError'], 'Human review'):
                    B['build'](raw, clean, plan, ROOT.parent)
                request = B['build'](raw, clean, plan, ROOT.parent, reviewed=True)
                self.assertTrue(B['validator']().is_valid(request))
                self.assertEqual(request['context']['status'], 'complete_for_attempt')
                self.assertEqual(request['unit_id'], case['unit_id'])
                self.assertEqual(set(request), set(B['validator']().schema['required']))

    def test_determinism_and_no_overwrite(self):
        clean = self.sanitized['sca-flask']
        a = B['build'](self.raw, clean, self.plan, ROOT.parent, preview=True)
        b = B['build'](self.raw, clean, self.plan, ROOT.parent, preview=True)
        self.assertEqual(a, b)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'preview.json'
            S['write_new'](path, a, compact=True)
            before = path.read_bytes()
            with self.assertRaises(FileExistsError):
                S['write_new'](path, b, compact=True)
            self.assertEqual(before, path.read_bytes())


if __name__ == '__main__':
    unittest.main()
