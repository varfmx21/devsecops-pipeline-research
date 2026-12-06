import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
E = runpy.run_path(str(ROOT / 'scripts' / 'enrich-context.py'))
S = E['SELECT']


class EnrichmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (ROOT / 'artifacts/normalized-corpus/normalized-findings.json').read_bytes()
        cls.plan = json.loads((ROOT / 'examples/pilot-units.json').read_bytes())
        cls.selected = {c['case_id']: S['select_unit'](cls.raw, c['unit_id']) for c in cls.plan['cases']}
        cls.results = {k: E['enrich'](cls.raw, s, cls.plan, k, ROOT.parent) for k, s in cls.selected.items()}

    def test_actual_context_content_and_ranges(self):
        for case in self.plan['cases']:
            result = self.results[case['case_id']]
            self.assertEqual(len(result['context']['files']), len(case['files']))
            for f, spec in zip(result['context']['files'], case['files']):
                raw = (ROOT.parent / spec['path']).read_bytes()
                expected = raw.decode('utf-8') if spec['start_line'] is None else ''.join(raw.decode('utf-8').splitlines(keepends=True)[spec['start_line']-1:spec['end_line']])
                self.assertEqual(f['content'], expected)
                self.assertTrue(f['content'])

    def test_findings_conserved_and_scope(self):
        for case in self.plan['cases']:
            result = self.results[case['case_id']]
            selected = self.selected[case['case_id']]
            self.assertEqual(result['findings'], [r['finding'] for r in selected['findings']])
            self.assertEqual(result['source_refs'], [r['source_ref'] for r in selected['findings']])
            self.assertEqual(result['allowed_paths'], case['allowed_paths'])
            self.assertTrue(result['context']['functional_expectations'])

    def test_drafts_not_valid_llm_requests(self):
        schemas = [json.loads((ROOT / 'schemas' / f'{n}.schema.json').read_bytes()) for n in ('finding', 'remediation-request')]
        reg = Registry().with_resources((s['$id'], Resource.from_contents(s)) for s in schemas)
        val = Draft202012Validator(schemas[1], registry=reg)
        for r in self.results.values():
            self.assertIsNone(r['baseline_commit'])
            self.assertFalse(r['llm_ready'])
            self.assertEqual(r['context']['status'], 'incomplete')
            self.assertFalse(val.is_valid(r))
            self.assertTrue(r['blockers'])

    def test_selection_tampering_and_wrong_case(self):
        bad = copy.deepcopy(self.selected['sast-sqli'])
        bad['findings'].pop()
        with self.assertRaises(E['EnrichmentError']):
            E['enrich'](self.raw, bad, self.plan, 'sast-sqli', ROOT.parent)
        with self.assertRaises(E['EnrichmentError']):
            E['enrich'](self.raw, self.selected['sast-sqli'], self.plan, 'sca-flask', ROOT.parent)

    def test_unsafe_paths_and_symlink(self):
        spec = copy.deepcopy(self.plan['cases'][0]['files'][0])
        for name in ('../app.py', 'target-app/../app.py', '/etc/passwd', 'target-app/.env', 'target-app/C:foo', 'target-app\\app.py'):
            spec['path'] = name
            with self.assertRaises(E['EnrichmentError']):
                E['read_context_file'](ROOT.parent, spec)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'target-app'
            p.mkdir()
            try:
                (p / 'app.py').symlink_to(ROOT.parent / 'target-app/app.py')
            except OSError:
                return  # Windows may prohibit symlink creation without developer mode.
            spec['path'] = 'target-app/app.py'
            with self.assertRaises(E['EnrichmentError']):
                E['read_context_file'](tmp, spec)

    def test_changed_file_missing_file_and_invalid_range(self):
        spec = copy.deepcopy(self.plan['cases'][0]['files'][0])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'target-app'
            p.mkdir()
            with self.assertRaises(E['EnrichmentError']):
                E['read_context_file'](tmp, spec)
            (p / 'app.py').write_text('changed')
            with self.assertRaises(E['EnrichmentError']):
                E['read_context_file'](tmp, spec)
        spec['end_line'] = 9999
        with self.assertRaises(E['EnrichmentError']):
            E['read_context_file'](ROOT.parent, spec)

    def test_sast_location_coverage_and_allowed_path(self):
        plan = copy.deepcopy(self.plan)
        plan['cases'][0]['files'].pop()  # removes the affected function range
        with self.assertRaises(E['EnrichmentError']):
            E['enrich'](self.raw, self.selected['sast-sqli'], plan, 'sast-sqli', ROOT.parent)
        plan = copy.deepcopy(self.plan)
        plan['cases'][0]['allowed_paths'].append('target-app/unreviewed.py')
        with self.assertRaises(E['EnrichmentError']):
            E['enrich'](self.raw, self.selected['sast-sqli'], plan, 'sast-sqli', ROOT.parent)

    def test_determinism_no_invented_http(self):
        result = E['enrich'](self.raw, self.selected['dast-csp'], self.plan, 'dast-csp', ROOT.parent)
        self.assertEqual(result, self.results['dast-csp'])
        self.assertEqual(result['context']['http_evidence'], [])
        self.assertEqual(len(result['findings']), 5)


if __name__ == '__main__':
    unittest.main()
