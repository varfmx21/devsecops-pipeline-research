"""Component tests against the committed baseline and mutated copies."""
import copy
import hashlib
import importlib.util
import json
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / 'artifacts/baseline-corpus/sast/semgrep.sarif'
REPO = 'varfmx21/devsecops-pipeline-research'
ARTIFACT = '03-workshop/artifacts/baseline-corpus/sast/semgrep.sarif'
SPEC = importlib.util.spec_from_file_location('reducer_sast', ROOT / 'scripts/reducer-sast.py')
REDUCER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REDUCER)


def resolve(document, pointer):
    for key in pointer.split('/')[1:]:
        key = key.replace('~1', '/').replace('~0', '~')
        document = document[int(key)] if isinstance(document, list) else document[key]
    return document


class SastReducerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = BASELINE.read_bytes()
        cls.document = json.loads(cls.raw)
        cls.inventory, cls.stats = REDUCER.reduce_sarif(cls.raw, REPO, ARTIFACT)

    def reduce(self, document, **kwargs):
        return REDUCER.reduce_sarif(json.dumps(document).encode(), REPO, ARTIFACT, **kwargs)

    def test_baseline_counts_and_schema(self):
        REDUCER.validate_inventory(self.inventory)
        self.assertEqual(self.stats['raw_results'], 11)
        self.assertEqual(len(self.inventory['findings']), 11)
        self.assertEqual(len(self.inventory['remediation_units']), 9)
        self.assertEqual(self.stats['rules'], 334)
        self.assertEqual(self.stats['active_rules'], 11)

    def test_exact_source_pointer_conservation(self):
        expected = [f'/runs/{ri}/results/{si}/locations/{li}'
                    for ri, run in enumerate(self.document['runs'])
                    for si, result in enumerate(run['results'])
                    for li, _ in enumerate(result['locations'])]
        actual = [r['source_ref']['pointer'] for r in self.inventory['findings']]
        self.assertEqual(Counter(actual), Counter(expected))
        self.assertEqual(len(set(actual)), len(actual))

    def test_original_evidence_and_native_metadata(self):
        for entry in self.inventory['findings']:
            ref, f = entry['source_ref'], entry['finding']
            physical = resolve(self.document, ref['pointer'])['physicalLocation']
            result, rule = [resolve(self.document, p) for p in ref['related_pointers']]
            self.assertEqual(ref['report_id'], self.inventory['reports'][0]['report_id'])
            self.assertEqual(f['identifiers'][0]['value'], result['ruleId'])
            self.assertEqual(rule['id'], result['ruleId'])
            self.assertEqual(f['description'], result['message']['text'])
            self.assertEqual(f['severity']['value'], result.get('level', rule['defaultConfiguration']['level']))
            self.assertEqual(f['details']['file_path'], physical['artifactLocation']['uri'])
            region = physical['region']
            for source, target in [('startLine', 'start_line'), ('endLine', 'end_line'),
                                   ('startColumn', 'start_column'), ('endColumn', 'end_column')]:
                self.assertEqual(f['details'][target], region[source])
            self.assertTrue(f['details']['snippet'] == region['snippet']['text'], 'Snippet differs')
            tags = rule['properties']['tags']
            expected_cwe = {t.split(':')[0] for t in tags if re.match(r'^CWE-\d+:', t)}
            expected_owasp = {t[6:] for t in tags if t.startswith('OWASP-')}
            self.assertEqual({c['value'] for c in f['classifications'] if c['scheme']=='CWE'}, expected_cwe)
            self.assertEqual({c['value'] for c in f['classifications'] if c['scheme']=='OWASP'}, expected_owasp)
            self.assertEqual(set(f['reliability']['values']), {t.split()[0] for t in tags if t.endswith(' CONFIDENCE')})

    def test_groups_partition_original_findings(self):
        by_id = {e['finding']['finding_id']: e['finding'] for e in self.inventory['findings']}
        units = self.inventory['remediation_units']
        self.assertEqual(Counter(i for u in units for i in u['finding_ids']), Counter(by_id.keys()))
        multi = [u for u in units if len(u['finding_ids']) > 1]
        self.assertEqual(len(multi), 1)
        group = [by_id[i] for i in multi[0]['finding_ids']]
        self.assertEqual({f['identifiers'][0]['value'] for f in group}, REDUCER.SQL_RULES)
        self.assertEqual({f['details']['file_path'] for f in group}, {'target-app/app.py'})
        self.assertEqual({f['details']['start_line'] for f in group}, {51, 52})

    def test_no_cluster_keeps_same_findings(self):
        separate, _ = REDUCER.reduce_sarif(self.raw, REPO, ARTIFACT, clustering=False)
        self.assertEqual(separate['findings'], self.inventory['findings'])
        self.assertEqual(len(separate['remediation_units']), 11)

    def test_determinism(self):
        again, _ = REDUCER.reduce_sarif(self.raw, REPO, ARTIFACT)
        self.assertTrue(REDUCER.encode(again) == REDUCER.encode(self.inventory), 'Byte output differs')

    def test_report_hash_diagnostics_and_unknown_provenance(self):
        r = self.inventory['reports'][0]
        self.assertEqual(r['sha256'], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(r['completion'], 'completed')
        self.assertEqual(len(r['coverage_notes']), 2)
        self.assertIsNone(r['scan_commit'])
        self.assertIsNone(self.inventory['baseline_commit'])
        self.assertIsNone(r['workflow_run_id'])

    def test_duplicate_and_multi_location_preserved(self):
        d = copy.deepcopy(self.document)
        results = d['runs'][0]['results']
        results.append(copy.deepcopy(results[0]))
        results[0]['locations'].append(copy.deepcopy(results[0]['locations'][0]))
        inv, stats = self.reduce(d)
        self.assertEqual(stats['raw_results'], 12)
        self.assertEqual(len(inv['findings']), 13)
        self.assertEqual(len({e['finding']['finding_id'] for e in inv['findings']}), 13)

    def test_multiple_runs_not_cross_grouped(self):
        d = copy.deepcopy(self.document)
        d['runs'].append(copy.deepcopy(d['runs'][0]))
        inv, _ = self.reduce(d)
        self.assertEqual(len(inv['findings']), 22)
        self.assertEqual(len(inv['remediation_units']), 18)

    def test_missing_optional_values(self):
        d = copy.deepcopy(self.document)
        result = d['runs'][0]['results'][0]
        region = result['locations'][0]['physicalLocation']['region']
        del region['snippet']
        del region['startColumn']
        rule = next(r for r in d['runs'][0]['tool']['driver']['rules'] if r['id'] == result['ruleId'])
        rule['properties']['tags'] = []
        inv, _ = self.reduce(d)
        f = inv['findings'][0]['finding']
        self.assertIsNone(f['details']['snippet'])
        self.assertIsNone(f['details']['start_column'])
        self.assertEqual(f['reliability']['values'], [])

    def test_reject_failed_or_missing_completion(self):
        for value in (False, None):
            d = copy.deepcopy(self.document)
            inv = d['runs'][0]['invocations'][0]
            if value is None:
                del inv['executionSuccessful']
            else:
                inv['executionSuccessful'] = value
            with self.assertRaises(REDUCER.ReductionError):
                self.reduce(d)

    def test_reject_unresolved_rule(self):
        d = copy.deepcopy(self.document)
        d['runs'][0]['results'][0]['ruleId'] = 'missing-rule'
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(d)

    def test_reject_unsafe_paths(self):
        for uri in ('../outside.py', '/etc/passwd', 'file:///tmp/x', '%2e%2e/x'):
            d = copy.deepcopy(self.document)
            d['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri'] = uri
            with self.assertRaises(REDUCER.ReductionError):
                self.reduce(d)

    def test_cli_protects_existing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'existing.json'
            output.write_text('keep me')
            cmd = [sys.executable, str(ROOT / 'scripts/reducer-sast.py'), str(BASELINE), '--target-repo', REPO, '-o']
            for dest in (output, BASELINE):
                result = subprocess.run(cmd + [str(dest)], capture_output=True)
                self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_text(), 'keep me')
            self.assertTrue(BASELINE.read_bytes() == self.raw, 'Baseline bytes changed')

if __name__ == '__main__':
    unittest.main()
