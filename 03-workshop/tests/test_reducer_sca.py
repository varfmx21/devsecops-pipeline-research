"""Component tests against the committed Grype baseline and mutated copies."""
import copy
import hashlib
import importlib.util
import json
from collections import Counter, defaultdict
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / 'artifacts/baseline-corpus/sca/grype.json'
REPO = 'varfmx21/devsecops-pipeline-research'
ARTIFACT = '03-workshop/artifacts/baseline-corpus/sca/grype.json'
SPEC = importlib.util.spec_from_file_location('reducer_sca', ROOT / 'scripts/reducer-sca.py')
REDUCER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REDUCER)


def resolve(document, pointer):
    for key in pointer.split('/')[1:]:
        key = key.replace('~1', '/').replace('~0', '~')
        document = document[int(key)] if isinstance(document, list) else document[key]
    return document


class ScaReducerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = BASELINE.read_bytes()
        cls.document = json.loads(cls.raw)
        cls.inventory, cls.stats = REDUCER.reduce_grype(cls.raw, REPO, ARTIFACT)

    def reduce(self, document, **kwargs):
        return REDUCER.reduce_grype(json.dumps(document).encode(), REPO, ARTIFACT, **kwargs)

    def small_report(self):
        document = copy.deepcopy(self.document)
        document['matches'] = document['matches'][:1]
        document['ignoredMatches'] = []
        return document

    def test_baseline_counts_and_schema(self):
        REDUCER.validate_inventory(self.inventory)
        self.assertEqual(self.stats['raw_results'], 392)
        self.assertEqual(self.stats['ignored_matches'], 218)
        self.assertEqual(self.stats['total_reported_matches'], 610)
        self.assertEqual(self.stats['distinct_advisories'], 193)
        self.assertEqual(self.stats['distinct_artifacts'], 38)
        self.assertEqual(self.stats['match_detail_records'], 444)
        self.assertEqual(len(self.inventory['findings']), 392)
        self.assertEqual(len(self.inventory['remediation_units']), 38)

    def test_exact_source_pointer_conservation(self):
        expected = [f'/matches/{i}' for i in range(len(self.document['matches']))]
        actual = [r['source_ref']['pointer'] for r in self.inventory['findings']]
        self.assertEqual(Counter(expected), Counter(actual))
        self.assertEqual(len({r['finding']['finding_id'] for r in self.inventory['findings']}), len(expected))
        for r in self.inventory['findings']:
            ref = r['source_ref']
            match = resolve(self.document, ref['pointer'])
            for key, pointer in zip(('vulnerability', 'artifact', 'matchDetails', 'relatedVulnerabilities'), ref['related_pointers']):
                self.assertEqual(resolve(self.document, pointer), match[key])
            self.assertEqual(ref['report_id'], self.inventory['reports'][0]['report_id'])
            self.assertEqual(len(ref['related_pointers']), 4)

    def test_native_metadata_and_classifications(self):
        expected_severity = Counter()
        for r in self.inventory['findings']:
            f = r['finding']
            m = resolve(self.document, r['source_ref']['pointer'])
            v = m['vulnerability']
            self.assertEqual(f['identifiers'][0]['value'], v['id'])
            self.assertEqual(f['identifiers'][0]['namespace'], v['namespace'])
            self.assertEqual(f['description'], v['description'])
            self.assertEqual(f['severity']['scale'], 'grype_severity')
            self.assertEqual(f['severity']['value'], v['severity'])
            self.assertEqual(set(f['reliability']['values']), {d['type'] for d in m['matchDetails']})
            self.assertEqual({(c['scheme'], c['value']) for c in f['classifications']},
                             {('CWE', c['cwe']) for c in v.get('cwes') or []})
            self.assertEqual({(i['value'], i['namespace']) for i in f['details']['related_identifiers']},
                             {(i['id'], i['namespace']) for i in m['relatedVulnerabilities']})
            expected_severity[v['severity']] += 1
        self.assertEqual(expected_severity, Counter({'Critical': 24, 'High': 166, 'Medium': 154, 'Low': 37, 'Negligible': 11}))

    def test_original_package_and_fix_evidence(self):
        for r in self.inventory['findings']:
            m = resolve(self.document, r['source_ref']['pointer'])
            d = r['finding']['details']
            artifact = m['artifact']
            for k, original in [('artifact_id','id'), ('name','name'), ('version','version'), ('type','type'), ('purl','purl')]:
                self.assertEqual(d['artifact'][k], artifact[original])
            self.assertEqual(d['artifact']['locations'], [{'path': l['path'], 'layer_id': l.get('layerID') or None} for l in artifact['locations']])
            self.assertEqual(d['artifact']['upstreams'], [{'name': u['name'], 'version': u.get('version') or None} for u in artifact['upstreams']])
            self.assertEqual(d['distro'], {'name': self.document['distro']['name'], 'version': self.document['distro']['version']})
            self.assertEqual(d['fix']['state'], m['vulnerability']['fix']['state'])
            self.assertEqual(set(d['fix']['versions']), set(m['vulnerability']['fix']['versions']))
            self.assertEqual(d['fix']['state'], 'fixed')

    def test_match_details_conservation(self):
        count = 0
        for r in self.inventory['findings']:
            source = resolve(self.document, r['source_ref']['pointer'])['matchDetails']
            reduced = r['finding']['details']['match_details']
            self.assertEqual(len(source), len(reduced))
            for a, b in zip(source, reduced):
                self.assertEqual(b['type'], a['type'])
                self.assertEqual(b['matcher'], a.get('matcher') or None)
                self.assertEqual(b['namespace'], a['searchedBy'].get('namespace') or None)
                p = a['searchedBy'].get('package')
                self.assertEqual(b['searched_package'], {'name': p['name'], 'version': p.get('version') or None} if p else None)
                self.assertEqual(b['searched_cpes'], a['searchedBy'].get('cpes') or [])
                self.assertEqual(b['found_vulnerability_id'], a['found'].get('vulnerabilityID') or None)
                self.assertEqual(b['version_constraint'], a['found'].get('versionConstraint') or None)
                self.assertEqual(b['suggested_version'], a['fix'].get('suggestedVersion') or None)
                count += 1
        self.assertEqual(count, 444)

    def test_group_membership_and_distinct_installations(self):
        expected = defaultdict(set)
        for r in self.inventory['findings']:
            f = r['finding']
            expected[f['details']['artifact']['artifact_id']].add(f['finding_id'])
        actual = {frozenset(u['finding_ids']) for u in self.inventory['remediation_units']}
        self.assertEqual(actual, {frozenset(v) for v in expected.values()})
        self.assertEqual(len(actual), 38)
        wheel = [r['finding'] for r in self.inventory['findings'] if r['finding']['details']['artifact']['name'] == 'wheel']
        self.assertEqual(len({f['details']['artifact']['artifact_id'] for f in wheel}), 2)
        ids = {f['finding_id'] for f in wheel}
        self.assertEqual(sum(bool(ids.intersection(u['finding_ids'])) for u in self.inventory['remediation_units']), 2)

    def test_grouping_disabled(self):
        inventory, _ = REDUCER.reduce_grype(self.raw, REPO, ARTIFACT, clustering=False)
        self.assertEqual(inventory['findings'], self.inventory['findings'])
        self.assertEqual(len(inventory['remediation_units']), 392)
        self.assertTrue(all(u['grouping_basis'] == 'single_detection' and len(u['finding_ids']) == 1 for u in inventory['remediation_units']))

    def test_deterministic_output(self):
        inventory, stats = REDUCER.reduce_grype(self.raw, REPO, ARTIFACT)
        self.assertEqual(REDUCER.encode(inventory), REDUCER.encode(self.inventory))
        self.assertEqual(stats, self.stats)
        self.assertEqual(json.loads(REDUCER.encode(inventory, True)), inventory)

    def test_report_hash_metadata_and_filtered_audit(self):
        report = self.inventory['reports'][0]
        self.assertEqual(report['sha256'], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(report['tool_version'], self.document['descriptor']['version'])
        self.assertEqual(report['target_identity'], self.document['source']['target']['manifestDigest'])
        for key in ('config_ref', 'database_ref'):
            path, pointer = report[key].split('#', 1)
            self.assertEqual(path, ARTIFACT)
            self.assertEqual(resolve(self.document, pointer), self.document['descriptor']['configuration' if key == 'config_ref' else 'db'])
        ignored = resolve(self.document, report['ignored_pointer'])
        self.assertEqual(len(ignored), 218)
        self.assertTrue(all(m['appliedIgnoreRules'] for m in ignored))
        reasons = Counter(r['fix-state'] for m in ignored for r in m['appliedIgnoreRules'])
        self.assertEqual(reasons, Counter({'wont-fix': 164, 'not-fixed': 53, 'unknown': 1}))
        self.assertTrue(all(r['source_ref']['pointer'].startswith('/matches/') for r in self.inventory['findings']))
        self.assertEqual(BASELINE.read_bytes(), self.raw)

    def test_duplicate_matches_and_distinct_suggested_version(self):
        doc = self.small_report()
        doc['matches'].append(copy.deepcopy(doc['matches'][0]))
        doc['matches'][1]['matchDetails'][0]['fix']['suggestedVersion'] = 'synthetic-other-version'
        inv, _ = self.reduce(doc)
        self.assertEqual(len(inv['findings']), 2)
        self.assertEqual(len(inv['remediation_units']), 1)
        self.assertNotEqual(inv['findings'][0]['finding']['finding_id'], inv['findings'][1]['finding']['finding_id'])
        self.assertEqual(inv['findings'][1]['finding']['details']['match_details'][0]['suggested_version'], 'synthetic-other-version')
        self.assertNotIn('synthetic-other-version', inv['findings'][1]['finding']['details']['fix']['versions'])

    def test_missing_optional_information_and_empty_scan(self):
        doc = self.small_report()
        v = doc['matches'][0]['vulnerability']
        for k in ('cwes', 'description', 'severity', 'fix'):
            v.pop(k, None)
        doc['matches'][0].pop('relatedVulnerabilities')
        inv, _ = self.reduce(doc)
        f = inv['findings'][0]['finding']
        self.assertEqual(f['classifications'], [])
        self.assertIsNone(f['description'])
        self.assertIsNone(f['severity']['value'])
        self.assertEqual(f['details']['fix'], {'state': None, 'versions': []})
        self.assertEqual(f['details']['related_identifiers'], [])
        doc['matches'] = []
        inv, _ = self.reduce(doc)
        self.assertEqual(inv['findings'], [])
        self.assertEqual(inv['remediation_units'], [])

    def test_execution_status_and_invalid_database(self):
        self.assertEqual(self.inventory['reports'][0]['completion'], 'unknown')
        self.assertIsNone(self.inventory['baseline_commit'])
        self.assertIsNone(self.inventory['reports'][0]['workflow_run_id'])
        doc = self.small_report()
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(doc, scan_completion='failed')
        inv, _ = self.reduce(doc, scan_completion='completed', scan_commit='a'*40, workflow_run_id='123')
        self.assertEqual(inv['reports'][0]['completion'], 'completed')
        self.assertEqual(inv['baseline_commit'], 'a'*40)
        self.assertEqual(inv['reports'][0]['workflow_run_id'], '123')
        doc['descriptor']['db']['status']['valid'] = False
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(doc)

    def test_malformed_report_rejected(self):
        for key in ('matches', 'ignoredMatches', 'descriptor'):
            doc = self.small_report()
            del doc[key]
            with self.subTest(key=key), self.assertRaises(REDUCER.ReductionError):
                self.reduce(doc)
        doc = self.small_report()
        doc['descriptor']['name'] = 'not-grype'
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(doc)
        doc = self.small_report()
        doc['matches'][0]['matchDetails'] = []
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(doc)
        doc = self.small_report()
        doc['ignoredMatches'] = [{}]
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(doc)
        doc = self.small_report()
        doc['matches'].append(copy.deepcopy(doc['matches'][0]))
        doc['matches'][1]['artifact']['version'] = 'conflicting-version'
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(doc)

    def test_protection_against_file_overwriting(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'report.json'
            target.write_bytes(json.dumps(self.small_report()).encode())
            original = target.read_bytes()
            out = Path(td) / 'output.json'
            command = [sys.executable, str(ROOT / 'scripts/reducer-sca.py'), str(target), '--target-repo', REPO, '-o']
            result = subprocess.run(command + [str(target)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(target.read_bytes(), original)
            result = subprocess.run(command + [str(out)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            previous = out.read_bytes()
            result = subprocess.run(command + [str(out)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(out.read_bytes(), previous)


if __name__ == '__main__':
    unittest.main()
