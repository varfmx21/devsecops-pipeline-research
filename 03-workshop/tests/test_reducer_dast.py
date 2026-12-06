"""Component tests against the committed ZAP baseline and mutated copies."""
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
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / 'artifacts/baseline-corpus/dast/report_json.json'
REPO = 'varfmx21/devsecops-pipeline-research'
ARTIFACT = '03-workshop/artifacts/baseline-corpus/dast/report_json.json'
SPEC = importlib.util.spec_from_file_location('reducer_dast', ROOT / 'scripts/reducer-dast.py')
REDUCER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REDUCER)


def resolve(document, pointer):
    for key in pointer.split('/')[1:]:
        key = key.replace('~1', '/').replace('~0', '~')
        document = document[int(key)] if isinstance(document, list) else document[key]
    return document


def present(value):
    return value if value and value.strip() else None


class DastReducerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = BASELINE.read_bytes()
        cls.document = json.loads(cls.raw)
        cls.inventory, cls.stats = REDUCER.reduce_zap(cls.raw, REPO, ARTIFACT)

    def reduce(self, document, **kwargs):
        return REDUCER.reduce_zap(json.dumps(document).encode(), REPO, ARTIFACT, **kwargs)

    def small_report(self):
        document = copy.deepcopy(self.document)
        document['site'][0]['alerts'] = document['site'][0]['alerts'][:1]
        alert = document['site'][0]['alerts'][0]
        alert['instances'] = alert['instances'][:1]
        alert['count'] = '1'
        return document

    def test_baseline_counts_and_schema(self):
        REDUCER.validate_inventory(self.inventory, self.document)
        expected = {'sites': 1, 'raw_results': 24, 'alert_instances': 81,
                    'distinct_plugin_ids': 22, 'distinct_alert_refs': 24,
                    'systemic_alert_groups': 7, 'insight_records': 11,
                    'normalized_findings': 81, 'candidate_units': 24}
        for field, value in expected.items():
            self.assertEqual(self.stats[field], value, field)

    def test_exact_source_pointer_conservation(self):
        expected = [f'/site/{si}/alerts/{ai}/instances/{ii}'
                    for si, s in enumerate(self.document['site'])
                    for ai, a in enumerate(s['alerts']) for ii in range(len(a['instances']))]
        actual = [r['source_ref']['pointer'] for r in self.inventory['findings']]
        self.assertEqual(Counter(expected), Counter(actual))
        self.assertEqual(len({r['finding']['finding_id'] for r in self.inventory['findings']}), 81)
        for record in self.inventory['findings']:
            ref = record['source_ref']
            site, alert = [resolve(self.document, p) for p in ref['related_pointers']]
            self.assertIn(alert, site['alerts'])
            self.assertIn(resolve(self.document, ref['pointer']), alert['instances'])
            self.assertEqual(ref['report_id'], self.inventory['reports'][0]['report_id'])
        corrupted = copy.deepcopy(self.inventory)
        corrupted['findings'][0]['source_ref'] = corrupted['findings'][1]['source_ref']
        with self.assertRaises(REDUCER.ReductionError):
            REDUCER.validate_inventory(corrupted, self.document)

    def test_native_metadata_and_classifications(self):
        severity = Counter()
        for record in self.inventory['findings']:
            f, ref = record['finding'], record['source_ref']
            a = resolve(self.document, ref['related_pointers'][1])
            self.assertEqual(f['identifiers'], [{'kind': 'alert_ref', 'value': a['alertRef'], 'namespace': None},
                                               {'kind': 'plugin', 'value': a['pluginid'], 'namespace': None}])
            self.assertEqual(f['title'], a['alert'])
            self.assertEqual(f['description'], present(a['desc']))
            self.assertEqual(f['severity']['scale'], 'zap_risk')
            self.assertEqual(f['severity']['native_code'], a['riskcode'])
            self.assertEqual(f['reliability']['native_code'], a['confidence'])
            # Independently compare both labels against ZAP's original riskdesc.
            risk, confidence = a['riskdesc'].removesuffix(')').split(' (')
            self.assertEqual(f['severity']['value'], risk)
            self.assertEqual(f['reliability']['values'], [confidence])
            self.assertEqual(f['reliability']['kind'], 'zap_confidence')
            expected = [{'scheme': scheme, 'value': f'{scheme}-{int(a[key])}'}
                        for key, scheme in [('cweid', 'CWE'), ('wascid', 'WASC')] if int(a[key]) > 0]
            self.assertEqual(f['classifications'], expected)
            severity[risk] += 1
        self.assertEqual(severity, {'High': 14, 'Medium': 22, 'Low': 28, 'Informational': 17})

    def test_original_http_location_and_evidence(self):
        available = Counter()
        for record in self.inventory['findings']:
            f, ref = record['finding'], record['source_ref']
            d = f['details']
            i = resolve(self.document, ref['pointer'])
            site, a = [resolve(self.document, p) for p in ref['related_pointers']]
            uri = urlsplit(i['uri'])
            self.assertEqual(d['site'], site['@name'])
            self.assertEqual(d['route'], uri.path or '/')
            names = list(dict.fromkeys(k for k, _ in parse_qsl(uri.query, keep_blank_values=True) if k))
            self.assertEqual(d['query_parameter_names'], names)
            for key, raw_key in [('method','method'), ('parameter','param'), ('attack','attack'),
                                 ('evidence','evidence'), ('other_info','otherinfo')]:
                # Avoid printing evidence in failing tests.
                self.assertTrue(d[key] == present(i[raw_key]), f'{key} differs at {ref["pointer"]}')
                available[key] += d[key] is not None
            self.assertTrue(d['alert_other_info'] == present(a['otherinfo']))
            self.assertTrue(f['guidance'] == present(a['solution']))
        for k, n in [('attack',27), ('evidence',34), ('other_info',35), ('parameter',48)]:
            self.assertEqual(available[k], n)

    def test_systemic_and_instance_count(self):
        systemic = set()
        for record in self.inventory['findings']:
            f, ref = record['finding'], record['source_ref']
            a = resolve(self.document, ref['related_pointers'][1])
            self.assertIs(f['details']['systemic'], a['systemic'])
            self.assertEqual(f['details']['alert_instance_count'], int(a['count']))
            self.assertEqual(int(a['count']), len(a['instances']))
            if a['systemic']:
                systemic.add(ref['related_pointers'][1])
        self.assertEqual(len(systemic), 7)
        csp = [r for r in self.inventory['findings'] if r['finding']['identifiers'][0]['value'] == '10038-1']
        self.assertEqual(len(csp), 5)
        self.assertTrue(all(r['finding']['details']['systemic'] for r in csp))

    def test_group_membership_and_alert_variants(self):
        expected = defaultdict(set)
        for record in self.inventory['findings']:
            f = record['finding']
            expected[(f['details']['site'], f['identifiers'][0]['value'])].add(f['finding_id'])
        actual = [set(u['finding_ids']) for u in self.inventory['remediation_units']]
        self.assertEqual({frozenset(s) for s in actual}, {frozenset(s) for s in expected.values()})
        self.assertEqual(sum(map(len, actual)), 81)
        variants = [expected[('http://localhost:5000', ref)] for ref in ('90004-1','90004-2','90004-3')]
        self.assertEqual([len(x) for x in variants], [3,3,3])
        self.assertEqual(len(set.union(*variants)), 9)

    def test_grouping_disabled(self):
        output, stats = REDUCER.reduce_zap(self.raw, REPO, ARTIFACT, clustering=False)
        self.assertEqual(output['findings'], self.inventory['findings'])
        self.assertEqual(stats['candidate_units'], 81)
        self.assertTrue(all(u['grouping_basis'] == 'single_detection' and len(u['finding_ids']) == 1 for u in output['remediation_units']))

    def test_deterministic_output(self):
        output, stats = REDUCER.reduce_zap(self.raw, REPO, ARTIFACT)
        self.assertEqual(REDUCER.encode(output), REDUCER.encode(self.inventory))
        self.assertEqual(stats, self.stats)
        self.assertEqual(json.loads(REDUCER.encode(output, compact=True)), output)

    def test_report_hash_diagnostics_and_provenance(self):
        report = self.inventory['reports'][0]
        self.assertEqual(report['sha256'], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(report['tool_version'], '2.17.0')
        self.assertEqual(report['diagnostics_ref'], ARTIFACT + '#/insights')
        self.assertEqual(len(resolve(self.document, report['diagnostics_ref'].split('#')[1])), 11)
        self.assertEqual(report['target_identity'], self.document['site'][0]['@name'])
        self.assertEqual(report['raw_result_count'], 24)
        self.assertEqual(report['active_detection_count'], 81)
        self.assertIsNone(report['scan_commit'])
        self.assertIsNone(report['workflow_run_id'])
        self.assertEqual(report['completion'], 'unknown')
        self.assertEqual(report['ignored_count'], 0)
        self.assertIsNone(report['ignored_pointer'])
        self.assertIsNone(self.inventory['baseline_commit'])
        self.assertEqual(BASELINE.read_bytes(), self.raw)

    def test_duplicate_instances_and_multiple_sites(self):
        doc = self.small_report()
        a = doc['site'][0]['alerts'][0]
        a['instances'].append(copy.deepcopy(a['instances'][0]))
        a['count'] = '2'
        second = copy.deepcopy(doc['site'][0])
        second['@name'], second['@host'] = 'http://example.test:5000', 'example.test'
        for i in second['alerts'][0]['instances']:
            i['uri'] = i['uri'].replace('localhost', 'example.test', 1)
        doc['site'].append(second)
        inv, stats = self.reduce(doc)
        self.assertEqual(stats['normalized_findings'], 4)
        self.assertEqual(stats['candidate_units'], 2)
        self.assertEqual(len({r['finding']['finding_id'] for r in inv['findings']}), 4)
        self.assertIsNone(inv['reports'][0]['target_identity'])

    def test_missing_optional_information_and_query_names(self):
        doc = self.small_report()
        a = doc['site'][0]['alerts'][0]
        for key in ('desc','solution','otherinfo','cweid','wascid','riskcode','confidence'):
            a.pop(key, None)
        i = a['instances'][0]
        for key in ('method','param','attack','evidence','otherinfo'):
            i.pop(key, None)
        i['uri'] = 'http://localhost:5000/?x=synthetic-value&x=second&encoded%20name=&flag#fragment'
        inv, _ = self.reduce(doc)
        f = inv['findings'][0]['finding']
        self.assertIsNone(f['description'])
        self.assertIsNone(f['guidance'])
        self.assertIsNone(f['severity']['value'])
        self.assertEqual(f['reliability']['values'], [])
        self.assertEqual(f['classifications'], [])
        self.assertEqual(f['details']['query_parameter_names'], ['x','encoded name','flag'])
        self.assertEqual(f['details']['route'], '/')
        self.assertNotIn('synthetic-value', json.dumps(f))
        self.assertIsNone(f['details']['evidence'])
        doc['site'][0]['alerts'] = []
        inv, stats = self.reduce(doc)
        self.assertEqual(stats['normalized_findings'], 0)
        self.assertEqual(inv['remediation_units'], [])

    def test_execution_status_and_unsupported_sequences(self):
        doc = self.small_report()
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(doc, scan_completion='failed')
        inv, _ = self.reduce(doc, scan_completion='completed', scan_commit='a'*40, workflow_run_id='123')
        self.assertEqual(inv['reports'][0]['completion'], 'completed')
        self.assertEqual(inv['baseline_commit'], 'a'*40)
        self.assertEqual(inv['reports'][0]['workflow_run_id'], '123')
        doc['sequences'] = [{}]
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(doc)

    def test_malformed_report_rejection(self):
        for key, value in [('count','999'), ('systemic','true'), ('riskcode','9'), ('alertRef',''), ('confidence','9')]:
            with self.subTest(field=key):
                doc = self.small_report()
                doc['site'][0]['alerts'][0][key] = value
                with self.assertRaises(REDUCER.ReductionError):
                    self.reduce(doc)
        for uri in ('file:///tmp/test', 'http://example.test:5000/', 'http://user:pass@localhost:5000/'):
            doc = self.small_report()
            doc['site'][0]['alerts'][0]['instances'][0]['uri'] = uri
            with self.assertRaises(REDUCER.ReductionError):
                self.reduce(doc)
        doc = self.small_report()
        doc['@programName'] = 'Other scanner'
        with self.assertRaises(REDUCER.ReductionError):
            self.reduce(doc)

    def test_protection_against_overwriting(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'report.json'
            source.write_bytes(json.dumps(self.small_report()).encode())
            original = source.read_bytes()
            target = Path(tmp) / 'inventory.json'
            command = [sys.executable, str(ROOT / 'scripts/reducer-dast.py'), str(source), '--target-repo', REPO, '-o']
            first = subprocess.run(command + [str(target)], capture_output=True)
            self.assertEqual(first.returncode, 0, first.stderr.decode())
            output = target.read_bytes()
            self.assertNotEqual(subprocess.run(command + [str(target)], capture_output=True).returncode, 0)
            self.assertEqual(target.read_bytes(), output)
            self.assertNotEqual(subprocess.run(command + [str(source)], capture_output=True).returncode, 0)
            self.assertEqual(source.read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
