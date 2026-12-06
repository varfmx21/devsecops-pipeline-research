"""Component tests for the common inventory using the committed corpus."""
import copy
import hashlib
import importlib.util
import json
from collections import Counter
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
SCRIPT = ROOT / 'scripts/combine-inventories.py'
spec = importlib.util.spec_from_file_location('combine_inventories', SCRIPT)
combiner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(combiner)
PATHS = [ROOT / f'artifacts/normalized-corpus/{s}-inventory.json' for s in ('sast', 'sca', 'dast')]


class InventoryCombinationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.originals = [json.loads(p.read_bytes()) for p in PATHS]
        cls.result, cls.stats = combiner.combine_inventories(cls.originals, REPO)

    def setUp(self):
        self.inputs = copy.deepcopy(self.originals)

    def reject(self):
        with self.assertRaises(combiner.CombinationError):
            combiner.combine_inventories(self.inputs, REPO)

    def test_baseline_counts_and_schema(self):
        self.assertTrue(combiner.validator().is_valid(self.result))
        self.assertEqual((len(self.result['reports']), len(self.result['findings']),
                          len(self.result['remediation_units'])), (3, 484, 71))
        self.assertEqual(Counter(r['finding']['scanner_type'] for r in self.result['findings']),
                         {'SAST': 11, 'SCA': 392, 'DAST': 81})

    def test_exact_record_conservation(self):
        for key in ('reports', 'findings', 'remediation_units'):
            self.assertEqual(self.result[key], [r for inv in self.inputs for r in inv[key]])
        self.assertEqual(self.inputs, self.originals)

    def test_group_partition(self):
        rows = {r['finding']['finding_id']: r for r in self.result['findings']}
        members = Counter(fid for u in self.result['remediation_units'] for fid in u['finding_ids'])
        self.assertEqual(members, Counter(rows.keys()))
        self.assertEqual(Counter(u['scanner_type'] for u in self.result['remediation_units']),
                         {'SAST': 9, 'SCA': 38, 'DAST': 24})
        for u in self.result['remediation_units']:
            self.assertEqual({rows[f]['finding']['scanner_type'] for f in u['finding_ids']}, {u['scanner_type']})

    def test_raw_report_hashes_and_pointers(self):
        reports = {r['report_id']: r for r in self.result['reports']}
        docs = {}
        for rid, report in reports.items():
            raw = (REPO / report['artifact_path']).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), report['sha256'])
            docs[rid] = json.loads(raw)
        seen = set()
        for row in self.result['findings']:
            ref = row['source_ref']
            d = docs[ref['report_id']]
            for p in [ref['pointer'], *ref['related_pointers']]:
                self.assertIsNotNone(combiner.resolve_pointer(d, p))
            seen.add((ref['report_id'], ref['pointer']))
        self.assertEqual(len(seen), 484)

    def test_ignored_matches_and_audit(self):
        r = self.result['reports'][1]
        d = json.loads((REPO / r['artifact_path']).read_bytes())
        ignored = combiner.resolve_pointer(d, r['ignored_pointer'])
        self.assertEqual(len(ignored), 218)
        self.assertEqual(r['ignored_count'], 218)
        self.assertTrue(all(x['appliedIgnoreRules'] for x in ignored))
        self.assertFalse(any(row['source_ref']['pointer'].startswith('/ignoredMatches') for row in self.result['findings']))

    def test_determinism_input_order_and_compact(self):
        again, _ = combiner.combine_inventories(list(reversed(self.inputs)), REPO)
        self.assertEqual(combiner.encode(again), combiner.encode(self.result))
        self.assertEqual(json.loads(combiner.encode(again, True)), self.result)

    def test_duplicate_or_missing_scanner(self):
        self.inputs[1] = self.inputs[0]
        self.reject()
        self.inputs.pop()
        self.reject()

    def test_repository_and_baseline_conflicts(self):
        self.inputs[1]['repository'] = 'another/repository'
        self.reject()
        self.inputs = copy.deepcopy(self.originals)
        self.inputs[0]['baseline_commit'] = 'a' * 40
        self.inputs[1]['reports'][0]['scan_commit'] = 'b' * 40
        self.reject()

    def test_unknown_provenance_and_strict_mode(self):
        self.assertIsNone(self.result['baseline_commit'])
        self.assertEqual(self.stats['scan_completion'], {'SAST': 'completed', 'SCA': 'unknown', 'DAST': 'unknown'})
        with self.assertRaises(combiner.CombinationError):
            combiner.combine_inventories(self.inputs, REPO, require_verified_baseline=True)
        self.inputs[0]['baseline_commit'] = 'a' * 40
        self.inputs[0]['reports'][0]['scan_commit'] = 'a' * 40
        combined, _ = combiner.combine_inventories(self.inputs, REPO)
        self.assertIsNone(combined['baseline_commit'])

    def test_failed_scan_rejected(self):
        self.inputs[1]['reports'][0]['completion'] = 'failed'
        self.reject()

    def test_duplicate_finding_and_invalid_membership(self):
        self.inputs[0]['findings'][1]['finding']['finding_id'] = self.inputs[0]['findings'][0]['finding']['finding_id']
        self.reject()
        self.inputs = copy.deepcopy(self.originals)
        self.inputs[0]['remediation_units'][0]['finding_ids'][0] = 'missing-id'
        self.reject()

    def test_invalid_source_and_raw_hash(self):
        self.inputs[0]['findings'][0]['source_ref']['pointer'] = '/runs/0'
        self.reject()
        self.inputs = copy.deepcopy(self.originals)
        self.inputs[0]['reports'][0]['sha256'] = '0' * 64
        self.reject()
        self.inputs = copy.deepcopy(self.originals)
        self.inputs[0]['findings'][0]['source_ref']['related_pointers'] = ['/does-not-exist']
        self.reject()

    def test_bad_count_and_missing_record(self):
        self.inputs[0]['reports'][0]['active_detection_count'] += 1
        self.reject()
        self.inputs = copy.deepcopy(self.originals)
        self.inputs[1]['reports'][0]['ignored_count'] -= 1
        self.reject()
        self.inputs = copy.deepcopy(self.originals)
        # Remove one single-detection unit and its finding, adjusting claimed counts.
        unit = next(u for u in self.inputs[0]['remediation_units'] if len(u['finding_ids']) == 1)
        self.inputs[0]['remediation_units'].remove(unit)
        self.inputs[0]['findings'] = [r for r in self.inputs[0]['findings'] if r['finding']['finding_id'] not in unit['finding_ids']]
        self.inputs[0]['reports'][0]['active_detection_count'] -= 1
        self.reject()

    def test_cli_no_overwrite_and_unsafe_report_path(self):
        self.inputs[0]['reports'][0]['artifact_path'] = '../outside.json'
        self.reject()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'inventory.json'
            out.write_bytes(b'keep')
            command = [sys.executable, str(SCRIPT), *map(str, PATHS), '-o', str(out)]
            p = subprocess.run(command, capture_output=True)
            self.assertNotEqual(p.returncode, 0)
            self.assertEqual(out.read_bytes(), b'keep')
            out.unlink()
            p = subprocess.run(command, capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            self.assertEqual(json.loads(out.read_bytes()), self.result)


if __name__ == '__main__':
    unittest.main()
