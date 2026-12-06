import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO

ROOT = Path(__file__).resolve().parents[1]
S = runpy.run_path(str(ROOT / 'scripts' / 'select-findings.py'))


class SelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = ROOT / 'artifacts/normalized-corpus/normalized-findings.json'
        cls.raw = cls.path.read_bytes()
        cls.inventory = S['load_inventory'](cls.raw)
        cls.plan = json.loads((ROOT / 'examples/pilot-units.json').read_bytes())

    def test_list_units_and_native_filters(self):
        self.assertEqual(len(S['list_units'](self.inventory)), 71)
        for scanner, count in [('SAST', 9), ('SCA', 38), ('DAST', 24)]:
            self.assertEqual(len(S['list_units'](self.inventory, scanner)), count)
        rows = S['list_units'](self.inventory, 'SCA', 'LOW')
        self.assertTrue(rows)
        self.assertTrue(all('Low' in row['native_severities'] for row in rows))

    def test_pilot_membership_and_exact_records(self):
        index = {r['finding']['finding_id']: r for r in self.inventory['findings']}
        for case, count in zip(self.plan['cases'], [3, 1, 5]):
            result = S['select_unit'](self.raw, case['unit_id'])
            self.assertEqual(len(result['findings']), count)
            self.assertEqual(result['findings'], [index[i] for i in result['unit']['finding_ids']])
            self.assertFalse(result['llm_ready'])

    def test_no_unrelated_records_or_reports(self):
        for case in self.plan['cases']:
            selected = S['select_unit'](self.raw, case['unit_id'])
            self.assertEqual({r['finding']['scanner_type'] for r in selected['findings']}, {case['scanner_type']})
            self.assertEqual({r['source_ref']['report_id'] for r in selected['findings']}, {selected['report']['report_id']})

    def test_unknown_unit_and_case_rejected(self):
        with self.assertRaises(S['SelectionError']):
            S['select_unit'](self.raw, 'missing')
        with self.assertRaises(S['SelectionError']):
            S['pilot_case'](self.plan, self.raw, 'missing')

    def test_plan_pins_exact_inventory_bytes(self):
        with self.assertRaises(S['SelectionError']):
            S['pilot_case'](self.plan, self.raw + b' ', 'sast-sqli')

    def test_invalid_inventory_rejected(self):
        data = copy.deepcopy(self.inventory)
        data['remediation_units'][0]['finding_ids'].append('missing')
        with self.assertRaises(ValueError):
            S['load_inventory'](json.dumps(data).encode())

    def test_determinism_and_no_input_modification(self):
        uid = self.plan['cases'][0]['unit_id']
        self.assertEqual(S['select_unit'](self.raw, uid), S['select_unit'](self.raw, uid))
        self.assertEqual(self.path.read_bytes(), self.raw)

    def test_cli_exclusive_output(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            out = Path(tmp) / 'selected.json'
            args = [str(self.path), '--case', 'sast-sqli', '-o', str(out)]
            self.assertEqual(S['main'](args), 0)
            original = out.read_bytes()
            self.assertEqual(S['main'](args), 1)
            self.assertEqual(out.read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
