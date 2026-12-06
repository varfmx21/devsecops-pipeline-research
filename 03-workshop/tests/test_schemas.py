import json
from pathlib import Path
import unittest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]

def load(path):
    return json.loads((ROOT / path).read_text(encoding='utf-8'))

SCHEMAS = {name: load(f'schemas/{name}.schema.json') for name in ('finding', 'inventory', 'remediation-request')}
REGISTRY = Registry().with_resources((s['$id'], Resource.from_contents(s)) for s in SCHEMAS.values())

def valid(name, value):
    return Draft202012Validator(SCHEMAS[name], registry=REGISTRY).is_valid(value)

class ContractTests(unittest.TestCase):
    def setUp(self):
        self.inventory = load('examples/normalized-findings.example.json')
        self.request = load('examples/remediation-request.example.json')

    def test_schemas(self):
        for schema in SCHEMAS.values():
            Draft202012Validator.check_schema(schema)

    def test_examples(self):
        self.assertTrue(valid('inventory', self.inventory))
        self.assertTrue(valid('remediation-request', self.request))

    def test_mismatched_scanner_details(self):
        f = self.inventory['findings'][0]['finding']
        f['scanner_type'] = 'SCA'
        self.assertFalse(valid('finding', f))

    def test_wrong_native_severity_scale(self):
        f = self.inventory['findings'][0]['finding']
        f['severity']['scale'] = 'grype_severity'
        self.assertFalse(valid('finding', f))

    def test_missing_fix_state(self):
        f = self.inventory['findings'][1]['finding']
        del f['details']['fix']['state']
        self.assertFalse(valid('finding', f))

    def test_missing_source_pointer(self):
        del self.inventory['findings'][0]['source_ref']['pointer']
        self.assertFalse(valid('inventory', self.inventory))

    def test_audit_fields_not_allowed_in_request(self):
        self.request['reports'] = self.inventory['reports']
        self.assertFalse(valid('remediation-request', self.request))

    def test_incomplete_context_rejected(self):
        self.request['context']['status'] = 'incomplete'
        self.assertFalse(valid('remediation-request', self.request))

    def test_request_mixed_scanner_rejected(self):
        self.request['findings'].append(self.inventory['findings'][1]['finding'])
        self.assertFalse(valid('remediation-request', self.request))

    def test_missing_commit_rejected(self):
        self.request['baseline_commit'] = None
        self.assertFalse(valid('remediation-request', self.request))

    def test_empty_group_rejected(self):
        self.inventory['remediation_units'][0]['finding_ids'] = []
        self.assertFalse(valid('inventory', self.inventory))

    def test_unknown_optional_value_is_valid(self):
        f = self.inventory['findings'][0]['finding']
        f['reliability']['values'] = []
        f['description'] = None
        self.assertTrue(valid('finding', f))

if __name__ == '__main__':
    unittest.main()
