import copy
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('agent_l1', ROOT / 'scripts/agent_l1.py')
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


def candidate():
    return {'status': 'candidate', 'rationale': 'Reject negative integers.',
            'edits': [{'path': 'target-app/smoke.py', 'old_text': 'return isinstance(n, int)',
                       'new_text': 'return isinstance(n, int) and n >= 0'}]}


def response(value=None):
    return {'id': 'mock-response', 'model': A.MODEL,
            'usage': {'prompt_tokens': 500, 'completion_tokens': 200, 'total_tokens': 700,
                      'completion_tokens_details': {'reasoning_tokens': 100}},
            'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps(value or candidate()),
                                                              'reasoning_content': 'MOCK_NOT_RETAINED'}}]}


class AgentTests(unittest.TestCase):
    def test_fixed_configuration(self):
        body = A.make_body(A.smoke_payload())
        self.assertEqual(body['model'], 'deepseek-flash')
        self.assertEqual(body['max_tokens'], 4096)
        self.assertEqual(body['thinking'], {'type': 'enabled'})
        self.assertEqual(body['reasoning_effort'], 'low')
        self.assertEqual(body['response_format'], {'type': 'json_object'})
        self.assertNotIn('tools', body)
        self.assertEqual(json.loads(body['messages'][1]['content']), A.smoke_payload())

    def test_candidate_and_needs_review(self):
        self.assertEqual(A.parse_response(response(), A.smoke_payload()), candidate())
        review = {'status': 'needs_review', 'rationale': 'Insufficient context.', 'edits': []}
        self.assertEqual(A.parse_response(response(review), A.smoke_payload()), review)

    def test_unauthorized_paths_and_unmatched_edits(self):
        for path, old in [('target-app/other.py', 'return isinstance(n, int)'),
                          ('../outside.py', 'return isinstance(n, int)'),
                          ('target-app/smoke.py', 'not supplied')]:
            value = candidate()
            value['edits'][0].update(path=path, old_text=old)
            with self.assertRaises(A.AgentError):
                A.validate_candidate(value, A.smoke_payload())

    def test_secret_and_redacted_edits_rejected(self):
        for new in ['api_key = "synthetic-key"', 'return "[REDACTED]"']:
            value = candidate()
            value['edits'][0]['new_text'] = new
            with self.assertRaises(A.AgentError):
                A.validate_candidate(value, A.smoke_payload())

    def test_empty_truncated_and_malformed_response(self):
        for reason, content in [('length', '{}'), ('stop', ' '), ('stop', 'not-json')]:
            r = response()
            r['choices'][0]['finish_reason'] = reason
            r['choices'][0]['message']['content'] = content
            with self.assertRaises(A.AgentError):
                A.parse_response(r, A.smoke_payload())

    def test_usage_metrics(self):
        m = A.usage_metrics(response())
        self.assertEqual(m['reasoning_tokens'], 100)
        self.assertEqual(m['estimated_peak_usd_no_cache'], .00039)
        self.assertIsNone(A.usage_metrics({})['estimated_peak_usd_no_cache'])

    def test_preview_rejected_before_network(self):
        # Actual request schema must reject the preview wrapper and its incomplete payload.
        for value in [{'artifact_type': 'remediation-request-preview', 'llm_ready': False},
                      {'baseline_commit': None, 'context': {'status': 'incomplete'}}]:
            with self.assertRaisesRegex(A.AgentError, 'previews are blocked'):
                A.load_reviewed_request(value, b'', {}, {}, ROOT.parent)

    def test_reproduced_request_gate(self):
        class Valid:
            def is_valid(self, value): return True
        fake = {'validator': lambda: Valid(), 'build': lambda *args, **kwargs: {'same': True}}
        with patch.object(A.runpy, 'run_path', return_value=fake):
            self.assertEqual(A.load_reviewed_request({'same': True}, b'', {}, {}, ROOT.parent), {'same': True})
            with self.assertRaisesRegex(A.AgentError, 'differs'):
                A.load_reviewed_request({'same': False}, b'', {}, {}, ROOT.parent)

    def test_dry_run_and_existing_output(self):
        with tempfile.TemporaryDirectory() as d, patch.object(A, 'call_api') as api, redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            out = Path(d) / 'run'
            args = ['--smoke', '-o', str(out)]
            self.assertEqual(A.main(args), 0)
            api.assert_not_called()
            self.assertEqual(json.loads((out / 'run-metadata.json').read_text())['api_calls_attempted'], 0)
            self.assertFalse((out / 'candidate.json').exists())
            self.assertEqual(A.main(args), 1)

    def test_mock_api_round_trip(self):
        with tempfile.TemporaryDirectory() as d, patch.object(A, 'call_api', return_value=response()) as api, patch.dict(os.environ, {'DEEPSEEK_API_KEY': 'synthetic-only'}), redirect_stdout(StringIO()):
            out = Path(d) / 'run'
            self.assertEqual(A.main(['--smoke', '--send', '-o', str(out)]), 0)
            api.assert_called_once()
            self.assertEqual(json.loads((out / 'candidate.json').read_text()), candidate())
            meta = (out / 'run-metadata.json').read_text()
            self.assertNotIn('synthetic-only', meta)
            self.assertNotIn('MOCK_NOT_RETAINED', meta)
            self.assertFalse(json.loads(meta)['patch_applied'])

    def test_no_retry_on_failed_output(self):
        with tempfile.TemporaryDirectory() as d, patch.object(A, 'call_api', return_value=response({'unexpected': 'value'})) as api, patch.dict(os.environ, {'DEEPSEEK_API_KEY': 'synthetic-only'}), redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            out = Path(d) / 'run'
            self.assertEqual(A.main(['--smoke', '--send', '-o', str(out)]), 1)
            api.assert_called_once()
            self.assertFalse((out / 'candidate.json').exists())
            self.assertEqual(json.loads((out / 'run-metadata.json').read_text())['usage']['total_tokens'], 700)

    def test_key_required_before_network(self):
        with tempfile.TemporaryDirectory() as d, patch.object(A, 'call_api') as api, patch.dict(os.environ, {'DEEPSEEK_API_KEY': ''}), redirect_stderr(StringIO()):
            self.assertEqual(A.main(['--smoke', '--send', '-o', str(Path(d) / 'run')]), 1)
            api.assert_not_called()


if __name__ == '__main__':
    unittest.main()
