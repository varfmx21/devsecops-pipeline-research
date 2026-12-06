"""Controller tests: no model calls or execution of proposed application code."""
import copy
import importlib.util
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('patch_controller', ROOT / 'scripts/apply-patch.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
SMOKE = C.agent.smoke_payload()
PATH = C.SMOKE_PATH
RAW = SMOKE['context']['files'][0]['content'].encode()
FIXTURE = ROOT / 'examples/smoke-candidate.json'


def candidate():
    return json.loads(FIXTURE.read_bytes())


def commit_file(repo, path, raw, *, symlink=False):
    C.git(repo, 'init', '--quiet', '--template=')
    dest = repo / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    if symlink:
        dest.symlink_to('outside')
    else:
        dest.write_bytes(raw)
    C.git(repo, 'add', '--', path)
    C.git(repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
          'commit', '--quiet', '-m', 'test baseline')
    return C.git(repo, 'rev-parse', 'HEAD').decode().strip()


class ControllerTests(unittest.TestCase):
    def test_actual_smoke_candidate_replay(self):
        diff, paths = C.make_patch(SMOKE, candidate(), {PATH: RAW}, smoke=True)
        self.assertEqual(paths, [PATH])
        self.assertIn(b'-    return isinstance(n, int)\n', diff)
        self.assertIn(b'+    return isinstance(n, int) and n >= 0\n', diff)

    def test_determinism(self):
        one = C.make_patch(SMOKE, candidate(), {PATH: RAW}, smoke=True)
        two = C.make_patch(SMOKE, candidate(), {PATH: RAW}, smoke=True)
        self.assertEqual(one, two)

    def test_needs_review_blocked(self):
        with self.assertRaises(C.PatchError):
            C.make_patch(SMOKE, {'status':'needs_review','rationale':'No fix','edits':[]}, {PATH:RAW}, smoke=True)

    def test_unauthorized_path_even_if_request_allows(self):
        payload = copy.deepcopy(SMOKE)
        value = candidate()
        for path in ['target-app/config.py', 'target-app/../outside.py', '.github/workflows/ci.yml']:
            payload['allowed_paths'] = [path]
            payload['context']['files'][0]['path'] = path
            value['edits'][0]['path'] = path
            with self.assertRaises(ValueError):
                C.make_patch(payload, value, {path: RAW}, smoke=True)

    def test_stale_and_duplicate_source(self):
        for raw in [b'def valid(n):\n    return False\n', RAW + RAW]:
            with self.assertRaisesRegex(C.PatchError, 'exactly once'):
                C.make_patch(SMOKE, candidate(), {PATH: raw}, smoke=True)

    def test_redacted_or_secret_edit_blocked(self):
        for new in ['return "[REDACTED]"', 'api_key = "synthetic-test-secret"']:
            value = candidate()
            value['edits'][0]['new_text'] = new
            with self.assertRaises(ValueError):
                C.make_patch(SMOKE, value, {PATH: RAW}, smoke=True)

    def test_diff_context_sensitive_content_blocked(self):
        raw = b'password = "synthetic-context-value"\n' + RAW
        with self.assertRaisesRegex(C.PatchError, 'sensitive content in diff'):
            C.make_patch(SMOKE, candidate(), {PATH: raw}, smoke=True)

    def test_binary_and_crlf_blocked(self):
        for raw in [RAW + b'\x00', RAW.replace(b'\n', b'\r\n')]:
            with self.assertRaises(C.PatchError):
                C.make_patch(SMOKE, candidate(), {PATH: raw}, smoke=True)

    def test_exact_baseline_blob_and_modified_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            commit = commit_file(repo, PATH, RAW)
            self.assertEqual(C.checked_source(repo, commit, PATH), RAW)
            (repo/PATH).write_bytes(RAW+b'# dirty\n')
            self.assertEqual(C.baseline_blob(repo, commit, PATH), RAW)
            with self.assertRaisesRegex(C.PatchError, 'differs'):
                C.checked_source(repo, commit, PATH)
            with self.assertRaises(C.PatchError):
                C.baseline_blob(repo, '0'*40, PATH)

    def test_symlink_and_missing_file_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            commit = commit_file(repo, PATH, RAW, symlink=True)
            for path in [PATH, 'target-app/absent.py']:
                with self.assertRaises(C.PatchError):
                    C.baseline_blob(repo, commit, path)

    def test_run_metadata_binding(self):
        import hashlib
        meta = {'mode':'reviewed_request','status':'candidate','api_calls_attempted':1,
                'request_sha256':C.agent.digest(SMOKE),'model_requested':C.agent.MODEL,
                'prompt_version':C.agent.PROMPT_VERSION,
                'prompt_sha256':hashlib.sha256(C.agent.SYSTEM_PROMPT.encode()).hexdigest(),
                'patch_applied':False,'pr_created':False}
        C.check_metadata(meta, SMOKE)
        for key, value in [('mode','synthetic_smoke'),('request_sha256','bad'),('api_calls_attempted',0),('patch_applied',True)]:
            with self.assertRaises(C.PatchError):
                C.check_metadata(dict(meta, **{key:value}), SMOKE)

    def test_cli_smoke_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d, redirect_stdout(StringIO()), redirect_stderr(StringIO()), patch.object(C.agent,'call_api') as api:
            out = Path(d)/'result'
            args = [str(FIXTURE),'--smoke','-o',str(out)]
            self.assertEqual(C.main(args),0)
            meta = json.loads((out/'patch-metadata.json').read_bytes())
            self.assertEqual(meta['disposable_replay'],'passed')
            self.assertFalse(meta['project_files_modified'])
            self.assertFalse(meta['pr_created'])
            self.assertEqual(meta['api_calls_attempted'],0)
            self.assertEqual(C.main(args),1)
            api.assert_not_called()

    def test_cli_rejects_preview_before_git_or_model(self):
        with tempfile.TemporaryDirectory() as d, redirect_stdout(StringIO()), redirect_stderr(StringIO()), patch.object(C,'git') as git, patch.object(C.agent,'call_api') as api:
            folder = Path(d)
            preview = folder/'preview.json'
            preview.write_text(json.dumps({'artifact_type':'remediation-request-preview','llm_ready':False}))
            dummy = folder/'dummy.json'; dummy.write_text('{}')
            out = folder/'result'
            self.assertEqual(C.main([str(FIXTURE),'--request',str(preview),'--sanitized',str(dummy),'--metadata',str(dummy),'--inventory',str(dummy),'--plan',str(dummy),'--reviewed','-o',str(out)]),1)
            self.assertFalse(out.exists())
            git.assert_not_called(); api.assert_not_called()

    def test_reviewed_path_replay_with_mocked_upstream_gate(self):
        # Exercise real controller branch with an isolated Git commit and simulated
        # upstream review. This is not a verified scanner baseline or a real fix.
        import hashlib
        from types import SimpleNamespace
        path = 'target-app/app.py'
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            commit = commit_file(repo, path, RAW)
            payload = copy.deepcopy(SMOKE)
            payload.update(baseline_commit=commit, unit_id='test-only')
            payload['context']['files'][0]['path'] = path
            payload['allowed_paths'] = [path]
            value = candidate(); value['edits'][0]['path'] = path
            meta = {'mode':'reviewed_request','status':'candidate','api_calls_attempted':1,
                    'request_sha256':C.agent.digest(payload),'model_requested':C.agent.MODEL,
                    'prompt_version':C.agent.PROMPT_VERSION,
                    'prompt_sha256':hashlib.sha256(C.agent.SYSTEM_PROMPT.encode()).hexdigest(),
                    'patch_applied':False,'pr_created':False}
            dummy = repo/'dummy.json'; dummy.write_text('{}')
            metadata = repo/'metadata.json'; metadata.write_text(json.dumps(meta))
            args = SimpleNamespace(request=dummy,sanitized=dummy,metadata=metadata,reviewed=True,
                                   repo_root=repo,inventory=dummy,plan=dummy)
            with patch.object(C.agent, 'load_reviewed_request', return_value=payload):
                _, base, diff, paths = C.prepare_real(args, value)
                self.assertEqual(base,commit)
                self.assertEqual(paths,[path])
                self.assertIn(b'+    return isinstance(n, int) and n >= 0',diff)
                self.assertEqual((repo/path).read_bytes(),RAW)
                self.assertEqual(C.git(repo,'rev-parse','HEAD').decode().strip(),commit)


if __name__ == '__main__':
    unittest.main()
