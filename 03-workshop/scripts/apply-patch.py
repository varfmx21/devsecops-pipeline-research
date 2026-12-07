#!/usr/bin/env python3
"""V1 trusted patch controller: produce and verify a local Git diff, never push or merge."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import agent_l1 as agent

ROOT = Path(__file__).resolve().parents[1]
# Independent, deliberately narrow pilot policy. Context may include other files.
PILOT_PATHS = {'target-app/app.py', 'target-app/requirements.txt'}
SMOKE_PATH = 'target-app/smoke.py'
MAX_FILE_BYTES = 262144
MAX_PATCH_BYTES = 131072


class PatchError(ValueError):
    pass


def git(root, *args, data=None):
    # Do not inherit caller's index/object overrides or credential helpers.
    env = {k: os.environ[k] for k in ('PATH', 'HOME', 'TMPDIR', 'SYSTEMROOT') if k in os.environ}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT='0', LC_ALL='C')
    proc = subprocess.run(['git', '-C', str(root), '-c', 'core.hooksPath=' + os.devnull,
                           '-c', 'core.fsmonitor=false', '-c', 'core.autocrlf=false',
                           '--literal-pathspecs', *args], input=data, capture_output=True,
                          env=env, timeout=30, check=False)
    if proc.returncode:
        raise PatchError('Git operation failed: ' + args[0])
    return proc.stdout


def read_json(path):
    return json.loads(Path(path).read_bytes())


def safe_path(path):
    if not isinstance(path, str) or not re.fullmatch(r'target-app/[A-Za-z0-9_/-]+(?:\.[A-Za-z0-9_-]+)?', path):
        raise PatchError('Invalid pilot path')
    if any(p in ('', '.', '..') for p in path.split('/')):
        raise PatchError('Invalid pilot path component')
    return path


def baseline_blob(repo, commit, path):
    safe_path(path)
    if not isinstance(commit, str) or not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise PatchError('Exact baseline commit required')
    resolved = git(repo, 'rev-parse', '--verify', commit + '^{commit}').decode().strip()
    if resolved != commit:
        raise PatchError('Baseline is not the exact commit')
    entry = git(repo, 'ls-tree', '-z', commit, '--', path)
    # Only existing regular, non-executable files. No symlinks/submodules.
    m = re.fullmatch(rb'100644 blob ([0-9a-f]{40})\t([^\x00]+)\x00', entry)
    if not m or m.group(2).decode() != path:
        raise PatchError('Not an existing regular baseline file')
    oid = m.group(1).decode()
    if int(git(repo, 'cat-file', '-s', oid)) > MAX_FILE_BYTES:
        raise PatchError('Baseline file exceeds pilot size limit')
    return git(repo, 'cat-file', 'blob', oid)


def checked_source(repo, commit, path):
    """Reconcile reviewed snapshot with immutable Git contents, not latest HEAD."""
    raw = baseline_blob(repo, commit, path)
    f = repo / path
    if any((repo.joinpath(*path.split('/')[:i])).is_symlink()
           for i in range(1, len(path.split('/')) + 1)):
        raise PatchError('Symlink in reviewed snapshot')
    if not f.is_file() or f.read_bytes() != raw:
        raise PatchError('Reviewed context file differs from scanned commit')
    return raw


def check_metadata(meta, payload):
    if (meta.get('mode') != 'reviewed_request' or meta.get('status') != 'candidate'
            or type(meta.get('api_calls_attempted')) is not int or meta['api_calls_attempted'] != 1
            or meta.get('request_sha256') != agent.digest(payload)
            or meta.get('model_requested') != agent.MODEL
            or meta.get('prompt_version') != agent.PROMPT_VERSION
            or meta.get('prompt_sha256') != hashlib.sha256(agent.SYSTEM_PROMPT.encode()).hexdigest()
            or meta.get('patch_applied') is not False or meta.get('pr_created') is not False):
        raise PatchError('Agent metadata does not match reviewed request/configuration')
    # Old agent has no candidate hash. Human review of the pair remains necessary.


def replacement(raw, old, new):
    if b'\x00' in raw or '\x00' in old or '\x00' in new or '\r' in old or '\r' in new:
        raise PatchError('Binary or non-LF edit unsupported')
    source = raw.decode('utf-8')
    if '\r' in source:
        raise PatchError('Non-LF baseline unsupported')
    start = source.find(old)
    if start < 0 or source.find(old, start + 1) != -1:
        raise PatchError('Original text must match exactly once in full baseline file')
    result = (source[:start] + new + source[start + len(old):]).encode('utf-8')
    if len(result) > MAX_FILE_BYTES:
        raise PatchError('Changed file exceeds pilot size limit')
    return result


def screen_diff(diff):
    import runpy
    san = runpy.run_path(
        str(ROOT / 'scripts/sanitize-context.py')
    )

    text = diff.decode('utf-8')

    lines = [
        line[1:] if line[:1] in (' ', '+', '-') else line
        for line in text.splitlines()
    ]

    content = '\n'.join(lines)
    counts = Counter()

    if san['redact_text'](content, counts) != content:

        print("[DEBUG] Sensitive content detected")
        print("[DEBUG] Detection rules:", dict(counts))

        for line in text.splitlines():

            if line.startswith(('+++', '---')):
                continue

            if line.startswith((' ', '+', '-')):
                line_counts = Counter()
                source = line[1:]

                if san['redact_text'](
                    source, line_counts
                ) != source:

                    line_type = {
                        ' ': 'unchanged_context',
                        '+': 'added_line',
                        '-': 'removed_line'
                    }[line[0]]

                    print(
                        f"[DEBUG] Type: {line_type} | "
                        f"Rules: {dict(line_counts)}"
                    )

        raise PatchError(
            'Potential sensitive content in diff; '
            'manual review required'
        )


def make_patch(payload, candidate, originals, *, smoke=False):
    agent.validate_candidate(candidate, payload)
    if candidate['status'] != 'candidate':
        raise PatchError('No actionable candidate; review required')
    policy = {SMOKE_PATH} if smoke else PILOT_PATHS
    changes = {}
    for edit in candidate['edits']:
        path = safe_path(edit['path'])
        if path not in policy or path not in originals:
            raise PatchError('Path outside independent controller policy')
        changes[path] = replacement(originals[path], edit['old_text'], edit['new_text'])
    # Only the affected original blobs are staged in a disposable repository.
    # No project checkout, candidate execution, commit, branch, remote or credentials.
    with tempfile.TemporaryDirectory(prefix='patch-controller-') as d:
        repo = Path(d)
        git(repo, 'init', '--quiet', '--template=')
        for path in sorted(changes):
            target = repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(originals[path])
        git(repo, 'add', '--', *sorted(changes))
        for path in sorted(changes):
            (repo / path).write_bytes(changes[path])
        diff = git(repo, 'diff', '--binary', '--no-ext-diff', '--no-textconv', '--no-renames',
                   '--no-color', '--src-prefix=a/', '--dst-prefix=b/', '--unified=3', '--', *sorted(changes))
        if not diff or len(diff) > MAX_PATCH_BYTES:
            raise PatchError('Empty or oversized diff')
        print("[DEBUG] Patch size:", len(diff), "bytes", flush=True)
        print("[DEBUG] Modified files:", sorted(changes), flush=True)

        for line in diff.decode('utf-8').splitlines():
            match = re.match(
                r'^@@ -(\d+)(?:,(\d+))? '
                r'\+(\d+)(?:,(\d+))? @@',
                line
            )

            if match:
                print(
                    "[DEBUG] Diff hunk:",
                    match.group(0),
                    flush=True
                )
        screen_diff(diff)
        git(repo, 'checkout-index', '-f', '-a')
        git(repo, 'apply', '--check', '--whitespace=nowarn', '-', data=diff)
        git(repo, 'apply', '--whitespace=nowarn', '-', data=diff)
        if any((repo / path).read_bytes() != value for path, value in changes.items()):
            raise PatchError('Diff replay differs from intended bytes')
        changed = git(repo, 'diff', '--name-only', '-z', '--').decode().split('\0')[:-1]
        if set(changed) != set(changes):
            raise PatchError('Unexpected changed files')
    return diff, sorted(changes)


def prepare_real(args, candidate):
    if not (args.request and args.sanitized and args.metadata and args.reviewed):
        raise PatchError('Final request, sanitized draft, run metadata and explicit review required')
    repo = args.repo_root.resolve()
    payload = agent.load_reviewed_request(read_json(args.request), args.inventory.read_bytes(),
                                          read_json(args.sanitized), read_json(args.plan), repo)
    check_metadata(read_json(args.metadata), payload)
    commit = payload['baseline_commit']
    originals = {}
    for fragment in payload['context']['files']:
        path = fragment['path']
        if path not in originals:
            originals[path] = checked_source(repo, commit, path)
    diff, paths = make_patch(payload, candidate, originals)
    return payload, commit, diff, paths


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('candidate', type=Path)
    p.add_argument('--smoke', action='store_true', help='Only the fixed synthetic source, never real repository files')
    p.add_argument('--request', type=Path)
    p.add_argument('--sanitized', type=Path)
    p.add_argument('--metadata', type=Path)
    p.add_argument('--inventory', type=Path, default=ROOT / 'artifacts/normalized-corpus/normalized-findings.json')
    p.add_argument('--plan', type=Path, default=ROOT / 'examples/pilot-units.json')
    p.add_argument('--repo-root', type=Path, default=ROOT.parent)
    p.add_argument('--reviewed', action='store_true', help='Confirm review of provenance, candidate and external publication risk')
    p.add_argument('-o', '--output-dir', type=Path, required=True)
    a = p.parse_args(argv)
    try:
        if a.output_dir.exists():
            raise PatchError('Output directory already exists')
        candidate = read_json(a.candidate)
        if a.smoke:
            if a.request or a.sanitized or a.metadata or a.reviewed:
                raise PatchError('Smoke mode cannot use real artifacts')
            payload = agent.smoke_payload()
            raw = payload['context']['files'][0]['content'].encode('utf-8')
            diff, paths = make_patch(payload, candidate, {SMOKE_PATH: raw}, smoke=True)
            commit = None
        else:
            payload, commit, diff, paths = prepare_real(a, candidate)
        metadata = {'mode': 'synthetic_smoke' if a.smoke else 'reviewed_request',
                    'controller_version': 'patch-pilot-1', 'status': 'patch_prepared',
                    'baseline_commit': commit, 'unit_id': payload['unit_id'],
                    'request_sha256': agent.digest(payload), 'candidate_sha256': agent.digest(candidate),
                    'patch_sha256': hashlib.sha256(diff).hexdigest(), 'patch_bytes': len(diff),
                    'changed_paths': paths, 'git_apply_check': 'passed',
                    'disposable_replay': 'passed', 'project_files_modified': False,
                    'functional_tests': 'not_run', 'security_rescan': 'not_run',
                    'api_calls_attempted': 0, 'pr_created': False, 'merged': False}
        a.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        with (a.output_dir / 'candidate.patch').open('xb') as f:
            f.write(diff)
        agent.save(a.output_dir / 'patch-metadata.json', metadata)
        print(json.dumps(metadata, indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as exc:
        # Never log model text, source, credentials or full Git errors.
        print('Patch blocked: ' + (str(exc) if isinstance(exc, PatchError) else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
