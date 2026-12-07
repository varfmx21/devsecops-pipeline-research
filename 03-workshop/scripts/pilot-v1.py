#!/usr/bin/env python3
"""Explicit historical-corpus pilot: no verified-scan claim and no automatic merge."""
import argparse
import hashlib
import json
import os
import runpy
import sys
import subprocess
import time
from pathlib import Path

import agent_l1 as agent

ROOT = Path(__file__).resolve().parents[1]
CASE_IDS = ('sast-sqli', 'sca-flask', 'dast-csp')
ENRICH = runpy.run_path(str(ROOT / 'scripts/enrich-context.py'))
SELECT = ENRICH['SELECT']
SAN = runpy.run_path(str(ROOT / 'scripts/sanitize-context.py'))
PATCH = runpy.run_path(str(ROOT / 'scripts/apply-patch.py'))


class PilotError(ValueError):
    pass


def prepare(repo, case_id):
    """Reproduce the selected/sanitized payload; bind it to a real patch base."""
    repo = Path(repo).resolve()
    root = repo / '03-workshop'
    raw = (root / 'artifacts/normalized-corpus/normalized-findings.json').read_bytes()
    plan = json.loads((root / 'examples/pilot-units.json').read_bytes())
    inventory = SELECT['load_inventory'](raw)
    if inventory['baseline_commit'] is not None:
        raise PilotError('Use the strict reviewed-request path for a known baseline')
    SELECT['COMBINE']['verify_sources'](inventory, repo)
    case = SELECT['pilot_case'](plan, raw, case_id)
    selected = SELECT['select_unit'](raw, case['unit_id'])
    draft = ENRICH['enrich'](raw, selected, plan, case_id, repo)
    sanitized = SAN['sanitize'](draft)
    payload = sanitized['payload']
    base = PATCH['git'](repo, 'rev-parse', 'HEAD').decode().strip()
    if PATCH['git'](repo, 'status', '--porcelain', '--untracked-files=all', '--', 'target-app'):
        raise PilotError('Commit or remove local target-app changes first')
    originals = {}
    for fragment in payload['context']['files']:
        path = fragment['path']
        if path not in originals:
            originals[path] = PATCH['checked_source'](repo, base, path)
    # Deliberately NOT a schema-valid remediation request. Never forge scan metadata.
    payload['context']['status'] = 'historical_pilot_context_collected'
    payload['task'] = 'Propose a minimal candidate patch. Do not execute commands or change policy.'
    payload['experiment'] = {'mode': 'historical_pilot_v1', 'scan_provenance': 'unverified',
                             'patch_base_commit': base,
                             'context_limitations': case['context_limitations']}
    # Screen newly added text too (the original payload was already sanitized).
    from collections import Counter
    if SAN['redact_text'](agent.canonical(payload['experiment']).decode(), Counter()) != agent.canonical(payload['experiment']).decode():
        raise PilotError('Potential sensitive content in experiment metadata')
    return payload, originals


def review_check(payload, approved):
    if not approved or approved != agent.digest(payload):
        raise PilotError('Review the exact payload and supply its SHA-256; payload or patch base changed')


def metadata(payload):
    return {'mode': 'historical_pilot_v1', 'case_id': None,
            'unit_id': payload['unit_id'], 'scanner_type': payload['scanner_type'],
            'selected_findings': len(payload['findings']), 'scan_baseline_commit': None,
            'scan_provenance': 'unverified', 'patch_base_commit': payload['experiment']['patch_base_commit'],
            'request_sha256': agent.digest(payload), 'payload_bytes': len(agent.canonical(payload)),
            'model_requested': agent.MODEL, 'prompt_version': agent.PROMPT_VERSION,
            'prompt_sha256': hashlib.sha256(agent.SYSTEM_PROMPT.encode()).hexdigest(),
            'thinking': 'enabled', 'reasoning_effort': 'low', 'max_tokens': agent.MAX_TOKENS,
            'api_calls_attempted': 0, 'functional_tests': 'not_run', 'security_rescan': 'not_run',
            'fix_rate': None, 'security_delta': None, 'pr_created': False, 'merged': False}


def generate(payload, originals, approved, key, *, call=None):
    review_check(payload, approved)
    if not key.strip():
        raise PilotError('Set DEEPSEEK_API_KEY')
    meta = metadata(payload)
    meta['api_calls_attempted'] = 1
    start = time.monotonic()
    candidate = diff = None
    try:
        response = (call or agent.call_api)(agent.make_body(payload), key)
        meta.update(model_returned=response.get('model'), response_id=response.get('id'), usage=agent.usage_metrics(response))
        candidate = agent.parse_response(response, payload)
        meta['status'] = candidate['status']
        if candidate['status'] == 'candidate':
            diff, paths = PATCH['make_patch'](payload, candidate, originals)
            meta.update(status='patch_prepared', candidate_sha256=agent.digest(candidate),
                        patch_sha256=hashlib.sha256(diff).hexdigest(), patch_bytes=len(diff),
                        changed_paths=paths, git_apply_check='passed', disposable_replay='passed')
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as exc:
        meta.update(status='failed_or_blocked',
                    error_type=type(exc).__name__)

        if isinstance(exc, PATCH['PatchError']):
            meta['error_reason'] = str(exc)
            print(f"Patch controller error: {exc}", file=sys.stderr)

        candidate = diff = None
    meta['elapsed_seconds'] = round(time.monotonic() - start, 3)
    return meta, candidate, diff


def verify_bundle(payload, originals, approved, bundle):
    """Regenerate the patch independently in the publication job."""
    review_check(payload, approved)
    bundle = Path(bundle)
    meta = json.loads((bundle / 'run-metadata.json').read_bytes())
    candidate = json.loads((bundle / 'candidate.json').read_bytes())
    expected = metadata(payload)
    fields = ('mode', 'unit_id', 'scan_baseline_commit', 'scan_provenance', 'patch_base_commit',
              'request_sha256', 'model_requested', 'prompt_sha256')
    if any(meta.get(k) != expected[k] for k in fields) or meta.get('status') != 'patch_prepared' or type(meta.get('api_calls_attempted')) is not int or meta.get('api_calls_attempted') != 1:
        raise PilotError('Bundle does not match approved experiment')
    diff, paths = PATCH['make_patch'](payload, candidate, originals)
    if (diff != (bundle / 'candidate.patch').read_bytes() or meta.get('patch_sha256') != hashlib.sha256(diff).hexdigest()
            or meta.get('candidate_sha256') != agent.digest(candidate) or meta.get('changed_paths') != paths):
        raise PilotError('Candidate/patch integrity mismatch')
    return diff, paths


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('prepare', 'generate', 'verify-bundle'))
    p.add_argument('--case', choices=CASE_IDS, required=True)
    p.add_argument('--repo-root', type=Path, default=ROOT.parent)
    p.add_argument('--reviewed-sha')
    p.add_argument('--bundle', type=Path)
    p.add_argument('-o', '--output-dir', type=Path)
    a = p.parse_args(argv)
    try:
        payload, originals = prepare(a.repo_root, a.case)
        meta = metadata(payload)
        meta['case_id'] = a.case
        if a.mode == 'verify-bundle':
            if not a.bundle:
                raise PilotError('Bundle required')
            _, paths = verify_bundle(payload, originals, a.reviewed_sha, a.bundle)
            print(json.dumps({'status': 'verified_bundle', 'changed_paths': paths,
                              'patch_base_commit': meta['patch_base_commit']}))
            return 0
        if not a.output_dir or a.output_dir.exists():
            raise PilotError('New output directory required')
        if a.mode == 'generate':
            review_check(payload, a.reviewed_sha)
        a.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        if a.mode == 'prepare':
            agent.save(a.output_dir / 'payload.json', payload)
            meta['status'] = 'review_required'
        else:
            meta, candidate, diff = generate(payload, originals, a.reviewed_sha, os.environ.get('DEEPSEEK_API_KEY', ''))
            meta['case_id'] = a.case
            if candidate is not None:
                agent.save(a.output_dir / 'candidate.json', candidate)
            if diff is not None:
                (a.output_dir / 'candidate.patch').write_bytes(diff)
        agent.save(a.output_dir / 'run-metadata.json', meta)
        print(json.dumps(meta, indent=2))
        return int(meta['status'] == 'failed_or_blocked')
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as exc:
        print('Pilot blocked: ' + (str(exc) if isinstance(exc, PilotError) else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
