#!/usr/bin/env python3
"""Collect reviewed local context for one selected pilot unit, without LLM transmission."""
import argparse
import hashlib
import json
import re
import runpy
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
SELECT = runpy.run_path(str(ROOT / 'scripts' / 'select-findings.py'))
MAX_BYTES = 65536


class EnrichmentError(ValueError):
    pass


def read_context_file(root, spec):
    """Only reviewed target-app files, exact blob identity, inclusive line ranges."""
    name = spec['path']
    parts = name.split('/')
    if (len(parts) < 2 or parts[0] != 'target-app' or any(not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', p) for p in parts)
            or PurePosixPath(name).is_absolute()):
        raise EnrichmentError('Unsafe context path')
    root = Path(root).resolve()
    path = root
    for part in parts:
        path = path / part
        if path.is_symlink():
            raise EnrichmentError('Symlink context path rejected')
    if not path.resolve().is_relative_to(root) or not path.is_file():
        raise EnrichmentError('Missing or unsafe context file')
    if path.stat().st_size > MAX_BYTES:
        raise EnrichmentError('Context file exceeds byte limit')
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise EnrichmentError('Context file exceeds byte limit')
    blob = hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest()
    if blob != spec['git_blob_sha']:
        raise EnrichmentError('Context file differs from reviewed snapshot')
    lines = raw.decode('utf-8').splitlines(keepends=True)
    start, end = spec['start_line'], spec['end_line']
    if start is None and end is None:
        content = raw.decode('utf-8')
    elif type(start) is int and type(end) is int and 1 <= start <= end <= len(lines):
        content = ''.join(lines[start-1:end])
    else:
        raise EnrichmentError('Invalid reviewed line range')
    if not content.strip():
        raise EnrichmentError('Empty context')
    return {'path': name, 'start_line': start, 'end_line': end, 'content': content}


def enrich(raw, selected, plan, case_id, repo_root):
    case = SELECT['pilot_case'](plan, raw, case_id)
    expected = SELECT['select_unit'](raw, case['unit_id'])
    if selected != expected:
        raise EnrichmentError('Selection differs from inventory or chosen case')
    scanner = expected['unit']['scanner_type']
    if scanner != case['scanner_type']:
        raise EnrichmentError('Case scanner mismatch')
    if not case['files'] or not case['functional_expectations'] or not case['allowed_paths']:
        raise EnrichmentError('Reviewed context plan incomplete')
    files = [read_context_file(repo_root, spec) for spec in case['files']]
    keys = [(f['path'], f['start_line'], f['end_line']) for f in files]
    if len(set(keys)) != len(keys):
        raise EnrichmentError('Duplicate context range')
    if sum(len(f['content'].encode('utf-8')) for f in files) > MAX_BYTES:
        raise EnrichmentError('Combined context exceeds byte limit')
    allowed = case['allowed_paths']
    if len(set(allowed)) != len(allowed) or not set(allowed) <= {f['path'] for f in files}:
        raise EnrichmentError('Unreviewed allowed path')
    findings = [r['finding'] for r in expected['findings']]
    if scanner == 'SAST':
        for finding in findings:
            d = finding['details']
            if not any(f['path'] == d['file_path'] and (f['start_line'] is None or
                       (d['start_line'] is not None and f['start_line'] <= d['start_line'] <= (d['end_line'] or d['start_line']) <= f['end_line'])) for f in files):
                raise EnrichmentError('SAST finding not covered by reviewed range')
    # The normalized findings already contain instance-level HTTP evidence; do not
    # duplicate attack/evidence or invent full requests/responses in this field.
    blockers = ['Sanitization and context sufficiency review pending; internal data only.']
    if expected['baseline_commit'] is None or expected['report']['scan_commit'] != expected['baseline_commit']:
        blockers.append('Exact scanned revision not established.')
    if expected['report']['completion'] != 'completed':
        blockers.append('Scanner completion not verified.')
    blockers.extend(case['context_limitations'])
    return {'artifact_type': 'enriched-unit-draft', 'schema_version': '1.0.0',
            'case_id': case_id, 'inventory_id': expected['inventory_id'],
            'inventory_sha256': expected['inventory_sha256'],
            'repository': expected['repository'], 'baseline_commit': expected['baseline_commit'],
            'context_snapshot_commit': plan['context_snapshot_commit'],
            'unit_id': case['unit_id'], 'scanner_type': scanner, 'findings': findings,
            'source_refs': [r['source_ref'] for r in expected['findings']],
            'context': {'status': 'incomplete', 'files': files, 'http_evidence': [],
                        'functional_expectations': case['functional_expectations']},
            'allowed_paths': allowed, 'context_collection_status': 'collected_for_review',
            'llm_ready': False, 'blockers': blockers}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory', type=Path)
    p.add_argument('selection', type=Path)
    p.add_argument('--case', required=True)
    p.add_argument('--plan', type=Path, default=ROOT / 'examples' / 'pilot-units.json')
    p.add_argument('--repo-root', type=Path, default=ROOT.parent)
    p.add_argument('-o', '--output', type=Path, required=True)
    a = p.parse_args(argv)
    try:
        result = enrich(a.inventory.read_bytes(), json.loads(a.selection.read_bytes()),
                        json.loads(a.plan.read_bytes()), a.case, a.repo_root)
        size = SELECT['write_new'](a.output, result)
        print(json.dumps({'case_id': a.case, 'selected_findings': len(result['findings']),
                          'context_fragments': len(result['context']['files']),
                          'context_bytes': sum(len(f['content'].encode('utf-8')) for f in result['context']['files']),
                          'output_bytes': size, 'llm_ready': False}, indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print('Enrichment failed: ' + (str(exc) if isinstance(exc, EnrichmentError) else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
