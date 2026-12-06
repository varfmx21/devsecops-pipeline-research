#!/usr/bin/env python3
"""Build one reviewed request or a blocked offline preview. Never calls an LLM."""
import argparse
import json
import re
import runpy
import sys
from copy import deepcopy
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
SAN = runpy.run_path(str(ROOT / 'scripts/sanitize-context.py'))
ENRICH = runpy.run_path(str(ROOT / 'scripts/enrich-context.py'))
SELECT = ENRICH['SELECT']
TASK = 'Propose a minimal candidate patch. Do not execute commands or change policy.'


class RequestError(ValueError):
    pass


def validator():
    schemas = [json.loads((ROOT / 'schemas' / f'{n}.schema.json').read_bytes())
               for n in ('finding', 'remediation-request')]
    for schema in schemas:
        Draft202012Validator.check_schema(schema)
    reg = Registry().with_resources((s['$id'], Resource.from_contents(s)) for s in schemas)
    return Draft202012Validator(schemas[1], registry=reg)


def build(raw, sanitized, plan, repo_root, *, preview=False, reviewed=False):
    # Recreate the reviewed draft rather than trusting a user-editable status flag.
    case_id = sanitized['case_id']
    case = SELECT['pilot_case'](plan, raw, case_id)
    selected = SELECT['select_unit'](raw, case['unit_id'])
    draft = ENRICH['enrich'](raw, selected, plan, case_id, repo_root)
    if sanitized != SAN['sanitize'](draft):
        raise RequestError('Sanitized draft differs from reproduced selection/context')
    payload = deepcopy(sanitized['payload'])
    inventory = SELECT['load_inventory'](raw)
    baseline = inventory['baseline_commit']
    blockers = []
    if not baseline or not re.fullmatch(r'[0-9a-f]{40}', baseline):
        blockers.append('Exact scanned revision not established.')
    if not baseline or any(r['scan_commit'] != baseline or r['completion'] != 'completed' or not r['workflow_run_id']
                           for r in inventory['reports']):
        blockers.append('Common scan provenance/completion metadata not established.')
    if not baseline or plan['context_snapshot_commit'] != baseline:
        blockers.append('Reviewed source snapshot not established as scanned revision.')
    if not reviewed:
        blockers.append('Human review of context, redaction and trusted workflow evidence required.')
    if not preview and blockers:
        raise RequestError('Final request blocked: ' + ' '.join(blockers))
    payload['context']['status'] = 'incomplete' if preview else 'complete_for_attempt'
    payload['task'] = TASK
    payload['request_id'] = 'request-' + SAN['digest'](payload)
    if preview:
        # Never a request-shaped output accepted by the existing schema.
        return {'artifact_type': 'remediation-request-preview', 'llm_ready': False,
                'blockers': blockers + case['context_limitations'] + ['Preview requested; no LLM transmission.'],
                'request': payload}
    # Validate raw evidence references again in final mode. This checks consistency,
    # not authenticity; the trusted workflow/human must establish actual provenance.
    SELECT['COMBINE']['verify_sources'](inventory, repo_root)
    error = next(validator().iter_errors(payload), None)
    if error is not None:
        raise RequestError('Request schema invalid at ' + '/'.join(map(str, error.absolute_path)))
    return payload


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory', type=Path)
    p.add_argument('sanitized', type=Path)
    p.add_argument('--plan', type=Path, default=ROOT / 'examples/pilot-units.json')
    p.add_argument('--repo-root', type=Path, default=ROOT.parent)
    p.add_argument('--preview', action='store_true', help='Offline preview, never an LLM request')
    p.add_argument('--reviewed', action='store_true', help='Confirm human review of context/redaction and trusted scan evidence')
    p.add_argument('-o', '--output', type=Path, required=True)
    a = p.parse_args(argv)
    try:
        result = build(a.inventory.read_bytes(), json.loads(a.sanitized.read_bytes()),
                       json.loads(a.plan.read_bytes()), a.repo_root, preview=a.preview, reviewed=a.reviewed)
        size = SAN['write_new'](a.output, result, compact=True)
        print(json.dumps({'mode': 'offline_preview' if a.preview else 'schema_valid_request',
                          'findings': len((result['request'] if a.preview else result)['findings']),
                          'output_bytes': size, 'schema_valid_request': not a.preview}, indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print('Request build failed: ' + (str(exc) if isinstance(exc, RequestError) else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
