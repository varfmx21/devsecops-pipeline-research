#!/usr/bin/env python3
"""Select one complete candidate unit; local intermediate, not an LLM request."""
import argparse
import hashlib
import json
import runpy
import sys
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMBINE = runpy.run_path(str(ROOT / 'scripts' / 'combine-inventories.py'))


class SelectionError(ValueError):
    pass


def load_inventory(raw):
    inventory = json.loads(raw)
    COMBINE['validate_inventory'](inventory, COMBINE['validator']())
    return inventory


def list_units(inventory, scanner=None, severity=None):
    """List identifiers and native labels only; never log report evidence."""
    rows = {r['finding']['finding_id']: r['finding'] for r in inventory['findings']}
    result = []
    for unit in inventory['remediation_units']:
        findings = [rows[fid] for fid in unit['finding_ids']]
        levels = sorted({f['severity']['value'] for f in findings if f['severity']['value'] is not None})
        if scanner and unit['scanner_type'] != scanner:
            continue
        if severity and not any(level.casefold() == severity.casefold() for level in levels):
            continue
        result.append({'unit_id': unit['unit_id'], 'scanner_type': unit['scanner_type'],
                       'finding_count': len(findings), 'native_severities': levels,
                       'identifiers': sorted({i['value'] for f in findings for i in f['identifiers']})})
    return result


def select_unit(raw, unit_id):
    inventory = load_inventory(raw)
    units = [u for u in inventory['remediation_units'] if u['unit_id'] == unit_id]
    if len(units) != 1:
        raise SelectionError('Unknown or ambiguous unit ID')
    unit = units[0]
    index = {r['finding']['finding_id']: r for r in inventory['findings']}
    rows = [index[fid] for fid in unit['finding_ids']]
    report_id = rows[0]['source_ref']['report_id']
    report = next(r for r in inventory['reports'] if r['report_id'] == report_id)
    return deepcopy({'artifact_type': 'selected-unit', 'schema_version': '1.0.0',
                     'inventory_id': inventory['inventory_id'],
                     'inventory_sha256': hashlib.sha256(raw).hexdigest(),
                     'repository': inventory['repository'], 'baseline_commit': inventory['baseline_commit'],
                     'unit': unit, 'report': report, 'findings': rows,
                     'llm_ready': False})


def pilot_case(plan, raw, case_id):
    if plan['inventory_sha256'] != hashlib.sha256(raw).hexdigest():
        raise SelectionError('Pilot plan does not match exact inventory bytes')
    cases = [c for c in plan['cases'] if c['case_id'] == case_id]
    if len(cases) != 1:
        raise SelectionError('Unknown or ambiguous pilot case')
    return cases[0]


def write_new(path, value):
    path = Path(path)
    payload = (json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + '\n').encode('utf-8')
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as handle:
        handle.write(payload)
    return len(payload)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory', type=Path)
    choice = p.add_mutually_exclusive_group(required=True)
    choice.add_argument('--list', action='store_true')
    choice.add_argument('--unit-id')
    choice.add_argument('--case')
    p.add_argument('--plan', type=Path, default=ROOT / 'examples' / 'pilot-units.json')
    p.add_argument('--scanner', choices=['SAST', 'SCA', 'DAST'])
    p.add_argument('--severity', help='Exact native severity, case-insensitive; no shared ranking')
    p.add_argument('-o', '--output', type=Path)
    a = p.parse_args(argv)
    try:
        raw = a.inventory.read_bytes()
        if a.list:
            if a.output:
                raise SelectionError('Listing uses stdout')
            print(json.dumps(list_units(load_inventory(raw), a.scanner, a.severity), indent=2))
            return 0
        if not a.output or a.scanner or a.severity:
            raise SelectionError('Selection requires output and exact unit or case ID; filters are for listing')
        unit_id = a.unit_id
        if a.case:
            unit_id = pilot_case(json.loads(a.plan.read_bytes()), raw, a.case)['unit_id']
        selected = select_unit(raw, unit_id)
        size = write_new(a.output, selected)
        print(json.dumps({'unit_id': unit_id, 'selected_findings': len(selected['findings']),
                          'output_bytes': size, 'llm_ready': False}, indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print('Selection failed: ' + (str(exc) if isinstance(exc, SelectionError) else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
