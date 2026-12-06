#!/usr/bin/env python3
"""Combine three scanner inventories without changing findings or candidate groups.

Offline corpus integration only; not a remediation authorization or LLM input.
Uses existing JSON schemas and verifies raw report hashes and source pointers.
"""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from copy import deepcopy
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
SCANNERS = {'SAST': ('semgrep', 'SARIF 2.1.0'),
            'SCA': ('grype', 'Grype JSON'),
            'DAST': ('zap', 'ZAP Traditional JSON')}


class CombinationError(ValueError):
    """The inventories cannot be combined without compromising integrity."""


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def encode(value, compact=False):
    return ((canonical(value) if compact else json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)) + '\n').encode('utf-8')


def validator():
    schemas = [json.loads((ROOT / 'schemas' / name).read_bytes())
               for name in ('finding.schema.json', 'inventory.schema.json')]
    for schema in schemas:
        Draft202012Validator.check_schema(schema)
    registry = Registry().with_resources((s['$id'], Resource.from_contents(s)) for s in schemas)
    return Draft202012Validator(schemas[1], registry=registry)


def validate_inventory(inventory, check):
    error = next(check.iter_errors(inventory), None)
    if error is not None:
        raise CombinationError('Invalid inventory schema at ' + '/'.join(map(str, error.absolute_path)))
    reports = {r['report_id']: r for r in inventory['reports']}
    if len(reports) != len(inventory['reports']):
        raise CombinationError('Duplicate report ID')
    findings = {r['finding']['finding_id']: r for r in inventory['findings']}
    if len(findings) != len(inventory['findings']):
        raise CombinationError('Duplicate finding ID')
    if len({u['unit_id'] for u in inventory['remediation_units']}) != len(inventory['remediation_units']):
        raise CombinationError('Duplicate unit ID')
    counts, pointers = Counter(), set()
    for row in inventory['findings']:
        f, ref = row['finding'], row['source_ref']
        report = reports.get(ref['report_id'])
        if report is None or (f['scanner_type'], f['tool']) != (report['scanner_type'], report['tool']):
            raise CombinationError('Invalid finding-to-report reference')
        key = (ref['report_id'], ref['pointer'])
        if key in pointers:
            raise CombinationError('Duplicate source pointer')
        pointers.add(key)
        counts[ref['report_id']] += 1
    for report in reports.values():
        if counts[report['report_id']] != report['active_detection_count']:
            raise CombinationError('Report detection count mismatch')
        if (report['tool'], report['format']) != SCANNERS[report['scanner_type']]:
            raise CombinationError('Unexpected scanner profile')
        if report['completion'] == 'failed':
            raise CombinationError('Failed scan cannot enter inventory')
    members = []
    for unit in inventory['remediation_units']:
        unit_reports = set()
        for fid in unit['finding_ids']:
            row = findings.get(fid)
            if row is None or row['finding']['scanner_type'] != unit['scanner_type']:
                raise CombinationError('Invalid unit membership')
            unit_reports.add(row['source_ref']['report_id'])
            members.append(fid)
        if len(unit_reports) != 1:
            raise CombinationError('Unit spans multiple reports')
    if Counter(members) != Counter(list(findings)):
        raise CombinationError('Unit membership is not an exact partition')


def resolve_pointer(document, pointer):
    """Resolve RFC 6901 JSON Pointer (no URI fragments or negative indices)."""
    if not pointer.startswith('/'):
        raise CombinationError('Invalid source pointer')
    value = document
    try:
        for token in pointer[1:].split('/'):
            if re.search(r'~(?![01])', token):
                raise CombinationError('Invalid JSON Pointer escape')
            token = token.replace('~1', '/').replace('~0', '~')
            if isinstance(value, list):
                if not re.fullmatch(r'0|[1-9][0-9]*', token):
                    raise CombinationError('Invalid JSON Pointer array index')
                value = value[int(token)]
            elif isinstance(value, dict):
                value = value[token]
            else:
                raise CombinationError('Source pointer does not resolve')
    except (KeyError, IndexError, ValueError) as exc:
        raise CombinationError('Source pointer does not resolve') from exc
    return value


def expected_sources(document, scanner):
    """Independently enumerate the supported raw detection locations."""
    if scanner == 'SAST':
        results = [(ri, si, result) for ri, run in enumerate(document['runs'])
                   for si, result in enumerate(run['results'])]
        return len(results), {f'/runs/{ri}/results/{si}/locations/{li}'
                              for ri, si, r in results for li in range(len(r['locations']))}
    if scanner == 'SCA':
        return len(document['matches']), {f'/matches/{i}' for i in range(len(document['matches']))}
    alerts = [(si, ai, a) for si, site in enumerate(document['site'])
              for ai, a in enumerate(site['alerts'])]
    return len(alerts), {f'/site/{si}/alerts/{ai}/instances/{ii}'
                         for si, ai, a in alerts for ii in range(len(a['instances']))}


def verify_sources(inventory, repo_root):
    """Verify report integrity, complete pointer coverage and audit references locally."""
    root = Path(repo_root).resolve()
    for report in inventory['reports']:
        path = Path(report['artifact_path'])
        if path.is_absolute():
            raise CombinationError('Absolute report path is not supported')
        path = (root / path).resolve()
        if not path.is_relative_to(root):
            raise CombinationError('Report path escapes repository')
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != report['sha256']:
            raise CombinationError('Original report hash mismatch')
        document = json.loads(raw)
        count, expected = expected_sources(document, report['scanner_type'])
        rows = [r for r in inventory['findings'] if r['source_ref']['report_id'] == report['report_id']]
        if count != report['raw_result_count'] or {r['source_ref']['pointer'] for r in rows} != expected:
            raise CombinationError('Original detection coverage mismatch')
        for row in rows:
            ref = row['source_ref']
            for pointer in [ref['pointer'], *ref['related_pointers']]:
                resolve_pointer(document, pointer)
        # Audit references in the current contracts point to the same raw report.
        for field in ('config_ref', 'diagnostics_ref', 'database_ref'):
            ref = report[field]
            if ref is not None:
                name, sep, pointer = ref.partition('#')
                if name != report['artifact_path']:
                    raise CombinationError('Unsupported external audit reference')
                if sep:
                    resolve_pointer(document, pointer)
        ignored = report['ignored_pointer']
        if ignored is None:
            if report['ignored_count'] or (report['scanner_type'] == 'SCA' and document.get('ignoredMatches')):
                raise CombinationError('Missing ignored-match audit pointer')
        else:
            values = resolve_pointer(document, ignored)
            if (report['scanner_type'] != 'SCA' or ignored != '/ignoredMatches'
                    or not isinstance(values, list) or len(values) != report['ignored_count']):
                raise CombinationError('Ignored-match count or pointer mismatch')


def combine_inventories(inventories, repo_root, *, require_verified_baseline=False):
    """Validate one inventory per scanner and preserve all records verbatim."""
    if len(inventories) != 3:
        raise CombinationError('Exactly three scanner inventories are required')
    check = validator()
    by_scanner = {}
    for inventory in inventories:
        validate_inventory(inventory, check)
        if len(inventory['reports']) != 1:
            raise CombinationError('Expected one report per input inventory')
        scanner = inventory['reports'][0]['scanner_type']
        if scanner in by_scanner:
            raise CombinationError('Duplicate scanner inventory')
        by_scanner[scanner] = inventory
    if set(by_scanner) != set(SCANNERS):
        raise CombinationError('SAST, SCA and DAST are all required')
    ordered = [by_scanner[s] for s in SCANNERS]
    repositories = {i['repository'] for i in ordered}
    if len(repositories) != 1:
        raise CombinationError('Different target repositories')
    commits = [v for i in ordered for v in (i['baseline_commit'], i['reports'][0]['scan_commit'])]
    known = {v for v in commits if v is not None}
    if len(known) > 1:
        raise CombinationError('Conflicting baseline commits')
    baseline = next(iter(known)) if known and all(v is not None for v in commits) else None
    if require_verified_baseline and (baseline is None or any(i['reports'][0]['completion'] != 'completed' for i in ordered)):
        raise CombinationError('Missing common baseline or completed scan metadata')
    for inventory in ordered:
        verify_sources(inventory, repo_root)
    combined = {'schema_version': '1.0.0', 'inventory_id': 'inventory-' + digest(ordered),
                'repository': ordered[0]['repository'], 'baseline_commit': baseline,
                'reports': [deepcopy(r) for i in ordered for r in i['reports']],
                'findings': [deepcopy(r) for i in ordered for r in i['findings']],
                'remediation_units': [deepcopy(u) for i in ordered for u in i['remediation_units']]}
    validate_inventory(combined, check)
    stats = {'input_inventories': 3, 'reports': len(combined['reports']),
             'normalized_findings': len(combined['findings']), 'candidate_units': len(combined['remediation_units']),
             'source_pointers_verified': len(combined['findings']),
             'ignored_matches': sum(r['ignored_count'] for r in combined['reports']),
             'baseline_commit': baseline,
             'scan_completion': {r['scanner_type']: r['completion'] for r in combined['reports']},
             'by_scanner': {s: {'findings': len(i['findings']), 'candidate_units': len(i['remediation_units'])}
                            for s, i in by_scanner.items()}}
    return combined, stats


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path, nargs=3)
    parser.add_argument('-o', '--output', type=Path, required=True)
    parser.add_argument('--repo-root', type=Path, default=ROOT.parent)
    parser.add_argument('--compact', action='store_true')
    parser.add_argument('--require-verified-baseline', action='store_true',
                        help='Require consistent non-null commit and completed scan metadata; does not authenticate provenance')
    args = parser.parse_args(argv)
    try:
        if args.output.exists() or any(args.output.resolve() == p.resolve() for p in args.inputs):
            raise CombinationError('Refusing to overwrite an existing file')
        raws = [p.read_bytes() for p in args.inputs]
        combined, stats = combine_inventories([json.loads(r) for r in raws], args.repo_root,
                                              require_verified_baseline=args.require_verified_baseline)
        output = encode(combined, args.compact)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('xb') as f:
            f.write(output)
        stats.update(input_bytes=sum(map(len, raws)), output_bytes=len(output),
                     size_change_percent=round(100*(len(output)/sum(map(len, raws))-1), 2))
        print(json.dumps(stats, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print('Combination failed: ' + (str(exc) if isinstance(exc, CombinationError) else 'invalid input or output unavailable'), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
