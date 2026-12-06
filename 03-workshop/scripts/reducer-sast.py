#!/usr/bin/env python3
"""Reduce Semgrep SARIF 2.1.0 to an internal SAST inventory (ADR-007).

One finding per result location; grouping is a separate set of references.
Raw snippets are retained for internal evidence. This output is NOT an LLM
request. Context selection, sanitization and authorization happen later.
"""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
LEVELS = {'none', 'note', 'warning', 'error'}
SQL_RULES = frozenset({
    'python.django.security.injection.tainted-sql-string.tainted-sql-string',
    'python.flask.security.injection.tainted-sql-string.tainted-sql-string',
    'python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query',
})


class ReductionError(ValueError):
    pass


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def digest(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def parse_tags(rule):
    classifications, confidence = set(), set()
    tags = rule.get('properties', {}).get('tags', [])
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        raise ReductionError('Invalid rule tags')
    for tag in tags:
        tag = tag.strip()
        match = re.match(r'^CWE-(\d+)\b', tag, re.I)
        if match and int(match.group(1)) > 0:
            classifications.add(('CWE', 'CWE-' + str(int(match.group(1)))))
        elif tag.upper().startswith('OWASP-') and tag[6:].strip():
            classifications.add(('OWASP', tag[6:].strip()))
        elif re.fullmatch(r'(LOW|MEDIUM|HIGH)\s+CONFIDENCE', tag, re.I):
            confidence.add(tag.split()[0].upper())
    return ([{'scheme': s, 'value': v} for s, v in sorted(classifications)], sorted(confidence))


def resolve_severity(result, rule):
    if 'level' in result:
        level, source = result['level'], 'result'
    elif 'level' in rule.get('defaultConfiguration', {}):
        level, source = rule['defaultConfiguration']['level'], 'rule_default'
    else:
        level, source = 'warning', 'sarif_default'
    if level not in LEVELS:
        raise ReductionError('Invalid SARIF severity')
    return {'scale': 'sarif_level', 'value': level, 'native_code': None, 'source': source}


def positive_int(value, field):
    if type(value) is not int or value < 1:
        raise ReductionError(f'Invalid {field}')
    return value


def extract_location(location):
    physical = location.get('physicalLocation', {})
    artifact = physical.get('artifactLocation', {})
    uri = artifact.get('uri')
    # Restricted Semgrep profile: repository-relative POSIX path, no URI
    # decoding or arbitrary SARIF base resolution. No filesystem reads here.
    if (not isinstance(uri, str) or not uri or uri.startswith('/') or
            any(c in uri for c in ('\\', ':', '%', '?', '#', '\x00')) or
            '..' in uri.split('/') or artifact.get('uriBaseId') not in (None, '%SRCROOT%')):
        raise ReductionError('Unsupported or unsafe artifact location')
    path = PurePosixPath(uri).as_posix()
    if path == '.':
        raise ReductionError('Missing file path')
    region = physical.get('region', {})
    start = positive_int(region.get('startLine'), 'startLine')
    end = positive_int(region.get('endLine', start), 'endLine')
    sc, ec = region.get('startColumn'), region.get('endColumn')
    for value, name in ((sc, 'startColumn'), (ec, 'endColumn')):
        if value is not None:
            positive_int(value, name)
    if end < start or (start == end and sc is not None and ec is not None and ec < sc):
        raise ReductionError('Invalid source region')
    snippet = region.get('snippet', {}).get('text')
    if snippet is not None and not isinstance(snippet, str):
        raise ReductionError('Invalid snippet')
    return {'file_path': path, 'start_line': start, 'end_line': end,
            'start_column': sc, 'end_column': ec, 'snippet': snippet or None}


def compatible(a, b):
    """Retain the original reducer's location-aware clustering hypothesis."""
    x, y = a['finding'], b['finding']
    p, q = x['details'], y['details']
    if p['file_path'] != q['file_path']:
        return False
    rid, sid = x['identifiers'][0]['value'], y['identifiers'][0]['value']
    span = ('start_line', 'end_line', 'start_column', 'end_column')
    if all(p[k] == q[k] for k in span):
        if rid == sid:
            return True
        cwes = lambda f: {c['value'] for c in f['classifications'] if c['scheme'] == 'CWE'}
        if p['snippet'] is not None and p['snippet'] == q['snippet'] and cwes(x) & cwes(y):
            return True
    if rid in SQL_RULES and sid in SQL_RULES and rid != sid:
        return max(p['start_line'], q['start_line']) <= min(p['end_line'], q['end_line']) + 1
    return False


def group_findings(records, enabled=True):
    # Never group across SARIF runs or different original URI bases.
    buckets = defaultdict(list)
    for record in records:
        buckets[(record['source_ref']['pointer'].split('/')[2],
                 record['_uri_base'], record['finding']['details']['file_path'])].append(record)
    units = []
    for items in buckets.values():
        parent = list(range(len(items)))
        def root(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i
        if enabled:
            for i, a in enumerate(items):
                for j in range(i + 1, len(items)):
                    if compatible(a, items[j]):
                        parent[root(j)] = root(i)
        groups = defaultdict(list)
        for i, item in enumerate(items):
            groups[root(i)].append(item['finding']['finding_id'])
        for ids in groups.values():
            ids.sort()
            units.append({'unit_id': 'sast-unit-' + digest(ids), 'scanner_type': 'SAST',
                          'grouping_basis': 'code_region' if len(ids) > 1 else 'single_detection',
                          'finding_ids': ids})
    return sorted(units, key=lambda u: u['unit_id'])


def validate_inventory(inventory):
    """Use the committed schemas, with local-only reference resolution."""
    schemas = [json.loads((ROOT / 'schemas' / name).read_text(encoding='utf-8'))
               for name in ('finding.schema.json', 'inventory.schema.json')]
    registry = Registry().with_resources((s['$id'], Resource.from_contents(s)) for s in schemas)
    for s in schemas:
        Draft202012Validator.check_schema(s)
    errors = list(Draft202012Validator(schemas[1], registry=registry).iter_errors(inventory))
    if errors:
        # Avoid dumping raw evidence, which may contain secrets, to logs.
        raise ReductionError('Inventory schema validation failed at ' + '/'.join(map(str, errors[0].absolute_path)))
    ids = [r['finding']['finding_id'] for r in inventory['findings']]
    members = [i for u in inventory['remediation_units'] for i in u['finding_ids']]
    if len(set(ids)) != len(ids) or Counter(ids) != Counter(members):
        raise ReductionError('Finding identity or group conservation failed')


def reduce_sarif(raw, target_repo, artifact_path, *, scan_commit=None, workflow_run_id=None, clustering=True):
    document = json.loads(raw)
    if not isinstance(document, dict) or document.get('version') != '2.1.0':
        raise ReductionError('Expected SARIF 2.1.0')
    runs = document.get('runs')
    if not isinstance(runs, list) or not runs:
        raise ReductionError('Missing runs')
    if not isinstance(target_repo, str) or not target_repo.strip():
        raise ReductionError('Target repository is required')
    report_hash = hashlib.sha256(raw).hexdigest()
    report_id = 'sast-report-' + report_hash
    records, notes, versions = [], [], set()
    raw_count = active_rules = rule_count = expected_locations = 0
    for ri, run in enumerate(runs):
        driver = run.get('tool', {}).get('driver', {})
        if driver.get('name', '').strip().lower() not in {'semgrep', 'semgrep oss'}:
            raise ReductionError('Expected Semgrep driver')
        versions.add(driver.get('semanticVersion') or driver.get('version'))
        invocations = run.get('invocations', [])
        if not invocations or any(i.get('executionSuccessful') is not True for i in invocations):
            raise ReductionError('Scan completion false or missing')
        for ii, invocation in enumerate(invocations):
            for ni, notification in enumerate(invocation.get('toolExecutionNotifications', [])):
                notes.append(f'Run {ri}, invocation {ii}, notification {ni}: {notification.get("level", "unknown")}; see original report.')
        rules = {}
        for idx, rule in enumerate(driver.get('rules', [])):
            rid = rule.get('id')
            if not isinstance(rid, str) or not rid or rid in rules:
                raise ReductionError('Missing or duplicate rule ID')
            rules[rid] = (idx, rule)
        results = run.get('results')
        if not isinstance(results, list):
            raise ReductionError('Missing results array')
        raw_count += len(results)
        rule_count += len(rules)
        active_rules += len({r.get('ruleId') for r in results})
        for si, result in enumerate(results):
            rid = result.get('ruleId')
            if rid not in rules:
                raise ReductionError('Unresolved rule ID')
            if result.get('kind', 'fail') != 'fail':
                raise ReductionError('Unsupported non-failure SARIF result')
            rule_index, rule = rules[rid]
            message = result.get('message', {}).get('text')
            if not isinstance(message, str) or not message.strip():
                raise ReductionError('Missing result message')
            locations = result.get('locations')
            if not isinstance(locations, list) or not locations:
                raise ReductionError('Missing result locations')
            expected_locations += len(locations)
            classes, confidence = parse_tags(rule)
            for li, location in enumerate(locations):
                result_pointer = f'/runs/{ri}/results/{si}'
                pointer = f'{result_pointer}/locations/{li}'
                finding = {'finding_id': 'sast-' + digest([report_hash, pointer]),
                           'scanner_type': 'SAST', 'tool': 'semgrep',
                           'identifiers': [{'kind': 'rule', 'value': rid, 'namespace': None}],
                           'title': None, 'description': message,
                           'severity': resolve_severity(result, rule),
                           'reliability': {'kind': 'semgrep_confidence', 'values': confidence, 'native_code': None},
                           'classifications': classes, 'guidance': None,
                           'details': extract_location(location)}
                records.append({'finding': finding,
                                'source_ref': {'report_id': report_id, 'pointer': pointer,
                                               'related_pointers': [result_pointer, f'/runs/{ri}/tool/driver/rules/{rule_index}']},
                                '_uri_base': location['physicalLocation']['artifactLocation'].get('uriBaseId')})
    if len(records) != expected_locations:
        raise ReductionError('Source location conservation failed')
    units = group_findings(records, clustering)
    for record in records:
        del record['_uri_base']
    if len(versions) > 1:
        notes.append('Multiple scanner versions in the original report; see each run.')
    report = {'report_id': report_id, 'scanner_type': 'SAST', 'tool': 'semgrep',
              'tool_version': next(iter(versions)) if len(versions) == 1 else None,
              'format': 'SARIF 2.1.0', 'artifact_path': artifact_path, 'sha256': report_hash,
              'scan_commit': scan_commit, 'workflow_run_id': workflow_run_id, 'completion': 'completed',
              'coverage_notes': notes, 'target_identity': None, 'config_ref': None,
              'diagnostics_ref': artifact_path, 'database_ref': None,
              'raw_result_count': raw_count, 'active_detection_count': expected_locations,
              'ignored_count': 0, 'ignored_pointer': None}
    inventory = {'schema_version': '1.0.0',
                 'inventory_id': 'inventory-' + digest([report_hash, target_repo, scan_commit, workflow_run_id, clustering]),
                 'repository': target_repo, 'baseline_commit': scan_commit,
                 'reports': [report], 'findings': records, 'remediation_units': units}
    validate_inventory(inventory)
    stats = {'rules': rule_count, 'active_rules': active_rules, 'raw_results': raw_count,
             'location_detections': expected_locations, 'normalized_findings': len(records),
             'candidate_units': len(units), 'diagnostic_notes': len(notes)}
    return inventory, stats


def encode(value, compact=False):
    return ((canonical(value) if compact else json.dumps(value, ensure_ascii=False, indent=2)) + '\n').encode('utf-8')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--target-repo', required=True)
    parser.add_argument('--scan-commit', help='Verified scanned commit; omit if unknown')
    parser.add_argument('--workflow-run-id', help='Verified Actions run ID; omit if unknown')
    parser.add_argument('-o', '--output', type=Path, required=True)
    parser.add_argument('--compact', action='store_true')
    parser.add_argument('--no-cluster', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.input.resolve() == args.output.resolve():
            raise ReductionError('Refusing to overwrite original report')
        raw = args.input.read_bytes()
        inventory, stats = reduce_sarif(raw, args.target_repo, args.input.as_posix(),
                                        scan_commit=args.scan_commit, workflow_run_id=args.workflow_run_id,
                                        clustering=not args.no_cluster)
        output = encode(inventory, args.compact)
        # Exclusive creation protects the baseline and all previous outputs.
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('xb') as f:
            f.write(output)
        stats.update(original_bytes=len(raw), reduced_bytes=len(output),
                     reduction_percent=round(100 * (1 - len(output) / len(raw)), 2))
        print(json.dumps(stats, indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print(f'Reduction failed: {type(exc).__name__}: {exc if isinstance(exc, ReductionError) else "invalid input or output unavailable"}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
