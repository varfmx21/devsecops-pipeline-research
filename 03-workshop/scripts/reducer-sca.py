#!/usr/bin/env python3
"""Reduce Grype native JSON to an internal SCA inventory (ADR-006/007).

One finding per active match; groups reference findings from the same artifact.
Ignored matches and full metadata stay in the original report for audit.
No network calls, dependency updates, source hydration or LLM transmission.
"""
import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]


class ReductionError(ValueError):
    pass


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def digest(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def obj(value, field):
    if not isinstance(value, dict):
        raise ReductionError(f'Invalid or missing object: {field}')
    return value


def array(value, field):
    if not isinstance(value, list):
        raise ReductionError(f'Invalid or missing array: {field}')
    return value


def optional_array(value, field):
    return [] if value is None else array(value, field)


def optional_text(value, field):
    if value is None or value == '':
        return None
    if not isinstance(value, str) or not value.strip():
        raise ReductionError(f'Invalid text: {field}')
    return value


def required_text(value, field):
    value = optional_text(value, field)
    if value is None:
        raise ReductionError(f'Missing text: {field}')
    return value


def unique_records(values):
    # Retain original order; discard only identical values.
    return list({canonical(v): v for v in values}.values())


def text_list(value, field):
    return [required_text(v, field) for v in optional_array(value, field)]


def identifier(vulnerability):
    vid = required_text(vulnerability.get('id'), 'vulnerability.id')
    kind = 'cve' if vid.upper().startswith('CVE-') else 'ghsa' if vid.upper().startswith('GHSA-') else 'advisory'
    return {'kind': kind, 'value': vid,
            'namespace': optional_text(vulnerability.get('namespace'), 'vulnerability.namespace')}


def parse_cwes(vulnerability):
    classes = []
    for entry in optional_array(vulnerability.get('cwes'), 'vulnerability.cwes'):
        value = optional_text(obj(entry, 'CWE entry').get('cwe'), 'CWE')
        if value is not None:
            classes.append({'scheme': 'CWE', 'value': value})
    return unique_records(classes)


def extract_package(package, field):
    package = obj(package, field)
    return {'name': required_text(package.get('name'), field + '.name'),
            'version': optional_text(package.get('version'), field + '.version')}


def extract_artifact(artifact):
    artifact = obj(artifact, 'artifact')
    locations = []
    for loc in optional_array(artifact.get('locations'), 'artifact.locations'):
        loc = obj(loc, 'artifact location')
        # These are installation paths in the scanned image, not repository files.
        locations.append({'path': required_text(loc.get('path'), 'location.path'),
                          'layer_id': optional_text(loc.get('layerID'), 'location.layerID')})
    return {'artifact_id': required_text(artifact.get('id'), 'artifact.id'),
            'name': required_text(artifact.get('name'), 'artifact.name'),
            'version': required_text(artifact.get('version'), 'artifact.version'),
            'type': required_text(artifact.get('type'), 'artifact.type'),
            'purl': optional_text(artifact.get('purl'), 'artifact.purl'),
            'locations': locations,
            'upstreams': [extract_package(p, 'artifact.upstream') for p in
                          optional_array(artifact.get('upstreams'), 'artifact.upstreams')]}


def extract_match_details(match):
    details = []
    for entry in array(match.get('matchDetails'), 'matchDetails'):
        entry = obj(entry, 'matchDetail')
        searched = obj(entry.get('searchedBy', {}), 'searchedBy')
        found = obj(entry.get('found', {}), 'found')
        fix = obj(entry.get('fix') or {}, 'matchDetail.fix')
        package = searched.get('package')
        details.append({'type': required_text(entry.get('type'), 'matchDetail.type'),
                        'matcher': optional_text(entry.get('matcher'), 'matchDetail.matcher'),
                        'namespace': optional_text(searched.get('namespace'), 'searchedBy.namespace'),
                        'searched_package': extract_package(package, 'searchedBy.package') if package is not None else None,
                        'searched_cpes': text_list(searched.get('cpes'), 'searchedBy.cpes'),
                        'found_vulnerability_id': optional_text(found.get('vulnerabilityID'), 'found.vulnerabilityID'),
                        'version_constraint': optional_text(found.get('versionConstraint'), 'found.versionConstraint'),
                        # Keep match-specific suggestions even if also in the vulnerability-level list.
                        'suggested_version': optional_text(fix.get('suggestedVersion'), 'fix.suggestedVersion')})
    if not details:
        raise ReductionError('Missing matching evidence')
    return details


def extract_distro(document):
    distro = document.get('distro')
    if distro is None:
        return None
    distro = obj(distro, 'distro')
    name = optional_text(distro.get('name'), 'distro.name')
    version = optional_text(distro.get('version'), 'distro.version')
    if name is None:
        if version is not None:
            raise ReductionError('Distribution version without name')
        return None
    return {'name': name, 'version': version}


def normalize_match(match, report_hash, index, distro):
    match = obj(match, 'match')
    vulnerability = obj(match.get('vulnerability'), 'vulnerability')
    fix = obj(vulnerability.get('fix') or {}, 'vulnerability.fix')
    details = extract_match_details(match)
    pointer = f'/matches/{index}'
    finding = {'finding_id': 'sca-' + digest([report_hash, pointer]),
               'scanner_type': 'SCA', 'tool': 'grype',
               'identifiers': [identifier(vulnerability)], 'title': None,
               'description': optional_text(vulnerability.get('description'), 'vulnerability.description'),
               'severity': {'scale': 'grype_severity',
                            'value': optional_text(vulnerability.get('severity'), 'vulnerability.severity'),
                            'native_code': None, 'source': 'vulnerability.severity'},
               'reliability': {'kind': 'grype_match_types', 'values': sorted({d['type'] for d in details}),
                               'native_code': None},
               'classifications': parse_cwes(vulnerability), 'guidance': None,
               'details': {'artifact': extract_artifact(match.get('artifact')), 'distro': distro,
                           'related_identifiers': unique_records([identifier(obj(v, 'related vulnerability')) for v in
                               optional_array(match.get('relatedVulnerabilities'), 'relatedVulnerabilities')]),
                           'fix': {'state': optional_text(fix.get('state'), 'vulnerability.fix.state'),
                                   'versions': unique_records(text_list(fix.get('versions'), 'fix.versions'))},
                           'match_details': details}}
    related = [pointer + '/' + key for key in ('vulnerability', 'artifact', 'matchDetails', 'relatedVulnerabilities')
               if key in match]
    return {'finding': finding, 'source_ref': {'report_id': 'sca-report-' + report_hash,
                                              'pointer': pointer, 'related_pointers': related}}


def group_findings(records, clustering=True):
    """Group by artifact identity within this scan, never by CVE or package name."""
    groups, artifacts = defaultdict(list), {}
    for record in records:
        f = record['finding']
        artifact = f['details']['artifact']
        aid = artifact['artifact_id']
        if aid in artifacts and artifacts[aid] != artifact:
            raise ReductionError('Conflicting metadata for the same artifact ID')
        artifacts[aid] = artifact
        key = aid if clustering else f['finding_id']
        groups[key].append(f['finding_id'])
    units = []
    for key, ids in sorted(groups.items()):
        units.append({'unit_id': 'sca-unit-' + digest([key, ids]), 'scanner_type': 'SCA',
                      'grouping_basis': 'artifact_identity' if clustering else 'single_detection',
                      'finding_ids': ids})
    return units


def validate_inventory(inventory):
    """Validate the existing schemas using local reference resolution only."""
    schemas = [json.loads((ROOT / 'schemas' / name).read_text(encoding='utf-8'))
               for name in ('finding.schema.json', 'inventory.schema.json')]
    registry = Registry().with_resources((s['$id'], Resource.from_contents(s)) for s in schemas)
    for schema in schemas:
        Draft202012Validator.check_schema(schema)
    error = next(Draft202012Validator(schemas[1], registry=registry).iter_errors(inventory), None)
    if error is not None:
        raise ReductionError('Inventory schema validation failed at ' + '/'.join(map(str, error.absolute_path)))
    records, units = inventory['findings'], inventory['remediation_units']
    ids = [r['finding']['finding_id'] for r in records]
    members = [i for u in units for i in u['finding_ids']]
    if len(set(ids)) != len(ids) or Counter(ids) != Counter(members):
        raise ReductionError('Finding identity or group conservation failed')
    if len({u['unit_id'] for u in units}) != len(units):
        raise ReductionError('Duplicate unit ID')
    if len(inventory['reports']) != 1:
        raise ReductionError('Expected a single Grype report')
    report = inventory['reports'][0]
    if report['scanner_type'] != 'SCA' or report['tool'] != 'grype':
        raise ReductionError('Expected SCA report metadata')
    if report['active_detection_count'] != len(records) or report['raw_result_count'] != len(records):
        raise ReductionError('Active match count mismatch')
    if report['ignored_pointer'] != '/ignoredMatches':
        raise ReductionError('Missing audit pointer')
    expected_pointers = {f'/matches/{i}' for i in range(len(records))}
    pointers = {r['source_ref']['pointer'] for r in records}
    if expected_pointers != pointers or any(r['source_ref']['report_id'] != report['report_id'] or
            r['finding']['scanner_type'] != 'SCA' for r in records):
        raise ReductionError('Source pointer conservation failed')
    artifact_by_id = {r['finding']['finding_id']: r['finding']['details']['artifact']['artifact_id'] for r in records}
    for unit in units:
        if unit['scanner_type'] != 'SCA':
            raise ReductionError('Mixed scanner unit')
        if unit['grouping_basis'] == 'artifact_identity':
            if len({artifact_by_id[i] for i in unit['finding_ids']}) != 1:
                raise ReductionError('Mixed artifact unit')
        elif unit['grouping_basis'] != 'single_detection' or len(unit['finding_ids']) != 1:
            raise ReductionError('Invalid SCA grouping')


def reduce_grype(raw, target_repo, artifact_path, *, scan_commit=None, workflow_run_id=None,
                 clustering=True, scan_completion='unknown'):
    document = obj(json.loads(raw), 'report')
    descriptor = obj(document.get('descriptor'), 'descriptor')
    if descriptor.get('name', '').lower() != 'grype':
        raise ReductionError('Expected Grype native JSON')
    version = required_text(descriptor.get('version'), 'descriptor.version')
    if scan_completion not in ('unknown', 'completed'):
        raise ReductionError('Failed or invalid scan completion')
    # Native JSON does not attest successful workflow execution. A completed
    # status must be provided by the caller using verified external evidence.
    config = obj(descriptor.get('configuration') or {}, 'descriptor.configuration')
    db = obj(descriptor.get('db') or {}, 'descriptor.db')
    db_status = obj(db.get('status') or {}, 'descriptor.db.status')
    if db_status.get('valid') is False:
        raise ReductionError('Grype database reported invalid')
    matches = array(document.get('matches'), 'matches')
    ignored = array(document.get('ignoredMatches'), 'ignoredMatches')
    for ignored_match in ignored:
        rules = array(obj(ignored_match, 'ignored match').get('appliedIgnoreRules'), 'appliedIgnoreRules')
        if not rules or any(not isinstance(rule, dict) for rule in rules):
            raise ReductionError('Missing or invalid filtered match exclusion reason')
    required_text(target_repo, 'target repository')
    required_text(artifact_path, 'artifact path')
    report_hash = hashlib.sha256(raw).hexdigest()
    distro = extract_distro(document)
    records = [normalize_match(m, report_hash, i, distro) for i, m in enumerate(matches)]
    units = group_findings(records, clustering)
    notes = []
    if scan_completion == 'unknown':
        notes.append('Scan completion not established from workflow evidence; offline analysis only.')
    if config.get('only-fixed') is True:
        notes.append('only-fixed=true: active matches exclude vulnerabilities without a reported fix; see ignoredMatches.')
    if db_status.get('valid') is not True:
        notes.append('Database validity not explicitly confirmed in the report.')
    source = obj(document.get('source') or {}, 'source')
    target = source.get('target')
    identity = None
    if isinstance(target, dict):
        for key in ('manifestDigest', 'imageID', 'userInput'):
            if target.get(key):
                identity = required_text(target[key], 'source.target.' + key)
                break
    elif isinstance(target, str):
        identity = optional_text(target, 'source.target')
    report = {'report_id': 'sca-report-' + report_hash, 'scanner_type': 'SCA', 'tool': 'grype',
              'tool_version': version, 'format': 'Grype JSON', 'artifact_path': artifact_path,
              'sha256': report_hash, 'scan_commit': scan_commit, 'workflow_run_id': workflow_run_id,
              'completion': scan_completion, 'coverage_notes': notes, 'target_identity': identity,
              'config_ref': artifact_path + '#/descriptor/configuration' if 'configuration' in descriptor else None,
              'diagnostics_ref': None,
              'database_ref': artifact_path + '#/descriptor/db' if 'db' in descriptor else None,
              # As in the example contract, raw_result_count counts matches[], not ignoredMatches[].
              'raw_result_count': len(matches), 'active_detection_count': len(matches),
              'ignored_count': len(ignored), 'ignored_pointer': '/ignoredMatches'}
    inventory = {'schema_version': '1.0.0',
                 'inventory_id': 'inventory-' + digest([report_hash, target_repo, scan_commit, workflow_run_id, clustering, scan_completion]),
                 'repository': target_repo, 'baseline_commit': scan_commit, 'reports': [report],
                 'findings': records, 'remediation_units': units}
    validate_inventory(inventory)
    stats = {'raw_results': len(matches), 'ignored_matches': len(ignored),
             'total_reported_matches': len(matches) + len(ignored),
             'distinct_advisories': len({m['vulnerability']['id'] for m in matches}),
             'distinct_artifacts': len({m['artifact']['id'] for m in matches}),
             'match_detail_records': sum(len(m['matchDetails']) for m in matches),
             'normalized_findings': len(records), 'candidate_units': len(units),
             'coverage_notes': len(notes)}
    return inventory, stats


def encode(value, compact=False):
    return ((canonical(value) if compact else json.dumps(value, ensure_ascii=False, indent=2)) + '\n').encode('utf-8')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--target-repo', required=True)
    parser.add_argument('--scan-commit', help='Verified scanned commit; omit if unknown')
    parser.add_argument('--workflow-run-id', help='Verified Actions run ID; omit if unknown')
    parser.add_argument('--scan-completion', choices=('unknown', 'completed', 'failed'), default='unknown',
                        help='Use completed only with independently verified execution evidence')
    parser.add_argument('-o', '--output', type=Path, required=True)
    parser.add_argument('--compact', action='store_true')
    parser.add_argument('--no-cluster', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.input.resolve() == args.output.resolve():
            raise ReductionError('Refusing to overwrite original report')
        raw = args.input.read_bytes()
        inventory, stats = reduce_grype(raw, args.target_repo, args.input.as_posix(),
                                        scan_commit=args.scan_commit, workflow_run_id=args.workflow_run_id,
                                        clustering=not args.no_cluster, scan_completion=args.scan_completion)
        output = encode(inventory, args.compact)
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
