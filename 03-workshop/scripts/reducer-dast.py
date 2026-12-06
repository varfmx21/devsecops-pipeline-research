#!/usr/bin/env python3
"""Reduce ZAP Traditional JSON to an internal DAST inventory (ADR-007).

One finding per alert instance; groups reference findings by site and alertRef.
The original report retains full URLs, report diagnostics and audit metadata.
No network calls, payload execution, source hydration or LLM transmission.
"""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote_plus, urlsplit

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
RISK = {'0': 'Informational', '1': 'Low', '2': 'Medium', '3': 'High'}
CONFIDENCE = {'0': 'False Positive', '1': 'Low', '2': 'Medium',
              '3': 'High', '4': 'Confirmed'}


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


def optional_text(value, field):
    if value is None or value == '':
        return None
    if not isinstance(value, str):
        raise ReductionError(f'Invalid text: {field}')
    # Keep meaningful original text, including markup and evidence, verbatim.
    return value if value.strip() else None


def required_text(value, field):
    value = optional_text(value, field)
    if value is None:
        raise ReductionError(f'Missing text: {field}')
    return value


def integer(value, field):
    if type(value) is int:
        return value
    if isinstance(value, str) and re.fullmatch(r'-?[0-9]+', value):
        return int(value)
    raise ReductionError(f'Invalid integer: {field}')


def code_label(value, mapping, field):
    if value is None or value == '':
        return None, None
    # The supported ZAP profile supplies string codes. Preserve the code.
    code = str(integer(value, field))
    if code not in mapping:
        raise ReductionError(f'Unsupported native code: {field}')
    return code, mapping[code]


def parse_classifications(alert):
    classes = []
    for key, scheme in (('cweid', 'CWE'), ('wascid', 'WASC')):
        value = alert.get(key)
        if value is not None and value != '':
            number = integer(value, key)
            if number > 0:
                classes.append({'scheme': scheme, 'value': f'{scheme}-{number}'})
    return classes


def parse_url(value, field):
    """Interpret an HTTP URL as data only, never contact it."""
    value = required_text(value, field)
    if any(ord(c) < 32 or ord(c) == 127 for c in value) or '\\' in value:
        raise ReductionError(f'Unsupported URL characters: {field}')
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise ReductionError(f'Invalid URL: {field}') from exc
    if (parts.scheme not in ('http', 'https') or not parts.hostname or
            parts.username is not None or parts.password is not None or
            port == 0 or parts.netloc.endswith(':')):
        raise ReductionError(f'Expected an HTTP(S) URL without userinfo: {field}')
    origin = (parts.scheme, parts.hostname, port if port is not None else
              (443 if parts.scheme == 'https' else 80))
    return parts, origin


def extract_site(site):
    site = obj(site, 'site')
    value = required_text(site.get('@name'), 'site.@name')
    parts, origin = parse_url(value, 'site.@name')
    if parts.path not in ('', '/') or parts.query or parts.fragment:
        raise ReductionError('Expected site identity without route, query or fragment')
    if '@host' in site and required_text(site['@host'], 'site.@host').lower().strip('[]') != origin[1]:
        raise ReductionError('Conflicting site host')
    if '@port' in site and integer(site['@port'], 'site.@port') != origin[2]:
        raise ReductionError('Conflicting site port')
    if '@ssl' in site and str(site['@ssl']).lower() != str(origin[0] == 'https').lower():
        raise ReductionError('Conflicting site protocol')
    return value.rstrip('/'), origin


def extract_location(instance, site, origin):
    parts, instance_origin = parse_url(instance.get('uri'), 'instance.uri')
    if instance_origin != origin:
        raise ReductionError('Instance URL outside its reported site')
    # Keep the encoded path and query parameter names; values and fragments
    # remain recoverable from the original report, not this internal route.
    names = []
    for pair in parts.query.split('&'):
        if pair:
            name = unquote_plus(pair.split('=', 1)[0], errors='replace')
            if name and name not in names:
                names.append(name)
    return {'site': site, 'route': parts.path or '/', 'query_parameter_names': names,
            'method': optional_text(instance.get('method'), 'instance.method'),
            'parameter': optional_text(instance.get('param'), 'instance.param'),
            'attack': optional_text(instance.get('attack'), 'instance.attack'),
            'evidence': optional_text(instance.get('evidence'), 'instance.evidence'),
            'other_info': optional_text(instance.get('otherinfo'), 'instance.otherinfo')}


def extract_alert(alert):
    alert = obj(alert, 'alert')
    ref = required_text(alert.get('alertRef'), 'alertRef')
    plugin = required_text(alert.get('pluginid'), 'pluginid')
    title = required_text(alert.get('alert') or alert.get('name'), 'alert name')
    alternate = optional_text(alert.get('name'), 'name')
    if alternate is not None and alternate != title:
        # Do not silently drop non-redundant alternative names in another profile.
        raise ReductionError('Conflicting alert and name fields')
    risk_code, risk = code_label(alert.get('riskcode'), RISK, 'riskcode')
    confidence_code, confidence = code_label(alert.get('confidence'), CONFIDENCE, 'confidence')
    if type(alert.get('systemic')) is not bool:
        raise ReductionError('Missing or invalid systemic flag')
    instances = array(alert.get('instances'), 'instances')
    count = integer(alert.get('count'), 'alert.count')
    if count < 1 or count != len(instances):
        raise ReductionError('Alert count does not match instances')
    common = {'scanner_type': 'DAST', 'tool': 'zap',
              'identifiers': [{'kind': 'alert_ref', 'value': ref, 'namespace': None},
                              {'kind': 'plugin', 'value': plugin, 'namespace': None}],
              'title': title, 'description': optional_text(alert.get('desc'), 'alert.desc'),
              'severity': {'scale': 'zap_risk', 'value': risk, 'native_code': risk_code,
                           'source': 'riskcode' if risk_code is not None else None},
              'reliability': {'kind': 'zap_confidence', 'values': [confidence] if confidence is not None else [],
                              'native_code': confidence_code},
              'classifications': parse_classifications(alert),
              'guidance': optional_text(alert.get('solution'), 'alert.solution')}
    specific = {'alert_other_info': optional_text(alert.get('otherinfo'), 'alert.otherinfo'),
                'systemic': alert['systemic'], 'alert_instance_count': count}
    return common, specific, instances


def normalize_instance(instance, common, specific, site, origin, report_hash, si, ai, ii):
    instance = obj(instance, 'instance')
    site_pointer = f'/site/{si}'
    alert_pointer = f'{site_pointer}/alerts/{ai}'
    pointer = f'{alert_pointer}/instances/{ii}'
    finding = {'finding_id': 'dast-' + digest([report_hash, pointer]), **common,
               'details': {**extract_location(instance, site, origin), **specific}}
    return {'finding': finding, 'source_ref': {'report_id': 'dast-report-' + report_hash,
                                              'pointer': pointer,
                                              'related_pointers': [site_pointer, alert_pointer]}}


def group_findings(records, clustering=True):
    """Preserve ZAP's site + alertRef grouping, not pluginid or CWE alone."""
    groups = defaultdict(list)
    for record in records:
        f = record['finding']
        key = (f['details']['site'], f['identifiers'][0]['value']) if clustering else (f['finding_id'],)
        groups[key].append(f['finding_id'])
    return [{'unit_id': 'dast-unit-' + digest([key, ids]), 'scanner_type': 'DAST',
             'grouping_basis': 'site_alert_ref' if clustering else 'single_detection',
             'finding_ids': ids} for key, ids in sorted(groups.items())]


def validate_inventory(inventory, document=None):
    """Validate schemas locally and check identities, grouping and source coverage."""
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
        raise ReductionError('Expected a single ZAP report')
    report = inventory['reports'][0]
    if report['scanner_type'] != 'DAST' or report['tool'] != 'zap':
        raise ReductionError('Expected DAST report metadata')
    if report['active_detection_count'] != len(records) or report['ignored_count'] != 0:
        raise ReductionError('DAST instance count mismatch')
    pointers = []
    for record in records:
        ref, f = record['source_ref'], record['finding']
        pointer = ref['pointer']
        if not re.fullmatch(r'/site/\d+/alerts/\d+/instances/\d+', pointer):
            raise ReductionError('Invalid instance pointer')
        if (ref['report_id'] != report['report_id'] or f['scanner_type'] != 'DAST' or
                f['finding_id'] != 'dast-' + digest([report['sha256'], pointer]) or
                ref['related_pointers'] != [pointer.split('/alerts/')[0], pointer.split('/instances/')[0]]):
            raise ReductionError('Source identity mismatch')
        pointers.append(pointer)
    if len(set(pointers)) != len(pointers):
        raise ReductionError('Duplicate instance pointer')
    if document is not None:
        expected = [f'/site/{si}/alerts/{ai}/instances/{ii}'
                    for si, site in enumerate(document['site'])
                    for ai, alert in enumerate(site['alerts'])
                    for ii in range(len(alert['instances']))]
        if Counter(pointers) != Counter(expected) or report['raw_result_count'] != sum(len(s['alerts']) for s in document['site']):
            raise ReductionError('Original instance conservation failed')
    group_by_id = {r['finding']['finding_id']: (r['finding']['details']['site'],
                   r['finding']['identifiers'][0]['value']) for r in records}
    for unit in units:
        if unit['scanner_type'] != 'DAST':
            raise ReductionError('Mixed scanner unit')
        if unit['grouping_basis'] == 'site_alert_ref':
            if len({group_by_id[i] for i in unit['finding_ids']}) != 1:
                raise ReductionError('Mixed site or alert reference unit')
        elif unit['grouping_basis'] != 'single_detection' or len(unit['finding_ids']) != 1:
            raise ReductionError('Invalid DAST grouping')


def reduce_zap(raw, target_repo, artifact_path, *, scan_commit=None, workflow_run_id=None,
               clustering=True, scan_completion='unknown'):
    document = obj(json.loads(raw), 'report')
    if required_text(document.get('@programName'), '@programName').lower() not in ('zap', 'owasp zap'):
        raise ReductionError('Expected ZAP Traditional JSON')
    version = required_text(document.get('@version'), '@version')
    if scan_completion not in ('unknown', 'completed'):
        raise ReductionError('Failed or invalid scan completion')
    required_text(target_repo, 'target repository')
    required_text(artifact_path, 'artifact path')
    sites = array(document.get('site'), 'site')
    insights = array(document.get('insights', []), 'insights')
    if any(not isinstance(i, dict) for i in insights):
        raise ReductionError('Invalid insight record')
    if array(document.get('sequences', []), 'sequences'):
        raise ReductionError('Non-empty sequences unsupported by this profile')
    report_hash = hashlib.sha256(raw).hexdigest()
    records, seen_sites, seen_alerts, alert_refs, plugins, systemic_count, alert_count = [], set(), set(), set(), set(), 0, 0
    site_names = []
    for si, site in enumerate(sites):
        site_name, origin = extract_site(site)
        if origin in seen_sites:
            raise ReductionError('Duplicate site identity')
        seen_sites.add(origin)
        site_names.append(site_name)
        for ai, alert in enumerate(array(site.get('alerts'), 'alerts')):
            common, specific, instances = extract_alert(alert)
            ref, plugin = [i['value'] for i in common['identifiers']]
            key = (site_name, ref)
            if key in seen_alerts:
                raise ReductionError('Duplicate alert reference within site')
            seen_alerts.add(key)
            alert_refs.add(ref)
            plugins.add(plugin)
            alert_count += 1
            systemic_count += specific['systemic']
            for ii, instance in enumerate(instances):
                records.append(normalize_instance(instance, common, specific, site_name, origin, report_hash, si, ai, ii))
    units = group_findings(records, clustering)
    notes = []
    if scan_completion == 'unknown':
        notes.append('Scan completion not established from workflow evidence; offline analysis only.')
    notes.append('Traditional JSON does not establish scan scope or HTTP coverage; see original report and workflow logs.')
    if insights:
        notes.append(f'{len(insights)} insight records retained in the original report; see /insights.')
    report = {'report_id': 'dast-report-' + report_hash, 'scanner_type': 'DAST', 'tool': 'zap',
              'tool_version': version, 'format': 'ZAP Traditional JSON', 'artifact_path': artifact_path,
              'sha256': report_hash, 'scan_commit': scan_commit, 'workflow_run_id': workflow_run_id,
              'completion': scan_completion, 'coverage_notes': notes,
              'target_identity': site_names[0] if len(site_names) == 1 else None,
              'config_ref': None, 'diagnostics_ref': artifact_path + '#/insights' if 'insights' in document else None,
              'database_ref': None, 'raw_result_count': alert_count, 'active_detection_count': len(records),
              'ignored_count': 0, 'ignored_pointer': None}
    inventory = {'schema_version': '1.0.0',
                 'inventory_id': 'inventory-' + digest([report_hash, target_repo, scan_commit, workflow_run_id, clustering, scan_completion]),
                 'repository': target_repo, 'baseline_commit': scan_commit, 'reports': [report],
                 'findings': records, 'remediation_units': units}
    validate_inventory(inventory, document)
    stats = {'sites': len(sites), 'raw_results': alert_count, 'alert_instances': len(records),
             'distinct_plugin_ids': len(plugins), 'distinct_alert_refs': len(alert_refs),
             'systemic_alert_groups': systemic_count, 'insight_records': len(insights),
             'normalized_findings': len(records), 'candidate_units': len(units), 'coverage_notes': len(notes)}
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
        inventory, stats = reduce_zap(raw, args.target_repo, args.input.as_posix(), scan_commit=args.scan_commit,
                                      workflow_run_id=args.workflow_run_id, clustering=not args.no_cluster,
                                      scan_completion=args.scan_completion)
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
