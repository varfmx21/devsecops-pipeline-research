#!/usr/bin/env python3
"""Deterministic, SARIF-only reducer for Semgrep OSS (SARIF 2.1.0).

No source hydration, repository access, network requests or LLM calls.
Python 3.9+, standard library only. Designed for the Semgrep baseline profile,
not a general-purpose SARIF validator.
"""
import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

LEVEL = {'none': 0, 'note': 1, 'warning': 2, 'error': 3}
CONFIDENCE = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2}
# Explicit, version-controlled clustering hypothesis. No taxonomy rewriting.
SQL_RULES = frozenset({
    'python.django.security.injection.tainted-sql-string.tainted-sql-string',
    'python.flask.security.injection.tainted-sql-string.tainted-sql-string',
    'python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query',
})


class ReductionError(ValueError):
    """Input cannot be reduced without losing or inventing required evidence."""


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def sha256(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def sorted_cwe(values):
    return sorted(set(values), key=lambda s: int(s.split('-')[1]))


def parse_tags(rule):
    cwe, owasp, confidence = set(), set(), set()
    tags = rule.get('properties', {}).get('tags', [])
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        raise ReductionError(f'Invalid tags for {rule["id"]}')
    for tag in tags:
        tag = tag.strip()
        match = re.match(r'^CWE-(\d+)\b', tag, re.I)
        if match:
            cwe.add('CWE-' + str(int(match.group(1))))
        elif tag.upper().startswith('OWASP-'):
            owasp.add(tag[6:].strip())
        elif re.fullmatch(r'(LOW|MEDIUM|HIGH)\s+CONFIDENCE', tag, re.I):
            confidence.add(tag.split()[0].upper())
    return {
        'cwe': sorted_cwe(cwe), 'owasp': sorted(owasp),
        'confidence': min(confidence, key=CONFIDENCE.get) if confidence else None,
        'confidence_tags': sorted(confidence, key=CONFIDENCE.get),
    }


def resolve_severity(result, rule):
    # Semgrep baseline uses rules[].defaultConfiguration.level, not results[].level.
    if 'level' in result:
        level, origin = result['level'], 'result'
    elif 'level' in rule.get('defaultConfiguration', {}):
        level, origin = rule['defaultConfiguration']['level'], 'rule_default'
    else:
        level, origin = 'warning', 'sarif_default'
    if not isinstance(level, str) or level not in LEVEL:
        raise ReductionError(f'Invalid severity {level!r}')
    return level, origin


def positive_int(value, field):
    if type(value) is not int or value < 1:
        raise ReductionError(f'Invalid or missing {field}: {value!r}')
    return value


def extract_location(location):
    physical = location.get('physicalLocation', {})
    artifact = physical.get('artifactLocation', {})
    uri = artifact.get('uri')
    if not isinstance(uri, str) or not uri:
        raise ReductionError('Expected explicit artifactLocation.uri; indexed artifacts unsupported')
    base = artifact.get('uriBaseId')
    if base is not None and not isinstance(base, str):
        raise ReductionError('Invalid uriBaseId')
    region = physical.get('region', {})
    start = positive_int(region.get('startLine'), 'startLine')
    end = positive_int(region.get('endLine', start), 'endLine')
    sc = region.get('startColumn')
    ec = region.get('endColumn')
    if sc is not None:
        positive_int(sc, 'startColumn')
    if ec is not None:
        positive_int(ec, 'endColumn')
    if end < start or (end == start and sc is not None and ec is not None and ec < sc):
        raise ReductionError(f'Invalid region in {uri}')
    snippet = region.get('snippet', {}).get('text')
    if snippet is not None and not isinstance(snippet, str):
        raise ReductionError(f'Invalid snippet in {uri}')
    return {'file_path': uri, 'uri_base_id': base, 'start_line': start,
            'end_line': end, 'start_column': sc, 'end_column': ec, 'snippet': snippet}


def extract_run(run):
    driver = run.get('tool', {}).get('driver', {})
    if driver.get('name', '').strip().lower() not in {'semgrep', 'semgrep oss'}:
        raise ReductionError('Expected a Semgrep driver')
    invocations = run.get('invocations', [])
    # Fail closed: even missing execution status is insufficient for this experiment.
    if not invocations or any(i.get('executionSuccessful') is not True for i in invocations):
        raise ReductionError('Scan executionSuccessful is false or missing; refusing LLM input')
    notifications = sum(len(i.get('toolExecutionNotifications', [])) for i in invocations)
    rules = {}
    for rule in driver.get('rules', []):
        rid = rule.get('id')
        if not isinstance(rid, str) or not rid or rid in rules:
            raise ReductionError(f'Missing or duplicate rule id: {rid!r}')
        rules[rid] = rule
    results = run.get('results')
    if not isinstance(results, list):
        raise ReductionError('Missing results array')
    detections = []
    for result in results:
        rid = result.get('ruleId')
        if not isinstance(rid, str) or rid not in rules:
            raise ReductionError(f'Unresolved ruleId: {rid!r}')
        rule = rules[rid]
        severity, origin = resolve_severity(result, rule)
        message = result.get('message', {}).get('text')
        if not isinstance(message, str) or not message.strip():
            raise ReductionError(f'Missing message.text for {rid}')
        locations = result.get('locations', [])
        if not isinstance(locations, list) or not locations:
            raise ReductionError(f'Missing locations for {rid}')
        tags = parse_tags(rule)
        for loc in locations:
            evidence = extract_location(loc)
            evidence.update({'rule_id': rid, 'message': message, 'severity': severity,
                             'severity_source': origin, **tags})
            # Canonical JSON tuple avoids ambiguous string concatenation.
            # This is a location/rule fingerprint, not a cross-commit tracking ID.
            evidence['fingerprint'] = sha256([evidence['file_path'], evidence['start_line'], rid])
            detections.append(evidence)
    return detections, {'rules': len(rules), 'active_rules': len({r['ruleId'] for r in results}),
                        'raw_results': len(results), 'locations': len(detections),
                        'notifications': notifications}


def position(e):
    return (e['start_line'], e['end_line'], e['start_column'], e['end_column'])


def compatible(a, b):
    """Only cluster same-file compatible findings, not merely nearby findings."""
    if (a['file_path'], a['uri_base_id']) != (b['file_path'], b['uri_base_id']):
        return False
    # Same exact span + same rule (including duplicate scanner emissions), or
    # shared CWE with identical code evidence. No CWE-only proximity merging.
    if position(a) == position(b):
        if a['rule_id'] == b['rule_id']:
            return True
        if a['snippet'] is not None and a['snippet'] == b['snippet'] and set(a['cwe']) & set(b['cwe']):
            return True
    # Corpus-specific hypothesis: SQL construction and execution rules can
    # form a single remediation unit when overlapping or immediately adjacent.
    if a['rule_id'] in SQL_RULES and b['rule_id'] in SQL_RULES and a['rule_id'] != b['rule_id']:
        return max(a['start_line'], b['start_line']) <= min(a['end_line'], b['end_line']) + 1
    return False


def cluster(detections, enabled=True):
    """Connected components per artifact; transitive grouping is intentional."""
    by_file = defaultdict(list)
    for e in detections:
        by_file[(e['file_path'], e['uri_base_id'])].append(e)
    groups = []
    for items in by_file.values():
        items.sort(key=lambda e: (e['start_line'], e['end_line'], canonical(e)))
        if not enabled:
            groups.extend([[e] for e in items])
            continue
        parent = list(range(len(items)))

        def root(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        for i, a in enumerate(items):
            for j in range(i + 1, len(items)):
                b = items[j]
                if b['start_line'] > a['end_line'] + 1:
                    break
                if compatible(a, b):
                    parent[root(j)] = root(i)
        components = defaultdict(list)
        for i, e in enumerate(items):
            components[root(i)].append(e)
        groups.extend(components.values())
    return groups


def build_finding(items, run_index, multiple_runs):
    items = sorted(items, key=lambda e: (e['start_line'], e['end_line'], canonical(e)))
    start = min(e['start_line'] for e in items)
    end = max(e['end_line'] for e in items)
    first = items[0]
    snippets = []
    snippet_index = {}
    evidence = []
    counts = {}
    for e in items:
        record = {k: v for k, v in e.items() if k not in {'file_path', 'uri_base_id', 'snippet'}}
        if len(record['confidence_tags']) <= 1:
            del record['confidence_tags']
        if e['snippet'] is not None:
            key = (e['start_line'], e['end_line'], e['snippet'])
            if key not in snippet_index:
                snippet_index[key] = len(snippets)
                snippets.append({'start_line': key[0], 'end_line': key[1], 'code': key[2]})
            record['snippet_index'] = snippet_index[key]
        key = canonical(record)
        if key not in counts:
            counts[key] = len(evidence)
            evidence.append({**record, 'occurrences': 1})
        else:
            evidence[counts[key]]['occurrences'] += 1
    # Include full spans in group identity: requested location/rule fingerprints
    # alone can collide for multiple matches of the same rule on a single line.
    identity = [run_index, first['file_path'], first['uri_base_id'], sorted({canonical([e['rule_id'], *position(e)]) for e in items})]
    confidence = [e['confidence'] for e in items]
    output = {
        'finding_id': 'sast-' + sha256(identity),
        'file_path': first['file_path'],
        'start_line': start, 'end_line': end,
        'severity': max((e['severity'] for e in items), key=LEVEL.get),
        'confidence': min(confidence, key=CONFIDENCE.get) if all(c is not None for c in confidence) else None,
        'cwe': sorted_cwe(c for e in items for c in e['cwe']),
        'owasp': sorted({o for e in items for o in e['owasp']}),
        'matched_rules': sorted({e['rule_id'] for e in items}),
        'detection_count': len(items),
        'snippets': snippets,
        'evidence': evidence,
    }
    if first['uri_base_id'] is not None:
        output['uri_base_id'] = first['uri_base_id']
    if multiple_runs:
        output['run_index'] = run_index
    return output


def reduce_sarif(document, target_repo, *, clustering=True):
    if not isinstance(document, dict) or document.get('version') != '2.1.0':
        raise ReductionError('Expected SARIF 2.1.0')
    if not isinstance(target_repo, str) or not target_repo.strip():
        raise ReductionError('target_repo must be supplied explicitly')
    runs = document.get('runs')
    if not isinstance(runs, list) or not runs:
        raise ReductionError('Missing runs')
    findings = []
    stats = {'rules': 0, 'active_rules': 0, 'raw_results': 0, 'locations': 0, 'notifications': 0}
    for run_index, run in enumerate(runs):
        detections, run_stats = extract_run(run)
        for key in stats:
            stats[key] += run_stats[key]
        groups = cluster(detections, clustering)
        findings.extend(build_finding(g, run_index, len(runs) > 1) for g in groups)
    findings.sort(key=lambda f: (f.get('run_index', 0), f['file_path'], f['start_line'], f['end_line'], f['finding_id'], canonical(f)))
    # Unclustered duplicate findings share location identity; give each an
    # unambiguous stable occurrence suffix without losing its fingerprint.
    if not clustering:
        seen = defaultdict(int)
        for f in findings:
            fid = f['finding_id']
            seen[fid] += 1
            if seen[fid] > 1:
                f['finding_id'] += '-' + str(seen[fid])
    # Cluster mode can also produce separate same-span groups if input contains
    # incompatible evidence; identities include rule IDs to distinguish them.
    if len({f['finding_id'] for f in findings}) != len(findings):
        raise ReductionError('Non-unique finding IDs')
    if sum(f['detection_count'] for f in findings) != stats['locations']:
        raise ReductionError('Detection conservation failed')
    if sum(e['occurrences'] for f in findings for e in f['evidence']) != stats['locations']:
        raise ReductionError('Evidence conservation failed')
    return {'scanner_type': 'SAST', 'tool': 'semgrep', 'target_repo': target_repo,
            'total_raw_results': stats['raw_results'], 'total_location_detections': stats['locations'],
            'total_clustered_findings': len(findings), 'findings': findings}, stats


def encode(document, compact=False):
    if compact:
        return json.dumps(document, ensure_ascii=False, separators=(',', ':')) + '\n'
    return json.dumps(document, ensure_ascii=False, indent=2) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='Semgrep SARIF report')
    parser.add_argument('--target-repo', required=True, help='Repository label (not read from disk)')
    parser.add_argument('-o', '--output', type=Path, help='Output file; stdout when omitted')
    parser.add_argument('--compact', action='store_true', help='Minified JSON')
    parser.add_argument('--no-cluster', action='store_true', help='One finding per location for ablation experiments')
    args = parser.parse_args(argv)
    try:
        if args.output and args.input.resolve() == args.output.resolve():
            raise ReductionError('Refusing to overwrite baseline SARIF')
        raw = args.input.read_bytes()
        document = json.loads(raw)
        reduced, stats = reduce_sarif(document, args.target_repo, clustering=not args.no_cluster)
        output = encode(reduced, args.compact)
        if args.output:
            args.output.write_text(output, encoding='utf-8')
        else:
            sys.stdout.write(output)
        size = len(output.encode('utf-8'))
        print(f"Rules: {stats['active_rules']}/{stats['rules']} active; results: {stats['raw_results']}; "
              f"locations: {stats['locations']}; findings: {reduced['total_clustered_findings']}; "
              f"scanner notifications (excluded): {stats['notifications']}; "
              f"bytes: {len(raw)} -> {size} ({100*(1-size/len(raw)):.2f}% reduction)", file=sys.stderr)
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print(f'Reduction failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
