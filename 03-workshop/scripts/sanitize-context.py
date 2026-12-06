#!/usr/bin/env python3
"""Minimal pilot redaction; local draft only, not a production sanitizer."""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path


class SanitizationError(ValueError):
    pass


# Deliberately narrow rules: quoted credential assignments (including Flask
# config), the lab's SQL seed row, HTTP credential headers and common key forms.
RULES = {
    'quoted_credential': re.compile(r'''(?i)(\b(?:password|passwd|secret[_-]?key|api[_-]?key|access[_-]?token|client[_-]?secret)["']?\s*\]?\s*[:=]\s*)(["'])([^"'\r\n]+)\2'''),
    'sql_seed_password': re.compile(r"(?i)(INSERT\s+INTO\s+users\s*\(\s*username\s*,\s*password\s*\)\s*VALUES\s*\(\s*'[^'\r\n]*'\s*,\s*)(')([^'\r\n]+)\2"),
    'http_header': re.compile(r'(?im)(^\s*(?:Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key)\s*:\s*)([^\r\n]+)'),
    'token': re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})\b'),
}
REDACTED = '[REDACTED]'
PRIVATE_KEY = re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----')
PAYLOAD_KEYS = ('schema_version', 'baseline_commit', 'unit_id', 'scanner_type', 'findings', 'context', 'allowed_paths')
# These values identify evidence or constrain scope: never silently rewrite them.
IDENTITY_KEYS = {'schema_version', 'baseline_commit', 'unit_id', 'scanner_type', 'finding_id', 'tool',
                 'identifiers', 'classifications', 'severity', 'reliability', 'path', 'file_path',
                 'allowed_paths', 'route', 'site', 'query_parameter_names', 'parameter', 'method',
                 'artifact', 'distro', 'related_identifiers', 'fix', 'match_details', 'status'}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def redact_text(text, counts):
    if PRIVATE_KEY.search(text):
        raise SanitizationError('Private key material detected; manual review required')
    for name, pattern in RULES.items():
        def replacement(m):
            value = m.group(3) if name in ('quoted_credential', 'sql_seed_password') else m.group(2) if name == 'http_header' else m.group(0)
            if value == REDACTED:
                return m.group(0)
            counts[name] += 1
            if name in ('quoted_credential', 'sql_seed_password'):
                return m.group(1) + m.group(2) + REDACTED + m.group(2)
            if name == 'http_header':
                return m.group(1) + REDACTED
            return REDACTED
        text = pattern.sub(replacement, text)
    return text


def sanitize(draft):
    if (draft.get('artifact_type') != 'enriched-unit-draft' or draft.get('llm_ready') is not False
            or draft['context']['status'] != 'incomplete'):
        raise SanitizationError('Expected an internal enriched draft')
    counts = Counter()

    def walk(value, protected=False):
        if isinstance(value, dict):
            return {k: walk(v, protected or k in IDENTITY_KEYS) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v, protected) for v in value]
        if isinstance(value, str):
            result = redact_text(value, counts)
            if protected and result != value:
                raise SanitizationError('Sensitive value in identity or scope field; manual review required')
            return result
        return value

    payload = walk({k: draft[k] for k in PAYLOAD_KEYS})
    return {'artifact_type': 'sanitized-unit-draft', 'case_id': draft['case_id'],
            'source_draft_sha256': digest(draft), 'redaction_counts': dict(sorted(counts.items())),
            'sanitizer_version': 'pilot-1', 'llm_ready': False, 'payload': payload}


def write_new(path, value, compact=False):
    data = (canonical(value) if compact else json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False).encode('utf-8')) + b'\n'
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as f:
        f.write(data)
    return len(data)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('draft', type=Path)
    p.add_argument('-o', '--output', type=Path, required=True)
    a = p.parse_args(argv)
    try:
        result = sanitize(json.loads(a.draft.read_bytes()))
        size = write_new(a.output, result)
        print(json.dumps({'case_id': result['case_id'], 'redaction_counts': result['redaction_counts'],
                          'output_bytes': size, 'llm_ready': False}, indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print('Sanitization failed: ' + (str(exc) if isinstance(exc, SanitizationError) else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
