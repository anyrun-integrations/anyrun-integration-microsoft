"""Explicit evidence selection. Never interpret an empty selection as 'all'."""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlsplit

from .utils import generate_filepath

MAX_SELECTION = 10


def identity(item: dict) -> str:
    return json.dumps(item, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def validate_selection(items) -> list[dict]:
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_SELECTION:
        raise ValueError('selected_evidence must contain 1 to 10 explicit File/Url objects.')
    result = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError('Each selected evidence must be an object.')
        kind = item.get('type')
        fields = ['machineId', 'filePath', 'fileName'] if kind == 'File' else ['machineId', 'url']
        if kind not in {'File', 'Url'}:
            raise ValueError('Only File and Url evidence can be selected.')
        normalized = {'type': kind}
        for field in fields:
            value = item.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > 8192 or any(c in value for c in '\r\n\x00'):
                raise ValueError(f'Invalid selected evidence field: {field}.')
            normalized[field] = value
        if kind == 'File':
            if '/' in normalized['fileName'] or '\\' in normalized['fileName']:
                raise ValueError('fileName must be a basename.')
            sha256 = item.get('sha256') or ''
            if sha256 and (not isinstance(sha256, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', sha256)):
                raise ValueError('Invalid SHA-256.')
            normalized['sha256'] = sha256.lower()
        else:
            url = urlsplit(normalized['url'])
            if url.scheme not in {'http', 'https'} or not url.hostname:
                raise ValueError('Selected URL must use HTTP or HTTPS.')
        if normalized not in result:
            result.append(normalized)
    if len(json.dumps(result, ensure_ascii=False).encode('utf-8')) > 45000:
        raise ValueError('Selected evidence exceeds the queue message budget.')
    return result


def alert_objects(alert: dict) -> list[dict]:
    result = []
    for evidence in alert.get('evidence') or []:
        if not isinstance(evidence, dict):
            continue
        kind = evidence.get('entityType')
        candidate = {'type': kind, 'machineId': alert.get('machineId')}
        if kind == 'File':
            candidate.update({k: evidence.get(k) for k in ('filePath', 'fileName', 'sha256')})
        elif kind == 'Url':
            candidate['url'] = evidence.get('url')
        else:
            continue
        try:
            normalized = validate_selection([candidate])[0]
        except ValueError:
            continue
        if normalized not in result:
            result.append(normalized)
    return sorted(result, key=identity)


def resolve_selection(defender, alert_id, platform, source, selected):
    response = defender._make_request('GET', f'{defender._config.DEFENDER_API_BASE_URL}/api/alerts/{alert_id}')
    if response.status_code >= 300:
        raise ValueError('Cannot validate selected evidence against the current MDE alert.')
    alert = response.json()
    if alert.get('id') != alert_id or alert.get('detectionSource') != source:
        raise ValueError('Selected alert identity/source changed.')
    if alert.get('status') not in {'New', 'InProgress'}:
        raise ValueError('Alert is no longer active (New/InProgress); no new evidence will be collected.')
    available = alert_objects(alert)
    selected = validate_selection(selected)
    if any(item not in available for item in selected):
        raise ValueError('Selected evidence is no longer present or its metadata/hash changed. Run ANYRUN LIST again.')
    evidence = {'filepaths': [], 'filenames': [], 'urls': []}
    hashes = {}
    for item in selected:
        if item['type'] == 'Url':
            evidence['urls'].append(item['url'])
        else:
            path = generate_filepath(item['filePath'], item['fileName'], platform)
            if path in hashes and hashes[path] != item['sha256']:
                raise ValueError('Conflicting hashes for the same selected path.')
            hashes[path] = item['sha256']
            evidence['filepaths'].append(path)
            evidence['filenames'].append(item['fileName'])
    return alert['machineId'], evidence, hashes


def verify_file_hash(content: bytes, expected: str | None) -> None:
    if expected and hashlib.sha256(content).hexdigest() != expected:
        raise ValueError('Collected file SHA-256 differs from the selected evidence; submission stopped.')
