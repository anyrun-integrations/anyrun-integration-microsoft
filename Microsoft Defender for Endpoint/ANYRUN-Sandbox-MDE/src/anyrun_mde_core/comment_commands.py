"""Command grammar and versioned, deterministic catalogues; no network code."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from uuid import NAMESPACE_URL, uuid5

from .selection import alert_objects, identity, validate_selection
from .evidence_targets import parse_target


def parse_time(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.tzinfo is None:
        raise ValueError('Timestamp must include a timezone.')
    return result.astimezone(timezone.utc)


def normalize_comment(raw: dict) -> dict:
    values = {
        'text': raw.get('comment') or '',
        'author': raw.get('createdBy') or raw.get('createdByDisplayName') or '',
        'time': raw.get('createdTime') or raw.get('createTime') or raw.get('createdDateTime') or '',
    }
    return {key: value if isinstance(value, str) else '' for key, value in values.items()}


def author_allowed(author: str, authors) -> bool:
    """A standalone '*' permits every identified author; other entries are exact."""
    allowed = {value.casefold() for value in authors}
    return bool(author.strip()) and ('*' in allowed or author.casefold() in allowed)


def command_id(tenant: str, api: str, alert_id: str, comment: dict) -> str:
    payload = [tenant, api, alert_id, comment['author'], comment['time'], comment['text']]
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False).encode()).hexdigest()


def job_id(command_key: str) -> str:
    return str(uuid5(NAMESPACE_URL, 'anyrun-mde-comment:' + command_key))


def parse_command(text: str):
    if not isinstance(text, str) or not re.match(r'^ANYRUN(?:\s|$)', text.strip(), re.I):
        return None
    if len(text) > 1024:
        raise ValueError('Command is too long.')
    tokens = text.strip().upper().split()
    if tokens == ['ANYRUN', 'LIST']:
        return {'action': 'list'}
    if len(tokens) >= 2 and all(re.fullmatch(r'[FU][1-9][0-9]*', key) for key in tokens[1:]):
        keys = tokens[1:]
        if len(keys) > 10 or len(set(keys)) != len(keys):
            raise ValueError('Select 1 to 10 unique keys, for example ANYRUN F1 U1.')
        return {'action': 'select', 'keys': keys}
    if len(tokens) >= 4 and tokens[:2] == ['ANYRUN', 'SUBMIT']:
        catalog = tokens[2]
        keys = tokens[3:]
        if not re.fullmatch(r'K[A-F0-9]{12}', catalog):
            raise ValueError('Use the catalogue ID from ANYRUN LIST.')
        if len(keys) > 10 or any(not re.fullmatch(r'[FU][1-9][0-9]*', k) for k in keys) or len(set(keys)) != len(keys):
            raise ValueError('Select 1 to 10 unique keys such as F1 U1. ALL and wildcards are not supported.')
        return {'action': 'submit', 'catalog': catalog, 'keys': keys}
    if tokens[:2] == ['ANYRUN', 'PROBE']:
        return None  # Read-only visibility marker, never a submission.
    value = text.strip()[len('ANYRUN'):].strip()
    if not value or tokens[1] in {'LIST', 'SUBMIT'} or re.fullmatch(r'[FU][0-9]+', tokens[1]):
        raise ValueError('Commands: ANYRUN <URL / full path / unique file name / SHA-256>; ANYRUN LIST; ANYRUN F1 U1.')
    return {'action': 'target', 'target': parse_target(value)}


def make_catalog(alert: dict, now: str) -> dict:
    objects = alert_objects(alert)
    digest = hashlib.sha256(identity({'alert_id': alert['id'], 'objects': objects}).encode()).hexdigest()
    counters = {'File': 0, 'Url': 0}
    items = {}
    for item in objects:
        counters[item['type']] += 1
        key = ('F' if item['type'] == 'File' else 'U') + str(counters[item['type']])
        items[key] = item
    return {'id': 'K' + digest[:12].upper(), 'created_at': now, 'items': items}


def catalog_text(catalog: dict) -> str:
    lines = [f"ANY.RUN manual selection — catalogue {catalog['id']}"]
    for key, item in catalog['items'].items():
        if item['type'] == 'File':
            lines.append(f"{key}: {item['filePath']} / {item['fileName']} | SHA-256: {item['sha256'] or 'not provided'}")
        else:
            lines.append(f"{key}: {item['url']}")
    if not catalog['items']:
        lines.append('No supported File/Url evidence with usable metadata.')
    else:
        example = next(iter(catalog['items']))
        lines.append(f"Submit selected objects with: ANYRUN SUBMIT {catalog['id']} {example}")
        lines.append('You can add other keys, e.g. F2 U1. Max 10. Catalogue expires after 24 hours.')
    return '\n'.join(lines)


def select_catalog(catalog, command, current_alert, now: str):
    if not catalog or catalog['id'] != command['catalog']:
        raise ValueError('Unknown catalogue. Add ANYRUN LIST.')
    age = (parse_time(now) - parse_time(catalog['created_at'])).total_seconds()
    if age < 0 or age > 86400:
        raise ValueError('Catalogue expired. Add ANYRUN LIST.')
    if any(key not in catalog['items'] for key in command['keys']):
        raise ValueError('Unknown evidence key. Nothing was submitted.')
    selected = validate_selection([catalog['items'][key] for key in command['keys']])
    available = alert_objects(current_alert)
    if any(item not in available for item in selected):
        raise ValueError('Selected evidence changed. Add ANYRUN LIST again.')
    return selected
