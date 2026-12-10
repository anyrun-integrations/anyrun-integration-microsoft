"""Resolve explicit user targets against current alert evidence only."""
from __future__ import annotations

import ntpath
import posixpath
import re
from urllib.parse import urlsplit

from .selection import alert_objects, validate_selection


class AmbiguousTarget(ValueError):
    def __init__(self, matches):
        super().__init__('More than one evidence object matches. Nothing was submitted.')
        self.matches = matches


def parse_target(value: str) -> dict:
    value = value.strip()
    if value[:1] in {'"', "'"}:
        if len(value) < 3 or value[-1] != value[0]:
            raise ValueError('Close the quote around the complete target.')
        value = value[1:-1]
    if not value or any(c in value for c in '\r\n\x00'):
        raise ValueError('Specify one URL, full file path, file name or SHA-256 per comment.')
    if re.match(r'^https?://', value, re.I):
        parsed = urlsplit(value)
        if not parsed.hostname or any(c.isspace() for c in value):
            raise ValueError('Specify a complete HTTP(S) URL from this alert evidence.')
        kind = 'url'
    elif re.fullmatch(r'[a-fA-F0-9]{64}', value):
        kind = 'sha256'
    elif (re.match(r'^[a-zA-Z]:[\\/]', value) or value.startswith(('\\\\', '/'))):
        kind = 'path'
    elif '/' in value or '\\' in value or ':' in value:
        raise ValueError('Use a full absolute file path, or a file name without a directory.')
    elif value.upper() in {'ALL', '*'} or '*' in value:
        raise ValueError('ALL and wildcards are not supported. Select a specific evidence object.')
    else:
        kind = 'name'
    return {'kind': kind, 'value': value}


def full_path(item, platform):
    paths = ntpath if platform == 'windows' else posixpath
    return paths.join(item['filePath'], item['fileName'])


def resolve_target(target, alert, platform):
    if platform not in {'windows', 'linux'}:
        raise ValueError('Unsupported device platform.')
    kind, value = target['kind'], target['value']
    windows = platform == 'windows'
    normalize_path = (lambda path: ntpath.normpath(path).casefold()) if windows else posixpath.normpath
    matches = []
    for item in alert_objects(alert):
        if kind == 'url':
            matched = item['type'] == 'Url' and item['url'] == value
        elif item['type'] != 'File':
            matched = False
        elif kind == 'sha256':
            matched = bool(item['sha256']) and item['sha256'] == value.lower()
        elif kind == 'name':
            matched = (item['fileName'].casefold() == value.casefold()) if windows else item['fileName'] == value
        elif kind == 'path':
            matched = normalize_path(full_path(item, platform)) == normalize_path(value)
        else:
            raise ValueError('Unsupported target type.')
        if matched:
            matches.append(item)
    if not matches:
        raise ValueError('No matching File/Url evidence in this alert. Nothing was submitted. Add ANYRUN LIST to inspect available objects.')
    if len(matches) > 1:
        raise AmbiguousTarget(matches)
    return validate_selection(matches)


def selected_description(item, platform):
    value = item['url'] if item['type'] == 'Url' else full_path(item, platform)
    return value if len(value) <= 1100 else value[:1100] + '... [see alert evidence]'
