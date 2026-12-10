"""Persistent alert-local aliases: an assigned key is never reused."""
from __future__ import annotations

import hashlib

from .comment_commands import parse_time
from .selection import alert_objects, identity, validate_selection

MAX_REGISTERED_OBJECTS = 1000


def sync_registry(state, alert):
    registry = state.setdefault('registry', {'items': {}, 'published': {}})
    registry.setdefault('published', {})
    items = registry['items']
    known = {identity(value): key for key, value in items.items()}
    counters = {prefix: max([int(k[1:]) for k in items if k.startswith(prefix)] or [0])
                for prefix in ('F', 'U')}
    active = []
    for obj in alert_objects(alert):
        fingerprint = identity(obj)
        if fingerprint not in known:
            if len(items) >= MAX_REGISTERED_OBJECTS:
                raise ValueError('Alert object registry limit reached; no aliases were reassigned.')
            prefix = 'F' if obj['type'] == 'File' else 'U'
            counters[prefix] += 1
            key = prefix + str(counters[prefix])
            items[key] = obj
            known[fingerprint] = key
        active.append(known[fingerprint])
    return registry, sorted(active, key=lambda k: (k[0], int(k[1:])))


def select_keys(registry, keys, alert, comment_time):
    available = alert_objects(alert)
    chosen = []
    for key in keys:
        obj = registry['items'].get(key)
        published = registry['published'].get(key)
        if not obj or not published or parse_time(published) >= parse_time(comment_time):
            raise ValueError(f'{key} was not published before this command. Read the catalogue, then add a new command.')
        if obj not in available:
            raise ValueError(f'{key} is no longer available or its metadata/hash changed. Add ANYRUN LIST.')
        chosen.append(obj)
    return validate_selection(chosen)


def _display(value, limit):
    text = str(value).replace('\r', ' ').replace('\n', ' ')
    return text if len(text) <= limit else text[:limit] + '... [see original alert evidence]'


def catalogue_pages(registry, active, alert):
    header = 'ANY.RUN Sandbox - available objects'
    if alert.get('computerDnsName'):
        header += '\nDevice: ' + _display(alert['computerDnsName'], 150)
    if active:
        footer = '\n\nAdd a comment: ANYRUN ' + active[0]
        if len(active) > 1:
            footer += '\nSelect multiple: ANYRUN ' + ' '.join(active[:2]) + ' (maximum 10).'
        footer += '\nYou can also use ANYRUN followed by a unique file name, full path, SHA-256 or exact URL from this alert.'
        footer += '\nKeys stay bound to their objects. ANYRUN LIST refreshes this list.'
    else:
        return [header + '\nNo supported File/Url evidence with usable metadata.']
    rows = []
    for key in active:
        obj = registry['items'][key]
        if obj['type'] == 'File':
            rows.append(f"{key}: {_display(obj['fileName'], 150)}\nPath: {_display(obj['filePath'], 900)}\nSHA-256: {obj['sha256'] or 'not provided'}")
        else:
            rows.append(f"{key}: {_display(obj['url'], 1100)}")
    groups, group = [], []
    for row in rows:
        if group and len(header + '\n\n' + '\n\n'.join(group + [row]) + footer) > 2900:
            groups.append(group)
            group = []
        group.append(row)
    if group:
        groups.append(group)
    return [header + f'\nPage {i}/{len(groups)}' + '\n\n' + '\n\n'.join(group) + footer
            for i, group in enumerate(groups, 1)]


def catalogue_signature(registry, active):
    return hashlib.sha256(identity({key: registry['items'][key] for key in active}).encode()).hexdigest()
