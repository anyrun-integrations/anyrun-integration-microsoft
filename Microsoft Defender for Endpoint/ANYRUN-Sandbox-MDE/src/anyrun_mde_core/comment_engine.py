from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

from .comment_catalog import catalogue_pages, catalogue_signature, select_keys, sync_registry
from .comment_commands import author_allowed, command_id, job_id, make_catalog, normalize_comment, parse_command, parse_time, select_catalog
from .comment_discovery import active_alert, command_candidates
from .evidence_targets import AmbiguousTarget, resolve_target
from .manual_comments import compact_marker, short_label


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


class CommentEngine:
    def __init__(self, client, store, queue, *, api, authors, start_at, options, now=utc_now, auto_catalog=False):
        if api not in {'mde', 'graph'} or not authors:
            raise ValueError('Choose mde/graph and a nonempty author allowlist.')
        self.start_at = parse_time(start_at)
        self.client, self.store, self.queue = client, store, queue
        self.api, self.authors, self.options, self.now = api, {a.casefold() for a in authors}, options, now
        self.auto_catalog = auto_catalog

    def run_alert(self, portal_alert_id, *, prefetched=None):
        view, mde = prefetched if prefetched is not None else self.client.context(self.api, portal_alert_id)
        if self.api == 'mde' and mde.get('id') != portal_alert_id:
            raise ValueError('Prefetched MDE alert identity does not match the requested alert.')
        if mde.get('detectionSource') not in {'WindowsDefenderAtp', 'WindowsDefenderAv'}:
            raise ValueError('Unsupported detectionSource.')
        if not active_alert(mde):
            return {'alert_id': portal_alert_id, 'handled_commands': 0, 'skipped': 'inactive_status'}
        candidates = command_candidates(view, self.authors, self.start_at.isoformat(), self.now())
        if not self.auto_catalog and not candidates:
            return {'alert_id': portal_alert_id, 'handled_commands': 0, 'skipped': 'no_commands'}
        key = hashlib.sha256(json.dumps([self.client.tenant, self.api, portal_alert_id]).encode()).hexdigest()
        state = self.store.load(key) or {'catalogs': {}, 'commands': {}}
        if not self.auto_catalog and all(state['commands'].get(command_id(self.client.tenant, self.api, portal_alert_id, item), {}).get('state') == 'done'
                                         for item in candidates):
            return {'alert_id': portal_alert_id, 'handled_commands': len(state['commands']), 'skipped': 'already_handled'}
        registry, active = sync_registry(state, mde)
        self.store.save(key, state)
        if self.auto_catalog and active:
            signature = catalogue_signature(registry, active)
            if state.get('announced_signature') != signature:
                pending = state.get('announcement')
                if not pending or pending['signature'] != signature:
                    pending = {'signature': signature, 'text_pages': catalogue_pages(registry, active, mde),
                               'publish_keys': active, 'published_pages': 0, 'published_at': None}
                    state['announcement'] = pending
                    self.store.save(key, state)
                self._publish_pages(pending, 'catalogue-' + signature, portal_alert_id, state, key)
                state['announced_signature'] = signature
                self.store.save(key, state)
        for comment in sorted(candidates, key=lambda candidate: parse_time(candidate['time'])):
            cid = command_id(self.client.tenant, self.api, portal_alert_id, comment)
            entry = state['commands'].get(cid)
            if entry and entry.get('state') == 'done':
                continue
            if not entry:
                try:
                    command = parse_command(comment['text'])
                    if command is None:
                        continue
                    entry = self._prepare(command, mde, cid, state, comment['time'], active)
                    if entry.get('payload'):
                        entry['payload']['manual_comment'] = {
                            'created_by': comment['author'], 'created_at': comment['time'], 'text': comment['text']}
                except AmbiguousTarget as error:
                    matched_keys = [alias for alias in active if registry['items'][alias] in error.matches]
                    pages = catalogue_pages(registry, matched_keys, mde)
                    entry = {'state': 'pending',
                             'text_pages': ['ANY.RUN selection is ambiguous. Nothing was submitted.\nChoose a listed key, or use a full path / SHA-256.\n\n' + page for page in pages],
                             'publish_keys': matched_keys, 'published_pages': 0, 'published_at': None}
                except ValueError as error:
                    entry = {'state': 'pending', 'text': f'ANY.RUN command rejected: {error}'}
                state['commands'][cid] = entry
                self.store.save(key, state)
            self._deliver(entry, cid, portal_alert_id, state, key)
            entry['state'] = 'done'
            self.store.save(key, state)
        return {'alert_id': portal_alert_id, 'handled_commands': len(state['commands']), 'available_objects': len(active)}

    def _prepare(self, command, mde, cid, state, comment_time, active):
        if command['action'] == 'list':
            catalog = make_catalog(mde, self.now())
            state['catalogs'][catalog['id']] = catalog
            return {'state': 'pending', 'text_pages': catalogue_pages(state['registry'], active, mde),
                    'publish_keys': active, 'published_pages': 0, 'published_at': None}
        platform = None
        if command['action'] == 'target':
            platform = self.client.platform(mde['machineId'])
            selected = resolve_target(command['target'], mde, platform)
            description = short_label(selected[0].get('fileName') or selected[0].get('url') or '')
        elif command['action'] == 'select':
            selected = select_keys(state['registry'], command['keys'], mde, comment_time)
            description = ', '.join(command['keys'])
        else:
            selected = select_catalog(state['catalogs'].get(command['catalog']), command, mde, self.now())
            description = ', '.join(command['keys'])
        platform = platform or self.client.platform(mde['machineId'])
        options = self.options[platform].copy()
        return {'state': 'pending', 'text': f"ANY.RUN: Queued\n\nEvidence:\n{description}",
                'payload': {'job_id': job_id(cid), 'alert_id': mde['id'], 'alert_source': mde['detectionSource'],
                            'machine_os_platform': platform, 'analysis_options': options,
                            'selected_evidence': selected, 'manual_request_id': cid}}

    def _post_once(self, text, marker, portal_alert_id):
        legacy_marker, marker = marker, compact_marker(marker)
        current = self.client.get_alert(self.api, portal_alert_id)
        for raw in current.get('comments') or []:
            comment = normalize_comment(raw)
            if marker in comment['text'] or legacy_marker in comment['text']:
                return comment['time'] or self.now()
        self.store.assert_owned()
        response = self.client.add_comment(self.api, portal_alert_id, text + '\n\n' + marker)
        if isinstance(response, dict):
            for raw in response.get('comments') or []:
                comment = normalize_comment(raw)
                if marker in comment['text'] or legacy_marker in comment['text']:
                    return comment['time'] or self.now()
        return self.now()

    def _publish_pages(self, entry, cid, portal_alert_id, state, key):
        for index in range(entry.get('published_pages', 0), len(entry['text_pages'])):
            timestamp = self._post_once(entry['text_pages'][index], f'[ANYRUN-COMMENTS {cid}-{index}]', portal_alert_id)
            entry['published_pages'] = index + 1
            entry['published_at'] = timestamp
            for alias in entry.get('publish_keys', []):
                if re.search(rf'(?m)^{re.escape(alias)}:', entry['text_pages'][index]):
                    state['registry']['published'].setdefault(alias, timestamp)
            self.store.save(key, state)

    def _deliver(self, entry, cid, portal_alert_id, state, key):
        if entry.get('payload') and not entry.get('dispatched'):
            self.store.assert_owned()
            self.queue.enqueue(entry['payload'])
            entry['dispatched'] = True
            # Persist dispatch before attempting a reply that may fail independently.
            self.store.save(key, state)
        if 'text_pages' in entry:
            self._publish_pages(entry, cid, portal_alert_id, state, key)
        else:
            self._post_once(entry['text'], f'[ANYRUN-COMMENTS {cid}]', portal_alert_id)
