"""Checkpointed update windows and periodic reconciliation of active MDE alerts.

Capture candidate IDs before processing commands, so our reply PATCHes cannot
reorder the pages of an unfinished fast scan. Mutable server pagination still
requires overlapping windows and periodic reconciliation.
"""
from __future__ import annotations

import logging
import hashlib
import json
from datetime import timedelta

from .comment_commands import author_allowed, command_id, normalize_comment, parse_command, parse_time

ACTIVE_STATUSES = {'New', 'InProgress'}
SOURCES = {'WindowsDefenderAtp', 'WindowsDefenderAv'}


def active_alert(alert):
    return alert.get('status') in ACTIVE_STATUSES and alert.get('detectionSource') in SOURCES


def command_candidates(alert, authors, start_at, now):
    result = []
    for raw in alert.get('comments') or []:
        if not isinstance(raw, dict):
            continue
        item = normalize_comment(raw)
        if not author_allowed(item['author'], authors):
            continue
        try:
            if not parse_time(start_at) <= parse_time(item['time']) <= parse_time(now):
                continue
            try:
                command = parse_command(item['text'])
            except ValueError:
                # Malformed prefixed commands still need one rejection reply.
                command = True
            if command:
                result.append(item)
        except (ValueError, TypeError, AttributeError):
            continue
    return result


def stamp(moment):
    return moment.isoformat().replace('+00:00', 'Z')


class Discovery:
    def __init__(self, client, store, key, *, start_at, authors, now, page_size=500,
                 pages_per_poll=5, overlap_seconds=600, reconcile_seconds=1800,
                 since=None, auto_catalog=False, pending_limit=10000):
        self.client, self.store, self.key = client, store, key
        self.start_at, self.authors, self.now = start_at, authors, now
        self.page_size, self.pages_per_poll = page_size, pages_per_poll
        self.overlap = timedelta(seconds=overlap_seconds)
        self.reconcile = timedelta(seconds=reconcile_seconds)
        self.since, self.auto_catalog, self.pending_limit = since, auto_catalog, pending_limit
        self.state = store.load(key)
        if not self.state or self.state.get('activation') != start_at:
            self.state = {'schema': 1, 'activation': start_at,
                          'fast': {'watermark': start_at, 'window': None},
                          'reconcile': {'window': None, 'next_at': stamp(parse_time(now()) + self.reconcile)},
                          'pending': {}, 'handled': {}, 'cooldown_until': None}
        if self.state.get('schema') != 1:
            raise ValueError('Unsupported discovery state schema; no cursor was reset.')
        self.state.setdefault('handled', {})
        self.scanned = self.pages = 0

    def save(self):
        self.store.save(self.key, self.state)

    def cooling_down(self):
        value = self.state.get('cooldown_until')
        return bool(value and parse_time(value) > parse_time(self.now()))

    def defer(self, retry_at):
        self.state['cooldown_until'] = retry_at
        self.save()

    def _capture(self, page):
        if len(page) > self.page_size:
            raise ValueError('Microsoft returned more alerts than requested; cursor not advanced.')
        for item in page:
            self.scanned += 1
            if not isinstance(item, dict) or not isinstance(item.get('id'), str):
                logging.warning('Malformed record in MDE discovery page; record skipped.')
                continue
            if not active_alert(item):
                continue
            # List normally includes comments. Missing comments are hydrated only
            # for that alert in the delivery phase, never by a per-alert sweep.
            commands = command_candidates(item, self.authors, self.start_at, self.now())
            candidate = self.auto_catalog or 'comments' not in item or commands
            if not candidate:
                continue
            signature = None
            if 'comments' in item and not self.auto_catalog:
                signature = hashlib.sha256(json.dumps(sorted(command_id(self.client.tenant, 'mde', item['id'], c)
                    for c in commands)).encode()).hexdigest()
                if item['id'] not in self.state['pending'] and self.state['handled'].get(item['id']) == signature:
                    continue
            if item['id'] not in self.state['pending']:
                if len(self.state['pending']) >= self.pending_limit:
                    raise ValueError('Pending discovery buffer is full. Watermark was not advanced; increase ANYRUN_COMMENT_PENDING_LIMIT or inspect the backlog.')
                self.state['pending'][item['id']] = {'attempts': 0, 'not_before': None}
            self.state['pending'][item['id']]['signature'] = signature

    def _check_page(self, page, window):
        signature = hashlib.sha256(json.dumps(sorted(str(item.get('id')) for item in page
            if isinstance(item, dict))).encode()).hexdigest()
        if page and window.get('offset') and signature == window.get('last_page_signature'):
            raise ValueError('Microsoft pagination repeated a page; window checkpoint was not advanced.')
        window['last_page_signature'] = signature

    def scan(self):
        """Capture several pages; return False while a fast window is unfinished."""
        fast = self.state['fast']
        if not fast['window']:
            upper = max(parse_time(self.start_at), parse_time(self.now()))
            lower = max(parse_time(self.start_at) - self.overlap,
                        parse_time(fast['watermark']) - self.overlap)
            fast['window'] = {'lower': stamp(lower), 'upper': stamp(upper), 'offset': 0}
            self.save()
        while self.pages < self.pages_per_poll:
            window = fast['window']
            page = self.client.list_alerts_page(skip=window['offset'], top=self.page_size, since=self.since,
                updated_since=window['lower'], updated_until=window['upper'])
            self.pages += 1
            self._check_page(page, window)
            self._capture(page)
            window['offset'] += len(page)
            if len(page) < self.page_size:
                fast.update(watermark=window['upper'], window=None, last_completed_at=self.now())
                self.save()
                break
            # Pending IDs and the page position are committed in the SAME blob.
            self.save()
        if fast['window']:
            return False
        reconciliation = self.state['reconcile']
        if self.pages >= self.pages_per_poll:
            return True
        if not reconciliation['window'] and parse_time(reconciliation['next_at']) <= parse_time(self.now()):
            reconciliation['window'] = {'offset': 0, 'upper': self.now()}
            self.save()
        if reconciliation['window']:
            window = reconciliation['window']
            page = self.client.list_alerts_page(skip=window['offset'], top=self.page_size,
                since=self.since, created_until=window['upper'])
            self.pages += 1
            self._check_page(page, window)
            self._capture(page)
            window['offset'] += len(page)
            if len(page) < self.page_size:
                reconciliation.update(window=None, next_at=stamp(parse_time(self.now()) + self.reconcile),
                                      last_completed_at=self.now())
            self.save()
        return True

    def due(self):
        now = parse_time(self.now())
        return [alert_id for alert_id, value in self.state['pending'].items()
                if not value.get('not_before') or parse_time(value['not_before']) <= now]

    def complete(self, alert_id):
        value = self.state['pending'].pop(alert_id, {})
        signature = value.get('signature')
        if signature:
            # An optimization only. Evicting this cache does not remove the
            # engine's durable per-comment dispatch and paid-job checkpoints.
            self.state['handled'].pop(alert_id, None)
            self.state['handled'][alert_id] = signature
            if len(self.state['handled']) > 10000:
                self.state['handled'].pop(next(iter(self.state['handled'])))
        self.save()

    def failed(self, alert_id):
        value = self.state['pending'][alert_id]
        value['attempts'] += 1
        value['not_before'] = stamp(parse_time(self.now()) + timedelta(seconds=min(900, 30 * 2 ** min(value['attempts'], 5))))
        # Rotate failures so one bad alert cannot monopolize the request budget.
        self.state['pending'].pop(alert_id)
        self.state['pending'][alert_id] = value
        self.save()

    def report(self):
        return {'scanned_alerts': self.scanned, 'list_pages': self.pages,
                'pending_alerts': len(self.state['pending']),
                'fast_watermark': self.state['fast']['watermark'],
                'fast_scan_in_progress': bool(self.state['fast']['window']),
                'reconciliation_in_progress': bool(self.state['reconcile']['window']),
                'cooldown_until': self.state.get('cooldown_until')}
