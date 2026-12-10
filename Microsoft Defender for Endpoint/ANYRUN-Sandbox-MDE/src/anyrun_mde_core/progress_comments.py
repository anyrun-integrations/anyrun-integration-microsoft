"""Best-effort progress messages; never resubmit or change job checkpoints."""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from .comment_commands import parse_time
from .defender import MicrosoftDefender
from .utils import sanitize_error_text
from .manual_comments import post_once


class ProgressComments:
    def __init__(self, store, job_id, *, client_factory=None, now=None):
        self.store, self.job_id = store, job_id
        self.client_factory = client_factory or (lambda: MicrosoftDefender(logging))
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.sent = set()
        self.last_attempt = {}
        self.client = None

    def tick(self, stop=None, lease_lost=None):
        status = self.store.get(self.job_id)
        if not status or status.get('state') in {'completed', 'failed'}:
            return
        stage = status.get('stage')
        if stage != 'collecting_evidence':
            return
        started = status.get('work_started_at')
        if not started or (self.now() - parse_time(started)).total_seconds() < 180:
            return
        key = 'collection-wait'
        if key in self.sent or time.monotonic() - self.last_attempt.get(key, -1e9) < 60:
            return
        self.last_attempt[key] = time.monotonic()
        if self.client is None:
            self.client = self.client_factory()
            self.client.deduplicate_comments = True
        fresh = self.store.get(self.job_id)
        if (stop is not None and stop.is_set()) or (lease_lost is not None and lease_lost.is_set()):
            return
        if not fresh or fresh.get('state') in {'completed', 'failed'} or fresh.get('stage') != stage:
            return
        post_once(self.client, status['alert_id'],
                  'ANY.RUN: File collection is taking longer than usual. No action needed.',
                  f'[ANYRUN-PROGRESS {self.job_id} {key}]')
        self.sent.add(key)

    def run(self, stop, lease_lost):
        while not stop.wait(20):
            if lease_lost.is_set():
                return
            try:
                self.tick(stop, lease_lost)
            except Exception as error:
                logging.warning('Progress comment failed for job %s: %s', self.job_id, sanitize_error_text(error))
