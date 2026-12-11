"""Shared Defender comment formatting with replay reconciliation for manual requests."""
from __future__ import annotations

import base64
import hashlib
import json

from .utils import generate_analysis_summary_comment, generate_task_uuid_comment


def compact_marker(identity: str) -> str:
    # 128 bits, rather than a collision-prone short job ID. Full IDs remain in storage.
    token = base64.urlsafe_b64encode(hashlib.sha256(identity.encode()).digest()[:16]).decode().rstrip('=')
    return f'[AR:{token}]'


def short_label(value: str, limit: int = 100) -> str:
    value = ' '.join(str(value).split())
    if not value.lower().startswith(('http://', 'https://')):
        value = value.replace('\\', '/').rsplit('/', 1)[-1]
    return value if len(value) <= limit else value[:limit - 1] + '…'


def post_once(client, alert_id, text, identity, *, legacy_texts=()):
    """Reconcile accepted writes, including comments from before the format change."""
    marker = compact_marker(identity)
    url = f'{client._config.DEFENDER_API_BASE_URL}/api/alerts/{alert_id}'
    response = client._make_request('GET', url=url)
    if response.status_code >= 300:
        client._throw_error('Failed to check existing alert comments.', response)
    for item in response.json().get('comments') or []:
        old = item.get('comment') or ''
        if marker in old or identity in old or old in legacy_texts:
            return
    response = client._make_request('PATCH', url=url, data=json.dumps({'comment': text + '\n\n' + marker}))
    if response.status_code >= 300:
        client._throw_error('Failed to update alert comment.', response)


class ManualCommentView:
    """Use the common analysis templates and forward collection/IOC operations."""
    def __init__(self, client, job_id):
        self._client, self._job_id = client, job_id

    def __getattr__(self, name):
        return getattr(self._client, name)

    @property
    def deduplicate_comments(self):
        return self._client.deduplicate_comments

    @deduplicate_comments.setter
    def deduplicate_comments(self, value):
        self._client.deduplicate_comments = value

    def add_task_reference_comment(self, alert_id, evidence, task_uuid=None):
        text = generate_task_uuid_comment(evidence, task_uuid)
        previous = f'ANY.RUN: Analysis started — {short_label(evidence)}.\nhttps://app.any.run/tasks/{task_uuid}'
        post_once(self._client, alert_id, text, f'{self._job_id}:{task_uuid}:started',
                  legacy_texts=(text, previous))

    def add_summary_comment(self, alert_id, evidence, analysis_verdict, report, indicators_imported=True):
        analysis = report.get('data', {}).get('analysis', {})
        score = analysis.get('scores', {}).get('verdict', {}).get('score')
        url = analysis.get('permanentUrl')
        text = generate_analysis_summary_comment(
            evidence, analysis_verdict, score, url, indicators_imported=indicators_imported)
        previous = f'ANY.RUN: {analysis_verdict} · Score: {score} — {short_label(evidence)}.\n{url}'
        if not indicators_imported:
            previous += '\nIOC import disabled.'
        # Use the immutable task URL, also available when resuming saved analyses.
        post_once(self._client, alert_id, text, f'{self._job_id}:{url}:result',
                  legacy_texts=(text, previous))
