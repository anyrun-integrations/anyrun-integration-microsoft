"""Durable hand-off from comment discovery to a visible Logic App run.

The poller writes an outbox, never the worker queue. Only a Logic App's
dispatch action queues the saved selection. Retrying a dispatch keeps its
job ID and the upstream worker's paid-submission checkpoints.
"""
from __future__ import annotations

import copy
import json
import os
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import UUID

from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.storage.blob import BlobServiceClient, ContentSettings

from .analysis_profile import validate_profiles
from .comment_discovery import active_alert
from .comment_store import ManualQueue
from .comment_client import CommentClient
from .comment_commands import parse_time
from .manual_comments import compact_marker
from .selection import alert_objects, validate_selection

CONTAINER = 'anyrun-comment-requests'


def job_key(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError('job_id must be a canonical UUID.')
    return value


class WorkflowOutbox:
    def __init__(self, connection):
        self.container = BlobServiceClient.from_connection_string(connection, retry_total=0,
            connection_timeout=5, read_timeout=10).get_container_client(CONTAINER)
        try:
            self.container.create_container()
        except ResourceExistsError:
            pass

    def _blob(self, job_id):
        return self.container.get_blob_client('requests/' + job_key(job_id) + '.json')

    def load(self, job_id):
        try:
            return json.loads(self._blob(job_id).download_blob().readall())
        except ResourceNotFoundError:
            return None

    def save(self, value, *, overwrite=True):
        self._blob(value['payload']['job_id']).upload_blob(json.dumps(value).encode(),
            overwrite=overwrite, content_settings=ContentSettings(content_type='application/json'))

    def enqueue(self, payload):
        payload = copy.deepcopy(payload)
        job_id = job_key(payload['job_id'])
        payload['selected_evidence'] = validate_selection(payload.get('selected_evidence'))
        if not payload.get('manual_request_id'):
            raise ValueError('Only an explicit saved comment selection can enter this outbox.')
        try:
            self.save({'state': 'pending', 'payload': payload}, overwrite=False)
        except ResourceExistsError:
            current = self.load(job_id)
            if not current or current['payload'] != payload:
                raise ValueError('Conflicting saved payload for this command; dispatch stopped.')
        # Marker follows the canonical write. If this fails the engine retries
        # enqueue with the same command/job ID before acknowledging dispatch.
        try:
            self.container.get_blob_client('pending/' + job_id).upload_blob(b'', overwrite=False)
        except ResourceExistsError:
            pass

    def pending(self, limit=10):
        result = []
        for item in self.container.list_blobs(name_starts_with='pending/'):
            job_id = item.name.split('/')[-1]
            value = self.load(job_id)
            if not value:
                raise RuntimeError('Pending request payload is missing; no new job was submitted.')
            if value['state'] == 'dispatched' or (value['state'] == 'rejected' and value.get('notified')):
                self.clear_pending(job_id)
                continue
            payload = value['payload']
            result.append({'job_id': job_id, 'alert_id': payload['alert_id'],
                           'selected_evidence': payload['selected_evidence'],
                           'manual_comment': payload.get('manual_comment'),
                           'machine_os_platform': payload['machine_os_platform']})
            if len(result) >= limit:
                break
        return result

    def clear_pending(self, job_id):
        try:
            self.container.get_blob_client('pending/' + job_key(job_id)).delete_blob()
        except ResourceNotFoundError:
            pass

    @contextmanager
    def claim(self, job_id):
        blob = self.container.get_blob_client('locks/' + job_key(job_id))
        try:
            blob.upload_blob(b'', overwrite=False)
        except ResourceExistsError:
            pass
        lease = blob.acquire_lease(lease_duration=60)
        try:
            yield lease
        finally:
            try:
                lease.release()
            except Exception:
                pass


def dispatch(job_id, profiles, workflow_run, *, outbox=None, client=None, queue=None):
    """Accept a saved request ID, never arbitrary evidence from the HTTP body."""
    job_key(job_id)
    profiles = validate_profiles(profiles)
    if not isinstance(workflow_run, dict) or not all(isinstance(workflow_run.get(k), str)
        and 0 < len(workflow_run[k]) <= 2048 for k in ('workflow_id', 'run_name')):
        raise ValueError('Logic App workflow_id and run_name are required.')
    outbox = outbox or WorkflowOutbox(os.environ['AzureStorageConnectionString'])
    with outbox.claim(job_id) as lease:
        value = outbox.load(job_id)
        if not value:
            raise ValueError('Unknown saved comment request; nothing was submitted.')
        payload = value['payload']
        if value['state'] == 'rejected':
            _notify_rejection(value, outbox, lease, client)
            raise ValueError(value['error'])
        if value['state'] != 'dispatched':
            if value.get('dispatch_payload'):
                prepared = value.get('dispatch_prepared_at')
                if not prepared or (datetime.now(timezone.utc) - parse_time(prepared)).total_seconds() > 86400:
                    # Do not recreate a job after the original seven-day status
                    # lifecycle may have deleted its paid-submission checkpoint.
                    value.update(state='rejected', error='Automatic redispatch stopped after 24 hours. A prior queue publication may have succeeded. Inspect saved job/task checkpoints before recovery.')
                    lease.renew()
                    outbox.save(value)
                    _notify_rejection(value, outbox, lease, client)
                    raise ValueError(value['error'])
            if not value.get('dispatch_payload'):
                client = client or CommentClient(request_budget=4)
                _, current = client.context('mde', payload['alert_id'])
                selected = validate_selection(payload.get('selected_evidence'))
                rejection = None
                if not active_alert(current) or current.get('detectionSource') != payload['alert_source']:
                    rejection = 'Alert is no longer an active MDE AV/EDR alert; nothing was submitted.'
                elif current.get('id') != payload['alert_id'] or any(item not in alert_objects(current) for item in selected):
                    rejection = 'Selected evidence changed; add a NEW command after checking evidence.'
                if rejection:
                    value.update(state='rejected', error=rejection, workflow_run=workflow_run)
                    lease.renew()
                    outbox.save(value)
                    _notify_rejection(value, outbox, lease, client, current=current)
                    raise ValueError(rejection)
                frozen = copy.deepcopy(payload)
                frozen['analysis_options'] = profiles[payload['machine_os_platform']]
                frozen['workflow_run'] = workflow_run
                if len(json.dumps(frozen, ensure_ascii=False).encode('utf-8')) > 49152:
                    value.update(state='rejected', error='Manual job is too large for Azure Queue; select fewer objects.', workflow_run=workflow_run)
                    lease.renew()
                    outbox.save(value)
                    _notify_rejection(value, outbox, lease, client, current=current)
                    raise ValueError(value['error'])
                value.update(dispatch_payload=frozen, workflow_run=workflow_run,
                             dispatch_prepared_at=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'))
                lease.renew()
                outbox.save(value)  # Freeze before queue publication, including ambiguous retries.
            queue = queue or ManualQueue(os.environ['AzureWebJobsStorage'])
            lease.renew()
            queue.enqueue(value['dispatch_payload'])
            # No status rewrite: the worker may already have written a task UUID.
            value['state'] = 'dispatched'
            lease.renew()
            outbox.save(value)
        outbox.clear_pending(job_id)
        return {'job_id': job_id, 'alert_id': payload['alert_id'], 'trigger_type': 'comment',
                'selected_evidence': payload['selected_evidence'],
                'manual_comment': payload.get('manual_comment'),
                'workflow_run': value.get('workflow_run'), 'dispatch_state': 'dispatched'}


def _notify_rejection(value, outbox, lease, client, *, current=None):
    """A rejected pre-dispatch selection must be visible to the analyst too."""
    job_id = value['payload']['job_id']
    if not value.get('notified'):
        client = client or CommentClient(request_budget=4)
        alert_id = value['payload']['alert_id']
        if current is None:
            _, current = client.context('mde', alert_id)
        marker = '[ANYRUN-DISPATCH ' + job_id + ']'
        legacy_marker, marker = marker, compact_marker(marker)
        if not any(marker in (c.get('comment') or '') or legacy_marker in (c.get('comment') or '')
                   for c in current.get('comments') or [] if isinstance(c, dict)):
            lease.renew()
            client.add_comment('mde', alert_id,
                'ANY.RUN: Request rejected before analysis. ' + value['error'] + '\n\n' + marker)
        value['notified'] = True
        lease.renew()
        outbox.save(value)
    outbox.clear_pending(job_id)
