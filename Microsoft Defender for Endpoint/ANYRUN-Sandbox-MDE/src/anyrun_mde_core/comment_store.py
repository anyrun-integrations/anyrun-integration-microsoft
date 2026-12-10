"""Durable command state, leased control and a separate manual-analysis queue."""
from __future__ import annotations

import json
import threading
from contextlib import contextmanager

from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.storage.blob import BlobServiceClient, ContentSettings

from .job_status import JobStatusStore

CONTROL_CONTAINER = 'anyrun-comment-control'
QUEUE_NAME = 'anyrun-mde-jobs'


class BlobControl:
    def __init__(self, connection):
        self.container = BlobServiceClient.from_connection_string(connection, retry_total=0,
            connection_timeout=5, read_timeout=10).get_container_client(CONTROL_CONTAINER)
        try:
            self.container.create_container()
        except ResourceExistsError:
            pass
        self.lease = None
        self.lost = threading.Event()

    def load(self, key):
        try:
            return json.loads(self.container.get_blob_client(key + '.json').download_blob().readall())
        except ResourceNotFoundError:
            return None

    def save(self, key, state):
        self.assert_owned()
        self.container.get_blob_client(key + '.json').upload_blob(
            json.dumps(state, ensure_ascii=False).encode(), overwrite=True,
            content_settings=ContentSettings(content_type='application/json'))

    def assert_owned(self):
        if self.lease is None or self.lost.is_set():
            raise RuntimeError('Comment poller lease lost; stopping side effects.')
        # Check ownership immediately before every state write / API side effect.
        self.lease.renew()

    @contextmanager
    def guard(self):
        blob = self.container.get_blob_client('poller.lock')
        try:
            blob.upload_blob(b'', overwrite=False)
        except ResourceExistsError:
            pass
        self.lease = blob.acquire_lease(lease_duration=60)
        self.lost.clear()
        stop = threading.Event()

        def heartbeat():
            while not stop.wait(15):
                try:
                    self.lease.renew()
                except Exception:
                    self.lost.set()
                    return

        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(timeout=12)
            try:
                self.lease.release()
            except Exception:
                pass
            self.lease = None


class ManualQueue:
    def __init__(self, connection):
        from azure.storage.queue import QueueClient, TextBase64EncodePolicy
        self.queue = QueueClient.from_connection_string(connection, QUEUE_NAME,
            message_encode_policy=TextBase64EncodePolicy(), retry_total=0,
            connection_timeout=5, read_timeout=10)
        try:
            self.queue.create_queue()
        except ResourceExistsError:
            pass
        self.status = JobStatusStore.from_environment()
        try:
            self.status._container.create_container()
        except ResourceExistsError:
            pass

    def enqueue(self, payload):
        message = json.dumps(payload, ensure_ascii=False)
        if len(message.encode('utf-8')) > 49152:
            raise ValueError('Manual job exceeds the base64 Azure Queue message limit; select fewer objects.')
        # A repeated dispatch uses the SAME job ID and preserves worker checkpoints.
        # At-least-once queue delivery is safe under the worker's per-job lease.
        if self.status.get(payload['job_id']) is None:
            self.status.create(payload['job_id'], payload['alert_id'])
        self.queue.send_message(message, time_to_live=604800)
