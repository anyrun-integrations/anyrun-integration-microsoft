from __future__ import annotations

import hashlib
import json
import logging
import os
import time

from .analysis_profile import validate_profiles
from .comment_client import CommentClient, RequestBudgetExceeded, RequestDeferred
from .comment_discovery import Discovery, active_alert
from .comment_commands import author_allowed, normalize_comment, parse_command, parse_time
from .comment_engine import CommentEngine, utc_now
from .comment_store import BlobControl, ManualQueue
from .utils import sanitize_error_text


def settings():
    api = os.environ.get('ANYRUN_COMMENT_API', 'mde').strip().lower()
    alerts = [x.strip() for x in os.environ.get('ANYRUN_COMMENT_ALERT_IDS', '').split(',') if x.strip()]
    authors = [x.strip() for x in os.environ.get('ANYRUN_COMMENT_ALLOWED_AUTHORS', '').split(',') if x.strip()]
    start = os.environ.get('ANYRUN_COMMENT_START_AT', '')
    mode = os.environ.get('ANYRUN_COMMENT_DISCOVERY_MODE', 'explicit').strip().lower()
    if api not in {'mde', 'graph'} or mode not in {'explicit', 'tenant'}:
        raise ValueError('Choose mde/graph API and explicit/tenant discovery mode.')
    if mode == 'explicit' and (not alerts or len(alerts) > 20):
        raise ValueError('Explicit mode requires 1 to 20 ANYRUN_COMMENT_ALERT_IDS.')
    if mode == 'tenant' and api != 'mde':
        raise ValueError('Tenant discovery currently supports MDE API only. Graph requires explicit IDs.')
    if not authors or not start:
        raise ValueError('Set ANYRUN_COMMENT_ALLOWED_AUTHORS and ANYRUN_COMMENT_START_AT.')
    parse_time(start)
    return api, alerts, authors, start


def _integer(name, default, low, high):
    value = int(os.environ.get(name, str(default)))
    if not low <= value <= high:
        raise ValueError(f'{name} must be between {low} and {high}.')
    return value


def _observe(client, api, pairs, authors, start):
    results = []
    for alert_id, prefetched in pairs:
        try:
            view, mde = prefetched if prefetched is not None else client.context(api, alert_id)
            if not active_alert(mde):
                results.append({'alert_id': alert_id, 'skipped': 'inactive_status'})
                continue
            visible = []
            for raw in view.get('comments') or []:
                comment = normalize_comment(raw)
                if not author_allowed(comment['author'], authors):
                    continue
                try:
                    timestamp = parse_time(comment['time'])
                    if not parse_time(start) <= timestamp <= parse_time(utc_now()):
                        continue
                    command = parse_command(comment['text'])
                except (ValueError, TypeError, AttributeError):
                    continue
                if command:
                    visible.append(command['action'])
            results.append({'alert_id': alert_id, 'mde_alert_id': mde['id'], 'visible_command_actions': visible})
        except RequestBudgetExceeded:
            break
        except Exception as error:
            results.append({'alert_id': alert_id, 'error': sanitize_error_text(error)})
    return {'mode': 'observe', 'writes': 0, 'sandbox_submissions': 0, 'alerts': results}


def run_once(*, execute=False):
    api, alerts, authors, start = settings()
    mode = os.environ.get('ANYRUN_COMMENT_DISCOVERY_MODE', 'explicit').strip().lower()
    page_size = _integer('ANYRUN_COMMENT_PAGE_SIZE', 500, 1, 1000)
    budget = _integer('ANYRUN_COMMENT_REQUEST_BUDGET', 20, 4, 60)
    since = os.environ.get('ANYRUN_COMMENT_DISCOVERY_SINCE', '').strip() or None
    if since:
        since = parse_time(since).isoformat().replace('+00:00', 'Z')
    client = CommentClient(request_budget=budget,
        deadline_monotonic=time.monotonic() + _integer('ANYRUN_COMMENT_POLL_BUDGET_SECONDS', 45, 5, 240))
    if not execute:
        pairs = [(alert_id, None) for alert_id in alerts]
        if mode == 'tenant':
            page = client.list_alerts_page(skip=0, top=page_size, since=since)
            pairs = [(a['id'], (a, a)) for a in page if isinstance(a, dict) and isinstance(a.get('id'), str)]
        return _observe(client, api, pairs, authors, start)
    if os.environ.get('ANYRUN_COMMENT_ENABLED', 'false').lower() != 'true':
        raise ValueError('Execution requires ANYRUN_COMMENT_ENABLED=true.')
    options = validate_profiles(json.loads(os.environ.get('ANYRUN_COMMENT_ANALYSIS_OPTIONS', '{}')))
    connection = os.environ.get('AzureStorageConnectionString', '')
    if not connection or not os.environ.get('AzureWebJobsStorage', ''):
        raise ValueError('Set AzureStorageConnectionString and AzureWebJobsStorage.')
    store = BlobControl(connection)
    with store.guard():
        if os.environ.get('ANYRUN_COMMENT_DISPATCH') == 'logicapp':
            from .workflow_bridge import WorkflowOutbox
            queue = WorkflowOutbox(connection)
        else:
            queue = ManualQueue(os.environ['AzureWebJobsStorage'])
        engine = CommentEngine(client, store, queue, api=api, authors=authors, start_at=start,
            options=options, auto_catalog=os.environ.get('ANYRUN_COMMENT_AUTO_CATALOG', 'false').lower() == 'true')
        results = []
        if mode == 'explicit':
            cursor_key = 'explicit-' + hashlib.sha256(json.dumps([client.tenant, api, alerts]).encode()).hexdigest()
            cursor = store.load(cursor_key) or {'offset': 0}
            if cursor.get('cooldown_until') and parse_time(cursor['cooldown_until']) > parse_time(utc_now()):
                return {'mode': 'execute', 'discovery_mode': mode, 'alerts': [], 'request_count': 0,
                        'cooldown_until': cursor['cooldown_until']}
            ordered = alerts[cursor['offset']:] + alerts[:cursor['offset']]
            for alert_id in ordered:
                try:
                    results.append(engine.run_alert(alert_id))
                except RequestBudgetExceeded:
                    break
                except RequestDeferred as error:
                    cursor['cooldown_until'] = error.retry_at
                    store.save(cursor_key, cursor)
                    break
                except Exception as error:
                    logging.warning('Comment processing failed for %s: %s', alert_id, sanitize_error_text(error))
                    results.append({'alert_id': alert_id, 'error': sanitize_error_text(error)})
                cursor['offset'] = (cursor['offset'] + 1) % len(alerts)
                store.save(cursor_key, cursor)
        else:
            cursor_key = 'incremental-v4-' + hashlib.sha256(json.dumps([client.tenant, api, since]).encode()).hexdigest()
            discovery = Discovery(client, store, cursor_key, start_at=start, authors=authors, now=utc_now,
                page_size=page_size, pages_per_poll=_integer('ANYRUN_COMMENT_PAGES_PER_POLL', 5, 1, 20),
                overlap_seconds=_integer('ANYRUN_COMMENT_OVERLAP_SECONDS', 600, 60, 86400),
                reconcile_seconds=_integer('ANYRUN_COMMENT_RECONCILE_SECONDS', 1800, 60, 86400), since=since,
                pending_limit=_integer('ANYRUN_COMMENT_PENDING_LIMIT', 10000, 500, 100000),
                auto_catalog=os.environ.get('ANYRUN_COMMENT_AUTO_CATALOG', 'false').lower() == 'true')
            try:
                if not discovery.cooling_down() and discovery.scan():
                    for alert_id in discovery.due():
                        try:
                            results.append(engine.run_alert(alert_id))
                        except (RequestBudgetExceeded, RequestDeferred):
                            raise
                        except Exception as error:
                            logging.warning('Comment processing failed for %s: %s', alert_id, sanitize_error_text(error))
                            results.append({'alert_id': alert_id, 'error': sanitize_error_text(error)})
                            discovery.failed(alert_id)
                        else:
                            # A failed control-state save must abort the tick,
                            # not be misclassified as an alert/API failure.
                            discovery.complete(alert_id)
            except RequestBudgetExceeded:
                pass  # Captured IDs and page positions remain durable for the next tick.
            except RequestDeferred as error:
                discovery.defer(error.retry_at)
            return {'mode': 'execute', 'discovery_mode': mode, 'alerts': results,
                    'request_count': client.request_count, 'checked_at': utc_now(), **discovery.report()}
        return {'mode': 'execute', 'discovery_mode': mode, 'alerts': results,
                'request_count': client.request_count, 'next_offset': cursor['offset'], 'checked_at': utc_now()}
