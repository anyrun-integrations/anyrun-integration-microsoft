"""Official MDE and Graph v1.0 APIs. No browser/session-cookie access."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import quote, urlencode

import requests


class APIError(RuntimeError):
    def __init__(self, status: int, code: str = ''):
        self.status = status
        super().__init__(f'Microsoft API HTTP {status} ({code[:100]}).')


class RequestBudgetExceeded(RuntimeError):
    pass


class RequestDeferred(RuntimeError):
    def __init__(self, retry_at):
        self.retry_at = retry_at
        super().__init__('Microsoft requested a cooldown; the next poll resumes after ' + retry_at)


def retry_at(value, *, now=None):
    now = now or datetime.now(timezone.utc)
    try:
        seconds = int(value)
        moment = now + timedelta(seconds=max(1, seconds))
    except (ValueError, TypeError, OverflowError):
        try:
            moment = parsedate_to_datetime(value).astimezone(timezone.utc)
            moment = max(moment, now + timedelta(seconds=1))
        except (ValueError, TypeError, OverflowError, AttributeError):
            moment = now + timedelta(seconds=60)
    return moment.isoformat().replace('+00:00', 'Z')


class CommentClient:
    BASES = {'mde': 'https://api.security.microsoft.com', 'graph': 'https://graph.microsoft.com/v1.0'}
    RESOURCES = {'mde': 'https://api.securitycenter.microsoft.com', 'graph': 'https://graph.microsoft.com'}

    def __init__(self, session=None, *, request_budget=None, deadline_monotonic=None):
        self.session = session or requests.Session()
        self.request_budget = request_budget
        self.request_count = 0
        self.deadline_monotonic = deadline_monotonic
        self.tokens = {}
        self.tenant = os.environ.get('AzureTenantID', '').strip()
        if not self.tenant and shutil.which('az'):
            self.tenant = self._az(['account', 'show', '--query', 'tenantId', '-o', 'tsv']).strip()
        if not self.tenant:
            raise ValueError('Set AzureTenantID/AzureClientID/AzureClientSecret, or sign in with Azure CLI.')

    @staticmethod
    def _az(args):
        process = subprocess.run(['az', *args], capture_output=True, text=True, timeout=45)
        if process.returncode:
            raise RuntimeError('Azure CLI authentication failed; run az login or configure the application credentials.')
        return process.stdout

    def token(self, api):
        saved = self.tokens.get(api)
        if saved and saved[1] > time.monotonic():
            return saved[0]
        client = os.environ.get('AzureClientID', '')
        secret = os.environ.get('AzureClientSecret', '')
        if client and secret:
            response = self.session.post(
                f'https://login.microsoftonline.com/{quote(self.tenant, safe="")}/oauth2/v2.0/token',
                data={'client_id': client, 'client_secret': secret, 'grant_type': 'client_credentials',
                      'scope': self.RESOURCES[api] + '/.default'}, timeout=(10, 30),
            )
            if response.status_code >= 300:
                raise APIError(response.status_code, 'token_request_failed')
            data = response.json()
        elif shutil.which('az'):
            data = json.loads(self._az(['account', 'get-access-token', '--resource', self.RESOURCES[api], '-o', 'json']))
            data = {'access_token': data['accessToken'], 'expires_in': 1800}
        else:
            raise ValueError('Azure application credentials are incomplete and Azure CLI is unavailable.')
        token = data['access_token']
        self.tokens[api] = (token, time.monotonic() + max(30, int(data.get('expires_in', 3600)) - 120))
        return token

    def request(self, api, method, path, **kwargs):
        for attempt in range(3):
            deadline = getattr(self, 'deadline_monotonic', None)
            if deadline is not None and time.monotonic() >= deadline:
                raise RequestBudgetExceeded('Poll time budget reached; resume on the next timer tick.')
            if self.request_budget is not None and self.request_count >= self.request_budget:
                raise RequestBudgetExceeded('Poll request budget reached; resume on the next timer tick.')
            self.request_count += 1
            response = self.session.request(method, self.BASES[api] + path,
                headers={'Authorization': 'Bearer ' + self.token(api), 'Content-Type': 'application/json'},
                timeout=(5, min(30, max(1, deadline - time.monotonic()))) if deadline else (10, 30), **kwargs)
            if response.status_code == 401 and attempt == 0:
                self.tokens.pop(api, None)
                continue
            if response.status_code == 429 or (response.status_code == 503 and response.headers.get('Retry-After')):
                raise RequestDeferred(retry_at(response.headers.get('Retry-After')))
            if method == 'GET' and response.status_code in {500, 502, 503, 504} and attempt < 2:
                time.sleep(2 ** attempt)
                continue
            if response.status_code >= 300:
                try:
                    code = response.json().get('error', {}).get('code', '')
                except (ValueError, AttributeError):
                    code = ''
                raise APIError(response.status_code, str(code))
            return response.json() if response.content else {}
        raise APIError(401, 'authentication_failed')

    def list_alerts_page(self, *, skip=0, top=500, since=None, updated_since=None, updated_until=None,
                         created_until=None, expand_evidence=False):
        filters = ["(detectionSource eq 'WindowsDefenderAtp' or detectionSource eq 'WindowsDefenderAv')",
                   "(status eq 'New' or status eq 'InProgress')"]
        if since:
            filters.append('alertCreationTime ge ' + since)
        if updated_since:
            filters.append('lastUpdateTime ge ' + updated_since)
        if updated_until:
            filters.append('lastUpdateTime le ' + updated_until)
        if created_until:
            filters.append('alertCreationTime le ' + created_until)
        parameters = {'$top': top, '$skip': skip, '$filter': ' and '.join(filters)}
        if expand_evidence:
            parameters['$expand'] = 'evidence'
        query = urlencode(parameters)
        data = self.request('mde', 'GET', '/api/alerts?' + query)
        if not isinstance(data, dict) or not isinstance(data.get('value'), list):
            raise ValueError('MDE List alerts returned an unexpected response; cursor was not advanced.')
        return data['value']

    def get_alert(self, api, alert_id):
        prefix = '/api/alerts/' if api == 'mde' else '/security/alerts_v2/'
        return self.request(api, 'GET', prefix + quote(alert_id, safe=''))

    def context(self, api, alert_id):
        view = self.get_alert(api, alert_id)
        if api == 'graph':
            if view.get('serviceSource') != 'microsoftDefenderForEndpoint':
                raise ValueError('Only Microsoft Defender for Endpoint alerts are supported by this connector.')
            provider_id = view.get('providerAlertId')
            if not provider_id:
                raise ValueError('Graph alert has no providerAlertId.')
            mde = self.get_alert('mde', provider_id)
        else:
            mde = view
        if mde.get('detectionSource') not in {'WindowsDefenderAtp', 'WindowsDefenderAv'}:
            raise ValueError('Unsupported detectionSource; only MDE EDR/AV alerts are accepted.')
        return view, mde

    def platform(self, machine_id):
        data = self.request('mde', 'GET', '/api/machines/' + quote(machine_id, safe=''))
        platform = data.get('osPlatform', '').lower()
        if 'windows' in platform:
            return 'windows'
        if 'ubuntu' in platform or 'debian' in platform:
            return 'linux'
        raise ValueError('Only Windows, Ubuntu and Debian are supported by the pinned MDE worker.')

    def add_comment(self, api, alert_id, text):
        if api == 'graph':
            return self.request(api, 'POST', '/security/alerts_v2/' + quote(alert_id, safe='') + '/comments',
                                json={'@odata.type': 'microsoft.graph.security.alertComment', 'comment': text})
        return self.request(api, 'PATCH', '/api/alerts/' + quote(alert_id, safe=''), json={'comment': text})
