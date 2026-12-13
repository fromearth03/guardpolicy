"""Repository-scoped GitHub requests with file-backed credentials."""
import json
from pathlib import Path
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .config import secret_record

TOKEN_FILE = Path('/run/secrets/github-token')
API = 'https://api.github.com'


class GitHubError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = build_opener(NoRedirect)


def json_request(url, *, method='GET', body=None, headers=None):
    request = Request(url, data=None if body is None else json.dumps(body).encode(),
                      method=method, headers=headers or {})
    try:
        with OPENER.open(request, timeout=4) as response:
            data = response.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024:
            raise GitHubError('HTTP response exceeded the size limit.')
        return json.loads(data) if data else None
    except HTTPError as error:
        error.close()
        raise GitHubError(f'HTTP {error.code}.', error.code) from None
    except (URLError, OSError, ValueError, RecursionError):
        raise GitHubError('HTTP request failed or returned invalid JSON.') from None


class GitHub:
    def __init__(self, repository, token_file=TOKEN_FILE, api=API):
        if not re.fullmatch(r'[A-Za-z0-9-]+/[A-Za-z0-9_.-]+', repository or ''):
            raise GitHubError('Invalid GitHub repository name.')
        self.repository = repository
        self.token_file = token_file
        self.api = api

    def _headers(self):
        try:
            token = secret_record('github_token', fallback=self.token_file)[0]
        except (OSError, UnicodeError):
            raise GitHubError('GitHub token file is unreadable.') from None
        if not re.fullmatch(r'[A-Za-z0-9_]+', token):
            raise GitHubError('GitHub token file is empty or invalid.')
        return {
            'Authorization': 'Bearer ' + token,
            'Accept': 'application/vnd.github+json',
            'Content-Type': 'application/json',
            'User-Agent': 'GuardPolicy',
            'X-GitHub-Api-Version': '2022-11-28',
        }

    def _request(self, path, method, body):
        headers = self._headers()
        try:
            return json_request(self.api + path, method=method, body=body, headers=headers)
        except GitHubError as error:
            raise GitHubError(f'GitHub {method} failed. {error}', error.status) from None

    def request(self, path='', *, method='GET', body=None, query=None):
        suffix = '?' + urlencode(query) if query else ''
        return self._request('/repos/' + self.repository + path + suffix, method, body)

    def artifact_zip(self, artifact_id, limit):
        url = f'{self.api}/repos/{self.repository}/actions/artifacts/{artifact_id}/zip'
        try:
            try:
                response = OPENER.open(Request(url, headers=self._headers()), timeout=4)
            except HTTPError as error:
                with error:
                    if error.code != 302:
                        raise GitHubError(f'GitHub artifact request failed. HTTP {error.code}.', error.code)
                    location = error.headers.get('Location', '')
                target = urlsplit(location)
                api = urlsplit(self.api)
                local_test = api.scheme == target.scheme == 'http' and api.netloc == target.netloc
                if (not target.hostname or target.username is not None or target.password is not None
                        or not (target.scheme == 'https' or local_test)):
                    raise GitHubError('GitHub returned an invalid artifact download URL.')
                # The download URL is already signed. Do not forward the API credentials.
                response = OPENER.open(Request(location), timeout=4)
            with response:
                data = response.read(limit + 1)
            if len(data) > limit:
                raise GitHubError('GitHub artifact exceeded the download limit.')
            return data
        except HTTPError as error:
            error.close()
            raise GitHubError(f'Artifact download failed. HTTP {error.code}.', error.code) from None
        except (URLError, OSError, ValueError):
            raise GitHubError('Artifact download failed.') from None

    def pages(self, path, **query):
        for page in range(1, 101):
            items = self.request(path, query={**query, 'page': page, 'per_page': 100})
            if not isinstance(items, list):
                raise GitHubError('GitHub returned an invalid list.')
            yield from items
            if len(items) < 100:
                return
        raise GitHubError('GitHub returned too many pages.')

    def enable_squash_auto_merge(self, node_id):
        result = self._request('/graphql', 'POST', {
            'query': (
                'mutation($id: ID!) { enablePullRequestAutoMerge(input: '
                '{pullRequestId: $id, mergeMethod: SQUASH}) { pullRequest { number } } }'
            ),
            'variables': {'id': node_id},
        })
        if not isinstance(result, dict) or result.get('errors') or not result.get('data'):
            raise GitHubError('GitHub refused to queue squash auto-merge.')
