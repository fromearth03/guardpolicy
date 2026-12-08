"""GitHub sign-in and authenticated administration inside the agent listener."""
from base64 import urlsafe_b64encode
from collections import OrderedDict, deque
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
from http.client import HTTPException
from http.cookies import CookieError, SimpleCookie
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import re
import secrets
from subprocess import SubprocessError
from threading import BoundedSemaphore, RLock
from time import time, monotonic
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request

from .admin_http import RequestError, read_body, request_length, response
from .admin_storage import AdminStorage, iso, valid_secret
from .config import GEMINI_BASE, SECRET_FILES, effective_settings, validate_settings
from .github import OPENER
from .policy import validate_policy

PREFIX = '/admin/api/'
OAUTH_TTL = 600
SESSION_TTL = 28800
FAILURE_WINDOW = 900
FAILURE_LIMIT = 10
MAX_POLICY = 64 * 1024
PRIVATE_NETWORKS = tuple(ip_network(network) for network in
                         ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'))
REPO_NAME = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')
STATE_METHODS = {'POST', 'PUT', 'DELETE'}


def client_ip(peer, forwarded):
    address = ip_address(peer)
    trusted = getattr(address, 'ipv4_mapped', None) or address
    if (trusted.is_loopback or any(trusted in network for network in PRIVATE_NETWORKS)) and forwarded:
        try:
            return str(ip_address(forwarded.rsplit(',', 1)[-1].strip()))
        except ValueError:
            pass
    return str(address)


def matches(left, right):
    return compare_digest(left.encode('utf-8'), right.encode('utf-8'))


def cookie_value(handler, name):
    cookie = SimpleCookie()
    try:
        cookie.load('; '.join(handler.headers.get_all('Cookie', [])))
    except CookieError:
        return ''
    return cookie[name].value if name in cookie else ''


def set_cookie(name, value, age, secure):
    cookie = f'{name}={value}; HttpOnly; SameSite=Lax; Path=/admin; Max-Age={age}'
    return 'Set-Cookie', cookie + ('; Secure' if secure else '')


def service_base(name, default):
    base = os.environ.get(name, default).rstrip('/')
    pieces = urlsplit(base)
    if (not pieces.hostname or pieces.username is not None or pieces.password is not None
            or pieces.query or pieces.fragment or (pieces.scheme != 'https' and not (
                pieces.scheme == 'http' and pieces.hostname in ('127.0.0.1', '::1', 'localhost')))):
        raise ValueError('Invalid service URL')
    return base


def upstream_json(url, *, data=None, headers=None, timeout=10):
    request = Request(url, data=data, headers=headers or {})
    try:
        with OPENER.open(request, timeout=timeout) as reply:
            payload = reply.read(256 * 1024 + 1)
            if len(payload) > 256 * 1024:
                raise ValueError('Service response too large')
            return json.loads(payload)
    except HTTPError as error:
        error.close()
        raise


@dataclass
class Session:
    login: str
    avatar_url: str
    repo: str
    role: str
    csrf: str
    expires: float
    ip: str
    last_test: float = float('-inf')


class AdminAPI:
    def __init__(self, state, secrets_dir):
        self.storage = AdminStorage(state, secrets_dir)
        self.pending = OrderedDict()
        self.sessions = OrderedDict()
        self.failures = {}
        self.inflight = {}
        self.lock = RLock()
        self.key_test_slot = BoundedSemaphore(1)
        self.policy_slot = BoundedSemaphore(1)
        self.routes = {
            ('GET', 'config'): self.get_config,
            ('PUT', 'config'): self.put_config,
            ('POST', 'secrets/gemini_api_key/test'): self.test_gemini,
            ('GET', 'policy'): self.get_policy,
            ('PUT', 'policy'): self.put_policy,
            ('POST', 'policy/validate'): self.check_policy,
            ('GET', 'audit'): self.get_audit,
        }

    @staticmethod
    def credentials():
        client_id = os.environ.get('GP_GITHUB_OAUTH_CLIENT_ID', '').strip()
        path = Path(os.environ.get('GP_GITHUB_OAUTH_SECRET_FILE', '/run/secrets/github-oauth-client-secret'))
        try:
            with path.open(encoding='utf-8') as source:
                client_secret = source.read(4096).strip()
        except (OSError, UnicodeError):
            client_secret = ''
        return client_id, client_secret

    @staticmethod
    def public_url():
        return service_base('GP_PUBLIC_URL', 'http://127.0.0.1:8765')

    def handle(self, handler):
        try:
            self.dispatch(handler)
        except RequestError as error:
            response(handler, error.status, {'error': str(error)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (OSError, ValueError, TypeError, KeyError, OverflowError, SubprocessError):
            response(handler, 500, {'error': 'admin operation failed'})

    def dispatch(self, handler):
        target = urlsplit(handler.path)
        route = target.path.removeprefix(PREFIX)
        ip = client_ip(handler.client_address[0], ', '.join(handler.headers.get_all('X-Forwarded-For', [])))
        method = handler.command
        credentials = self.credentials()
        configured_repo = os.environ.get('GP_ADMIN_REPO', '')
        repo = configured_repo if REPO_NAME.fullmatch(configured_repo) else ''
        enabled = bool(repo) and all(credentials)
        if method == 'GET' and route == 'auth/login':
            request_length(handler)
            if not enabled:
                raise RequestError(503, 'admin disabled')
            self.login(handler, credentials[0])
            return
        if method == 'GET' and route == 'auth/callback':
            request_length(handler)
            self.callback(handler, target.query, ip, credentials, repo)
            return

        token = cookie_value(handler, 'sgra_admin')
        with self.lock:
            self.expire(time())
            session = self.sessions.get(token) if enabled else None
        if method == 'GET' and route == 'session':
            request_length(handler)
            value = {'authenticated': bool(session), 'enabled': enabled,
                     'repo': session.repo if session else repo,
                     'expires_at': iso(session.expires) if session else None}
            if session:
                value.update(login=session.login, avatar_url=session.avatar_url, csrf=session.csrf)
            response(handler, 200, value)
            return
        if session is None:
            raise RequestError(401, 'login required')
        length = request_length(handler)
        body = {}
        if method in STATE_METHODS:
            csrf = handler.headers.get_all('X-CSRF-Token', [])
            if len(csrf) != 1 or not matches(csrf[0], session.csrf):
                raise RequestError(403, 'invalid CSRF token')
            content_types = handler.headers.get_all('Content-Type', [])
            if len(content_types) != 1 or content_types[0].split(';', 1)[0].strip().lower() != 'application/json':
                raise RequestError(415, 'application/json required')
            raw = read_body(handler, length)
            try:
                body = json.loads(raw.decode('utf-8'), parse_constant=self.reject_constant) if raw else {}
            except (ValueError, RecursionError):
                raise RequestError(400, 'invalid JSON') from None
            if not isinstance(body, dict):
                raise RequestError(400, 'JSON object required')
        if method == 'POST' and route == 'logout':
            with self.lock:
                self.sessions.pop(token, None)
            secure = urlsplit(self.public_url()).scheme == 'https'
            response(handler, 204, headers=[set_cookie('sgra_admin', '', 0, secure)])
            return
        operation = self.routes.get((method, route))
        if operation:
            status, value, headers = operation(body, session, ip, target.query)
        elif method == 'PUT' and re.fullmatch(r'secrets/[^/]+', route):
            status, value, headers = self.put_secret(route.split('/')[1], body, session, ip)
        elif method == 'POST' and (match := re.fullmatch(r'audit/([a-f0-9]{32})/rollback', route)):
            status, value, headers = self.rollback(match[1], session, ip)
        else:
            raise RequestError(404, 'unknown admin endpoint')
        response(handler, status, value, headers=headers)

    @staticmethod
    def reject_constant(_):
        raise ValueError('Non-JSON number')

    def expire(self, timestamp):
        for key in [key for key, item in self.pending.items() if item[2] <= timestamp]:
            del self.pending[key]
        for key in [key for key, item in self.sessions.items() if item.expires <= timestamp]:
            del self.sessions[key]

    def login(self, handler, client_id):
        public = self.public_url()
        oauth = service_base('GP_GITHUB_OAUTH_BASE', 'https://github.com')
        cookie, state, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        challenge = urlsafe_b64encode(sha256(verifier.encode()).digest()).decode().rstrip('=')
        with self.lock:
            self.expire(time())
            self.pending[cookie] = (state, verifier, time() + OAUTH_TTL)
            if len(self.pending) > 50:
                self.pending.popitem(last=False)
        query = urlencode({'client_id': client_id, 'redirect_uri': public + PREFIX + 'auth/callback',
                           'scope': 'read:user', 'state': state, 'code_challenge': challenge,
                           'code_challenge_method': 'S256'})
        secure = urlsplit(public).scheme == 'https'
        response(handler, 302, headers=[('Location', oauth + '/login/oauth/authorize?' + query),
                                        set_cookie('sgra_oauth', cookie, OAUTH_TTL, secure)])

    def enter_callback(self, ip):
        cutoff = monotonic() - FAILURE_WINDOW
        with self.lock:
            for client, history in list(self.failures.items()):
                while history and history[0] <= cutoff:
                    history.popleft()
                if not history:
                    del self.failures[client]
            history = self.failures.get(ip, ())
            active = self.inflight.get(ip, 0)
            if len(history) + active >= FAILURE_LIMIT:
                return max(1, int(history[0] - cutoff) + 1) if history else 1
            if ip not in self.failures and ip not in self.inflight and len(self.failures) + len(self.inflight) >= 4096:
                return FAILURE_WINDOW
            if sum(self.inflight.values()) >= 4:
                return 1
            self.inflight[ip] = active + 1
            return 0

    def callback(self, handler, query, ip, credentials, repo):
        wait = self.enter_callback(ip)
        if wait:
            response(handler, 429, {'error': 'too many login attempts'}, headers=[('Retry-After', str(wait))])
            return
        location = '/admin?error=login_failed'
        admin_cookie = None
        try:
            public = self.public_url()
            secure = urlsplit(public).scheme == 'https'
            with self.lock:
                self.expire(time())
                pending = self.pending.pop(cookie_value(handler, 'sgra_oauth'), None)
            params = parse_qs(query, max_num_fields=20)
            state = params.get('state', [])
            code = params.get('code', [])
            if repo and all(credentials) and pending and len(state) == len(code) == 1 and matches(pending[0], state[0]):
                login, avatar, role = self.github_access(credentials, code[0], pending[1], public, repo)
                if role is None:
                    self.storage.audit(login, ip, 'login_denied', 'auth')
                    location = '/admin?error=not_allowed'
                else:
                    token = secrets.token_urlsafe(32)
                    with self.lock:
                        self.sessions[token] = Session(login=login, avatar_url=avatar, repo=repo, role=role,
                                                       csrf=secrets.token_urlsafe(32), expires=time() + SESSION_TTL,
                                                       ip=ip)
                        if len(self.sessions) > 20:
                            self.sessions.popitem(last=False)
                    admin_cookie = set_cookie('sgra_admin', token, SESSION_TTL, secure)
                    location = '/admin'
        except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            secure = os.environ.get('GP_PUBLIC_URL', '').casefold().startswith('https:')
        finally:
            with self.lock:
                self.inflight[ip] -= 1
                if not self.inflight[ip]:
                    del self.inflight[ip]
                if admin_cookie is None:
                    self.failures.setdefault(ip, deque()).append(monotonic())
        headers = [('Location', location), set_cookie('sgra_oauth', '', 0, secure)]
        if admin_cookie:
            headers.append(admin_cookie)
        response(handler, 302, headers=headers)

    @staticmethod
    def github_access(credentials, code, verifier, public, repo):
        oauth = service_base('GP_GITHUB_OAUTH_BASE', 'https://github.com')
        github = service_base('GP_GITHUB_API_BASE', 'https://api.github.com')
        data = urlencode({'client_id': credentials[0], 'client_secret': credentials[1], 'code': code,
                          'redirect_uri': public + PREFIX + 'auth/callback', 'code_verifier': verifier}).encode()
        common = {'Accept': 'application/json', 'User-Agent': 'GuardPolicy'}
        token = upstream_json(oauth + '/login/oauth/access_token', data=data,
                              headers={**common, 'Content-Type': 'application/x-www-form-urlencoded'})['access_token']
        if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,4096}', token):
            raise ValueError('Invalid access token')
        api_headers = {**common, 'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                       'X-GitHub-Api-Version': '2022-11-28'}
        user = upstream_json(github + '/user', headers=api_headers)
        login, avatar = user['login'], user.get('avatar_url', '')
        if not isinstance(login, str) or not re.fullmatch(r'[A-Za-z0-9-]{1,39}', login) or token in login:
            raise ValueError('Invalid GitHub login')
        if not isinstance(avatar, str) or token in avatar or not avatar.startswith('https://'):
            avatar = ''
        try:
            repository = upstream_json(f'{github}/repos/{repo}', headers=api_headers)
        except HTTPError as error:
            if error.code == 404:
                return login, avatar, None
            raise
        if not isinstance(repository, dict):
            raise ValueError('Invalid GitHub repository response')
        permissions = repository.get('permissions')
        role = None
        if isinstance(permissions, dict):
            if permissions.get('admin') is True:
                role = 'admin'
            elif permissions.get('push') is True or permissions.get('maintain') is True:
                role = 'write'
        return login, avatar, role

    def get_config(self, body, session, ip, query):
        with self.storage.lock:
            return 200, self.storage.config(), []

    def put_config(self, body, session, ip, query):
        settings = body.get('settings')
        if not isinstance(settings, dict) or body.keys() != {'settings'}:
            return 422, {'error': 'invalid settings', 'fields': {'settings': 'Use a settings object'}}, []
        fields = validate_settings(settings)
        if fields:
            return 422, {'error': 'invalid settings', 'fields': fields}, []
        with self.storage.lock:
            self.storage.update_settings(settings, session.login, ip)
            return self.get_config(body, session, ip, query)

    def put_secret(self, name, body, session, ip):
        if name not in SECRET_FILES:
            raise RequestError(404, 'unknown secret')
        value = body.get('value')
        if body.keys() != {'value'} or not valid_secret(name, value):
            raise RequestError(422, 'invalid secret format')
        self.storage.update_secret(name, value, session.login, ip)
        return 204, None, []

    def test_gemini(self, body, session, ip, query):
        if body.keys() - {'value'} or ('value' in body and not valid_secret('gemini_api_key', body['value'])):
            raise RequestError(422, 'invalid secret format')
        with self.lock:
            elapsed = monotonic() - session.last_test
            if elapsed < 10:
                return 429, {'error': 'key test rate limit'}, [('Retry-After', str(max(1, 10 - int(elapsed))))]
            if not self.key_test_slot.acquire(blocking=False):
                return 429, {'error': 'key test in progress'}, [('Retry-After', '10')]
            session.last_test = monotonic()
        try:
            return 200, self.run_gemini_test(body), []
        finally:
            self.key_test_slot.release()

    def run_gemini_test(self, body):
        key = body['value'] if 'value' in body else self.storage.secret('gemini_api_key')[0]
        models = effective_settings(self.storage.state)['llm_models']
        model = models[0] if models else None
        started = monotonic()
        error = None
        if key and model and key not in model:
            try:
                base = service_base('GP_GEMINI_BASE_URL', GEMINI_BASE)
                if key in base:
                    raise ValueError('Invalid service URL')
                data = b'{"contents":[{"parts":[{"text":"Say OK"}]}],"generationConfig":{"maxOutputTokens":8}}'
                result = upstream_json(base + '/v1beta/models/' + model + ':generateContent', data=data,
                                       headers={'Content-Type': 'application/json', 'x-goog-api-key': key},
                                       timeout=60)
                if not isinstance(result, dict) or not result.get('candidates'):
                    error = 'Gemini returned no candidates'
            except HTTPError as exc:
                error = f'Gemini returned HTTP {exc.code}'
            except (OSError, HTTPException, ValueError, RecursionError):
                error = 'Gemini request failed'
        else:
            error = 'Gemini key or model is unavailable'
        safe_model = None if key and model and key in model else model
        return {'ok': error is None, 'model': safe_model,
                'elapsed_ms': round((monotonic() - started) * 1000), 'error': error}

    @staticmethod
    def policy_text(body):
        text = body.get('text')
        if body.keys() != {'text'} or not isinstance(text, str):
            raise RequestError(422, 'policy text required')
        try:
            size = len(text.encode('utf-8'))
        except UnicodeError:
            raise RequestError(422, 'policy must be UTF-8') from None
        if size > MAX_POLICY:
            raise RequestError(413, 'policy exceeds 64 KB')
        return text

    def policy_operation(self, operation, *args):
        if not self.policy_slot.acquire(blocking=False):
            return 429, {'error': 'policy operation in progress'}, [('Retry-After', '1')]
        try:
            return operation(*args)
        finally:
            self.policy_slot.release()

    def get_policy(self, body, session, ip, query):
        return self.policy_operation(lambda: (200, self.storage.policy(), []))

    def check_policy(self, body, session, ip, query):
        return self.policy_operation(lambda text: (200, validate_policy(text), []), self.policy_text(body))

    def put_policy(self, body, session, ip, query):
        def save(text):
            result = validate_policy(text)
            if not result['valid']:
                return 422, {'error': 'invalid policy', **result}, []
            return 200, self.storage.update_policy(text, result, session.login, ip), []

        return self.policy_operation(save, self.policy_text(body))

    def get_audit(self, body, session, ip, query):
        try:
            limit = int(parse_qs(query, max_num_fields=20).get('limit', ['50'])[0])
        except ValueError:
            raise RequestError(400, 'invalid audit limit') from None
        if limit < 1:
            raise RequestError(400, 'audit limit must be positive')
        return 200, {'entries': self.storage.entries(min(limit, 100))}, []

    def rollback(self, entry_id, session, ip):
        def restore():
            status = self.storage.rollback(entry_id, session.login, ip)
            if status == 404:
                raise RequestError(404, 'audit entry not found')
            if status == 409:
                raise RequestError(409, 'audit entry cannot be rolled back')
            return 200, {'ok': True}, []

        return self.policy_operation(restore)
