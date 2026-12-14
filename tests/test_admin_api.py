from contextlib import contextmanager, redirect_stderr
from hashlib import sha256
from hmac import digest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
import base64
import json
from pathlib import Path
from queue import Queue
import stat
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from agent import dashboard, webhook

OAUTH_TOKEN = 'fake-oauth-token-that-must-not-leak'
ADMIN_REPO = 'test-owner/guardpolicy.test_repo'
ADMIN_LOGIN = 'RepoMember'
GEMINI_KEY = 'AIza' + 'a' * 31 + 'bcde'
GITHUB_TOKEN = 'ghp_' + 'z' * 36
HOOK_SECRET = 'unique-webhook-secret-that-must-not-leak'
RULE = 'RULE "Admin test" WHEN affected == true THEN alert;\n'


@contextmanager
def server_running(server):
    with server:
        worker = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join(5)


def request(port, method, path, headers=None, body=None):
    with_connection = HTTPConnection('127.0.0.1', port, timeout=20)
    try:
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        with_connection.request(method, path, body=body, headers=headers or {})
        with with_connection.getresponse() as response:
            return response.status, response.headers, response.read()
    finally:
        with_connection.close()


def fake_services(calls, repo_response):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, value, status=200):
            data = json.dumps(value).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            raw = self.rfile.read(int(self.headers['Content-Length']))
            if self.path == '/login/oauth/access_token':
                data = {name: values[0] for name, values in parse_qs(raw.decode()).items()}
            else:
                data = json.loads(raw)
            calls.append((self.path, self.headers, data))
            if self.path == '/login/oauth/access_token':
                if data['code'] == 'failed':
                    self.reply({'error': OAUTH_TOKEN}, 400)
                else:
                    self.reply({'access_token': 'denied' if data['code'] == 'denied' else OAUTH_TOKEN})
            else:
                self.reply({'candidates': [{'content': {'parts': [{'text': 'OK'}]}}]})

        def do_GET(self):
            calls.append((self.path, self.headers, None))
            if self.path == '/user':
                login = 'outsider' if self.headers['Authorization'] == 'Bearer denied' else ADMIN_LOGIN
                self.reply({'login': login, 'avatar_url': 'https://avatars.githubusercontent.com/u/1'})
            elif self.path == f'/repos/{ADMIN_REPO}':
                self.reply(repo_response['body'], repo_response['status'])
            else:
                self.reply({}, 404)

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(('127.0.0.1', 0), Handler)


class AdminApiTest(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory())
        self.root = Path(temp)
        self.state = self.root / 'state'
        self.secrets = self.root / 'secrets'
        self.oauth_secret = self.root / 'oauth'
        self.oauth_secret.write_text('fake-client-secret')
        self.calls = []
        self.repo_response = {'body': {'permissions': {'push': True}}, 'status': 200}
        self.fake = self.enterContext(server_running(fake_services(self.calls, self.repo_response)))
        base = f'http://127.0.0.1:{self.fake.server_port}'
        self.enterContext(patch.dict('os.environ', {
            'GP_GITHUB_OAUTH_CLIENT_ID': 'client-id',
            'GP_GITHUB_OAUTH_SECRET_FILE': str(self.oauth_secret),
            'GP_GITHUB_OAUTH_BASE': base, 'GP_GITHUB_API_BASE': base,
            'GP_ADMIN_REPO': ADMIN_REPO,
            'GP_PUBLIC_URL': 'https://admin.example.test',
            'GP_GEMINI_BASE_URL': base,
        }))
        self.stderr = self.enterContext(redirect_stderr(StringIO()))
        self.admin = webhook.AdminAPI(self.state, self.secrets)
        ready = Queue()

        class TestServer(ThreadingHTTPServer):
            def serve_forever(self):
                ready.put(self)
                super().serve_forever(poll_interval=0.01)

        def listen():
            try:
                webhook.receive('owner/repo', HOOK_SECRET.encode(), 0, self.state / 'queue.db',
                                self.root, False, lambda alert: None, state=self.state, secrets=self.secrets)
            except Exception as error:
                ready.put(error)

        with (patch('agent.webhook.ThreadingHTTPServer', TestServer),
              patch('agent.webhook.AdminAPI', return_value=self.admin)):
            worker = Thread(target=listen, daemon=True)
            worker.start()
            self.server = ready.get(timeout=5)
        if isinstance(self.server, Exception):
            raise self.server
        self.addCleanup(worker.join, 5)
        self.addCleanup(self.server.shutdown)

    def api(self, method, path, body=None, headers=None):
        return request(self.server.server_port, method, '/admin/api/' + path, headers, body)

    def start_login(self):
        status, headers, _ = self.api('GET', 'auth/login')
        self.assertEqual(status, 302)
        params = parse_qs(urlsplit(headers['Location']).query)
        cookie = headers['Set-Cookie']
        self.assertIn('sgra_oauth=', cookie)
        for flag in ('HttpOnly', 'SameSite=Lax', 'Path=/admin', 'Max-Age=600', 'Secure'):
            self.assertIn(flag, cookie)
        return params, cookie.split(';', 1)[0]

    def login(self):
        params, cookie = self.start_login()
        status, headers, body = self.api('GET', 'auth/callback?code=valid&state=' + params['state'][0],
                                         headers={'Cookie': cookie})
        self.assertEqual((status, headers['Location']), (302, '/admin'))
        self.assertNotIn(OAUTH_TOKEN, str(headers) + body.decode())
        cookies = headers.get_all('Set-Cookie')
        self.assertEqual(len(cookies), 2)
        session_cookie = next(value for value in cookies if value.startswith('sgra_admin='))
        self.assertIn('Max-Age=0', next(value for value in cookies if value.startswith('sgra_oauth=')))
        for flag in ('HttpOnly', 'SameSite=Lax', 'Path=/admin', 'Max-Age=28800', 'Secure'):
            self.assertIn(flag, session_cookie)
        cookie_header = {'Cookie': session_cookie.split(';', 1)[0]}
        status, headers, body = self.api('GET', 'session', headers=cookie_header)
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        session = json.loads(body)
        self.assertTrue(session['authenticated'])
        self.assertTrue(session['enabled'])
        self.assertEqual(session['login'], ADMIN_LOGIN)
        self.assertEqual(session['avatar_url'], 'https://avatars.githubusercontent.com/u/1')
        self.assertEqual(session['repo'], ADMIN_REPO)
        self.assertTrue(session['expires_at'])
        return {**cookie_header, 'Content-Type': 'application/json', 'X-CSRF-Token': session['csrf']}, params

    def test_unauthenticated_and_disabled(self):
        for method, path in (
            ('POST', 'logout'), ('GET', 'config'), ('PUT', 'config'), ('PUT', 'secrets/github_token'),
            ('POST', 'secrets/gemini_api_key/test'), ('GET', 'policy'), ('PUT', 'policy'),
            ('POST', 'policy/validate'), ('GET', 'audit'), ('POST', 'audit/sample/rollback'),
        ):
            with self.subTest(method=method, path=path):
                status, _, body = self.api(method, path)
                self.assertEqual((status, json.loads(body)), (401, {'error': 'login required'}))
        session = json.loads(self.api('GET', 'session')[2])
        self.assertFalse(session['authenticated'])
        self.assertTrue(session['enabled'])
        self.assertEqual(session['repo'], ADMIN_REPO)
        for env, repo in (
            ({'GP_GITHUB_OAUTH_CLIENT_ID': ''}, ADMIN_REPO),
            ({'GP_ADMIN_REPO': ''}, ''),
            ({'GP_ADMIN_REPO': 'owner/repo/extra'}, ''),
            ({'GP_ADMIN_REPO': 'owner/repo\n'}, ''),
        ):
            with self.subTest(env=env), patch.dict('os.environ', env):
                status, _, body = self.api('GET', 'auth/login')
                self.assertEqual((status, json.loads(body)), (503, {'error': 'admin disabled'}))
                session = json.loads(self.api('GET', 'session')[2])
                self.assertFalse(session['enabled'])
                self.assertEqual(session['repo'], repo)
        with patch.dict('os.environ') as env:
            del env['GP_ADMIN_REPO']
            self.assertEqual(self.api('GET', 'auth/login')[0], 503)
        self.oauth_secret.unlink()
        self.assertEqual(self.api('GET', 'auth/login')[0], 503)

    def test_oauth_pkce_session_and_single_use(self):
        auth, params = self.login()
        self.assertEqual(params['redirect_uri'], ['https://admin.example.test/admin/api/auth/callback'])
        self.assertEqual(params['scope'], ['read:user'])
        self.assertEqual(params['client_id'], ['client-id'])
        self.assertEqual(params['code_challenge_method'], ['S256'])
        self.assertEqual(len(base64.urlsafe_b64decode(params['state'][0] + '=')), 32)
        token_path, headers, exchange = self.calls[0]
        self.assertEqual(token_path, '/login/oauth/access_token')
        self.assertEqual(headers['Accept'], 'application/json')
        self.assertEqual(exchange['client_secret'], 'fake-client-secret')
        challenge = base64.urlsafe_b64encode(sha256(exchange['code_verifier'].encode()).digest())
        self.assertEqual(params['code_challenge'], [challenge.decode().rstrip('=')])
        self.assertEqual([call[0] for call in self.calls[1:]], ['/user', f'/repos/{ADMIN_REPO}'])
        for _, headers, _ in self.calls[1:]:
            self.assertEqual(headers['Authorization'], 'Bearer ' + OAUTH_TOKEN)
        repo_headers = self.calls[2][1]
        self.assertEqual(repo_headers['Accept'], 'application/vnd.github+json')
        self.assertEqual(repo_headers['X-GitHub-Api-Version'], '2022-11-28')
        session = next(iter(self.admin.sessions.values()))
        self.assertEqual((session.repo, session.role), (ADMIN_REPO, 'write'))
        for invalid_state in ('wrong', '', params['state'][0]):
            fresh, cookie = self.start_login()
            if invalid_state == params['state'][0]:
                path = 'auth/callback?code=valid&state=' + fresh['state'][0]
                self.assertEqual(self.api('GET', path, headers={'Cookie': cookie})[1]['Location'], '/admin')
            else:
                path = 'auth/callback?code=valid' + ('&state=' + invalid_state if invalid_state else '')
            self.assertEqual(self.api('GET', path, headers={'Cookie': cookie})[1]['Location'],
                             '/admin?error=login_failed')
        fresh, _ = self.start_login()
        path = 'auth/callback?code=valid&state=' + fresh['state'][0]
        self.assertEqual(self.api('GET', path)[1]['Location'], '/admin?error=login_failed')
        self.assertNotIn(OAUTH_TOKEN, repr(self.api('GET', 'session', headers=auth)))
        self.assertNotIn(OAUTH_TOKEN, repr(self.api('GET', 'audit', headers=auth)))
        self.assertNotIn(OAUTH_TOKEN, repr(self.admin.sessions))
        self.assertNotIn(OAUTH_TOKEN, self.stderr.getvalue())
        for path in self.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(OAUTH_TOKEN.encode(), path.read_bytes())

    def test_denied_login_and_failure_rate_limit(self):
        auth, _ = self.login()
        self.repo_response['body'] = {'permissions': {'pull': True, 'push': False}}
        params, cookie = self.start_login()
        response = self.api('GET', 'auth/callback?code=denied&state=' + params['state'][0],
                            headers={'Cookie': cookie, 'X-Forwarded-For': '1.1.1.1, 8.8.8.8'})
        self.assertEqual(response[1]['Location'], '/admin?error=not_allowed')
        self.assertFalse(any(c.startswith('sgra_admin=') for c in response[1].get_all('Set-Cookie', [])))
        rows = json.loads(self.api('GET', 'audit?limit=1', headers=auth)[2])['entries']
        self.assertEqual((rows[0]['action'], rows[0]['actor'], rows[0]['ip']),
                         ('login_denied', 'outsider', '8.8.8.8'))
        calls_after_login = len(self.calls)
        self.assertEqual(self.api('GET', 'config', headers=auth)[0], 200)
        self.assertEqual(len(self.calls), calls_after_login)
        for _ in range(10):
            self.assertEqual(self.api('GET', 'auth/callback')[0], 302)
        status, headers, _ = self.api('GET', 'auth/callback')
        self.assertEqual(status, 429)
        self.assertGreater(int(headers['Retry-After']), 0)
        self.assertEqual(self.api('GET', 'auth/callback', headers={'X-Forwarded-For': '9.9.9.9'})[0], 302)

    def test_repository_permission_outcomes(self):
        for status, body, error in (
            (200, {}, 'not_allowed'),
            (200, {'permissions': {'push': 'true', 'maintain': 1, 'admin': False}}, 'not_allowed'),
            (404, {'message': OAUTH_TOKEN}, 'not_allowed'),
            (500, {'message': OAUTH_TOKEN}, 'login_failed'),
        ):
            with self.subTest(status=status, body=body):
                self.repo_response.update(status=status, body=body)
                params, cookie = self.start_login()
                result, headers, data = self.api('GET', 'auth/callback?code=valid&state=' + params['state'][0],
                                                 headers={'Cookie': cookie})
                self.assertEqual((result, headers['Location']), (302, '/admin?error=' + error))
                self.assertFalse(any(c.startswith('sgra_admin=') for c in headers.get_all('Set-Cookie')))
                self.assertNotIn(OAUTH_TOKEN, str(headers) + data.decode() + self.stderr.getvalue())
        self.assertFalse(self.admin.sessions)

    def test_repository_maintain_and_admin_roles(self):
        for permission, role in (('maintain', 'write'), ('admin', 'admin')):
            with self.subTest(permission=permission):
                self.repo_response['body'] = {'permissions': {permission: True}}
                self.login()
                self.assertEqual(next(reversed(self.admin.sessions.values())).role, role)

    def test_provider_error_and_http_cookie_flags(self):
        with patch.dict('os.environ', {'GP_PUBLIC_URL': 'http://127.0.0.1:8765'}):
            status, headers, _ = self.api('GET', 'auth/login')
            self.assertEqual(status, 302)
            self.assertNotIn('Secure', headers['Set-Cookie'])
            params = parse_qs(urlsplit(headers['Location']).query)
            cookie = headers['Set-Cookie'].split(';', 1)[0]
            status, headers, data = self.api('GET', 'auth/callback?code=failed&state=' + params['state'][0],
                                             headers={'Cookie': cookie})
            self.assertEqual((status, headers['Location']), (302, '/admin?error=login_failed'))
            self.assertNotIn(OAUTH_TOKEN, str(headers) + data.decode() + self.stderr.getvalue())

    def test_request_protection_logout_and_settings(self):
        auth, _ = self.login()
        for headers in ({'Cookie': auth['Cookie']}, {**auth, 'X-CSRF-Token': 'wrong'}):
            self.assertEqual(self.api('PUT', 'config', {}, headers)[0], 403)
        self.assertEqual(self.api('PUT', 'config', {}, {**auth, 'Content-Type': 'text/plain'})[0], 415)
        self.assertEqual(self.api('PUT', 'config', b' ' * (256 * 1024 + 1), auth)[0], 413)
        invalid = {'llm_models': ['BAD NAME'], 'llm_daily_cap': 501, 'llm_timeout_seconds': 9,
                   'llm_cooldown_minutes': -1, 'auto_merge': 1, 'scan_interval_seconds': 59, 'unknown': 0}
        status, _, data = self.api('PUT', 'config', {'settings': invalid}, auth)
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(data)['fields'].keys(), invalid.keys())
        change = {'llm_models': ['gemini-2.5-flash'], 'llm_daily_cap': 37, 'auto_merge': False,
                  'scan_interval_seconds': 90}
        status, _, data = self.api('PUT', 'config', {'settings': change}, auth)
        config = json.loads(data)
        self.assertEqual(status, 200)
        self.assertEqual({key: config['settings'][key] for key in change}, change)
        self.assertEqual(config['llm_usage']['cap'], 37)
        self.assertEqual(config['applies']['scan_interval_seconds'], 'restart')
        settings = self.state / 'config' / 'settings.json'
        self.assertEqual(json.loads(settings.read_bytes()), change)
        self.assertEqual(self.api('GET', 'config', headers=auth)[2], data)
        self.assertEqual(self.api('POST', 'logout', {}, auth)[0], 204)
        self.assertFalse(json.loads(self.api('GET', 'session', headers=auth)[2])['authenticated'])

    def test_secrets_are_private_and_test_uses_header(self):
        auth, _ = self.login()
        self.assertEqual(self.api('PUT', 'secrets/unknown', {'value': 'value'}, auth)[0], 404)
        for name, value in (('gemini_api_key', GEMINI_KEY), ('github_token', GITHUB_TOKEN),
                            ('webhook_secret', HOOK_SECRET)):
            self.assertEqual(self.api('PUT', 'secrets/' + name, {'value': 'invalid'}, auth)[0], 422)
            self.assertEqual(self.api('PUT', 'secrets/' + name, {'value': value}, auth)[0], 204)
        status, _, data = self.api('POST', 'secrets/gemini_api_key/test', {}, auth)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(data)['ok'])
        path, headers, _ = self.calls[-1]
        self.assertTrue(path.endswith(':generateContent'))
        self.assertNotIn(GEMINI_KEY, path)
        self.assertEqual(headers['x-goog-api-key'], GEMINI_KEY)
        self.assertEqual(self.api('POST', 'secrets/gemini_api_key/test', {'value': GEMINI_KEY}, auth)[0], 429)
        config = self.api('GET', 'config', headers=auth)[2]
        parsed = json.loads(config)
        self.assertEqual(parsed['llm_usage']['attempts'], 0)
        self.assertTrue(parsed['secrets']['gemini_api_key']['hint'].endswith('bcde'))
        self.assertIsNone(parsed['secrets']['webhook_secret']['hint'])
        audit_file = self.state / 'config' / 'audit.jsonl'
        audit = self.api('GET', 'audit', headers=auth)[2]
        for value in (GEMINI_KEY, GITHUB_TOKEN, HOOK_SECRET, OAUTH_TOKEN):
            for evidence in (data, config, audit, audit_file.read_bytes(), self.stderr.getvalue().encode()):
                self.assertNotIn(value.encode(), evidence)
        for file in [*self.secrets.iterdir(), audit_file]:
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        row = next(x for x in json.loads(audit)['entries'] if x['action'] == 'secret_changed')
        self.assertEqual((row['old'], row['new']), (None, None))
        self.assertEqual(self.api('POST', f'audit/{row["id"]}/rollback', {}, auth)[0], 409)

    def test_policy_validation_and_audit_rollback(self):
        auth, _ = self.login()
        self.assertEqual(self.api('GET', 'policy', headers=auth)[0], 200)
        broken = RULE + 'RULE "bad" WHEN definitely_invalid == true THEN alert;\n'
        status, _, data = self.api('POST', 'policy/validate', {'text': broken}, auth)
        self.assertEqual(status, 200)
        invalid = json.loads(data)
        self.assertFalse(invalid['valid'])
        self.assertEqual(invalid['diagnostics'][0]['line'], 2)
        self.assertGreater(invalid['diagnostics'][0]['column'], 0)
        self.assertEqual(self.api('PUT', 'policy', {'text': broken}, auth)[0], 422)
        self.assertFalse((self.state / 'config' / 'deployment.guard').exists())
        self.assertEqual(self.api('PUT', 'policy', {'text': 'x' * (64 * 1024 + 1)}, auth)[0], 413)
        self.assertEqual(self.api('PUT', 'config', {'settings': {'llm_daily_cap': 44}}, auth)[0], 200)
        status, _, data = self.api('PUT', 'policy', {'text': RULE}, auth)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)['source'], 'custom')
        self.assertEqual(json.loads(data)['rules'], [{'number': 1, 'name': 'Admin test'}])
        listed = self.api('GET', 'audit?limit=2', headers=auth)[2]
        self.assertNotIn(b'Admin test', listed)
        self.assertIn('Admin test', (self.state / 'config' / 'audit.jsonl').read_text())
        rows = json.loads(listed)['entries']
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row['actor'], ADMIN_LOGIN)
            self.assertEqual(self.api('POST', f'audit/{row["id"]}/rollback', {}, auth)[0], 200)
        policy = json.loads(self.api('GET', 'policy', headers=auth)[2])
        self.assertEqual(policy['source'], 'default')
        self.assertNotEqual(policy['text'], RULE)
        config = json.loads(self.api('GET', 'config', headers=auth)[2])
        self.assertEqual(config['settings']['llm_daily_cap'], 20)

    def test_running_consumers_use_saved_overrides(self):
        from agent.github import GitHub
        from agent.llm_repair import GeminiRepairClient
        from agent.policy import evaluate, event

        auth, _ = self.login()
        settings = {'llm_models': ['gemini-custom'], 'llm_timeout_seconds': 23,
                    'llm_cooldown_minutes': 8, 'llm_daily_cap': 5}
        self.assertEqual(self.api('PUT', 'config', {'settings': settings}, auth)[0], 200)
        self.assertEqual(self.api('PUT', 'secrets/gemini_api_key', {'value': GEMINI_KEY}, auth)[0], 204)
        self.assertEqual(self.api('PUT', 'secrets/github_token', {'value': GITHUB_TOKEN}, auth)[0], 204)
        self.assertEqual(self.api('PUT', 'policy', {'text': RULE}, auth)[0], 200)
        ping = b'{}'

        def signed_ping(secret):
            headers = {'X-GitHub-Event': 'ping', 'X-Hub-Signature-256': 'sha256=' + digest(secret.encode(), ping, 'sha256').hex()}
            return request(self.server.server_port, 'POST', '/webhook/github', headers, ping)[0]

        self.assertEqual(signed_ping(HOOK_SECRET), 204)
        rotated = 'a new signing secret '
        self.assertEqual(self.api('PUT', 'secrets/webhook_secret', {'value': rotated}, auth)[0], 204)
        self.assertEqual(signed_ping(rotated), 204)
        self.assertEqual(signed_ping(HOOK_SECRET), 403)
        with patch.dict('os.environ', {'GP_STATE_DIR': str(self.state), 'GP_SECRETS_DIR': str(self.secrets),
                                      'GP_LLM_MODELS': 'gemini-fallback', 'GP_LLM_TIMEOUT': '90'}):
            client = GeminiRepairClient(self.state / 'releases' / 'llm-repair')
            self.assertTrue(client.configured)
            self.assertEqual((client.models, client.timeout, client.cooldown_minutes, client.cap),
                             (('gemini-custom',), 23, 8, 5))
            github = GitHub('owner/repo', token_file=self.root / 'no-token')
            self.assertEqual(github._headers()['Authorization'], 'Bearer ' + GITHUB_TOKEN)
            finding = {'id': 'TEST-1', 'package': 'dependency'}
            self.assertEqual(evaluate([event(finding)])[0]['actions'], ['alert'])

    def test_xff_trust_boundary(self):
        from agent.admin import client_ip
        self.assertEqual(client_ip('127.0.0.1', '1.1.1.1, 8.8.8.8'), '8.8.8.8')
        self.assertEqual(client_ip('10.2.3.4', '1.1.1.1, 8.8.8.8'), '8.8.8.8')
        self.assertEqual(client_ip('2001:4860::1', '1.1.1.1, 8.8.8.8'), '2001:4860::1')
        self.assertEqual(client_ip('8.8.4.4', '1.1.1.1, 8.8.8.8'), '8.8.4.4')
        self.assertEqual(client_ip('127.0.0.1', '1.1.1.1, invalid'), '127.0.0.1')


class DashboardProxyTest(unittest.TestCase):
    def test_proxy_preserves_redirect_credentials_and_host_check(self):
        calls = []

        class Upstream(BaseHTTPRequestHandler):
            def do_PUT(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                calls.append((self.path, dict(self.headers.items()), body))
                self.send_response(302)
                for key, value in (
                    ('Location', 'https://example.test/authorize?state=secret'),
                    ('Set-Cookie', 'first=a; HttpOnly'), ('Set-Cookie', 'second=b; HttpOnly'),
                    ('Retry-After', '10'), ('Content-Type', 'application/json'),
                ):
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(b'{}')

            def log_message(self, *args):
                pass

        with server_running(ThreadingHTTPServer(('127.0.0.1', 0), Upstream)) as upstream:
            ready = Queue()

            class TestServer(ThreadingHTTPServer):
                def serve_forever(self):
                    ready.put(self)
                    super().serve_forever(poll_interval=0.01)

            def start():
                try:
                    dashboard.serve(Path('unused'), 0, admin_upstream=f'http://127.0.0.1:{upstream.server_port}')
                except Exception as error:
                    ready.put(error)

            with patch('agent.dashboard.ThreadingHTTPServer', TestServer):
                worker = Thread(target=start, daemon=True)
                worker.start()
                proxy = ready.get(timeout=5)
            if isinstance(proxy, Exception):
                raise proxy
            self.addCleanup(worker.join, 5)
            self.addCleanup(proxy.shutdown)
            route = '/admin/api/config?limit=3'
            forwarded = {'Cookie': 'sgra_admin=test', 'X-CSRF-Token': 'test-csrf',
                         'Content-Type': 'application/json', 'X-Forwarded-For': '8.8.8.8'}
            status, headers, body = request(proxy.server_port, 'PUT', route, forwarded, b'{}')
            self.assertEqual((status, body), (302, b'{}'))
            self.assertEqual(headers['Location'], 'https://example.test/authorize?state=secret')
            self.assertEqual(headers.get_all('Set-Cookie'), ['first=a; HttpOnly', 'second=b; HttpOnly'])
            self.assertEqual(headers['Retry-After'], '10')
            self.assertEqual(headers['Cache-Control'], 'no-store')
            path, sent, content = calls[0]
            self.assertEqual((path, content), (route, b'{}'))
            self.assertEqual(sent['X-Forwarded-For'], '8.8.8.8, 127.0.0.1')
            for key in ('Cookie', 'X-CSRF-Token', 'Content-Type'):
                self.assertEqual(sent[key], forwarded[key])
            self.assertEqual(request(proxy.server_port, 'PUT', route, {'Host': 'bad.test'})[0], 403)
            self.assertEqual(request(proxy.server_port, 'POST', route, body=b'x' * (256 * 1024 + 1))[0], 413)
            self.assertEqual(dashboard.STATIC['/admin'][0].name, 'admin.html')
            self.assertEqual(dashboard.STATIC['/admin.js'][0].name, 'admin.js')
        status, headers, body = request(proxy.server_port, 'GET', route)
        self.assertEqual(status, 502)
        self.assertEqual(headers.get_content_type(), 'application/json')
        self.assertIn('error', json.loads(body))
