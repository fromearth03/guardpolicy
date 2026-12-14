"""Serve scan and release evidence and monitor an explicitly configured local service."""
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
from stat import S_ISREG
from time import monotonic
from urllib.parse import urlsplit

from .admin_http import RequestError, read_body, request_length, response
from .review import SUPPORTED

WEB = Path(__file__).resolve().parents[1] / 'web'
# Decisions sent to the browser when the history spans several log files.
MAX_EVENTS = 1000
# Decisions that stay visible however old they are.
DEPLOYMENTS = ('promoted', 'rolled_back')
FAVICON = b'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
<rect width="32" height="32" rx="8" fill="#1a373e"/>
<path d="M16 5l8 4v7c0 7-8 11-8 11s-8-4-8-11V9l8-4zm-4 11 3 3 5-6"
 fill="none" stroke="#6edbcf" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>'''
STATIC = {
    '/': (WEB / 'index.html', 'text/html; charset=utf-8'),
    '/admin': (WEB / 'admin.html', 'text/html; charset=utf-8'),
    '/admin.js': (WEB / 'admin.js', 'text/javascript; charset=utf-8'),
    '/docs': (WEB / 'docs.html', 'text/html; charset=utf-8'),
    '/app.js': (WEB / 'app.js', 'text/javascript; charset=utf-8'),
    '/style.css': (WEB / 'style.css', 'text/css; charset=utf-8'),
    '/explain.js': (WEB / 'explain.js', 'text/javascript; charset=utf-8'),
    '/assets/sgra-icon-64.png': (WEB / 'assets/sgra-icon-64.png', 'image/png'),
    '/assets/sgra-icon-180.png': (WEB / 'assets/sgra-icon-180.png', 'image/png'),
    '/assets/favicon.ico': (WEB / 'assets/favicon.ico', 'image/x-icon'),
    '/assets/docs/overview.jpg': (WEB / 'assets/docs/overview.jpg', 'image/jpeg'),
    '/assets/docs/overview.json': (WEB / 'assets/docs/overview.json', 'application/json'),
    '/assets/docs/findings.jpg': (WEB / 'assets/docs/findings.jpg', 'image/jpeg'),
    '/assets/docs/findings.json': (WEB / 'assets/docs/findings.json', 'application/json'),
    '/assets/docs/maintenance.jpg': (WEB / 'assets/docs/maintenance.jpg', 'image/jpeg'),
    '/assets/docs/maintenance.json': (WEB / 'assets/docs/maintenance.json', 'application/json'),
    '/assets/docs/agent.jpg': (WEB / 'assets/docs/agent.jpg', 'image/jpeg'),
    '/assets/docs/agent.json': (WEB / 'assets/docs/agent.json', 'application/json'),
    '/assets/docs/source-review.jpg': (WEB / 'assets/docs/source-review.jpg', 'image/jpeg'),
    '/assets/docs/source-review.json': (WEB / 'assets/docs/source-review.json', 'application/json'),
    '/favicon.svg': (None, 'image/svg+xml'),
}
LOCAL_HOST = re.compile(r'(?:127\.0\.0\.1|localhost)(?::[0-9]{1,5})?', re.IGNORECASE)
DEFAULT_ADMIN_UPSTREAM = 'http://gp-agent:8766'


def admin_endpoint(url):
    endpoint = urlsplit(url)
    if (endpoint.scheme not in ('http', 'https') or not endpoint.hostname or endpoint.port == 0
            or endpoint.username is not None or endpoint.password is not None
            or endpoint.path not in ('', '/') or endpoint.query or endpoint.fragment):
        raise ValueError('Admin upstream must be an HTTP or HTTPS origin')
    return endpoint


def proxy_admin(handler, endpoint, proxy_address):
    try:
        body = read_body(handler, request_length(handler))
    except RequestError as error:
        response(handler, error.status, {'error': str(error)})
        return
    headers = {}
    for name, separator in (('Content-Type', ', '), ('Cookie', '; '), ('X-CSRF-Token', ', ')):
        values = handler.headers.get_all(name, [])
        if values:
            headers[name] = separator.join(values)
    forwarded = handler.headers.get_all('X-Forwarded-For', [])
    peer = handler.client_address[0]
    if proxy_address and ip_address(peer).is_loopback:
        # The loopback nginx proxy replaces this header with Caddy's observed client.
        attested = handler.headers.get('X-GP-Dashboard-Client', '').rsplit(',', 1)[-1].strip()
        try:
            peer = str(ip_address(attested))
        except ValueError:
            pass
    headers['X-Forwarded-For'] = ', '.join([*forwarded, peer])
    connect = HTTPSConnection if endpoint.scheme == 'https' else HTTPConnection
    connection = connect(endpoint.hostname, endpoint.port, timeout=70)
    try:
        connection.request(handler.command, handler.path, body=body, headers=headers)
        with connection.getresponse() as reply:
            status = reply.status
            data = reply.read()
            forwarded_headers = [(name, value) for name, value in reply.getheaders()
                                 if name.lower() in ('content-type', 'set-cookie', 'retry-after', 'location')]
    except (OSError, HTTPException, ValueError):
        response(handler, 502, {'error': 'admin upstream unavailable'})
        return
    finally:
        connection.close()
    response(handler, status, headers=forwarded_headers, data=data)


def health_endpoint(url):
    message = 'Use a loopback HTTP health URL such as http://127.0.0.1:8080/health'
    endpoint = urlsplit(url)
    host = '127.0.0.1' if endpoint.hostname == 'localhost' else endpoint.hostname
    try:
        loopback = ip_address(host).is_loopback
        port = endpoint.port
    except ValueError:
        raise ValueError(message) from None
    if (endpoint.scheme != 'http' or not loopback or endpoint.username is not None
            or endpoint.password is not None or endpoint.fragment or port == 0):
        raise ValueError(message)
    resource = endpoint.path or '/'
    if endpoint.query:
        resource += '?' + endpoint.query
    return host, port if port is not None else 80, resource


def live_status(endpoint, store):
    release = {'state': 'not_configured'}
    if store is not None:
        release = {'state': 'unavailable'}
        try:
            pointer = store / 'active'
            target = pointer.resolve(strict=True)
            if pointer.is_symlink() and target.is_dir() and target.parent == (store / 'versions').resolve():
                release = {'state': 'active', 'name': target.name}
        except (OSError, RuntimeError):
            pass

    service = {'state': 'not_configured'}
    if endpoint is not None:
        host, port, resource = endpoint
        started = monotonic()
        connection = HTTPConnection(host, port, timeout=2)
        try:
            connection.request('GET', resource)
            with connection.getresponse() as response:
                service = {'state': 'healthy' if 200 <= response.status < 300 else 'unhealthy',
                           'status_code': response.status}
        except (OSError, HTTPException):
            service = {'state': 'unreachable'}
        finally:
            connection.close()
        service['elapsed_ms'] = round((monotonic() - started) * 1000)
        service['checked_at'] = datetime.now(timezone.utc).isoformat()
    return {'service': service, 'release': release}


def read_json(path):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return None


def decision_logs(directory):
    # AgentMain creates a fresh default log per run and atomically replaces it on updates.
    candidates = []
    for path in directory.glob('agent-events-*.json'):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if S_ISREG(info.st_mode):
            candidates.append((info.st_mtime_ns, path))
    return [path for _, path in sorted(candidates, reverse=True)]


def read_events(path):
    events = read_json(path)
    if events is not None and (not isinstance(events, list) or any(not isinstance(event, dict) for event in events)):
        raise ValueError('Expected a Java agent decision log array')
    return events


def agent_events(directory, configured_log):
    """Return one configured log, or the latest decisions and every older deployment from all logs."""
    if configured_log is not None:
        return read_events(configured_log)
    recent, deployments = None, []
    for path in decision_logs(directory):
        space = MAX_EVENTS - len(recent or [])
        if not space and not _mentions(path, DEPLOYMENTS):
            continue  # Most old logs hold only routine scans and need no parsing.
        events = read_events(path)
        if events is not None:
            split = max(0, len(events) - space)
            recent = events[split:] + (recent or [])
            deployments = [event for event in events[:split] if event.get('status') in DEPLOYMENTS] + deployments
    return None if recent is None else deployments + recent


def _mentions(path, words):
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return False
    return any(f'"{word}"'.encode() in data for word in words)


def latest_source_review(directory, configured_log):
    for path in [configured_log] if configured_log else decision_logs(directory):
        if not _mentions(path, ['sourceReview']):
            continue  # Most logs hold only dependency scans and need no parsing.
        for event in reversed(read_events(path) or []):
            evidence = event.get('sourceReview')
            if event.get('source') == 'SOURCE_REVIEW' and event.get('status') == 'reviewed' and evidence:
                return {**evidence['report'], 'timestamp': event['timestamp'],
                        'run_id': str(evidence['run']['id']), 'repository': evidence['run']['repository']}
    return None


def source_review(report, configured_review, root):
    if configured_review:
        review = read_json(configured_review)
    else:
        scan = read_json(report)
        review = scan.get('source_review') if isinstance(scan, dict) else None
    if review is None:
        return None
    if (not isinstance(review, dict) or review.get('language') != 'c-cpp'
            or not isinstance(review.get('model'), str) or not isinstance(review.get('findings'), list)):
        raise ValueError('Expected a C/C++ source review report')
    if not root:
        return review

    files = {}

    def source_lines(filename):
        if filename not in files:
            files[filename] = []
            relative = Path(filename)
            try:
                path = (root / relative).resolve(strict=True)
                if (not relative.is_absolute() and path.is_relative_to(root) and path.is_file()
                        and path.suffix.lower() in SUPPORTED):
                    files[filename] = path.read_text(encoding='utf-8').splitlines()
            except (OSError, UnicodeError, RuntimeError):
                pass  # The evidence remains readable when its source file is unavailable.
        return files[filename]

    for function in review.get('functions', []):
        lines = source_lines(function['file'])
        start, end = function['start'], function['end']
        if type(start) is not int or type(end) is not int or not 1 <= start <= end:
            raise ValueError('Invalid function span')
        if end <= len(lines):
            # The native report identifies functions by span. Show a name when the declaration has one.
            declaration = '\n'.join(lines[start - 1:end]).split('{', 1)[0]
            match = re.search(r'([~\w]+(?:::[~\w]+)*)\s*\(', declaration)
            if match:
                function.setdefault('name', match[1])
        for hint in function.get('suspicious_lines', []):
            number = hint['line']
            if type(number) is int and start <= number <= min(end, len(lines)):
                hint['text'] = lines[number - 1]
    for finding in review['findings']:
        lines = source_lines(finding['file'])
        number = finding['line']
        if type(number) is int and 1 <= number <= len(lines):
            finding['text'] = lines[number - 1]
    return review


def serve(report: Path, port: int, release: Path | None = None, *,
          release_store: Path | None = None, health_url: str | None = None, alert_report: Path | None = None,
          admin_upstream: str | None = None):
    endpoint = health_endpoint(health_url) if health_url is not None else None
    upstream = admin_endpoint(admin_upstream or os.environ.get('GP_ADMIN_UPSTREAM', DEFAULT_ADMIN_UPSTREAM))
    proxy_address = os.environ.get('GP_ADMIN_NGINX_CLIENT_IP') == '1'
    if release is None and release_store is not None:
        release = release_store / 'release-result.json'
    log_path = os.environ.get('GUARDPOLICY_AGENT_LOG')
    review_path = os.environ.get('GUARDPOLICY_SOURCE_REPORT')
    review_root = os.environ.get('GUARDPOLICY_SOURCE_ROOT')
    log_path = Path(log_path) if log_path else None
    review_path = Path(review_path) if review_path else None
    review_root = Path(review_root).resolve() if review_root else None
    decision_dir = release_store.parent / 'reports' if release_store is not None else Path('data')
    routes = {
        **STATIC,
        '/api/report': (report, 'application/json'),
        '/api/release': (release, 'application/json'),
        '/api/alert': (alert_report, 'application/json'),
        '/api/health': (None, 'application/json'),
        '/api/agent-log': (None, 'application/json'),
        '/api/source-review': (None, 'application/json'),
    }

    class Handler(BaseHTTPRequestHandler):
        # Idle or slow clients release their thread instead of exhausting the container's pid limit.
        timeout = 20

        def dispatch(self):
            hosts = self.headers.get_all('Host', [])
            route = urlsplit(self.path).path
            admin = route.startswith('/admin/api/')
            if len(hosts) != 1 or not LOCAL_HOST.fullmatch(hosts[0]):
                if admin:
                    response(self, 403, {'error': 'invalid host'})
                else:
                    self.send_error(403)
                return
            if admin:
                if self.path.startswith('/admin/api/'):
                    proxy_admin(self, upstream, proxy_address)
                else:
                    response(self, 400, {'error': 'invalid request path'})
                return
            if self.command != 'GET':
                self.send_error(501)
                return
            if route not in routes:
                self.send_error(404)
                return
            path, content_type = routes[route]
            try:
                if route == '/favicon.svg':
                    data = FAVICON
                elif route == '/api/health':
                    data = json.dumps(live_status(endpoint, release_store)).encode()
                elif route == '/api/agent-log':
                    data = json.dumps(agent_events(decision_dir, log_path), allow_nan=False).encode()
                elif route == '/api/source-review':
                    automatic = None if review_path else latest_source_review(decision_dir, log_path)
                    review = automatic if automatic is not None else source_review(report, review_path, review_root)
                    data = json.dumps(review, allow_nan=False).encode()
                else:
                    data = path.read_bytes() if path else b'null'
            except FileNotFoundError:
                if route not in ('/api/report', '/api/release', '/api/alert'):
                    self.send_error(404)
                    return
                data = b'null'
            except (OSError, ValueError, TypeError, KeyError):
                self.send_error(500, 'Dashboard evidence could not be read')
                return
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            policy = "default-src 'self'; frame-ancestors 'none'"
            if route == '/admin':
                policy += "; img-src 'self' https://avatars.githubusercontent.com"
            self.send_header('Content-Security-Policy', policy)
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = dispatch

        def log_request(self, code='-', size='-'):
            if not getattr(self, 'path', '').startswith('/admin/api/'):
                super().log_request(code, size)

    with ThreadingHTTPServer(('127.0.0.1', port), Handler) as server:
        print(f'GuardPolicy dashboard at http://127.0.0.1:{server.server_port}', flush=True)
        server.serve_forever()
