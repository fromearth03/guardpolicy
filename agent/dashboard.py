"""Serve scan and release evidence and monitor an explicitly configured local service."""
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
from time import monotonic
from urllib.parse import urlsplit

WEB = Path(__file__).resolve().parents[1] / 'web'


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


def serve(report: Path, port: int, release: Path | None = None, *,
          release_store: Path | None = None, health_url: str | None = None, alert_report: Path | None = None):
    endpoint = health_endpoint(health_url) if health_url is not None else None
    if release is None and release_store is not None:
        release = release_store / 'release-result.json'

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            route = urlsplit(self.path).path
            assets = {
                '/': (WEB / 'index.html', 'text/html; charset=utf-8'),
                '/app.js': (WEB / 'app.js', 'text/javascript; charset=utf-8'),
                '/style.css': (WEB / 'style.css', 'text/css; charset=utf-8'),
                '/api/report': (report, 'application/json'),
                '/api/release': (release, 'application/json'),
                '/api/alert': (alert_report, 'application/json'),
                '/api/health': (None, 'application/json'),
            }
            if route not in assets:
                self.send_error(404)
                return
            path, content_type = assets[route]
            try:
                if route == '/api/health':
                    data = json.dumps(live_status(endpoint, release_store)).encode()
                else:
                    data = path.read_bytes() if path else b'null'
            except FileNotFoundError:
                if route not in ('/api/report', '/api/release', '/api/alert'):
                    self.send_error(404)
                    return
                data = b'null'
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(('127.0.0.1', port), Handler) as server:
        print(f'GuardPolicy dashboard at http://127.0.0.1:{server.server_port}', flush=True)
        server.serve_forever()
