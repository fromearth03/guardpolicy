"""Serve the dashboard and one explicitly configured scan report on loopback."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

WEB = Path(__file__).resolve().parents[1] / 'web'


def serve(report: Path, port: int, release: Path | None = None):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            route = urlsplit(self.path).path
            assets = {
                '/': (WEB / 'index.html', 'text/html; charset=utf-8'),
                '/app.js': (WEB / 'app.js', 'text/javascript; charset=utf-8'),
                '/style.css': (WEB / 'style.css', 'text/css; charset=utf-8'),
                '/api/report': (report, 'application/json'),
                '/api/release': (release, 'application/json'),
            }
            if route not in assets:
                self.send_error(404)
                return
            path, content_type = assets[route]
            try:
                data = path.read_bytes() if path else b'null'
            except FileNotFoundError:
                if route not in ('/api/report', '/api/release'):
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
