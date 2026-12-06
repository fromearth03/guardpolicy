from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from agent.dashboard import health_endpoint, live_status


class DashboardHealthTest(unittest.TestCase):
    def test_probe_shows_http_result_without_following_redirects(self):
        class HealthHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/health':
                    self.send_response(200)
                else:
                    self.send_response(302)
                    self.send_header('Location', '/health')
                self.end_headers()

            def log_message(self, *args):
                pass

        with HTTPServer(('127.0.0.1', 0), HealthHandler) as server:
            worker = Thread(target=server.serve_forever)
            worker.start()
            try:
                base = f'http://127.0.0.1:{server.server_port}'
                healthy = live_status(health_endpoint(base + '/health'), None)['service']
                unhealthy = live_status(health_endpoint(base + '/redirect'), None)['service']
                self.assertEqual((healthy['state'], healthy['status_code']), ('healthy', 200))
                self.assertEqual((unhealthy['state'], unhealthy['status_code']), ('unhealthy', 302))
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(live_status(health_endpoint(base + '/health'), None)['service']['state'], 'unreachable')

    def test_probe_rejects_invalid_or_nonlocal_targets(self):
        for url in ('http://example.com/health', 'http://192.0.2.1/health',
                    'http://127.0.0.1:bad/health', 'http://user@127.0.0.1/health'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                health_endpoint(url)

    def test_active_release_is_read_each_time(self):
        with TemporaryDirectory() as directory:
            store = Path(directory)
            candidate = store / 'versions' / 'candidate'
            candidate.mkdir(parents=True)
            self.assertEqual(live_status(None, store)['release']['state'], 'unavailable')
            active = store / 'active'
            active.symlink_to(candidate)
            self.assertEqual(live_status(None, store)['release'], {'state': 'active', 'name': 'candidate'})
            active.unlink()
            active.symlink_to(store)
            self.assertEqual(live_status(None, store)['release']['state'], 'unavailable')
