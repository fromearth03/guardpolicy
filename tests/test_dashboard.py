from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Queue
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

from agent.dashboard import agent_events, health_endpoint, live_status, serve, source_review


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


class DashboardEvidenceTest(unittest.TestCase):
    def test_default_decision_log_tracks_latest_run_and_accepts_explicit_override(self):
        with TemporaryDirectory() as directory:
            data = Path(directory)
            self.assertIsNone(agent_events(data, None))
            first = data / 'agent-events-first.json'
            second = data / 'agent-events-second.json'
            first.write_text('[{"project": "first", "source": "SCHEDULE"}]')
            os.utime(first, (0, 0))
            second.write_text('[]')
            self.assertEqual(agent_events(data, None), [{'project': 'first', 'source': 'SCHEDULE'}])
            self.assertEqual(agent_events(data, first), [{'project': 'first', 'source': 'SCHEDULE'}])
            second.write_text('{"events": []}')
            with self.assertRaises(ValueError):
                agent_events(data, None)

    def test_decision_history_spans_agent_restarts_up_to_the_limit(self):
        with TemporaryDirectory() as directory:
            data = Path(directory)
            for index in range(3):
                path = data / f'agent-events-{index}.json'
                path.write_text(json.dumps([{'project': f'{index}-{row}'} for row in range(2)]))
                os.utime(path, (index, index))
            self.assertEqual(['0-0', '0-1', '1-0', '1-1', '2-0', '2-1'],
                             [event['project'] for event in agent_events(data, None)])
            with patch('agent.dashboard.MAX_EVENTS', 3):
                self.assertEqual(['1-1', '2-0', '2-1'], [event['project'] for event in agent_events(data, None)])

    def test_old_deployments_stay_visible_behind_many_routine_scans(self):
        with TemporaryDirectory() as directory:
            data = Path(directory)
            logs = [['promoted', 'clean'], ['clean', 'clean'], ['rolled_back', 'clean', 'clean'], ['clean', 'clean']]
            for index, statuses in enumerate(logs):
                path = data / f'agent-events-{index}.json'
                path.write_text(json.dumps([{'project': f'{index}-{row}', 'status': status}
                                            for row, status in enumerate(statuses)]))
                os.utime(path, (index, index))
            with patch('agent.dashboard.MAX_EVENTS', 3):
                self.assertEqual(['0-0', '2-0', '2-2', '3-0', '3-1'],
                                 [event['project'] for event in agent_events(data, None)])

    def test_source_review_supports_attachments_and_only_reads_source_inside_the_root(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            root = folder / 'project'
            root.mkdir()
            source = root / 'sample.c'
            source.write_text('int sample(void) {\n    return 0;\n}\n')
            outside = folder / 'outside.c'
            outside.write_text('outside the project\n')
            (root / 'link.c').symlink_to(outside)
            scan = folder / 'scan.json'
            attached = {'language': 'c-cpp', 'model': 'linevul', 'findings': []}
            scan.write_text(json.dumps({'source_review': attached}))
            self.assertEqual(source_review(scan, None, None), attached)

            raw = folder / 'review.json'
            raw.write_text(json.dumps({**attached, 'functions': [
                {'file': name, 'start': 1, 'end': 3, 'probability': .75,
                 'suspicious_lines': [{'line': 2, 'score': 4}, {'line': 1, 'score': 2}]}
                for name in ('sample.c', 'link.c', '../outside.c', str(outside))
            ]}))
            review = source_review(scan, raw, root)
            valid, *invalid = review['functions']
            self.assertEqual(valid['name'], 'sample')
            self.assertEqual(valid['suspicious_lines'][0]['text'], '    return 0;')
            for function in invalid:
                self.assertNotIn('text', function['suspicious_lines'][1])


class DashboardRoutesTest(unittest.TestCase):
    routes = {
        '/docs': 'text/html',
        '/explain.js': 'text/javascript',
        '/assets/sgra-icon-64.png': 'image/png',
        '/assets/sgra-icon-180.png': 'image/png',
        '/assets/favicon.ico': 'image/x-icon',
        '/assets/docs/overview.jpg': 'image/jpeg',
        '/assets/docs/overview.json': 'application/json',
        '/assets/docs/findings.jpg': 'image/jpeg',
        '/assets/docs/findings.json': 'application/json',
        '/assets/docs/maintenance.jpg': 'image/jpeg',
        '/assets/docs/maintenance.json': 'application/json',
        '/assets/docs/agent.jpg': 'image/jpeg',
        '/assets/docs/agent.json': 'application/json',
        '/assets/docs/source-review.jpg': 'image/jpeg',
        '/assets/docs/source-review.json': 'application/json',
    }

    @classmethod
    def setUpClass(cls):
        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        ready = Queue()

        class TestServer(ThreadingHTTPServer):
            def serve_forever(self):
                ready.put(self)
                super().serve_forever(poll_interval=0.01)

        with patch('agent.dashboard.ThreadingHTTPServer', TestServer):
            worker = Thread(target=serve, args=(Path(directory.name) / 'scan.json', 0), daemon=True)
            worker.start()
            cls.server = ready.get(timeout=5)
        cls.addClassCleanup(worker.join, 5)
        cls.addClassCleanup(cls.server.shutdown)

    def fetch(self, path, host=None):
        connection = HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        try:
            connection.request('GET', path, headers={'Host': host} if host else {})
            with connection.getresponse() as response:
                return response.status, response.headers, response.read()
        finally:
            connection.close()

    def test_docs_and_assets_use_expected_content_types(self):
        for route, content_type in self.routes.items():
            with self.subTest(route=route):
                status, headers, body = self.fetch(route)
                self.assertEqual(status, 200)
                self.assertEqual(headers.get_content_type(), content_type)
                self.assertTrue(body)

    def test_traversal_and_unknown_paths_return_404(self):
        for route in ('/assets/../agent/dashboard.py', '/assets/%2e%2e/README.md',
                      '/assets/nope.png', '/docs/../README.md', '/assets/sgra-icon-512.png'):
            with self.subTest(route=route):
                self.assertEqual(self.fetch(route)[0], 404)

    def test_foreign_host_is_rejected_on_dashboard_docs_and_assets(self):
        for route in ('/', *self.routes):
            with self.subTest(route=route):
                self.assertEqual(self.fetch(route, 'example.invalid')[0], 403)

    def test_docs_and_assets_have_content_security_policy(self):
        for route in self.routes:
            with self.subTest(route=route):
                status, headers, _ = self.fetch(route)
                self.assertEqual(status, 200)
                self.assertIn("default-src 'self'", headers.get('Content-Security-Policy', ''))


class DashboardStartTest(unittest.TestCase):
    def test_dashboard_starts_without_loading_the_scanner(self):
        # The live dashboard container has little memory.
        script = ("import sys; from unittest.mock import patch; import agent.dashboard; "
                  "from agent.__main__ import cli; sys.argv = ['agent', 'dashboard']\n"
                  "with patch('agent.dashboard.serve') as serve: code = cli()\n"
                  "print(code, serve.call_count, {'agent.feeds', 'agent.controller'} & set(sys.modules))")
        result = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True, check=True,
                                cwd=Path(__file__).resolve().parents[1])
        self.assertEqual('0 1 set()', result.stdout.strip())
