from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from agent.dashboard import agent_events, health_endpoint, live_status, source_review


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
            self.assertEqual(agent_events(data, None), [])
            self.assertEqual(agent_events(data, first), [{'project': 'first', 'source': 'SCHEDULE'}])
            second.write_text('{"events": []}')
            with self.assertRaises(ValueError):
                agent_events(data, None)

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
