"""Import workflow artifacts through the same signed HTTP listener used by the live agent."""
from contextlib import contextmanager
from hashlib import sha256
from hmac import digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
import os
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
import subprocess
import tempfile
from threading import Thread
from time import monotonic, sleep
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from agent.dashboard import latest_source_review
from agent.source_workflow import ARTIFACT, LIMIT, REPORT, read_archive, review_report

ROOT = Path(__file__).resolve().parents[1]
CLASSES = ROOT / 'core/build/classes/security/AgentMain.class'
SHA = 'a' * 40
REPO = 'owner/shop'
TOKEN = 'test_token_12345'
SECRET = b'shared_secret_for_source_workflow_tests'
ANALYZER_FINDING = {'tool': 'flawfinder', 'rule_id': 'FF1001', 'line': 9,
                    'severity': '2', 'message': 'Review this library call.'}


def sample(probability=0.6):
    name = 'native/cart_total.c'
    return {'language': 'c-cpp', 'model': 'linevul', 'threshold': 0.5, 'commit': SHA,
            'files': [name], 'skipped_files': [],
            'functions': [{'file': name, 'start': 3, 'end': 18, 'name': 'cart_total',
                           'probability': probability, 'truncated': False,
                           'suspicious_lines': [{'line': 6, 'score': 2.1, 'text': 'return false;'}]}],
            'findings': [{'file': name, 'line': 6, 'confidence': probability}] if probability > 0.5 else []}


def zipped(data, filename=REPORT):
    stream = BytesIO()
    with ZipFile(stream, 'w', compression=ZIP_DEFLATED) as archive:
        archive.writestr(filename, data)
    return stream.getvalue()


class ArchiveTests(unittest.TestCase):
    def test_rejects_traversal_absolute_paths_and_symlinks(self):
        symlink = ZipInfo(REPORT)
        symlink.create_system = 3
        symlink.external_attr = 0o120777 << 16
        for name in ('../' + REPORT, '/' + REPORT, 'nested/' + REPORT, symlink):
            with self.subTest(name=name), self.assertRaises(ValueError):
                read_archive(zipped(b'{}', name))

    def test_rejects_oversized_truncated_and_multi_entry_archives(self):
        self.assertRaises(ValueError, read_archive, zipped(b'x' * (LIMIT + 1)))
        self.assertRaises(ValueError, read_archive, b'x' * (LIMIT + 1))
        self.assertRaises(ValueError, read_archive, b'PK')
        stream = BytesIO()
        with ZipFile(stream, 'w') as archive:
            archive.writestr(REPORT, '{}')
            archive.writestr('extra.json', '{}')
        self.assertRaises(ValueError, read_archive, stream.getvalue())

    def test_requires_matching_commit_paths_lines_and_function_probabilities(self):
        source = sample()
        self.assertEqual('needs_review', review_report(source, SHA)['findings'][0]['disposition'])
        self.assertRaisesRegex(ValueError, 'model or commit', review_report, source, 'b' * 40)
        source['files'] = ['../native/cart_total.c']
        self.assertRaisesRegex(ValueError, 'path', review_report, source, SHA)
        source = sample()
        source['functions'][0]['suspicious_lines'][0]['line'] = 80
        self.assertRaisesRegex(ValueError, 'highlighted', review_report, source, SHA)
        source = sample()
        source['functions'][0]['probability'] = float('nan')
        self.assertRaisesRegex(ValueError, 'score', review_report, source, SHA)

    def test_analyzer_findings_are_optional_and_must_point_inside_the_function(self):
        source = sample()
        self.assertNotIn('analyzer_findings', review_report(source, SHA)['functions'][0])
        source['functions'][0]['analyzer_findings'] = [ANALYZER_FINDING]
        self.assertEqual([ANALYZER_FINDING], review_report(source, SHA)['functions'][0]['analyzer_findings'])
        for changes in ({'line': 19}, {'tool': 'unknown'}, {'message': 1}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, 'analyzer'):
                source['functions'][0]['analyzer_findings'] = [{**ANALYZER_FINDING, **changes}]
                review_report(source, SHA)

    def test_findings_outside_functions_are_optional_and_must_name_a_reviewed_file(self):
        source = sample()
        self.assertNotIn('other_findings', review_report(source, SHA))
        outside = {'file': source['files'][0], **ANALYZER_FINDING, 'line': 1}
        source['other_findings'] = [outside]
        self.assertEqual([outside], review_report(source, SHA)['other_findings'])
        for changes in ({'file': 'missing.c'}, {'line': 0}, {'tool': 'unknown'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                source['other_findings'] = [outside | changes]
                review_report(source, SHA)


@unittest.skipUnless(CLASSES.is_file(), 'build the Java agent before testing its HTTP listener')
class WorkflowDeliveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.token_file = self.root / 'token'
        self.token_file.write_text(TOKEN)
        self.secret_file = self.root / 'webhook-secret'
        self.secret_file.write_bytes(SECRET)
        self.archive = zipped(json.dumps(sample()).encode())
        self.requests = []
        case = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urlsplit(self.path)
                auth = self.headers.get('Authorization')
                case.requests.append((parsed.path, auth))
                prefix = f'/repos/{REPO}/actions'
                if parsed.path == '/download':
                    self.send_response(200 if auth is None else 400)
                    self.end_headers()
                    self.wfile.write(case.archive)
                elif auth != 'Bearer ' + TOKEN:
                    self.send_error(401)
                elif parsed.path == f'{prefix}/artifacts/9/zip':
                    self.send_response(302)
                    self.send_header('Location', f'{case.api}/download')
                    self.end_headers()
                elif (parsed.path.startswith(f'{prefix}/runs/') and parsed.path.endswith('/artifacts')
                      and parse_qs(parsed.query).get('name') == [ARTIFACT]):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps({'artifacts': [{'id': 9, 'name': ARTIFACT, 'expired': False,
                        'size_in_bytes': len(case.archive), 'digest': 'sha256:' + sha256(case.archive).hexdigest()}]}).encode())
                else:
                    self.send_error(404)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.api = f'http://127.0.0.1:{server.server_port}'
        # Inject only the fake API and fixture token into the real Python subprocess.
        (self.root / 'sitecustomize.py').write_text(
            'from pathlib import Path\nfrom agent.github import GitHub\n'
            f'GitHub.__init__.__defaults__ = (Path({str(self.token_file)!r}), {self.api!r})\n')
        self.env = {**os.environ, 'PYTHONPATH': os.pathsep.join((str(self.root), str(ROOT)))}

    @contextmanager
    def java_agent(self, filename):
        log = self.root / filename
        argv = ['java', '-ea', '-cp', 'core/build/classes:core/lib/*', 'security.AgentMain',
                'run', '--project', str(self.root), '--webhook', REPO, str(self.root), '--webhook-port', '0',
                '--webhook-secret-file', str(self.secret_file), '--log', str(log), '--delay-first-scan']
        with subprocess.Popen(argv, cwd=ROOT, env=self.env, stdout=subprocess.PIPE, text=True) as process:
            try:
                with DefaultSelector() as selector:
                    selector.register(process.stdout, EVENT_READ)
                    self.assertTrue(selector.select(5), 'Java agent did not announce its listener')
                    self.assertTrue(process.stdout.readline().startswith('Decision log '))
                    line = process.stdout.readline().strip()
                    self.assertTrue(line.startswith('Webhook listening at '), line)
                yield line.split()[-1], log
            finally:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    def send(self, url, *, repository=REPO, name='GuardPolicy LineVul', conclusion='success',
             action='completed', run_id=42, signed=True, suffix=''):
        payload = {'action': action, 'repository': {'full_name': repository},
                   'workflow_run': {'id': run_id, 'name': name, 'conclusion': conclusion, 'head_sha': SHA}}
        body = (json.dumps(payload) + suffix).encode()
        signature = digest(SECRET, body, 'sha256').hex() if signed else 'bad'
        request = Request(url, body, headers={'X-Hub-Signature-256': 'sha256=' + signature,
                                               'X-GitHub-Event': 'workflow_run', 'X-GitHub-Delivery': str(uuid4())})
        try:
            with urlopen(request, timeout=3) as response:
                return response.status
        except HTTPError as error:
            with error:
                return error.code

    def wait_for(self, log, count):
        deadline = monotonic() + 5
        while monotonic() < deadline:
            events = json.loads(log.read_text())
            if len(events) >= count:
                return events
            sleep(0.02)
        self.fail(f'Expected {count} decisions in {log}: {events}')

    def test_rejects_bad_signature_wrong_repo_and_ignores_unrelated_runs(self):
        with self.java_agent('agent-events-scope.json') as (url, log):
            self.assertEqual(403, self.send(url, signed=False))
            self.assertEqual(403, self.send(url, repository='elsewhere/shop'))
            self.assertEqual(204, self.send(url, name='Other CI'))
            self.assertEqual(204, self.send(url, conclusion='failure'))
            self.assertEqual(204, self.send(url, action='requested'))
            self.assertEqual([], json.loads(log.read_text()))
            self.assertEqual([], self.requests)

    def test_downloads_with_file_token_evaluates_and_deduplicates_by_run_across_restarts(self):
        source = sample()
        source['functions'][0]['analyzer_findings'] = [ANALYZER_FINDING]
        self.archive = zipped(json.dumps(source).encode())
        with self.java_agent('agent-events-first.json') as (url, log):
            self.assertEqual(202, self.send(url))
            self.assertEqual(204, self.send(url, suffix=' '))
            event, = self.wait_for(log, 1)
            self.assertEqual('SOURCE_REVIEW', event['source'])
            self.assertEqual('reviewed', event['status'])
            self.assertEqual(['11 Review suspicious source', '12 Review corroborated source'], event['matchedRules'])
            self.assertEqual(['alert', 'urgent_review'], event['actions'])
            self.assertEqual(SHA, event['sourceReview']['run']['commit'])
            self.assertEqual(0.6, event['sourceReview']['report']['functions'][0]['probability'])
            self.assertNotIn(TOKEN, log.read_text())
            self.assertEqual([
                (f'/repos/{REPO}/actions/runs/42/artifacts', 'Bearer ' + TOKEN),
                (f'/repos/{REPO}/actions/artifacts/9/zip', 'Bearer ' + TOKEN),
                ('/download', None),
            ], self.requests)
        self.archive = zipped(json.dumps(sample(0.2)).encode())
        with self.java_agent('agent-events-second.json') as (url, log):
            historic = latest_source_review(self.root, None)
            self.assertEqual('42', historic['run_id'])
            self.assertEqual(SHA, historic['commit'])
            self.assertEqual('return false;', historic['functions'][0]['suspicious_lines'][0]['text'])
            self.assertEqual([ANALYZER_FINDING], historic['functions'][0]['analyzer_findings'])
            self.assertEqual(202, self.send(url))
            self.assertEqual(202, self.send(url, run_id=43))
            event, = self.wait_for(log, 1)
            self.assertEqual(43, event['sourceReview']['run']['id'])
            self.assertEqual([], event['actions'])
            self.assertEqual(6, len(self.requests))

    def test_invalid_archive_can_be_redelivered(self):
        self.archive = zipped(b'{}', '../' + REPORT)
        with self.java_agent('agent-events-retry.json') as (url, log):
            self.assertEqual(202, self.send(url))
            failed, = self.wait_for(log, 1)
            self.assertEqual('failed', failed['status'])
            self.assertNotIn('sourceReview', failed)
            self.archive = zipped(json.dumps(sample()).encode())
            deadline = monotonic() + 3
            while self.send(url) == 204 and monotonic() < deadline:
                sleep(0.02)
            reviewed = self.wait_for(log, 2)[1]
            self.assertEqual('reviewed', reviewed['status'])
            self.assertEqual(['alert'], reviewed['actions'])
