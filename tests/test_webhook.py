import hashlib
import hmac
from http.client import HTTPConnection
import json
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from agent.webhook import process_alert


class WebhookTest(unittest.TestCase):
    def test_signed_push_wakes_worker_and_deduplicates_deliveries(self):
        secret = 'unit-test-secret-' * 2
        payload = {'action': 'created', 'repository': {'full_name': 'owner/application'},
                   'alert': {'number': 7, 'dependency': {'package': {'ecosystem': 'npm', 'name': 'lodash'}},
                             'security_advisory': {'ghsa_id': 'GHSA-29mw-wpgm-4gpg'}}}
        with TemporaryDirectory() as directory:
            runner = ('from agent.webhook import receive; from pathlib import Path; import sys; '
                      'print_alert = lambda alert: print(alert["package"], flush=True); '
                      'receive("owner/application", sys.argv[1].encode(), 0, Path(sys.argv[2]), '
                      'Path("application"), False, print_alert)')
            with subprocess.Popen([sys.executable, '-c', runner, secret, str(Path(directory) / 'queue.db')],
                                  stdout=subprocess.PIPE, text=True) as process, DefaultSelector() as selector:
                try:
                    selector.register(process.stdout, EVENT_READ)
                    self.assertTrue(selector.select(5), 'Webhook server failed to start')
                    line = process.stdout.readline()
                    port = int(line.split(':')[-1].split('/')[0])

                    def send(body, *, signed=True):
                        data = json.dumps(body).encode()
                        key = secret.encode() if signed else b'wrong key'
                        signature = 'sha256=' + hmac.new(key, data, hashlib.sha256).hexdigest()
                        headers = {'X-Hub-Signature-256': signature, 'X-GitHub-Event': 'dependabot_alert',
                                   'X-GitHub-Delivery': str(uuid4())}
                        connection = HTTPConnection('127.0.0.1', port, timeout=4)
                        try:
                            connection.request('POST', '/webhook/github', body=data, headers=headers)
                            with connection.getresponse() as response:
                                return response.status
                        finally:
                            connection.close()

                    self.assertEqual(send(payload, signed=False), 403)
                    self.assertEqual(send({**payload, 'repository': {'full_name': 'owner/other'}}), 403)
                    self.assertEqual(send({**payload, 'action': 'fixed'}), 204)
                    self.assertEqual(send(payload), 202)
                    self.assertTrue(selector.select(5), 'Worker did not wake on the push')
                    self.assertEqual(process.stdout.readline().strip(), 'lodash')
                    self.assertEqual(send(payload), 204)
                finally:
                    process.terminate()

    @patch('agent.sandbox_update.scan_sandbox')
    @patch('agent.sandbox_update.repair_sandbox')
    def test_repair_requires_exact_package_and_an_advisory_match(self, repair, scan_sandbox):
        affected = {'ecosystem': 'npm', 'package': 'lodash', 'version': '4.17.20', 'id': 'GHSA-29mw-wpgm-4gpg'}
        advisory = {'ecosystem': 'npm', 'package': 'lodash', 'repository': 'owner/application', 'delivery': 'sample',
                    'advisories': ['CVE-2099-0001'], 'number': 7}
        repair.return_value = {'status': 'promoted', 'active': 'candidate'}
        with TemporaryDirectory() as directory:
            root = Path(directory)
            report = {'status': 'findings', 'findings': [affected]}
            scan_sandbox.return_value = (Path('active'), report)
            process_alert(advisory, root, sandbox=True, output=root / 'scan.json', receipt_path=root / 'alert.json')
            self.assertEqual(json.loads((root / 'alert.json').read_text())['status'], 'no_verified_match')
            repair.assert_not_called()

            report['findings'] = [{**affected, 'aliases': ['CVE-2099-0001']}]
            process_alert(advisory, root, sandbox=True, output=root / 'scan.json', receipt_path=root / 'alert.json')
            self.assertEqual(json.loads((root / 'alert.json').read_text())['status'], 'promoted')
            repair.assert_called_once()
