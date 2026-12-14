from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.parse import parse_qs, urlsplit

from agent.github import GitHub, GitHubError
from agent.hook_sync import HookSync
from agent.release import _link
from agent.source_fix import FILES, SourceFix, blob_sha

REPO = 'owner/shop'
BASE = 'a' * 40
HEAD = 'b' * 40
BASE_TREE = 'c' * 40
FIX_TREE = 'd' * 40
RELEASE = 'candidate-0123456789ab'
BRANCH = 'guardpolicy/fix-lodash-4.17.21'
BEFORE = '4.17.20'
AFTER = '4.17.21'
EVIDENCE = {
    'alert': {'number': 47, 'advisoryIds': ['GHSA-35jh-r3h4-6jhm', 'CVE-2021-23337']},
    'changes': [{'ecosystem': 'npm', 'package': 'lodash', 'from': BEFORE, 'to': AFTER}],
    'cleared': [['npm', 'lodash', 'GHSA-35jh-r3h4-6jhm']],
    'tests_passed': True, 'preflight_passed': True, 'activation_healthy': True,
    'scans_complete': True, 'remaining_findings': [],
}


def npm_files(version, name='shop'):
    return dict(zip(FILES, (json.dumps(data) + '\n' for data in (
        {'name': name, 'dependencies': {'lodash': version}},
        {'name': name, 'packages': {'node_modules/lodash': {'version': version}}},
    ))))


class FakeGitHub:
    def __init__(self):
        self.calls = []
        self.base = BASE
        self.branch = None
        self.pull = None
        self.source = npm_files(BEFORE)
        self.fixed = {}
        self.hostname = 'first.trycloudflare.com'
        self.hook = {'url': 'https://old.trycloudflare.com/webhook/github',
                     'content_type': 'form', 'insecure_ssl': '1', 'secret': 'keep-this'}
        self.hook_events = ['dependabot_alert', 'workflow_run']
        self.token = 'local_test_token'
        self.error_path = None
        self.error_method = None
        self.mergeable = [None, True]
        self.merge_state = 'clean'
        self.queued = False
        self.allow_auto_merge = False

    def reply(self, method, path, query, body, auth):
        self.calls.append((method, path, body))
        if path == '/quicktunnel':
            return 200, {'hostname': self.hostname}
        if auth != 'Bearer ' + self.token:
            return 401, {'message': 'Unexpected authentication'}
        if path == self.error_path and (self.error_method is None or method == self.error_method):
            return 503, {'message': self.token, 'html_url': self.token}
        if path == '/graphql':
            self.queued = True
            return 200, {'data': {'enablePullRequestAutoMerge': {'pullRequest': {'number': 7}}}}
        if not path.startswith('/repos/' + REPO):
            return 404, {}
        path = path.removeprefix('/repos/' + REPO)
        if path == '':
            return 200, {'default_branch': 'main', 'allow_auto_merge': self.allow_auto_merge}
        if path == '/git/ref/heads/main':
            return 200, {'object': {'sha': self.base}}
        if path == '/git/ref/heads/' + BRANCH:
            return (200, {'object': {'sha': self.branch}}) if self.branch else (404, {})
        if path in ('/git/commits/' + BASE, '/git/commits/' + HEAD):
            return 200, {'tree': {'sha': BASE_TREE if path.endswith(BASE) else FIX_TREE}}
        if path in ('/git/trees/' + BASE_TREE, '/git/trees/' + FIX_TREE):
            files = self.source if path.endswith(BASE_TREE) else self.fixed
            return 200, {'tree': [{'path': file, 'type': 'blob', 'mode': '100644', 'sha': blob_sha(content)}
                                  for file, content in files.items()]}
        if path.startswith('/git/blobs/'):
            for content in self.source.values():
                if path.endswith(blob_sha(content)):
                    return 200, {'encoding': 'base64', 'content': b64encode(content.encode()).decode()}
        if path == '/git/trees' and method == 'POST':
            self.fixed = {**self.source, **{entry['path']: entry['content'] for entry in body['tree']}}
            return 201, {'sha': FIX_TREE}
        if path == '/git/commits' and method == 'POST':
            return 201, {'sha': HEAD}
        if path == '/git/refs' and method == 'POST':
            self.branch = body['sha']
            return 201, {'object': {'sha': self.branch}}
        if path == f'/compare/{BASE}...{HEAD}':
            return 200, {'ahead_by': 1, 'files': [{'filename': file, 'status': 'modified'} for file in FILES]}
        if path == '/pulls':
            if method == 'POST':
                self.pull = {'number': 7, 'state': 'open', 'merged': False, 'head': {'sha': HEAD}, 'node_id': 'PR_7'}
                return 201, self.pull
            if query.get('head') == ['owner:' + BRANCH] and query.get('base') == ['main']:
                return 200, [self.pull] if self.pull else []
        if path == '/pulls/7':
            mergeable = self.mergeable.pop(0) if len(self.mergeable) > 1 else self.mergeable[0]
            return 200, {**self.pull, 'mergeable': mergeable, 'mergeable_state': self.merge_state}
        if path == '/pulls/7/merge' and method == 'PUT':
            self.pull.update(state='closed', merged=True)
            self.base = HEAD
            return 200, {'merged': True}
        if path == '/hooks':
            return 200, [
                {'id': 2, 'active': True, 'events': ['push']},
                {'id': 3, 'active': True, 'events': self.hook_events, 'config': self.hook},
            ]
        if path == '/hooks/3' and method == 'PATCH':
            self.hook_events.extend(body['add_events'])
            self.hook.update(body['config'])
            return 200, {}
        if path == '/hooks/3/config' and method == 'PATCH':
            self.hook.update(body)
            return 200, self.hook
        return 404, {}


class GitHubAutomationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Path(self.tmp.name).resolve()
        self.fake = FakeGitHub()
        token_file = self.store / 'token'
        token_file.write_text(self.fake.token + '\n')
        self.token_file = token_file
        fake = self.fake

        class Handler(BaseHTTPRequestHandler):
            def request(self):
                url = urlsplit(self.path)
                size = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(size)) if size else None
                status, content = fake.reply(self.command, url.path, parse_qs(url.query), body,
                                             self.headers.get('Authorization'))
                data = json.dumps(content).encode()
                self.send_response(status)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = do_PUT = request

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.addCleanup(server.server_close)
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.endpoint = f'http://127.0.0.1:{server.server_port}'
        self.github = GitHub(REPO, token_file=token_file, api=self.endpoint)
        for release, version in (('baseline', BEFORE), (RELEASE, AFTER)):
            npm = self.store / 'versions' / release / 'npm'
            npm.mkdir(parents=True)
            for file, content in npm_files(version).items():
                (npm / file).write_text(content)
        _link(self.store / 'active', self.store / 'versions' / RELEASE)

    def publish(self, *, auto_merge=True, waits=None, evidence=EVIDENCE):
        return SourceFix(self.github, auto_merge=auto_merge,
                         wait=([] if waits is None else waits).append).publish(self.store, 'baseline', RELEASE, evidence)

    def writes(self):
        return [(method, path, body) for method, path, body in self.fake.calls if method != 'GET']

    def test_branch_commit_and_pr_contain_only_promoted_npm_manifests_and_evidence(self):
        result = self.publish(auto_merge=False)
        self.assertEqual(('open', 7, 'https://github.com/owner/shop/pull/7'),
                         (result['status'], result['number'], result['url']))
        tree, commit, branch, pull = self.writes()
        self.assertEqual(['git/trees', 'git/commits', 'git/refs', 'pulls'],
                         [path.removeprefix('/repos/owner/shop/') for _, path, _ in self.writes()])
        self.assertEqual(npm_files(AFTER), {item['path']: item['content'] for item in tree[2]['tree']})
        self.assertEqual({'message': 'Fix lodash to 4.17.21', 'tree': FIX_TREE, 'parents': [BASE]}, commit[2])
        self.assertEqual({'ref': 'refs/heads/' + BRANCH, 'sha': HEAD}, branch[2])
        for evidence in ('Dependabot alert #47', 'GHSA-35jh-r3h4-6jhm', 'CVE-2021-23337',
                         '4.17.20` -> `4.17.21', 'Cleared advisories', 'npm test: passed',
                         'Post-switch proxy health: passed', 'Rescan: complete', RELEASE):
            self.assertIn(evidence, pull[2]['body'])

    def test_partial_fix_lists_what_is_still_open(self):
        left = ['npm', 'minimist', 'GHSA-xvch-5gv4-984h']
        self.assertEqual('failed', self.publish(evidence=EVIDENCE | {'cleared': []})['status'])
        self.assertEqual('failed', self.publish(evidence=EVIDENCE | {'remaining_findings': EVIDENCE['cleared']})['status'])
        self.assertEqual([], self.writes())
        self.assertEqual('open', self.publish(auto_merge=False, evidence=EVIDENCE | {'remaining_findings': [left]})['status'])
        body = self.writes()[-1][2]['body']
        self.assertIn('## Still open, needs a person\n- `GHSA-xvch-5gv4-984h` for `minimist` (npm)', body)
        self.assertIn('no new advisories, 1 remaining', body)

    def test_repeat_reuses_open_pr_and_retains_merge_evidence_after_squash(self):
        self.assertEqual('open', self.publish(auto_merge=False)['status'])
        self.fake.calls.clear()
        self.assertEqual(7, self.publish(auto_merge=False)['number'])
        self.assertEqual([], self.writes())
        waits = []
        merged = self.publish(waits=waits)
        self.assertEqual('merged', merged['status'])
        self.assertEqual([2], waits)
        self.assertEqual([('PUT', '/repos/owner/shop/pulls/7/merge', {'sha': HEAD, 'merge_method': 'squash'})],
                         self.writes())
        self.fake.calls.clear()
        self.assertEqual(7, self.publish()['number'])
        self.assertEqual([], self.writes())

    def test_native_auto_merge_waits_for_repository_checks(self):
        self.fake.allow_auto_merge = True
        self.fake.mergeable = [True]
        self.fake.merge_state = 'blocked'
        self.assertEqual('queued', self.publish()['status'])
        self.assertTrue(self.fake.queued)
        self.assertFalse(any(method == 'PUT' for method, _, _ in self.writes()))
        self.assertEqual({'id': 'PR_7'}, self.writes()[-1][2]['variables'])
        self.assertIn('mergeMethod: SQUASH', self.writes()[-1][2]['query'])

    def test_source_already_fixed_with_independent_manifest_edits(self):
        self.fake.source = npm_files(AFTER, 'renamed-shop')
        self.assertEqual('already_fixed', self.publish()['status'])
        self.assertEqual([], self.writes())

    def test_source_divergence_is_recorded_without_overwriting(self):
        self.fake.source = npm_files(BEFORE, 'renamed-shop')
        result = self.publish()
        self.assertEqual('failed', result['status'])
        self.assertIn('diverged', result['message'])
        self.assertEqual([], self.writes())

    def test_source_formatting_changes_preserve_the_same_baseline(self):
        self.fake.source = {file: json.dumps(json.loads(data), indent=2) + '\n'
                            for file, data in npm_files(BEFORE).items()}
        self.assertEqual('open', self.publish(auto_merge=False)['status'])
        self.assertEqual(npm_files(AFTER), self.fake.fixed)

    def test_retry_reuses_branch_when_pr_creation_previously_failed(self):
        self.fake.error_path = '/repos/owner/shop/pulls'
        self.fake.error_method = 'POST'
        self.assertEqual('failed', self.publish(auto_merge=False)['status'])
        self.fake.error_path = None
        self.fake.calls.clear()
        self.assertEqual(7, self.publish(auto_merge=False)['number'])
        self.assertEqual([('POST', '/repos/owner/shop/pulls')],
                         [(method, path) for method, path, _ in self.writes()])

    def test_inactive_release_never_contacts_github(self):
        _link(self.store / 'active', self.store / 'versions' / 'baseline')
        self.assertEqual('failed', self.publish()['status'])
        self.assertEqual([], self.fake.calls)

    def test_github_failure_preserves_live_promotion_and_omits_secret_from_evidence(self):
        self.fake.error_path = '/repos/owner/shop/pulls/7'
        result = self.publish()
        self.assertEqual('failed', result['status'])
        self.assertEqual(7, result['number'])
        self.assertIn('HTTP 503', result['message'])
        self.assertEqual(RELEASE, (self.store / 'active').resolve().name)
        self.assertNotIn(self.fake.token, json.dumps({'result': result, 'requests': self.fake.calls}))

    def test_hook_sync_updates_on_hostname_change_and_rereads_token(self):
        messages = []
        sync = HookSync(self.github, self.endpoint + '/quicktunnel', log=messages.append)
        sync.poll()
        sync.poll()
        self.fake.hostname = 'https://second.trycloudflare.com'
        self.fake.token = 'rotated_test_token'
        self.token_file.write_text(self.fake.token + '\n')
        sync.poll()
        self.assertEqual(['https://first.trycloudflare.com/webhook/github',
                          'https://second.trycloudflare.com/webhook/github'],
                         [body['url'] for _, _, body in self.writes()])
        for method, path, body in self.writes():
            self.assertEqual(('PATCH', '/repos/owner/shop/hooks/3/config'), (method, path))
            self.assertEqual({'url', 'content_type', 'insecure_ssl'}, set(body))
            self.assertEqual('json', body['content_type'])
            self.assertEqual('0', body['insecure_ssl'])
        self.assertEqual('keep-this', self.fake.hook['secret'])
        self.assertEqual(2, len(messages))
        self.assertNotIn(self.fake.token, '\n'.join(messages))

    def test_hook_sync_retries_a_failed_patch_without_leaking_response_body(self):
        sync = HookSync(self.github, self.endpoint + '/quicktunnel', log=lambda _: None)
        self.fake.error_path = '/repos/owner/shop/hooks/3/config'
        with self.assertRaises(GitHubError) as failure:
            sync.poll()
        self.assertNotIn(self.fake.token, str(failure.exception))
        self.assertIsNone(sync.applied)
        self.fake.error_path = None
        sync.poll()
        self.assertEqual(self.fake.hostname, sync.applied)

    def test_hook_sync_adds_workflow_events_and_preserves_secret_and_other_events(self):
        secret_file = self.store / 'secret'
        secret = 'example-shared-secret-for-test-only'
        secret_file.write_text(secret + '\n')
        self.fake.hook_events = ['dependabot_alert', 'push']
        self.fake.hook['url'] = 'https://first.trycloudflare.com/webhook/github'
        messages = []
        sync = HookSync(self.github, self.endpoint + '/quicktunnel', secret_file=secret_file, log=messages.append)
        sync.poll()
        sync.poll()
        self.assertEqual(['dependabot_alert', 'push', 'workflow_run'], self.fake.hook_events)
        self.assertEqual(secret, self.fake.hook['secret'])
        self.assertEqual(1, len(self.writes()))
        self.assertNotIn(secret, '\n'.join(messages))


if __name__ == '__main__':
    unittest.main()
